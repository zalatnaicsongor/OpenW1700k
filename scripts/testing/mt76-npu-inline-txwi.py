#!/usr/bin/env python3
"""Exercise the actual mt76 data TX entry point with a strict host DMA mock.
Usage: python3 scripts/testing/mt76-npu-inline-txwi.py PREPARED_MT76_TREE
No hardware required. This is not a throughput or PPE hit test.
"""
import argparse
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

def function(body, name, decl):
    m = re.search(r'^' + name + r'\(', body, re.M)
    assert m, name
    start = m.start()
    end = body.index('\n}', start) + len('\n}')
    return decl + '\n' + body[start:end] + '\n'

def harness(root):
    dma = (root / 'dma.c').read_text()
    npu = (root / 'npu.c').read_text()
    publish = re.search(r'^int mt76_npu_dma_add_buf\(.*?^}', npu, re.M | re.S)
    assert publish
    return PRE + '\n'.join((
        function(dma, 'mt76_alloc_txwi', 'static struct mt76_txwi_cache *'),
        function(dma, 'mt76_get_txwi', 'static struct mt76_txwi_cache *'),
        function(dma, 'mt76_free_pending_txwi', 'static void'),
        publish.group(), SUBMIT,
        function(dma, 'mt76_dma_tx_queue_skb', 'static int'),
    )) + POST

PRE = r'''
#include <stdint.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <assert.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
typedef unsigned char u8;
typedef uint32_t u32;
typedef uint16_t u16;
typedef uintptr_t dma_addr_t;
#define unlikely(x) (x)
#define min_t(t,a,b) ((t)(a)<(t)(b)?(t)(a):(t)(b))
#define L1_CACHE_ALIGN(x) (((x)+63)&~63)
#define ARRAY_SIZE(x) ((int)(sizeof(x)/sizeof((x)[0])))
#define FIELD_PREP(m,x) (((u32)(x)<<__builtin_ctz(m))&(m))
#define FIELD_MAX(m) ((m)>>__builtin_ctz(m))
#define NPU_TXWI_LEN 192
#define NPU_TX_DMA_DESC_DONE_MASK 1U
#define NPU_TX_DMA_DESC_VEND_LEN_MASK 0x3fffeu
#define NPU_TX_DMA_DESC_LEN_MASK 0xfffc0000u
#define DMA_TO_DEVICE 3
#define GFP_ATOMIC 0
#define MT76_RESET 1
#define MT_DRV_TX_ALIGNED4_SKBS 1
#define local_bh_disable() ((void)0)
#define local_bh_enable() ((void)0)
#define spin_lock_bh(x) ((void)(x))
#define spin_unlock_bh(x) ((void)(x))
#define test_bit(bit,state) (!!*(state))
#define skb_walk_frags(s,it) for ((it)=(s)->frag; (it); (it)=(it)->next)
#define WRITE_ONCE(a,b) ((a)=(b))
#define dma_wmb() atomic_thread_fence(memory_order_release)
struct mt76_dev; struct mt76_wcid {int dummy;}; struct ieee80211_sta {int dummy;};
enum mt76_txq_id {BE};
struct sk_buff {unsigned len; void *data; struct sk_buff *next, *prev,*frag;};
struct mt76_txwi_cache {uintptr_t dma_addr; bool txwi_mapped; u8 phy_idx,qid;};
struct ieee80211_hw {int dummy;};
struct ieee80211_tx_status {struct ieee80211_sta *sta; struct sk_buff *skb;};
struct mt76_queue_buf {dma_addr_t addr; int len;};
struct mt76_tx_info {struct sk_buff *skb; int nbuf, info; struct mt76_queue_buf buf[4];};
struct driver {int txwi_size,drv_flags; int (*tx_prepare_skb)(struct mt76_dev*,void*,enum mt76_txq_id,struct mt76_wcid*,struct ieee80211_sta*,struct mt76_tx_info*);};
struct mt76_dev {struct driver *drv;void *dma_dev;int npu,mt7996,rx_lock;};
struct mt76_phy {struct mt76_dev *dev;int state,band_idx;};
struct airoha_npu_tx_dma_desc {u32 ctrl, addr; uint64_t rsv; u8 txwi[192];};
struct mt76_queue {int head,queued,ndesc,npu;void *desc;
 struct {bool skip_buf0,skip_buf1;void *txwi,*skb;int wcid;} entry[4];};
static unsigned char payload[4096];
static struct mt76_txwi_cache *cache,*token;
static bool mapped,body_mapped,allocfail,mapfail,payloadfail,linfail,prep_fail,body_fail;
static int maps,unmaps,sync_cpu,sync_dev,bodymaps,bodyunmaps,submits,prepared,reported;
static void *meta;
static void *kzalloc(size_t n,int flags){(void)flags; return allocfail?NULL:calloc(1,n);}
static void kfree(void *p){assert(!(mapped && p==meta));free(p);}
static void *mt76_get_txwi_ptr(struct mt76_dev*d,struct mt76_txwi_cache*t){return (u8*)t-d->drv->txwi_size;}
static struct mt76_txwi_cache *__mt76_get_txwi(struct mt76_dev*d){(void)d;struct mt76_txwi_cache*t=cache;cache=NULL;return t;}
static void mt76_put_txwi(struct mt76_dev*d,struct mt76_txwi_cache*t){(void)d;assert(!cache);cache=t;}
/* 0 is deliberately a valid metadata DMA address; no sentinel shortcut. */
static dma_addr_t dma_map_single(void *d,void*p,int n,int dir){
 (void)d;assert(dir==3);
 if(p==payload){assert(n>0 && !body_mapped); if(payloadfail)return UINTPTR_MAX;body_mapped=true;bodymaps++;return 0x5000;}
 assert(!mapped && n==128);if(mapfail)return UINTPTR_MAX;meta=p;mapped=true;maps++;return 0;}
static bool dma_mapping_error(void*d,dma_addr_t a){(void)d;return a==UINTPTR_MAX;}
static void dma_unmap_single(void*d,dma_addr_t a,int n,int dir){(void)d;assert(dir==3);
 if(a==0x5000){assert(body_mapped && n>0);body_mapped=false;bodyunmaps++;return;}
 assert(a==0 && mapped && n==128);mapped=false;unmaps++;}
static void dma_sync_single_for_cpu(void*d,dma_addr_t a,int n,int dir){(void)d;assert(mapped && !a && n==128 && dir==3);sync_cpu++;}
static void dma_sync_single_for_device(void*d,dma_addr_t a,int n,int dir){(void)d;assert(mapped && !a && n==128 && dir==3);sync_dev++;}
static int mt76_npu_device_active(struct mt76_dev*d){return d->npu;}
static int is_mt7996(struct mt76_dev*d){return d->mt7996;}
static int mt76_queue_is_npu_tx(struct mt76_queue*q){return q->npu;}
static int skb_linearize(struct sk_buff*s){(void)s;return linfail?-1:0;}
static unsigned skb_headlen(struct sk_buff*s){return s->len;}
static void mt76_insert_hdr_pad(struct sk_buff*s){(void)s;}
static struct ieee80211_hw *mt76_tx_status_get_hw(struct mt76_dev*d,struct sk_buff*s){(void)d;(void)s;return NULL;}
static void ieee80211_tx_status_ext(struct ieee80211_hw*h,struct ieee80211_tx_status*s){(void)h;assert(s->skb);reported++;}
static int prepare(struct mt76_dev*d,void*desc,enum mt76_txq_id id,struct mt76_wcid*w,struct ieee80211_sta*s,struct mt76_tx_info*i){
 (void)id;(void)w;(void)s;assert(body_mapped && i->buf[1].addr==0x5000 && i->buf[1].len==(int)i->skb->len);
 prepared++;if(prep_fail)return -EIO;token=(void*)((u8*)desc+d->drv->txwi_size);
 memset(desc,0xC6,d->drv->txwi_size);i->buf[1].len=32;/* actual driver passes parse len here */return 0;}
'''
SUBMIT = r'''
static int mt76_dma_add_buf(struct mt76_dev*d,struct mt76_queue*q,struct mt76_queue_buf*b,int n,int info,struct sk_buff*s,struct mt76_txwi_cache*t){
 (void)d;(void)n;(void)info;(void)s;assert(t==token && t->txwi_mapped && mapped && b[0].addr==0 && body_mapped);
 q->queued++;submits++;return 0;}
'''
POST = r'''
static int cases;
static void run(struct mt76_phy*phy,struct mt76_queue*q,struct sk_buff*s,int mode,int err){
 struct mt76_dev*d=phy->dev;int cp=sync_cpu,dv=sync_dev,rep=reported,in=prepared;
 int sub=submits;
 d->npu=!!mode;d->mt7996=mode!=2;q->npu=!!mode;phy->state=err==1;
 linfail=err==2;payloadfail=err==3;prep_fail=err==4;q->queued=err==5?3:0;
 s->len=err==6?20000:887;
 int rc=mt76_dma_tx_queue_skb(phy,q,BE,s,NULL,NULL);
 bool rejected=err && !(err==2 && !mode) && !(err==6 && !mode);
 assert((rc<0)==rejected);assert(reported==rep+rejected);assert(!body_fail);
 assert(sync_cpu-cp==(mode!=1)*(prepared-in));assert(sync_dev-dv==sync_cpu-cp);
 if(!rejected){assert(body_mapped && token);assert(token->txwi_mapped==(mode!=1));
  if(mode){struct airoha_npu_tx_dma_desc *desc=q->desc;
   assert(rc>=0&&rc<4&&desc[rc].addr==0x5000);
   assert((desc[rc].ctrl&NPU_TX_DMA_DESC_LEN_MASK)==FIELD_PREP(NPU_TX_DMA_DESC_LEN_MASK,s->len));
   assert(desc[rc].ctrl&NPU_TX_DMA_DESC_DONE_MASK);
   for(int j=0;j<128;j++)assert(desc[rc].txwi[j]==0xC6);}
  else assert(submits==sub+1);
  dma_unmap_single(d,0x5000,s->len,DMA_TO_DEVICE);
  mt76_put_txwi(d,token);token=NULL;q->queued=0;
 }else assert(!body_mapped && !token);
 cases++;
}
int main(void){
 struct driver ops={128,0,prepare}; struct mt76_dev d={.drv=&ops};
 struct mt76_phy phy={.dev=&d};struct airoha_npu_tx_dma_desc desc[4]={0};
 struct mt76_queue q={.ndesc=4,.desc=desc};struct sk_buff s={.data=payload};
 assert(!cache);allocfail=true;assert(!mt76_get_txwi(&d,true));allocfail=false;
 mapfail=true;assert(!mt76_get_txwi(&d,false));mapfail=false;
 for(int k=0;k<1024;k++)run(&phy,&q,&s,1,0);
 assert(maps==0&&sync_cpu==0&&sync_dev==0&&bodymaps==1024);
 for(int pass=0;pass<5;pass++)for(int previous=0;previous<3;previous++)for(int next=0;next<3;next++)for(int e=0;e<7;e++){
  run(&phy,&q,&s,previous,0); run(&phy,&q,&s,next,e);
 }
 mt76_free_pending_txwi(&d);
 assert(maps==unmaps && bodymaps==bodyunmaps && !cache && !mapped);
 printf("%d TX entry calls; 1024 inline packets: 0 metadata maps / 0 streaming syncs / 1024 payload mappings; all balanced.\n",cases);
}
'''

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('source', type=Path)
    p.add_argument('--sanitize', action='store_true')
    a = p.parse_args()
    with tempfile.TemporaryDirectory() as d:
        path = Path(d)
        (path/'test.c').write_text(harness(a.source))
        cmd = shlex.split(os.environ.get('CC', 'cc'))
        cmd.extend(['-std=gnu11','-O1','-Wall','-Wextra','-Werror'])
        if a.sanitize:
            cmd.extend(['-fsanitize=undefined,address','-fno-omit-frame-pointer'])
        subprocess.run(cmd+[str(path/'test.c'),'-o',str(path/'run')],check=True)
        subprocess.run([str(path/'run')],check=True)
