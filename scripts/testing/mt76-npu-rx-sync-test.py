#!/usr/bin/env python3
"""Exercise real patched mt76 NPU RX consume/check against instrumented DMA and skb APIs.
Usage: python3 mt76-npu-rx-sync-test.py /path/to/patched/mt76 [--baseline]
No hardware access. Test outputs are requested sync bytes, not bus traffic.
"""
import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile

def function(src, name):
    s = src.index("static int " + name + "(")
    return src[s:src.index("\n}", s) + 2]

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("tree", type=Path)
p.add_argument("--baseline", action="store_true", help="expect full-capacity syncs from the unmodified driver")
a = p.parse_args()
src = (a.tree / "npu.c").read_text()
has_copy_limit = "q->npu_rx_copy_limit" in src
if not a.baseline:
    assert has_copy_limit, "missing matched firmware copy-length guard"
hdr = (a.tree / "airoha_offload.h").read_text()
masks = "\n".join(line for line in hdr.splitlines() if re.match(
    r"#define NPU_RX_DMA_(?:DESC_(?:LEN|LAST|CUR_LEN|DONE)|PKT_(?:ID|COUNT))_MASK\s", line))
code = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint32_t u32;
typedef uint16_t u16;
#define BIT(n) (1U<<(n))
#define GENMASK(h,l) ((~0U<<(l)) & (~0U>>(31-(h))))
#define FIELD_GET(m,x) (((x)&(m))/((m)&-(m)))
#define FIELD_PREP(m,x) (((u32)(x)*((m)&-(m)))&(m))
#define READ_ONCE(x) (x)
#define dma_rmb() ((void)0)
#define max(a,b) ((a)>(b)?(a):(b))
#define msecs_to_jiffies(x) (x)
#define time_before(x,y) ((long)((x)-(y))<0)
#define MAX_SKB_FRAGS 17
#define MT76_NPU_RX_MAX_SEGS 7
#define SLOTS 8
#define CAP 1800
struct airoha_npu_rx_dma_desc { u32 ctrl, info; };
struct mt76_queue_entry { void *buf; uintptr_t dma_addr[1]; u16 dma_len[1]; };
struct mt76_queue { struct airoha_npu_rx_dma_desc *desc; struct mt76_queue_entry *entry;
    int tail, ndesc, queued, buf_size, lock; u16 npu_rx_copy_limit; unsigned long rx_chain_deadline; void *page_pool; };
enum mt76_rxq_id { MOCK_RX };
struct sk_buff { int len, frags; };
struct napi_struct { void *dev; };
struct mt76_dev { struct napi_struct napi[1]; struct mt76_queue q_rx[1]; void *dma_dev; };
struct mt76_npu_rx_batch { int unused; };
struct page { char buf[CAP+512]; };
static struct mt76_dev dev;
static struct airoha_npu_rx_dma_desc ring[SLOTS];
static struct mt76_queue_entry es[SLOTS];
static struct page pages[SLOTS];
static struct sk_buff packet;
static struct mt76_npu_rx_batch batch;
static unsigned long jiffies, total_bytes;
static unsigned synced[SLOTS], expected[SLOTS], cases;
static int takes, drops, submits, reads, fail_alloc;
static struct mt76_dev *mt76_priv(void *p){return p;}
static void spin_lock_bh(int *p){assert(!(*p)++);}
static void spin_unlock_bh(int *p){assert((*p)-- == 1);}
static int page_pool_get_dma_dir(void *p){assert(p==es);return 123;}
static void dma_sync_single_for_cpu(void *device, uintptr_t addr, unsigned size, int dir){
    int i=(int)addr-100;
    assert(device==pages && dir==123 && dev.q_rx->lock && i>=0 && i<SLOTS);
    assert(size==expected[i] && size<=es[i].dma_len[0]); synced[i]=size; total_bytes+=size; takes++;
}
static int buf_slot(void *p){for(int i=0;i<SLOTS;i++) if(p==pages[i].buf) return i;assert(0);return -1;}
static void mt76_put_page_pool_buf(void *p,bool direct){
    assert(!direct && synced[buf_slot(p)]==(unsigned)CAP); drops++;
}
static struct sk_buff *napi_build_skb(void *p, int size){
    assert(synced[buf_slot(p)] && size==sizeof(struct page)); return fail_alloc?NULL:&packet;
}
static void __skb_put(struct sk_buff *s,int n){s->len+=n;reads++;}
static void skb_reset_mac_header(struct sk_buff *s){(void)s;}
static void skb_mark_for_recycle(struct sk_buff *s){(void)s;}
static struct page *virt_to_head_page(void *p){return &pages[buf_slot(p)];}
static void *page_address(struct page *p){return p->buf;}
static void skb_add_rx_frag(struct sk_buff *s,int i,struct page *p,int off,int n,int size){
    assert(!off && synced[buf_slot(p->buf)] >= (unsigned)n && size==sizeof *p && i==s->frags);
    s->frags++;s->len+=n;reads++;
}
static void mt76_npu_rx_submit(struct mt76_dev *d,enum mt76_rxq_id id,struct napi_struct *n,
        struct mt76_npu_rx_batch *b,struct sk_buff *s,u32 *info){
    assert(!d->q_rx->lock && id==MOCK_RX && n==d->napi && b==&batch && s==&packet && info);submits++;
}
"""
code += "\n" + masks + "\n" + function(src, "mt76_npu_rx_check") + "\n" + function(src, "mt76_npu_rx_process_entry")
code += r"""
static void reset(int tail,int count){
    memset(&dev,0,sizeof dev); memset(ring,0,sizeof ring); memset(synced,0,sizeof synced);
    packet=(struct sk_buff){0}; takes=drops=reads=submits=fail_alloc=0;jiffies=0;
    for(int i=0;i<SLOTS;i++){es[i]=(struct mt76_queue_entry){.buf=pages[i].buf,.dma_len={CAP},.dma_addr={100+i}};
        expected[i]=CAP;}
    *dev.q_rx=(struct mt76_queue){.desc=ring,.entry=es,.ndesc=SLOTS,.queued=count,.tail=tail,
        .buf_size=sizeof(struct page),.page_pool=es};
    dev.napi->dev=&dev;dev.dma_dev=pages;
}
static void desc(int at,int len,int total,int id,int count){
    ring[at].ctrl=NPU_RX_DMA_DESC_DONE_MASK|FIELD_PREP(NPU_RX_DMA_DESC_CUR_LEN_MASK,len)
        |FIELD_PREP(NPU_RX_DMA_DESC_LEN_MASK,total)|(id==count?NPU_RX_DMA_DESC_LAST_MASK:0);
    ring[at].info=FIELD_PREP(NPU_RX_DMA_PKT_COUNT_MASK,count)|FIELD_PREP(NPU_RX_DMA_PKT_ID_MASK,id);
}
static int run(void){cases++;return mt76_npu_rx_process_entry(dev.napi,&batch);}
int main(void){
    for(int tail=0;tail<SLOTS;tail++)for(int n=1;n<=CAP;n++){
        reset(tail,1);desc(tail,n,n,1,1);expected[tail]=BASELINE?CAP:n;
        assert(run()==0 && takes==1 && submits==1 && !drops && packet.len==n && reads==1);
        assert(dev.q_rx->tail==(tail+1)%SLOTS && !dev.q_rx->queued);
    }
    for(int tail=0;tail<SLOTS;tail++)for(int count=2;count<=7;count++){
        int sum=0; for(int j=0;j<count;j++)sum+=97+j*117; reset(tail,count);
        for(int j=0;j<count;j++){int i=(tail+j)%SLOTS,n=97+j*117;desc(i,n,sum,j+1,count);expected[i]=BASELINE?CAP:n;}
        assert(run()==0 && takes==count && packet.len==sum && packet.frags==count-1 && submits==1 && !drops);
        assert(!dev.q_rx->queued && dev.q_rx->tail==(tail+count)%SLOTS);
    }
    reset(7,1);desc(7,0,0,1,1);assert(run()==0 && takes==1 && drops==1 && !submits);
    reset(7,1);desc(7,CAP+1,CAP+1,1,1);assert(run()==0 && takes==1 && drops==1 && !submits);
    reset(7,2);desc(7,40,80,1,2);desc(0,39,80,2,2);
    assert(run()==0 && takes==1 && drops==1 && !submits && dev.q_rx->queued==1);
    reset(7,2);desc(7,40,80,1,2);assert(run()==-EAGAIN && !takes && !drops && !submits && dev.q_rx->tail==7);
    desc(0,40,80,2,2);expected[7]=expected[0]=BASELINE?CAP:40;
    assert(run()==0 && submits==1 && takes==2 && !drops && packet.len==80);
    reset(7,2);desc(7,40,80,1,2);assert(run()==-EAGAIN);jiffies=101;
    assert(run()==0 && takes==1 && drops==1 && !submits && dev.q_rx->queued==1);
    reset(7,0);assert(run()==-EBUSY && !takes && !submits && !drops);
    reset(7,1);desc(7,40,40,1,1);expected[7]=BASELINE?CAP:40;
    fail_alloc=1;assert(run()==-ENOMEM && takes==1 && !submits && !drops && dev.q_rx->tail==7);
    fail_alloc=0;assert(run()==0 && takes==2 && submits==1 && packet.len==40);
#if HAS_COPY_LIMIT
    /* Actual process_entry must never submit a packet or read skb length
     * after the matched firmware reports a segment above its DMA copy cap. */
    for(int tail=0;tail<SLOTS;tail++)for(int n=1791;n<=1800;n++){
        reset(tail,1);dev.q_rx->npu_rx_copy_limit=1792;desc(tail,n,n,1,1);
        if(n<=1792){expected[tail]=BASELINE?CAP:n;assert(run()==0 && submits==1 && takes==1 && packet.len==n && reads==1 && !drops);}
        else assert(run()==0 && !submits && takes==1 && drops==1 && !reads);
    }
    for(int tail=0;tail<SLOTS;tail++)for(int count=2;count<=7;count++){
        reset(tail,count);dev.q_rx->npu_rx_copy_limit=1792;
        for(int j=0;j<count;j++){int i=(tail+j)%SLOTS;desc(i,1792,count*1792,j+1,count);expected[i]=BASELINE?CAP:1792;}
        assert(run()==0 && submits==1 && takes==count && packet.len==count*1792 && !drops);
        for(int bad=0;bad<count;bad++){
            reset(tail,count);dev.q_rx->npu_rx_copy_limit=1792;
            for(int j=0;j<count;j++)desc((tail+j)%SLOTS,1792+(j==bad),count*1792+1,j+1,count);
            assert(run()==0 && !submits && takes==1 && drops==1 && !reads);
        }
    }
#endif
    printf("PASS: %u real RX entries; %lu requested DMA-sync bytes (not measured bus traffic).\n",cases,total_bytes);
    return 0;
}
"""
with tempfile.TemporaryDirectory() as d:
    c, exe = Path(d)/"h.c", Path(d)/"h"
    c.write_text(code)
    subprocess.run([os.environ.get("CC","cc"), "-std=gnu11", "-O2","-g","-Wall","-Wextra","-Werror",
        "-Wno-sign-compare", f"-DBASELINE={int(a.baseline)}", f"-DHAS_COPY_LIMIT={int(has_copy_limit)}", str(c), "-o", str(exe)],check=True)
    subprocess.run([str(exe)], check=True)
