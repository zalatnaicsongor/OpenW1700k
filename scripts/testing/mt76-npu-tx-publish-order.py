#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise actual NPU host TX producer and cleanup at immediate DONE observation."""
import argparse
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('mt76',type=Path)
p.add_argument('--previous',type=Path,help='optional unmodified producer for explicit ordering-gap witness')
a=p.parse_args()
source=(a.mt76/'npu.c').read_text()
dma=(a.mt76/'dma.c').read_text()
producer=lambda s:re.search(r'^int mt76_npu_dma_add_buf\(.*?^}',s,re.M|re.S).group()
actual=producer(source)
cleanup=re.search(r'^static void\nmt76_dma_tx_cleanup_idx\(.*?^}',dma,re.M|re.S).group()
cleanup+=re.search(r'^void mt76_npu_txdesc_cleanup\(.*?^}',source,re.M|re.S).group()
# Confirm actual caller's NPU host path and cleanup-loop ordering context.
assert 'if (npu && skb_linearize(skb))' in dma
assert 'if (npu && skb->len > FIELD_MAX(NPU_TX_DMA_DESC_LEN_MASK))' in dma
assert 'return mt76_npu_dma_add_buf(phy, q, skb, &tx_info.buf[1], txwi)' in dma
assert 'while (q->queued > 0 && q->tail != last)' in dma
assert 'mt76_dma_tx_cleanup_idx(dev, q, q->tail, &entry);' in dma
previous=producer((a.previous/'npu.c').read_text()).replace('mt76_npu_dma_add_buf(', 'before(') if a.previous else ''
pre=r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdatomic.h>
typedef uint16_t u16;typedef uint32_t u32;typedef uint8_t u8;
#define NPU_TXWI_LEN 192
#define NPU_TX_DMA_DESC_VEND_LEN_MASK 0x3fffeu
#define NPU_TX_DMA_DESC_LEN_MASK 0x7ffc0000u
#define NPU_TX_DMA_DESC_DONE_MASK 1U
#define DMA_TO_DEVICE 3
#define DMA_DUMMY_DATA ((void *)(uintptr_t)1)
#define min_t(t,a,b) ((t)(a)<(t)(b)?(t)(a):(t)(b))
#define FIELD_PREP(mask,x) (((u32)(x)<<__builtin_ctz(mask))&(mask))
struct airoha_npu_tx_dma_desc {u32 ctrl,addr;uint64_t rsv;u8 txwi[192];};
struct sk_buff {unsigned len;};
struct driver {unsigned txwi_size;};
struct mt76_dev {struct driver *drv;void *dma_dev;};
struct mt76_phy {struct mt76_dev *dev;};
struct mt76_queue_buf {u32 addr;};
struct mt76_queue_entry {bool skip_buf0,skip_buf1;void *txwi,*skb;int wcid;u32 dma_addr[2],dma_len[2];};
struct mt76_queue {int head,tail,queued,ndesc;void *desc;struct mt76_queue_entry *entry;bool locked;};
#define mt76_queue_is_npu_tx(q) true
static unsigned unmaps,barriers,gaps,empty_gaps,completed;
static void dma_unmap_single(void*d,u32 addr,u32 len,int dir){(void)d;(void)addr;(void)len;(void)dir;unmaps++;}
static struct mt76_queue *observe_q;
static struct mt76_dev *observe_dev;
static int slot,old_count,consumer;
static bool prior,deferred;
static unsigned expected_len,expected_txwi_len;
static u32 expected_addr;
static u8 expected_txwi[256];
static void publication(u32 *ctrl,u32 v);
#define WRITE_ONCE(a,b) publication(&(a),(b))
static void dma_wmb(void){assert(observe_q->locked);barriers++;atomic_thread_fence(memory_order_release);}
'''
post=r'''
static void cleanup_first(struct mt76_queue *q)
{
 struct mt76_queue_entry entry;
 mt76_dma_tx_cleanup_idx(observe_dev,q,q->tail,&entry);
 assert(entry.skip_buf0&&entry.skip_buf1&&!entry.txwi&&!entry.skb&&!unmaps);
 mt76_npu_txdesc_cleanup(q,q->tail);
}
static void publication(u32 *ctrl,u32 v)
{
 struct mt76_queue *q=observe_q;
 struct airoha_npu_tx_dma_desc *desc=q->desc;
 struct mt76_queue_entry *e=&q->entry[slot];
 bool ready=e->skip_buf0&&e->skip_buf1&&!e->txwi&&!e->skb&&e->wcid==0xffff&&
            q->head==(slot+1)%q->ndesc&&q->queued==old_count+1;
 assert(q->locked&&barriers==1&&ctrl==&desc[slot].ctrl&&!*ctrl);
 assert(v==(FIELD_PREP(NPU_TX_DMA_DESC_LEN_MASK,expected_len)|FIELD_PREP(NPU_TX_DMA_DESC_VEND_LEN_MASK,expected_txwi_len)|1u));
 assert(desc[slot].addr==expected_addr&&!memcmp(desc[slot].txwi,expected_txwi,expected_txwi_len));
 if(prior){assert(!ready);gaps++;if(!q->queued)empty_gaps++;}
 else assert(ready);
 /* The NPU is allowed to see DONE and complete the host adapter descriptor
  * before the kick. CPU cleanup runs under another lock, reads the updated
  * consumer, and may enter its loop before acquiring q->lock to advance tail.
  * This is a witness model, not an actual firmware/WA timing test. */
 *ctrl=v;
 consumer=(slot+1)%q->ndesc;
 for(int i=q->tail;i!=consumer;i=(i+1)%q->ndesc)desc[i].ctrl&=~1u;
 if(q->queued>0&&q->tail!=consumer){
  cleanup_first(q);
  /* Actual mt76_queue_tx_complete() blocks on q->lock until producer and
   * caller accounting complete; model that deferred decrement. */
  deferred=true;
 }
}
static void run(int (*produce)(struct mt76_phy*,struct mt76_queue*,struct sk_buff*,struct mt76_queue_buf*,void*),
                int size,int head,int queued,unsigned len,unsigned txwi_size,bool old)
{
 struct airoha_npu_tx_dma_desc *desc=calloc((size_t)size,sizeof(*desc));
 struct mt76_queue_entry *entry=calloc((size_t)size,sizeof(*entry));
 assert(desc&&entry);
 struct mt76_queue q={.head=head,.tail=(head+size-queued)%size,.queued=queued,.ndesc=size,.desc=desc,.entry=entry,.locked=true};
 struct driver drv={txwi_size};struct mt76_dev dev={&drv,NULL};struct mt76_phy phy={&dev};
 struct sk_buff skb={len};struct mt76_queue_buf buf={0x12345000u};
 for(int i=q.tail;i!=q.head;i=(i+1)%size){entry[i].skip_buf0=entry[i].skip_buf1=true;desc[i].ctrl=1;}
 /* Deliberately stale otherwise-unowned entry state, as at first use or reuse.
  * Observe before cleanup: the producer must publish skip flags/null handles. */
 entry[head].txwi=(void *)(uintptr_t)2;entry[head].skb=(void *)(uintptr_t)3;entry[head].wcid=7;
 observe_q=&q;observe_dev=&dev;slot=head;old_count=queued;consumer=q.tail;prior=old;deferred=false;
 expected_len=len;expected_txwi_len=txwi_size<192?txwi_size:192;expected_addr=buf.addr;
 for(unsigned i=0;i<sizeof(expected_txwi);i++)expected_txwi[i]=(u8)(i+len);
 barriers=unmaps=0;
 int ret=produce(&phy,&q,&skb,&buf,expected_txwi);
 assert(ret==head&&q.head==(head+1)%size&&q.queued==queued+1);
 /* Caller can make its final wcid/accounting updates under q->lock; cleanup
  * cannot advance through the selected slot until the lock is released. */
 q.entry[ret].wcid=19;q.locked=false;
 if(deferred){q.tail=(q.tail+1)%size;q.queued--;completed++;}
 while(q.queued>0&&q.tail!=consumer){cleanup_first(&q);q.tail=(q.tail+1)%size;q.queued--;completed++;}
 assert(!q.queued&&q.head==q.tail&&!unmaps);
 free(desc);free(entry);
}
int main(void)
{
 const int sizes[]={2,3,4,8,512,1024};const unsigned lens[]={1,60,1500,8191},txwis[]={76,192,256};
 unsigned cases=0;
 for(unsigned i=0;i<sizeof(sizes)/sizeof(sizes[0]);i++) {
  int n=sizes[i];int heads[4]={0,n>2?1:0,n-2,n-1};
  int counts[3]={0,n>2?1:0,n-2};
  for(unsigned h=0;h<4;h++)for(unsigned c=0;c<3;c++)
  for(unsigned l=0;l<4;l++)for(unsigned t=0;t<3;t++){
   run(mt76_npu_dma_add_buf,n,heads[h],counts[c],lens[l],txwis[t],false);cases++;
  }
 }
 assert(!gaps&&completed);
#ifdef HAVE_PREVIOUS
 unsigned previous_cases=0;
 for(int n=2;n<=8;n++)for(int h=0;h<n;h++)
 for(int c=0;c<=n-2;c++) {run(before,n,h,c,1500,76,true);previous_cases++;}
 assert(gaps==previous_cases&&empty_gaps);
 printf("%u postimage publication/cleanup cases, %u actual predecessor gaps (including %u empty-ring opportunities)\n",cases,gaps,empty_gaps);
#else
 printf("%u postimage publication/cleanup cases passed\n",cases);
#endif
 return 0;
}
'''
with tempfile.TemporaryDirectory(prefix='npu-tx-order-') as tmp:
    c=Path(tmp)/'test.c';exe=Path(tmp)/'test';c.write_text(pre+cleanup+actual+previous+post)
    opts=['-DHAVE_PREVIOUS'] if previous else []
    subprocess.run([*shlex.split(os.environ.get('CC','cc')), '-std=c11','-Wall','-Wextra','-Werror','-O1',*opts,*shlex.split(os.environ.get('CFLAGS','')),str(c),'-o',str(exe)],check=True)
    subprocess.run([str(exe)],check=True)
