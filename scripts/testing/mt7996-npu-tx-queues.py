#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the actual unique-host-queue debugfs snapshot without MMIO."""
import argparse
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('mt76',type=Path)
a=p.parse_args()
s=(a.mt76/'mt7996/debugfs.c').read_text()
assert 'debugfs_create_file("npu_tx_queues", 0400, dir, dev,' in s
actual=re.search(r'static int mt7996_npu_tx_queues_show\(.*?\n}\n',s,re.S).group()
assert not re.search(r'\b(?:readl|writel|regmap_read|regmap_write|mt76_rr|Q_READ|Q_WRITE|mt76_npu_send_msg|mt76_npu_get_msg)\s*\(',actual)
pre=r'''
#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <stdint.h>
#define __MT_MAX_BAND 3
#define MT_TXQ_BE 0
#define MT_QFLAG_WED_RING 3U
#define MT_QFLAG_HIF2 (1U<<10)
#define MT_QFLAG_NPU (1U<<9)
#define MT76_RESET 0
#define MT76_RESTART 1
#define BIT(i) (1U<<(i))
#define FIELD_GET(mask,x) ((x)&(mask))
#define READ_ONCE(x) (x)
#define test_bit(bit,state) (!!(*(state)&BIT(bit)))
struct airoha_npu { unsigned generation; bool online; };
struct mt76_queue { unsigned flags,hw_idx,head,tail; int ndesc,queued; bool blocked,stopped; };
struct mt76_phy { struct mt76_queue *q_tx[1]; };
struct mt76_dev { bool chip,active,paused,mutex; unsigned npu_generation;
 struct {struct airoha_npu *npu;} mmio; struct mt76_phy *phys[3]; };
struct mt7996_dev { struct mt76_dev mt76; struct {bool hw_init_done;} recovery;
 struct {unsigned state;} mphy; bool npu_bypass_5g; };
struct seq_file {void *private; size_t len; char buf[4096];};
static void seq_printf(struct seq_file *s,const char *fmt,...) {
 va_list ap;va_start(ap,fmt);int n=vsnprintf(s->buf+s->len,sizeof(s->buf)-s->len,fmt,ap);va_end(ap);
 assert(n>=0 && (size_t)n<sizeof(s->buf)-s->len);s->len+=(size_t)n;
}
#define seq_puts(s,str) seq_printf(s,"%s",str)
#define mutex_lock(m) do {assert(!*(m));*(m)=true;}while(0)
#define mutex_unlock(m) do {assert(*(m));*(m)=false;}while(0)
#define is_mt7996(m) ((m)->chip)
#define mt76_npu_device_active(m) ((m)->active)
#define mt76_dereference(ptr,m) (assert((m)->mutex),(ptr))
#define mt76_npu_paused(m) ((m)->paused)
#define airoha_npu_is_online(n) ((n)->online)
#define mt76_queue_is_npu_tx(q) (!!((q)->flags&MT_QFLAG_NPU))
'''
main=r'''
int main(void) {
 struct airoha_npu npu={17,true};
 struct mt7996_dev dev={.mt76={.chip=true,.active=true,.npu_generation=16,.mmio={&npu}},.recovery={true}};
 struct mt76_queue q[3]={{MT_QFLAG_NPU|MT_QFLAG_HIF2,21,1023,1000,1024,23,true,false},
                        {MT_QFLAG_NPU|1,18,4,511,512,5,false,true},
                        {3,20,0,0,4,0,false,false}};
 struct mt76_phy phy[3];
 unsigned cases=0;
 for (unsigned a=0;a<4;a++)for (unsigned b=0;b<4;b++)for (unsigned c=0;c<4;c++)
 for (unsigned absent=0;absent<8;absent++)for (unsigned zero=0;zero<2;zero++)
 for (unsigned state=0;state<8;state++) {
  unsigned indices[3]={a,b,c},masks[2]={0,0};
  struct seq_file s={.private=&dev};
  dev.mt76.chip=(state&1)==0;dev.mt76.active=(state&2)==0;dev.recovery.hw_init_done=(state&4)==0;
  dev.mt76.paused=absent&1;npu.online=!(absent&2);dev.mphy.state=absent&3;dev.npu_bypass_5g=absent&4;
  q[1].ndesc=zero?0:512;
  for (unsigned i=0;i<3;i++) {
   phy[i].q_tx[0]=indices[i]==3?NULL:&q[indices[i]];
   dev.mt76.phys[i]=(absent&BIT(i))?NULL:&phy[i];
   if(!(absent&BIT(i))&&indices[i]<2&&q[indices[i]].ndesc)masks[indices[i]]|=BIT(i);
  }
  assert(!mt7996_npu_tx_queues_show(&s,NULL) && !dev.mt76.mutex);
  if(state){assert(!strcmp(s.buf,"unavailable\n"));cases++;continue;}
  assert(strstr(s.buf,"host_generation=16 supplier_generation=17"));
  assert(strstr(s.buf,"not PPE or over-air counters"));
  unsigned rows=0;const char *p=s.buf;
  while((p=strstr(p,"host_selector="))){rows++;p++;}
  assert(rows==(unsigned)((masks[0]!=0)+(masks[1]!=0)));
  for(unsigned j=0;j<2;j++) if(masks[j]) {
   char line[256];snprintf(line,sizeof(line),"host_selector=%u host_reg_ring=%u logical_band_mask=%#x physical_wfdma_ring=%u physical_hif=%u ndesc=%d queued=%d head=%u tail=%u blocked=%u stopped=%u",
       j,j+2,masks[j],q[j].hw_idx,!!(q[j].flags&MT_QFLAG_HIF2),q[j].ndesc,q[j].queued,q[j].head,q[j].tail,q[j].blocked,q[j].stopped);
   assert(strstr(s.buf,line));
  }
  cases++;
 }
 dev.mt76.chip=dev.mt76.active=dev.recovery.hw_init_done=true;dev.mt76.mmio.npu=NULL;
 struct seq_file s={.private=&dev};assert(!mt7996_npu_tx_queues_show(&s,NULL)&&!strcmp(s.buf,"unavailable\n"));
 printf("%u alias/absent/recovery snapshot cases plus missing supplier passed\n",cases);
 return 0;
}
'''
with tempfile.TemporaryDirectory(prefix='npu-tx-queues-') as tmp:
    c=Path(tmp)/'test.c'; exe=Path(tmp)/'test'; c.write_text(pre+actual+main)
    subprocess.run([*shlex.split(os.environ.get('CC','cc')), '-std=c11','-Wall','-Wextra','-Werror','-Wno-unused-parameter','-O1',*shlex.split(os.environ.get('CFLAGS','')),str(c),'-o',str(exe)],check=True)
    subprocess.run([str(exe)],check=True)
