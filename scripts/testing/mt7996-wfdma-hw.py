#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the actual MT7996 WFDMA diagnostic using fixed read-only MMIO mocks."""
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
assert 'debugfs_create_file("wfdma_hw", 0400, dir, dev,' in s
actual=s[s.index('struct mt7996_wfdma_hw_ring {'):s.index('DEFINE_SHOW_ATTRIBUTE(mt7996_wfdma_hw);')]
assert not re.search(r'\b(?:writel|regmap_write|mt76_wr|mt76_set|mt76_clear|Q_WRITE|mt76_npu_send_msg|mt76_npu_get_msg)\s*\(',actual)
assert 'desc_base' not in actual
pre=r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>
#include <stddef.h>
typedef uint32_t u32;typedef uint8_t u8;
#define U32_MAX UINT32_MAX
#define __iomem
#define __MT_MAX_BAND 3
#define MT_TXQ_BE 0
#define MT_QFLAG_HIF2 (1U<<10)
#define MT_QFLAG_NPU (1U<<9)
#define MT_RING_SIZE 16
#define BIT(i) (1UL<<(i))
#define ARRAY_SIZE(x) (sizeof(x)/sizeof((x)[0]))
#define READ_ONCE(x) (x)
#define test_bit(bit,state) (!!(*(state)&BIT(bit)))
#define MT76_STATE_INITIALIZED 0
#define MT76_STATE_REGISTERED 1
#define MT76_STATE_RUNNING 2
#define MT76_RESTART 7
#define MT76_RESET 8
#define MT76_MCU_RESET 9
#define MT76_REMOVED 10
#define MT76_STATE_POWER_OFF 12
#define MT76_STATE_SUSPEND 13
#define MT76_STATE_PM 15
#define MT76_STATE_WED_RESET 16
#define MT_WFDMA0(ofs) (0xd4000+(ofs))
#define MT_WFDMA0_PCIE1(ofs) (0xd8000+(ofs))
#define MT_WFDMA_EXT_CSR_HIF_MISC 0xd7044
#define MT_WFDMA_EXT_CSR_HIF_MISC_BUSY BIT(0)
#define MT_WFDMA0_GLO_CFG MT_WFDMA0(0x208)
#define MT_WFDMA0_GLO_CFG_TX_DMA_BUSY BIT(1)
#define MT_WFDMA0_GLO_CFG_RX_DMA_BUSY BIT(3)
#define MT_WFDMA0_GLO_CFG_TX_DMA_EN BIT(0)
#define MT_WFDMA0_GLO_CFG_RX_DMA_EN BIT(2)
#define MT_WFDMA0_BUSY_ENA MT_WFDMA0(0x13c)
#define MT_WFDMA0_PCIE1_BUSY_ENA MT_WFDMA0_PCIE1(0x13c)
#define MT_INT_SOURCE_CSR MT_WFDMA0(0x200)
#define MT_INT_MASK_CSR MT_WFDMA0(0x204)
#define MT_INT1_SOURCE_CSR MT_WFDMA0_PCIE1(0x200)
#define MT_INT1_MASK_CSR MT_WFDMA0_PCIE1(0x204)
#define MT7996_TXQ_BAND0 18
#define MT7996_TXQ_BAND1 19
#define MT7996_TXQ_BAND2 21
#define MT7996_RXQ_MSDU_PG_BAND2 12
#define PCI_D0 0
#define CAP_SYS_ADMIN 21
static bool privileged;
#define capable(cap) (assert((cap)==CAP_SYS_ADMIN),privileged)
struct device {bool pci;};
struct pci_dev {struct device dev;int current_state;bool offline;size_t resource_len;};
#define dev_is_pci(p) ((p)->pci)
#define to_pci_dev(p) ((struct pci_dev *)(p))
#define pci_channel_offline(p) ((p)->offline)
#define pci_resource_len(p,i) ((p)->resource_len)
struct airoha_npu {unsigned generation;bool online;};
struct mt76_queue_regs {u32 desc_base,ring_size,cpu_idx,dma_idx;};
struct mt76_queue {struct mt76_queue_regs *regs;int ndesc;unsigned flags,hw_idx;bool npu_rx;};
struct mt76_phy {unsigned long state;struct mt76_queue *q_tx[1];};
struct wed {bool active;};
enum mt76_rxq_id {MT_RXQ_MAIN, MT_RXQ_MCU, MT_RXQ_MCU_WA, MT_RXQ_BAND1, MT_RXQ_BAND1_WA,
 MT_RXQ_MAIN_WA, MT_RXQ_BAND2, MT_RXQ_BAND2_WA, MT_RXQ_RRO_BAND0, MT_RXQ_RRO_BAND1,
 MT_RXQ_RRO_BAND2, MT_RXQ_MSDU_PAGE_BAND0, MT_RXQ_MSDU_PAGE_BAND1, MT_RXQ_MSDU_PAGE_BAND2,
 MT_RXQ_TXFREE_BAND0, MT_RXQ_TXFREE_BAND1, MT_RXQ_TXFREE_BAND2, MT_RXQ_RRO_IND,
 MT_RXQ_RRO_RXDMAD_C, MT_RXQ_NPU0, MT_RXQ_NPU1, __MT_RXQ_MAX};
struct mt76_dev {bool mutex,chip,mmio_type,npu_active,paused;unsigned npu_generation;
 struct device *dev;struct {void *regs,*regs_hif2;struct wed wed,wed_hif2;struct airoha_npu *npu;u32 irqmask;} mmio;
 struct mt76_phy *phys[3];struct mt76_queue q_rx[__MT_RXQ_MAX];};
struct mt7996_dev {struct mt76_dev mt76;struct mt76_phy mphy;struct {bool hw_init_done,restart,hw_full_reset;unsigned generation;} recovery;
 void *hif2;struct device *hif2_dev;unsigned rxidx[__MT_RXQ_MAX],txidx[3];};
#define MT_TXQ_ID(i) (dev->txidx[(i)])
#define MT_RXQ_ID(i) (dev->rxidx[(i)])
#define lockdep_assert_held(m) assert(*(m))
#define is_mt7996(m) ((m)->chip)
#define mt76_is_mmio(m) ((m)->mmio_type)
#define mt76_npu_device_active(m) ((m)->npu_active)
#define mt76_npu_paused(m) ((m)->paused)
#define mt76_dereference(ptr,m) (assert((m)->mutex),(ptr))
#define airoha_npu_is_online(n) ((n)->online)
#define mtk_wed_device_active(w) ((w)->active)
#define mt76_queue_is_npu_rx(q) ((q)->npu_rx)
static bool mutex_trylock(bool *m){if(*m)return false;*m=true;return true;}
#define mutex_unlock(m) do {assert(*(m));*(m)=false;}while(0)
struct seq_file {void *private; size_t len; char buf[8192];};
static void seq_printf(struct seq_file *s,const char *fmt,...) {
 va_list ap;va_start(ap,fmt);int n=vsnprintf(s->buf+s->len,sizeof(s->buf)-s->len,fmt,ap);va_end(ap);
 assert(n>=0 && (size_t)n<sizeof(s->buf)-s->len);s->len+=(size_t)n;
}
#define seq_puts(s,str) seq_printf(s,"%s",str)
static struct mt7996_dev dev;
static struct pci_dev p0,p1;
static struct airoha_npu npu;
static struct mt76_phy phy[3];
static struct mt76_queue tx[3];
static u8 *bar0,*bar1;
static unsigned globals,ring_reads,secondary_reads,race_at;
static bool fail_global,fail_ring;
static u32 fail_addr;
static const u32 allowed_global[]={MT_WFDMA_EXT_CSR_HIF_MISC, MT_WFDMA0_GLO_CFG, MT_WFDMA0_BUSY_ENA,
 MT_INT_SOURCE_CSR,MT_INT_MASK_CSR,MT_WFDMA0_PCIE1(0x208),MT_WFDMA0_PCIE1_BUSY_ENA,MT_INT1_SOURCE_CSR,MT_INT1_MASK_CSR};
static void race(void){if(race_at&&globals+ring_reads==race_at)dev.recovery.generation++;}
static u32 mt76_rr(struct mt7996_dev*d,u32 addr){
 assert(d==&dev&&d->mt76.mutex);bool ok=false;
 for(unsigned i=0;i<ARRAY_SIZE(allowed_global);i++)ok|=addr==allowed_global[i];
 assert(ok&&addr+4<=p0.resource_len&&addr<0x100000);
 if(addr>=0xd8000)assert(dev.hif2);
 globals++;race();return fail_global&&addr==fail_addr?U32_MAX:0x5;
}
static u32 readl(u32 *ptr){
 uintptr_t a=(uintptr_t)ptr,b0=(uintptr_t)bar0,b1=(uintptr_t)bar1;unsigned reg;
 assert(dev.mt76.mutex);
 if(a>=b0&&a<b0+0x100000){reg=(unsigned)(a-b0);assert(reg+4<=p0.resource_len);}
 else {assert(a>=b1&&a<b1+0x100000);reg=(unsigned)(a-b1);assert(dev.mt76.npu_active&&dev.hif2&&reg+4<=p1.resource_len);secondary_reads++;}
 assert((reg>=0xd4300&&reg<0xd4600)||(reg>=0xd8300&&reg<0xd8600));
 assert((reg&15)==4||(reg&15)==8||(reg&15)==12); /* NEVER the descriptor base */
 ring_reads++;race();return fail_ring&&reg==fail_addr?U32_MAX:*ptr;
}
'''
main=r'''
static struct mt76_queue_regs *regs(bool sec,bool hif,bool txq,unsigned idx){
 unsigned ofs=(txq?0x300:0x500)+idx*MT_RING_SIZE;
 return (struct mt76_queue_regs *)((sec?bar1:bar0)+(hif?MT_WFDMA0_PCIE1(ofs):MT_WFDMA0(ofs)));
}
static void queue(struct mt76_queue *q,bool sec,bool hif,bool txq,unsigned idx){
 *q=(struct mt76_queue){.regs=regs(sec,hif,txq,idx),.ndesc=512,.flags=sec?MT_QFLAG_HIF2:0,.hw_idx=idx};
 *q->regs=(struct mt76_queue_regs){.desc_base=0xfedcba98,.ring_size=0x2200,.cpu_idx=34,.dma_idx=31};
}
static void reset(bool active,bool dual){
 memset(&dev,0,sizeof(dev));memset(phy,0,sizeof(phy));memset(tx,0,sizeof(tx));
 p0=(struct pci_dev){.dev={true},.resource_len=0x100000,.current_state=PCI_D0};p1=p0;npu=(struct airoha_npu){.generation=9,.online=true};
 dev.mt76.chip=dev.mt76.mmio_type=true;dev.mt76.dev=&p0.dev;dev.mt76.npu_active=active;dev.mt76.npu_generation=9;
 dev.mt76.mmio.regs=bar0;dev.mt76.mmio.npu=active?&npu:NULL;dev.mt76.mmio.regs_hif2=active?bar1:NULL;
 dev.hif2=dual?&p1:NULL;dev.hif2_dev=dual?&p1.dev:NULL;dev.recovery.hw_init_done=true;dev.recovery.generation=7;
 dev.mphy.state=BIT(MT76_STATE_INITIALIZED)|BIT(MT76_STATE_REGISTERED);
 for(unsigned i=0;i<3;i++){phy[i].state=BIT(MT76_STATE_RUNNING);dev.mt76.phys[i]=&phy[i];phy[i].q_tx[0]=&tx[i];}
 dev.txidx[0]=active?21:18;dev.txidx[1]=active?18:19;dev.txidx[2]=active?19:21;
 queue(&tx[0],active,active,true,dev.txidx[0]);queue(&tx[1],false,false,true,dev.txidx[1]);
 if(active)phy[2].q_tx[0]=&tx[1];else queue(&tx[2],false,dual,true,21);
 #define RX(id,idx,sec,hif) do{dev.rxidx[id]=idx;queue(&dev.mt76.q_rx[id],sec,hif,false,idx);}while(0)
 RX(MT_RXQ_RRO_BAND0,8,false,false);RX(MT_RXQ_RRO_BAND2,6,active,dual);RX(MT_RXQ_MSDU_PAGE_BAND0,10,false,false);
 RX(MT_RXQ_MSDU_PAGE_BAND1,11,false,false);RX(MT_RXQ_MSDU_PAGE_BAND2,12,false,false);RX(MT_RXQ_TXFREE_BAND0,9,false,false);
 /* Excluded even if the pointer looks like a legitimate WFDMA ring. */
 RX(MT_RXQ_NPU0,4,false,false);RX(MT_RXQ_RRO_IND,3,false,false);RX(MT_RXQ_RRO_RXDMAD_C,2,false,false);
 #undef RX
 globals=ring_reads=secondary_reads=race_at=0;fail_global=fail_ring=false;fail_addr=0;privileged=true;
}
static struct seq_file show(void){struct seq_file s={.private=&dev};bool was_locked=dev.mt76.mutex;
 assert(!mt7996_wfdma_hw_show(&s,NULL));assert(dev.mt76.mutex==was_locked);return s;}
static unsigned count(const char*s,const char*needle){unsigned n=0;while((s=strstr(s,needle))){n++;s++;}return n;}
static void blocked(void){struct seq_file s=show();assert(strstr(s.buf,"unavailable:")==s.buf&&!globals&&!ring_reads);}
int main(void){
 bar0=calloc(1,0x100000);bar1=calloc(1,0x100000);assert(bar0&&bar1);
 unsigned cases=0;
 for(unsigned active=0;active<2;active++)for(unsigned dual=0;dual<2;dual++){
  reset(active,dual);struct seq_file s=show();
 #ifdef CONFIG_MT76_NPU
  bool allowed=!active||dual;
 #else
  bool allowed=!active;
 #endif
  if(!allowed){assert(strstr(s.buf,"unavailable:")==s.buf&&!globals&&!ring_reads);cases++;continue;}
  assert(strstr(s.buf,"WFDMA hardware snapshot generation=7")&&strstr(s.buf,"not packet or PPE hit counters"));
  assert(globals==(dual?9:5));assert(ring_reads==3*(active?8:9));
  assert(count(s.buf,"ring=tx ")== (active?2u:3u));
  assert(!strstr(s.buf,"fedcba98")&&!strstr(s.buf,"npu0")&&!strstr(s.buf,"rro-ind"));
  if(active){assert(secondary_reads==6);assert(strstr(s.buf,"ring=tx idx=21 logical_band_mask=0x1 hif=1 access=secondary-bar"));
    assert(strstr(s.buf,"ring=tx idx=18 logical_band_mask=0x6 hif=0 access=primary-bar"));}
  else{assert(!secondary_reads);assert(strstr(s.buf,dual?"ring=tx idx=21 logical_band_mask=0x4 hif=1 access=primary-alias":"ring=tx idx=21 logical_band_mask=0x4 hif=0 access=primary-bar"));}
  assert(strstr(s.buf,"ring_size_raw=0x2200 cpu_idx=34 dma_idx=31"));cases++;
 }
 /* Every offline/reset condition must prevent ALL register reads. */
 for(unsigned mode=0;mode<27;mode++){
  reset(false,true);
  switch(mode){
   case 0:dev.mt76.chip=false;break;case 1:dev.recovery.hw_init_done=false;break;
   case 2:dev.recovery.restart=true;break;case 3:dev.recovery.hw_full_reset=true;break;
   case 4:dev.mphy.state&=~BIT(MT76_STATE_INITIALIZED);break;case 5:dev.mphy.state&=~BIT(MT76_STATE_REGISTERED);break;
   case 6:dev.mphy.state|=BIT(MT76_RESET);break;case 7:dev.mphy.state|=BIT(MT76_RESTART);break;
   case 8:dev.mphy.state|=BIT(MT76_MCU_RESET);break;case 9:dev.mphy.state|=BIT(MT76_REMOVED);break;
   case 10:dev.mphy.state|=BIT(MT76_STATE_POWER_OFF);break;case 11:dev.mphy.state|=BIT(MT76_STATE_SUSPEND);break;
   case 12:dev.mphy.state|=BIT(MT76_STATE_PM);break;case 13:dev.mphy.state|=BIT(MT76_STATE_WED_RESET);break;
   case 14:dev.mt76.mmio_type=false;break;case 15:dev.mt76.mmio.regs=NULL;break;
   case 16:p0.dev.pci=false;break;case 17:p0.offline=true;break;case 18:p0.current_state=3;break;
   case 19:p0.resource_len=0xd8208;break;case 20:dev.mt76.mmio.wed.active=true;break;
   case 21:dev.mt76.mmio.wed_hif2.active=true;break;case 22:dev.hif2_dev=NULL;break;
   case 23:p1.offline=true;break;case 24:p1.current_state=3;break;case 25:phy[2].state|=BIT(MT76_RESET);break;
   case 26:for(unsigned i=0;i<3;i++)phy[i].state=0;break;
  }
  blocked();cases++;
 }
 reset(false,true);dev.mt76.mutex=true;blocked();assert(dev.mt76.mutex);cases++;
 reset(false,true);privileged=false;{struct seq_file s={.private=&dev};assert(mt7996_wfdma_hw_show(&s,NULL)==-EPERM&&!globals&&!ring_reads&&!dev.mt76.mutex);}cases++;
 for(unsigned mode=0;mode<6;mode++){
  reset(true,true);switch(mode){case 0:dev.mt76.mmio.npu=NULL;break;case 1:dev.mt76.paused=true;break;
   case 2:npu.online=false;break;case 3:npu.generation++;break;case 4:dev.mt76.mmio.regs_hif2=NULL;break;case 5:dev.hif2=NULL;break;}
  blocked();cases++;
 }
 /* Exact address/ring identity tests. Only unaffected rings get reads. */
 for(unsigned mode=0;mode<6;mode++){
  reset(false,true);switch(mode){case 0:tx[0].regs=regs(false,false,true,19);break;case 1:tx[0].hw_idx=19;break;
   case 2:tx[0].ndesc=0;break;case 3:tx[0].flags|=MT_QFLAG_HIF2;break;
   case 4:dev.txidx[0]=22;tx[0].hw_idx=22;tx[0].regs=regs(false,false,true,22);break;
   case 5:tx[0].regs=regs(false,false,false,8);break;}
  struct seq_file s=show();assert(count(s.buf,"ring=tx ")==2&&ring_reads==24&&!secondary_reads);cases++;
 }
 reset(false,true);dev.mt76.q_rx[MT_RXQ_RRO_BAND0].npu_rx=true;{struct seq_file s=show();assert(!strstr(s.buf,"ring=rro-band0")&&ring_reads==24);}cases++;
 #ifdef CONFIG_MT76_NPU
 reset(true,true);p1.resource_len=0xd8410;{struct seq_file s=show();assert(!strstr(s.buf,"secondary-bar")&&!secondary_reads&&ring_reads==18);}cases++;
 #endif
 for(unsigned i=1;i<=5;i++){
  reset(false,true);race_at=i;struct seq_file s=show();assert(!strcmp(s.buf,"unavailable: state changed\n"));cases++;
 }
 for(unsigned i=0;i<ARRAY_SIZE(allowed_global);i++){
  reset(false,true);fail_global=true;fail_addr=allowed_global[i];
  struct seq_file s=show();assert(!strcmp(s.buf,"unavailable: all-ones WFDMA register\n")&&!ring_reads&&globals==i+1);cases++;
 }
 for(unsigned i=1;i<=3;i++){
  reset(false,true);fail_ring=true;fail_addr=MT_WFDMA0(0x300+18*16)+4*i;
  struct seq_file s=show();assert(strstr(s.buf,"idx=18 logical_band_mask=0x1 hif=0 access=primary-bar unavailable: all-ones register")&&ring_reads==24+i);cases++;
 }
 printf("%u physical WFDMA fixed-read, alias, range, offline/reset/race and invalid-register cases passed\n",cases);
 free(bar0);free(bar1);return 0;
}
'''
with tempfile.TemporaryDirectory(prefix='wfdma-hw-') as tmp:
    c=Path(tmp)/'test.c'; exe=Path(tmp)/'test'; c.write_text(pre+actual+main)
    for enabled in (False,True):
        opts=['-DCONFIG_MT76_NPU'] if enabled else []
        subprocess.run([*shlex.split(os.environ.get('CC','cc')), '-std=gnu11','-Wall','-Wextra','-Werror','-Wno-unused-parameter','-O1',*opts,*shlex.split(os.environ.get('CFLAGS','')),str(c),'-o',str(exe)],check=True)
        subprocess.run([str(exe)],check=True)
