#!/usr/bin/env python3
"""Compile actual Airoha SRAM read/write/recovery functions with host MMIO stubs.
Every exercised register is simulated; no physical access or firmware execution.
"""
import argparse
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('kernel', type=Path)
a=p.parse_args()
root=a.kernel/'drivers/net/ethernet/airoha'
text=(root/'airoha_ppe.c').read_text()
# Extract exact function bodies, not logic reimplementations.
start=text.index('static void airoha_ppe_quarantine_tables(struct airoha_ppe *ppe);')
end=text.index('static bool airoha_ppe_foe_compare_entry',start)
reader=text[start:end]
start=text.index('static int airoha_ppe_foe_commit_sram_entry(')
end=text.index('static int airoha_ppe_foe_commit_entry(',start)
fences=text[start:end]
flush=re.search(r'static int airoha_ppe_flush_sram_entries\(.*?\n}\n',text,re.S).group()
startup=re.search(r'static int airoha_ppe_start_offload\(.*?\n}\n',text,re.S).group()
# Debugfs uses the gated public getter and errors rather than reporting an
# unverified empty table. Stats checks under lock and again after reading.
assert 'hwe = airoha_ppe_foe_get_entry(ppe, i);\n\t\tif (!hwe)\n\t\t\treturn -EAGAIN;' in (root/'airoha_ppe_debugfs.c').read_text()
stats=re.search(r'static int airoha_ppe_flow_offload_stats\(.*?\n}\n',text,re.S).group()
assert stats.index('spin_lock_bh(&ppe_lock)') < stats.index('ppe->invalidating ||') < stats.index('airoha_ppe_foe_flow_entry_update') < stats.rindex('airoha_ppe_rule_stale')
assert startup.index('ppe->invalidating = true') < startup.index('airoha_ppe_sram_prepare_recovery') < startup.index('airoha_ppe_flush_sram_entries') < startup.index('npu->ops.ppe_init')

stub=r'''
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
typedef uint32_t u32;
typedef uint8_t u8;
#define BIT(i) (1u<<(i))
#define PPE_SRAM_NUM_ENTRIES 4u
#define PPE_DRAM_NUM_ENTRIES 4u
#define PPE_SRAM_CTRL_ACK_MASK BIT(31)
#define PPE_SRAM_CTRL_ENTRY_MASK 0x00ffff00u
#define PPE_SRAM_CTRL_WR_MASK 2u
#define PPE_SRAM_CTRL_REQ_MASK 1u
#define PPE_SRAM_TABLE_EN_MASK 1u
#define PPE_DRAM_TABLE_EN_MASK BIT(16)
#define PPE_GLO_CFG_BUSY_MASK BIT(31)
#define REG_PPE_RAM_CTRL(i) (100u+(i))
#define REG_PPE_RAM_ENTRY(i,j) (200u+40u*(i)+(j))
#define REG_PPE_TB_HASH_CFG(i) (300u+(i))
#define REG_PPE_GLO_CFG(i) (400u+(i))
#define USEC_PER_MSEC 1000
#define FIELD_PREP(m,v) (((v)<<__builtin_ctz(m))&(m))
#define lockdep_assert_held(x) ((void)0)
#define WRITE_ONCE(x,v) ((x)=(v))
#define wmb() ((void)0)
#define dma_wmb() ((void)0)
#define cond_resched() assert(!locked)
#define rcu_assign_pointer(a,b) ((a)=(b))
struct airoha_foe_entry {u32 ib1,d[19];};
struct airoha_npu;
struct airoha_soc {int num_ppe;};
struct airoha_eth {struct airoha_soc *soc;struct airoha_npu *npu;void *dev;};
struct airoha_npu {struct {int (*ppe_init)(struct airoha_npu*);int (*ppe_init_stats)(struct airoha_npu*,unsigned,unsigned);} ops;};
struct airoha_ppe {struct airoha_eth *eth;struct airoha_npu *npu;void *foe;bool lookup_quarantined,recovering,stopping,invalidating,npu_init_attempted,stats_dma_exposed;u8 sram_cmd_pending;unsigned foe_stats_dma;};
static unsigned locked,commands,staging,reads,late_acks,disabled_reads,idle_reads,init_calls;
static u32 lookup[2], staging_data[2][20];
static unsigned hw_pending,withhold_ack,disable_stuck,busy_stuck;
static struct airoha_ppe *current;
#define spin_lock_bh(x) do {assert(!locked);locked=1;}while(0)
#define spin_unlock_bh(x) do {assert(locked);locked=0;}while(0)
static void logmsg(void *dev,const char *fmt,...){(void)dev;(void)fmt;}
#define dev_err_ratelimited logmsg
#define dev_crit_ratelimited logmsg
static u32 airoha_ppe_get_total_sram_num_entries(struct airoha_ppe *p){return PPE_SRAM_NUM_ENTRIES*p->eth->soc->num_ppe;}
static void airoha_fe_wr(struct airoha_eth *e,u32 reg,u32 value){
 (void)e;assert(locked);
 if(reg>=100&&reg<102){unsigned b=reg-100;assert(!hw_pending&&!current->sram_cmd_pending);commands++;hw_pending|=BIT(b);
  if(!(value&PPE_SRAM_CTRL_WR_MASK))for(unsigned i=0;i<20;i++)staging_data[b][i]=0x12340000u+i;
  return;}
 assert(reg>=200&&reg<280);assert(!hw_pending&&!current->sram_cmd_pending);staging++;unsigned b=(reg-200)/40;staging_data[b][(reg-200)%40]=value;
}
static u32 airoha_fe_rr(struct airoha_eth *e,u32 reg){
 (void)e;
 if(reg>=100&&reg<102){unsigned b=reg-100;assert(locked);reads++;if(withhold_ack&BIT(b))return 0;
  if(hw_pending&BIT(b)){if(current->sram_cmd_pending&BIT(b)){assert(!lookup[0]&&!lookup[1]&&idle_reads>=2);late_acks++;}hw_pending&=~BIT(b);}
  return PPE_SRAM_CTRL_ACK_MASK;}
 if(reg>=200&&reg<280){assert(locked&&!hw_pending);unsigned b=(reg-200)/40;return staging_data[b][(reg-200)%40];}
 if(reg>=300&&reg<302){disabled_reads++;return lookup[reg-300];}
 if(reg>=400&&reg<402){assert(!locked);idle_reads++;return busy_stuck?PPE_GLO_CFG_BUSY_MASK:0;}
 assert(0);return 0;
}
static void airoha_fe_clear(struct airoha_eth *e,u32 reg,u32 mask){(void)e;assert(locked&&reg>=300&&reg<302);if(!disable_stuck)lookup[reg-300]&=~mask;}
#define read_poll_timeout_atomic(fn,val,cond,delay,timeout,sleep,e,reg) ({assert(locked);val=fn(e,reg);(cond)?0:-ETIMEDOUT;})
#define read_poll_timeout(fn,val,cond,delay,timeout,sleep,e,reg) ({assert(!locked);val=fn(e,reg);(cond)?0:-ETIMEDOUT;})
struct airoha_foe_entry *airoha_ppe_foe_get_entry(struct airoha_ppe*,u32);
static int init_npu(struct airoha_npu *npu){(void)npu;assert(current->invalidating&&!current->sram_cmd_pending&&!hw_pending);unsigned c=commands;assert(!airoha_ppe_foe_get_entry(current,0)&&commands==c);init_calls++;return 0;}
static int init_stats(struct airoha_npu *npu,unsigned a,unsigned b){(void)npu;(void)a;(void)b;return 0;}
static int airoha_ppe_wait_for_npu_init(struct airoha_eth *e){(void)e;return 0;}
static int airoha_ppe_get_total_num_stats_entries(struct airoha_ppe *p){(void)p;return 0;}
static void airoha_ppe_hw_init(struct airoha_ppe *p){assert(p->invalidating);lookup[0]=lookup[1]=PPE_SRAM_TABLE_EN_MASK;}
static void airoha_ppe_foe_flow_stats_reset(struct airoha_ppe *p,struct airoha_npu *n){(void)p;(void)n;}
'''
main=r'''
static struct airoha_soc soc={2};
static struct airoha_eth eth={.soc=&soc};
static struct airoha_npu npu={.ops={init_npu,init_stats}};
static struct airoha_foe_entry table[PPE_SRAM_NUM_ENTRIES*2+PPE_DRAM_NUM_ENTRIES];
static struct airoha_ppe p={.eth=&eth,.npu=&npu,.foe=table};
static void reset(void){
 p=(struct airoha_ppe){.eth=&eth,.npu=&npu,.foe=table};current=&p;eth.npu=NULL;
 hw_pending=withhold_ack=disable_stuck=busy_stuck=0;locked=commands=staging=reads=late_acks=disabled_reads=idle_reads=init_calls=0;
 lookup[0]=lookup[1]=PPE_SRAM_TABLE_EN_MASK|PPE_DRAM_TABLE_EN_MASK;memset(table,0,sizeof(table));
}
static int write_entry(unsigned h){int ret;spin_lock_bh(&ppe_lock);ret=airoha_ppe_foe_commit_sram_entry(&p,h);spin_unlock_bh(&ppe_lock);return ret;}
static void no_reuse(void){unsigned c=commands,s=staging,r=reads;
 for(unsigned i=0;i<12;i++)assert(!airoha_ppe_foe_get_entry(&p,i));
 for(unsigned i=0;i<8;i++)assert(write_entry(i)==-EBUSY);
 assert(commands==c&&staging==s&&reads==r);}
int main(void){
 unsigned cases=0;
 for(unsigned bank=0;bank<2;bank++){
  reset();unsigned h=bank*PPE_SRAM_NUM_ENTRIES;
  assert(airoha_ppe_foe_get_entry(&p,h)==&table[h]&&table[h].ib1==0x12340000u);
  assert(write_entry(h)==0&&!p.sram_cmd_pending&&!p.lookup_quarantined&&commands==2&&staging==20);cases++;
  for(unsigned wr=0;wr<2;wr++){
   reset();withhold_ack=BIT(bank);
   if(wr)assert(write_entry(h)==-ETIMEDOUT);else assert(!airoha_ppe_foe_get_entry(&p,h));
   assert(p.sram_cmd_pending==BIT(bank)&&p.lookup_quarantined&&!lookup[0]&&!lookup[1]);
   no_reuse();cases++;
   unsigned c=commands,s=staging;
   /* First ever offload startup may follow a debugfs-induced timeout. */
   assert(airoha_ppe_start_offload(&p)==-ETIMEDOUT);
   assert(p.lookup_quarantined&&p.sram_cmd_pending==BIT(bank)&&!p.invalidating&&!init_calls&&commands==c&&staging==s);cases++;
   disable_stuck=1;lookup[0]=1;assert(airoha_ppe_start_offload(&p)==-EIO&&!init_calls&&commands==c&&staging==s);cases++;
   disable_stuck=0;busy_stuck=1;withhold_ack=0;assert(airoha_ppe_start_offload(&p)==-ETIMEDOUT&&!late_acks&&!init_calls&&commands==c&&staging==s);cases++;
   busy_stuck=0;p.recovering=1;assert(airoha_ppe_start_offload(&p)==0);
   assert(late_acks==1&&init_calls==1&&!p.sram_cmd_pending&&!p.lookup_quarantined&&!p.recovering&&!p.invalidating&&commands==c+8&&staging==s+160);cases++;
  }
 }
 reset();p.recovering=true;withhold_ack=BIT(1);
 assert(airoha_ppe_start_offload(&p)==-ETIMEDOUT);
 assert(commands==5&&staging==100&&p.sram_cmd_pending==BIT(1)&&p.lookup_quarantined&&!init_calls);cases++;
 no_reuse();withhold_ack=0;assert(airoha_ppe_start_offload(&p)==0&&commands==13&&late_acks==1&&init_calls==1);cases++;
 reset();p.invalidating=true;assert(!airoha_ppe_foe_get_entry(&p,0)&&!commands);p.invalidating=false;
 p.stopping=true;assert(!airoha_ppe_foe_get_entry(&p,0)&&!commands);p.stopping=false;
 p.recovering=true;assert(!airoha_ppe_foe_get_entry(&p,0)&&!commands);p.recovering=false;
 p.lookup_quarantined=true;assert(!airoha_ppe_foe_get_entry(&p,0)&&!commands);cases+=4;
 reset();assert(airoha_ppe_start_offload(&p)==0&&!commands&&init_calls==1&&!p.invalidating);cases++;
 printf("%u SRAM MMIO fencing scenarios passed (normal read/write, both banks, timeout, late ACK, disabled/idle fail, flush timeout, diagnostics, clean startup)\n",cases);return 0;
}
'''
with tempfile.TemporaryDirectory(prefix='airoha-sram-fence-') as td:
    c=Path(td)/'test.c'; exe=Path(td)/'test'; c.write_text(stub+reader+fences+flush+startup+main)
    subprocess.run([*shlex.split(os.environ.get('CC','cc')), '-std=gnu11','-Wall','-Wextra','-Wno-sign-compare','-Werror','-O1',*shlex.split(os.environ.get('CFLAGS','')),str(c),'-o',str(exe)],check=True)
    subprocess.run([str(exe)],check=True)
