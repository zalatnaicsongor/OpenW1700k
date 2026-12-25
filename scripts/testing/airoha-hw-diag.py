#!/usr/bin/env python3
"""Exercise actual read-only PPE/QDMA collector with synthetic registers."""
import argparse
import os
import pathlib
import re
import subprocess
import tempfile

p=argparse.ArgumentParser(description=__doc__)
p.add_argument("driver",type=pathlib.Path,help="applied drivers/net/ethernet/airoha directory")
p.add_argument("--cc",default=os.environ.get("CC","cc"))
p.add_argument("--sanitizers",action="store_true")
a=p.parse_args()
h=(a.driver/"airoha_ppe_hw_diag.h").read_text()
regs=(a.driver/"airoha_regs.h").read_text()
eth=(a.driver/"airoha_eth.h").read_text()
profile=(a.driver/"airoha_ppe_l2_classifier.h").read_text()
ethc=(a.driver/"airoha_eth.c").read_text()
ppec=(a.driver/"airoha_ppe.c").read_text()
def fn(name):
    m=re.search(r"static (?:void|bool) "+name+r"\(.*?\n\}",h,re.S)
    assert m, name
    return m.group(0)
names=["PPE1_BASE","PPE2_BASE","REG_PPE_GLO_CFG","REG_PPE_PPE_FLOW_CFG",
    "REG_PPE_TB_CFG","REG_PPE_TB_HASH_CFG","REG_PPE_BIND_RATE",
    "REG_PPE_BND_AGE0","REG_PPE_BND_AGE1","REG_CNTR_CFG","REG_CNTR_VAL",
    "CNTR_EN_MASK","CNTR_ALL_QUEUE_EN_MASK","CNTR_ALL_DSCP_RING_EN_MASK",
    "CNTR_SRC_MASK","CNTR_CHAN_MASK","AIROHA_MAX_NUM_QDMA","AIROHA_NUM_QOS_CHANNELS",
    "AP_L2_PPE_COUNT","AP_L2_BASE","AP_L2_CFG","AP_L2_ETYPE_EN","AP_L2_ETYPE_PAIR"]
macros=[]
for n in names:
    m=re.search(r"^#define\s+"+n+r"(?=\s|\().*$",regs+"\n"+eth+"\n"+profile,re.M)
    assert m,n
    macros.append(m.group(0))
structs=h[h.index("struct airoha_ppe_diag_bank {"):h.index("static bool airoha_ppe_diag_ready")]
fns="\n".join(fn(n) for n in ("airoha_ppe_diag_ready","airoha_ppe_diag_bank_available","airoha_ppe_diag_read_bank","airoha_ppe_diag_read_qdma","airoha_ppe_diag_collect"))
# Whitelist by actual read sites, not just absence of obvious dangerous literals.
fe_calls=re.findall(r"airoha_fe_rr\(eth, (.*)\);",fn("airoha_ppe_diag_read_bank"))
assert set(fe_calls)==set(["REG_PPE_GLO_CFG(i)","REG_PPE_PPE_FLOW_CFG(i)","REG_PPE_TB_CFG(i)","REG_PPE_TB_HASH_CFG(i)","AP_L2_CFG(i)","AP_L2_ETYPE_EN(i)","AP_L2_ETYPE_PAIR(i, 1)","AP_L2_ETYPE_PAIR(i, 2)","REG_PPE_BIND_RATE(i)","REG_PPE_BND_AGE0(i)","REG_PPE_BND_AGE1(i)"])
assert len(fe_calls)==11
assert not re.search(r"\b(?:airoha_(?:fe|qdma)_(?:wr|rmw|set|clear|get)|readl|writel|regmap_\w+)\s*\(",h)
assert 'debugfs_create_file("hardware", 0400' in h
assert "ns_capable(&init_user_ns, CAP_SYS_ADMIN)" in h
assert h.index("if (!ns_capable") < h.index("airoha_ppe_diag_collect(ppe, &s)")
assert h.index("mutex_unlock(&flow_offload_mutex);") < h.index("seq_printf(m,")
assert "error_napi_stop:\n\tairoha_ppe_hw_diag_remove(eth);" in ethc
remove=ethc.split("static void airoha_remove",1)[1]
assert remove.index("airoha_ppe_hw_diag_remove(eth);") < remove.index("airoha_qdma_stop_napi(")
assert "airoha_ppe_hw_diag_init(ppe);" in ppec
prefix=r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint32_t u32; typedef uint64_t u64; typedef uint8_t u8;
#define U32_MAX UINT32_MAX
#define BIT(n) (1u<<(n))
#define GENMASK(h,l) (((~0u)<<(l)) & (~0u>>(31-(h))))
#define FIELD_PREP(mask,val) (((u32)(val)<<__builtin_ctz(mask))&(mask))
#define ARRAY_SIZE(x) (sizeof(x)/sizeof((x)[0]))
#define IS_ERR_OR_NULL(x) (!(x))
#define READ_ONCE(x) (x)
#define rcu_access_pointer(x) (x)
#define lockdep_assert_held(x) ((void)0)
#define DEV_STATE_INITIALIZED 0
#define DEV_STATE_REGISTERED 1
'''
stubs=r'''
struct airoha_qdma { void *regs; u32 cfg[8], value[8]; };
struct airoha_npu { unsigned generation; bool online; };
struct airoha_eth { struct airoha_npu *npu; unsigned long state; bool compatible; struct airoha_qdma qdma[2]; };
struct airoha_ppe {
 struct airoha_eth *eth; struct airoha_npu *npu;
 u64 hw_diag_epoch_ns,ap_seen_native,ap_seen_other,ap_key_mismatch,ap_binds,ap_revokes;
 u8 sram_cmd_pending;
 bool stopping,recovering,invalidating,lookup_quarantined;
};
static unsigned fe_reads, cfg_reads, val_reads, clock_reads;
static bool flip_cfg_after, flip_npu, bus_fault;
static u64 ktime_get_ns(void) {return 100;}
static bool test_bit(int n,unsigned long *v){return !!(*v & BIT(n));}
static bool airoha_ap_classifier_target(struct airoha_eth *e){return e->compatible;}
static bool airoha_npu_is_online(struct airoha_npu *n){return n->online;}
static u32 airoha_fe_rr(struct airoha_eth *e,u32 offset){
 bool allowed=false;
 for(int i=0;i<2;i++){
  const u32 list[]={REG_PPE_GLO_CFG(i),REG_PPE_PPE_FLOW_CFG(i),REG_PPE_TB_CFG(i),
      REG_PPE_TB_HASH_CFG(i),AP_L2_CFG(i),AP_L2_ETYPE_EN(i),
      AP_L2_ETYPE_PAIR(i,1),AP_L2_ETYPE_PAIR(i,2),REG_PPE_BIND_RATE(i),
      REG_PPE_BND_AGE0(i),REG_PPE_BND_AGE1(i)};
  for(unsigned j=0;j<ARRAY_SIZE(list);j++)allowed|=offset==list[j];
 }
 assert(allowed);
 ++fe_reads;
 if(flip_npu){e->npu->generation++;flip_npu=false;}
 if(bus_fault && offset==REG_PPE_GLO_CFG(0))return U32_MAX;
 return offset;
}
static u32 airoha_qdma_rr(struct airoha_qdma *q,u32 offset) {
 for(unsigned i=0;i<8;i++){
  if(offset==REG_CNTR_CFG(i)){++cfg_reads;return q->cfg[i];}
  if(offset==REG_CNTR_VAL(i)){++val_reads;if(flip_cfg_after){q->cfg[i]^=BIT(31);flip_cfg_after=false;}return q->value[i];}
 }
 assert(0);return 0;
}
static u32 airoha_ppe_get_timestamp(struct airoha_ppe *p){(void)p;++clock_reads;return 77;}
static void reset_counts(void){fe_reads=cfg_reads=val_reads=clock_reads=0;}
static void setup_counters(struct airoha_eth *eth){
 for(int i=0;i<2;i++){
  eth->qdma[i].regs=&eth->qdma[i];
  for(int j=0;j<8;j++){
   eth->qdma[i].cfg[j]=CNTR_EN_MASK|CNTR_ALL_QUEUE_EN_MASK|CNTR_ALL_DSCP_RING_EN_MASK|FIELD_PREP(CNTR_SRC_MASK,j&1)|FIELD_PREP(CNTR_CHAN_MASK,j>>1);
   eth->qdma[i].value[j]=1000u*(i+1)+j;
  }
 }
}
'''
main=r'''
int main(void){
 struct airoha_npu n={.online=true,.generation=9};
 struct airoha_eth e={.npu=&n,.state=3,.compatible=true};
 struct airoha_ppe p={.eth=&e,.npu=&n,.hw_diag_epoch_ns=555};
 struct airoha_ppe_diag_snapshot s;
 unsigned cases=0;
 setup_counters(&e);
 #define COLLECT() do {memset(&s,0,sizeof(s));reset_counts();airoha_ppe_diag_collect(&p,&s);++cases;}while(0)
 #define NO_MMIO() assert(!fe_reads&&!cfg_reads&&!val_reads&&!clock_reads&&!s.ppe_valid&&!s.qdma_valid[0]&&!s.qdma_valid[1])
 e.compatible=false;COLLECT();NO_MMIO();e.compatible=true;
 for(unsigned b=0;b<2;b++){e.state=3^BIT(b);COLLECT();NO_MMIO();}e.state=3;
 p.stopping=true;COLLECT();NO_MMIO();p.stopping=false;
 p.recovering=true;COLLECT();NO_MMIO();p.recovering=false;
 p.invalidating=true;COLLECT();NO_MMIO();p.invalidating=false;
 e.npu=NULL;COLLECT();assert(!s.ppe_valid&&s.qdma_valid[0]&&s.qdma_valid[1]);assert(!fe_reads&&!clock_reads&&cfg_reads==32&&val_reads==16);e.npu=&n;
 n.online=false;COLLECT();assert(!s.ppe_valid&&!fe_reads&&!clock_reads&&val_reads==16);n.online=true;
 COLLECT();assert(s.ppe_valid&&s.foe_ts==77&&s.epoch_ns==555&&s.npu_generation_start==9&&s.npu_generation_end==9&&fe_reads==22&&clock_reads==1&&cfg_reads==32&&val_reads==16);
 for(int i=0;i<2;i++)for(int j=0;j<8;j++){assert(s.qdma[i][j].valid&&s.qdma[i][j].value==1000u*(i+1)+j);++cases;}
 /* All mismatched configuration bits fail value admission at each position. */
 for(unsigned bit=0;bit<32;bit++){
  for(int b=0;b<2;b++)for(int i=0;i<8;i++){
   e.qdma[b].cfg[i]^=BIT(bit);COLLECT();
   assert(!s.qdma[b][i].valid&&val_reads==15&&cfg_reads==31);
   e.qdma[b].cfg[i]^=BIT(bit);
  }
 }
 flip_cfg_after=true;COLLECT();assert(!s.qdma[0][0].valid&&val_reads==16);setup_counters(&e);
 flip_npu=true;COLLECT();assert(!s.ppe_valid&&s.npu_generation_end!=s.npu_generation_start);++cases;
 bus_fault=true;COLLECT();assert(!s.ppe_valid&&s.qdma_valid[0]&&fe_reads==22);bus_fault=false;
 p.sram_cmd_pending=1;p.lookup_quarantined=true;COLLECT();assert(s.pending==1&&s.quarantined&&s.ppe_valid&&fe_reads==22);
 printf("%u synthetic snapshot cases passed; whitelist, access and teardown assertions passed.\n",cases);
 return 0;
}
'''
code=prefix+"\n"+"\n".join(macros)+"\n"+structs+stubs+fns+main
with tempfile.TemporaryDirectory(prefix="airoha-ppe-hw-test-") as tmp:
    tmp=pathlib.Path(tmp)
    src=tmp/"test.c"; out=tmp/"test"
    src.write_text(code)
    argv=[a.cc,"-std=c11","-Wall","-Wextra","-Werror"]
    if a.sanitizers:
        argv += ["-fsanitize=address,undefined"]
    subprocess.run(argv+["-o",str(out),str(src)],check=True)
    env=os.environ.copy()
    if a.sanitizers:
        env.setdefault("ASAN_OPTIONS","detect_leaks=0")
    subprocess.run([str(out)],check=True,env=env)

