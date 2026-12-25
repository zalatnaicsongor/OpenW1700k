#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the actual patched MT7996 classification, submit, drain and NAPI poll C
functions against an in-memory queue. Host-only; no silicon/timing claims."""
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile


def function(source, prefix):
    start = source.index(prefix)
    return source[start:source.index("\n}", start) + 2] + "\n"


def harness(tree):
    src = (tree / "npu.c").read_text()
    mac = (tree / "mt76_connac3_mac.h").read_text()
    connac = (tree / "mt76_connac.h").read_text()
    # Descriptor handling remains the original path. The poll stub below models
    # its result; the adjacent mt76-npu-desc-test exercises descriptor parsing.
    process = function(src, "static int mt76_npu_rx_process_entry(")
    assert process.count("mt76_npu_rx_submit(") == 1
    assert re.search(r"spin_unlock_bh\(&q->lock\);\s*if \(skb\)\s*mt76_npu_rx_submit", process)
    masks = "\n".join(x for x in mac.splitlines() if x.startswith("#define MT_RXD"))
    return (HEAD + masks + "\n" + function(connac, "enum rx_pkt_type {") + ";\n"
            + function((tree / "mt76.h").read_text(), "enum mt76_cipher_type {") + ";\n"
            + function(src, "static int mt76_npu_batch_set(")
            + function(src, "struct mt76_npu_rx_batch {") + ";\n"
            + function(src, "static u32 mt76_npu_rx_batch_key(")
            + function(src, "static void mt76_npu_rx_drain(")
            + function(src, "static void mt76_npu_rx_submit(") + STUB
            + function(src, "static int mt76_npu_rx_poll(") + TEST)


HEAD = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <limits.h>
#include <string.h>
typedef uint32_t u32;
typedef uint32_t __le32;
#define BIT(n) (1u << (n))
#define GENMASK(h,l) ((~0u << (l)) & (~0u >> (31-(h))))
#define FIELD_GET(m,v) (((v)&(m)) >> __builtin_ctz(m))
#define FIELD_PREP(m,v) FPREP(m,v)
#define FPREP(m,v) (((v)<<__builtin_ctz(m)) & (m))
#define le32_get_bits(v,m) FIELD_GET(m,v)
#define le32_to_cpu(x) (x)
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,y) ((x)=(y))
struct kernel_param {void *arg;};
/* Parser shim only: exercise the driver's policy, not the kernel parser. */
static int kstrtouint(const char *v, unsigned base, unsigned *out){
    char *end; unsigned long n=strtoul(v,&end,base);
    if(*end || v==end || *v=='-' || n>UINT_MAX)return -EINVAL;
    *out=(unsigned)n;return 0;
}
#define this_cpu_add(x,y) ((x)+=(y))
enum mt76_rxq_id {MT_RXQ_NPU0};
struct sk_buff { u32 data[8]; unsigned len, ordinal; char type; };
#define skb_headlen(s) ((s)->len)
struct mt76_dev;
struct napi_struct {struct mt76_dev *dev; unsigned state;};
struct mt76_queue {int queued, ndesc, rx_skb_failures, rx_refill_failures; unsigned long rx_retry, rx_retry_delay;};
struct airoha_npu {int alive;};
struct ops {void (*rx_skb)(struct mt76_dev*,enum mt76_rxq_id,struct sk_buff*,u32*);};
struct mt76_dev {struct napi_struct napi[1]; struct mt76_queue q_rx[1];
struct {struct airoha_npu *npu; int irq_lock;} mmio; struct ops *drv;};
static unsigned npu_rx_batch, mt76_npu_batch_inputs, mt76_npu_batch_drains;
static int rcu, nlist, last, drains, handled, delivered, refill, rearmed, completed;
static int supported, paused, step, current_budget;
static const char *seq;
static unsigned long jiffies;
#define mt76_priv(x) (x)
#define rcu_read_lock() (++rcu)
#define rcu_read_unlock() (--rcu)
#define rcu_dereference(x) (x)
#define mt76_npu_paused(d) (paused)
#define airoha_npu_is_online(n) ((n)->alive)
#define is_mt7996(d) (supported)
#define is_mt7992(d) (false)
#define clamp_t(t,x,a,b) ((x)<(a)?(a):((x)>(b)?(b):(x)))
#define msecs_to_jiffies(x) ((unsigned long)(x))
#define timer_reduce(a,b) (*(a)=(b))
#define spin_lock_irqsave(l,f) ((f)=1)
#define spin_unlock_irqrestore(l,f) ((void)(f))
#define NAPI_STATE_SCHED 0
#define test_bit(bit,p) (*(p)&1)
#define airoha_npu_wlan_enable_irq(n,q) (++rearmed)
#define mt76_npu_rx_irq(d,n,q) ((void)0)
static int list[64];
static void mt76_rx_poll_complete(struct mt76_dev *d,enum mt76_rxq_id q,struct napi_struct*n){
    assert(rcu==1 && q==0 && !refill && !completed); drains++;
    for(int i=0;i<nlist;i++){ assert(list[i]>last); last=list[i]; delivered++; }
    nlist=0;
}
static void mt76_npu_fill_rx_queue(struct mt76_dev *d,struct mt76_queue*q){
    assert(rcu==1 && !nlist && !completed); refill++;
}
static bool napi_complete_done(struct napi_struct*n,int work){
    assert(rcu==1 && !nlist && work<current_budget); completed++; return true;
}
static void dispatch(struct mt76_dev*d, enum mt76_rxq_id q,struct sk_buff*s,u32*i){
    assert(rcu==1 && !refill && !completed); handled++;
    if(s->type=='C'){assert(nlist==0); return;}
    /* P models a held/partial A-MSDU: dispatch consumed its skb, no new
     * rx_skb[q] member exists yet. It must not be manufactured by a drain. */
    if(s->type!='P') list[nlist++]=s->ordinal;
}
"""
STUB = r"""
static struct sk_buff sample(char kind,unsigned ordinal){
    struct sk_buff s={.len=32,.ordinal=ordinal,.type=kind};
    s.data[0]=FPREP(MT_RXD0_PKT_TYPE,kind=='C'?PKT_TYPE_RX_EVENT:PKT_TYPE_NORMAL);
    s.data[1]=FPREP(MT_RXD1_NORMAL_WLAN_IDX,kind=='B'?2:1);
    s.data[2]=MT_RXD2_NORMAL_HDR_TRANS | FPREP(MT_RXD2_NORMAL_SEC_MODE,MT_CIPHER_AES_CCMP);
    s.data[3]=FPREP(MT_RXD3_NORMAL_ADDR_TYPE,MT_RXD3_NORMAL_U2M);
    return s;
}
static int mt76_npu_rx_process_entry(struct napi_struct *n, struct mt76_npu_rx_batch *b){
    assert(rcu==1 && !refill && !completed);
    char c=seq[step];
    switch(c){case 0:case 'E': return -EBUSY; case 'N': return -ENOMEM; case 'I':return -EAGAIN;}
    step++; /* consumed work unit, including bad descriptor drop D */
    if(c!='D'){struct sk_buff s=sample(c,step); u32 info=0;
        mt76_npu_rx_submit(n->dev,0,n,b,&s,&info);}
    return 0;
}
"""
TEST = r"""
static unsigned cases;
static void run(const char *s,unsigned size,int budget){
    struct ops o={dispatch}; struct airoha_npu np={1}; struct mt76_dev d={.drv=&o};
    d.napi[0].dev=&d;d.q_rx[0].ndesc=64;d.q_rx[0].queued=63;d.mmio.npu=&np;
    seq=s; current_budget=budget;npu_rx_batch=size;
    rcu=nlist=last=drains=handled=delivered=refill=rearmed=completed=step=0;
    mt76_npu_batch_inputs=mt76_npu_batch_drains=0;
    int hits=0,accepted=0,expect_drains=0,exp_data_drains=0,l=0,n=0,inputs=0;
    char prev=0;
    for (;n<budget && s[n] && s[n]!='E' && s[n]!='N' && s[n]!='I';n++){
        char c=s[n],key=c=='P'?'A':c;
        if(c=='D')continue;
        hits++;accepted+=(c!='P'&&c!='C');
        if(!supported || size==1){expect_drains++;continue;}
        if(l && key!=prev){l=0;expect_drains++;exp_data_drains++;}
        if(c=='C'){expect_drains++;continue;}
        inputs++;prev=key;
        if(++l==size){l=0;expect_drains++;exp_data_drains++;}
    }
    if(l){expect_drains++;exp_data_drains++;}
    assert(mt76_npu_rx_poll(&d.napi[0],budget)==n);
    assert(step==n && nlist==0 && !rcu && handled==hits && delivered==accepted);
    assert(drains==expect_drains && mt76_npu_batch_drains==exp_data_drains);
    assert(mt76_npu_batch_inputs==inputs && refill==(budget>0));
    assert(completed==(n<budget) && rearmed==completed);
    assert(d.q_rx[0].rx_skb_failures==(n<budget && s[n]=='N'));
    cases++;
}
int main(void){
    struct kernel_param kp={&npu_rx_batch};
    const char *invalid[]={"0","3","5","7","9","64","-1","bad",""};
    for(unsigned i=0;i<sizeof(invalid)/sizeof(*invalid);i++){
        npu_rx_batch=1;assert(mt76_npu_batch_set(invalid[i],&kp)<0 && npu_rx_batch==1);
    }
    const char *valid[]={"1","2","4","8"};
    for(unsigned i=0;i<4;i++){assert(!mt76_npu_batch_set(valid[i],&kp) && npu_rx_batch==(1u<<i));}
    struct sk_buff s=sample('A',1);
    u32 a=mt76_npu_rx_batch_key(&s); assert(a);
    for(unsigned n=0;n<32;n++){s.len=n;assert(!mt76_npu_rx_batch_key(&s));}
    s=sample('A',1);s.data[0]|=MT_RXD0_MESH|MT_RXD0_MHCP;assert(!mt76_npu_rx_batch_key(&s));
    for(unsigned cipher=0;cipher<32;cipher++){s=sample('A',1);
        s.data[2]=(s.data[2]&~MT_RXD2_NORMAL_SEC_MODE)|FPREP(MT_RXD2_NORMAL_SEC_MODE,cipher);
        bool elig=cipher==MT_CIPHER_AES_CCMP||cipher==MT_CIPHER_CCMP_256||
                  cipher==MT_CIPHER_GCMP||cipher==MT_CIPHER_GCMP_256;
        assert(!!mt76_npu_rx_batch_key(&s)==elig);
        if(elig && cipher!=MT_CIPHER_AES_CCMP)assert(mt76_npu_rx_batch_key(&s)!=a);
    }
    s=sample('B',1);assert(mt76_npu_rx_batch_key(&s)!=a);
    s=sample('C',1);assert(!mt76_npu_rx_batch_key(&s));
    int tests[][2]={{1,23},{1,24},{1,25},{1,26},{2,27},{2,29},{2,28},{2,23},
                    {2,25},{2,24},{2,21},{2,26},{3,24}};
    for(unsigned i=0;i<sizeof(tests)/sizeof(*tests);i++){
        s=sample('A',1);s.data[tests[i][0]]|=BIT(tests[i][1]);assert(!mt76_npu_rx_batch_key(&s));
    }
    s=sample('A',1);s.data[2]=0;assert(!mt76_npu_rx_batch_key(&s));
    s=sample('A',1);s.data[3]=0;assert(!mt76_npu_rx_batch_key(&s));
    s=sample('A',1);s.data[1]|=FPREP(MT_RXD1_NORMAL_KEY_ID,1);assert(mt76_npu_rx_batch_key(&s)!=a);
    s=sample('A',1);s.data[1]|=FPREP(MT_RXD1_NORMAL_BAND_IDX,1);assert(mt76_npu_rx_batch_key(&s)!=a);
    for(unsigned n=0;n<16;n++){char seq[40];memset(seq,'A',n);seq[n]=0;
      for(unsigned size=1;size<=8;size*=2)for(int b=0;b<=18;b++)for(supported=0;supported<2;supported++)run(seq,size,b);}
    for(unsigned code=0;code<4096;code++){char seq[24];unsigned word=code;
       for(int i=0;i<6;i++){seq[i]="ABPC"[word%4];word/=4;}
       memcpy(seq+6,"DAPB",4); seq[10]="ENID"[code%4];seq[11]=0;
       for(unsigned size=1;size<=8;size*=2)for(int b=0;b<=12;b++) {supported=1;run(seq,size,b);}
    }
    printf("%u exact-C poll scenarios passed; no physical NPU/air test.\n",cases);
}
"""


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(f"usage: {sys.argv[0]} <prepared mt76 tree>")
    with tempfile.TemporaryDirectory() as td:
        folder = Path(td)
        src = folder / "test.c"
        src.write_text(harness(Path(sys.argv[1])))
        binary = folder / "test"
        subprocess.run(shlex.split(os.environ.get("CC", "cc")) +
                       ["-std=gnu11", "-O2", "-Wall", "-Werror", "-Wno-sign-compare",
                        "-fsanitize=undefined", str(src), "-o", str(binary)], check=True)
        subprocess.run([str(binary)], check=True)
