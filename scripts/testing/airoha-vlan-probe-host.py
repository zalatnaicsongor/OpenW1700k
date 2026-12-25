#!/usr/bin/env python3
"""Exercise the actual post-patch W1700K observation/parse functions.
Pass an expanded kernel tree (or drivers/net/ethernet/airoha directory).
"""
import argparse, os, re, shlex, subprocess, tempfile
from pathlib import Path
p=argparse.ArgumentParser(description=__doc__);p.add_argument('source',type=Path);p.add_argument('--sanitize',action='store_true'); a=p.parse_args()
root=a.source
if not (root/'airoha_eth.h').exists():root=root/'drivers/net/ethernet/airoha'
h=(root/'airoha_eth.h').read_text();f=(root/'airoha_ppe_vlan_probe.h').read_text()
types=re.search(r'struct airoha_vlan_sample \{.*?struct airoha_vlan_probe \{.*?\n};',h,re.S).group()
actual=f[f.index('static bool airoha_vlan_probe_wire('):f.index('static ssize_t ap_vlan_probe_show(')]
src=r'''
#include <stdint.h>
#include <stdbool.h>
#include <sys/types.h>
#include <string.h>
#include <assert.h>
#include <stdio.h>
#include <arpa/inet.h>
typedef uint8_t u8;typedef uint32_t u32;typedef uint16_t u16,__be16;typedef uint64_t u64,siphash_key_t;
#define ETH_HLEN 14
#define ETH_ALEN 6
#define VLAN_HLEN 4
#define ARRAY_SIZE(x) (sizeof(x)/sizeof((x)[0]))
#define AIROHA_FOE_IB1_BIND_PACKET_TYPE 0x300u
#define FIELD_GET(m,v) (((v)&(m))>>__builtin_ctz(m))
#define PPE_PKT_TYPE_BRIDGE 2
#define HSGMII_LAN_7581_ETH_SRCPORT 0x18
#define lockdep_assert_held(x) ((void)0)
static unsigned long jiffies;
#define time_before(x,y) ((long)((x)-(y))<0)
#define msecs_to_jiffies(x) (x)
struct ethhdr {u8 h_dest[6],h_source[6]; __be16 h_proto;} __attribute__((packed));
struct sk_buff {u8*head,*tail;u16 mac_header;bool meta,nonlinear,gso;u16 tci;__be16 vlan_proto;};
#define eth_hdr(s) ((struct ethhdr*)((s)->head+(s)->mac_header))
#define skb_mac_header_was_set(s) ((s)->mac_header!=65535)
#define skb_tail_pointer(s) ((s)->tail)
#define skb_is_nonlinear(s) ((s)->nonlinear)
#define skb_is_gso(s) ((s)->gso)
#define skb_vlan_tag_present(s) ((s)->meta)
#define skb_vlan_tag_get(s) ((s)->tci)
#define eth_type_vlan(x) ((x)==htons(0x8100)||(x)==htons(0x88a8))
static u16 read16(const void *p){u16 x;memcpy(&x,p,2);return x;}
#define get_unaligned(p) read16(p)
#define get_unaligned_be16(p) ntohs(read16(p))
static u32 get_unaligned_be32(const void*p){u32 x;memcpy(&x,p,4);return ntohl(x);}
static u64 siphash(const u8*p,int n,const siphash_key_t *k){(void)p;(void)k;assert(n==12);return 123;}
struct airoha_native_l2 {u32 dmac_hi,smac_hi,hsk;u16 dmac_lo,smac_lo,in_vlan;};
struct airoha_foe_entry {u32 ib1;struct airoha_native_l2 native_l2;};
'''+types+'''
struct airoha_ppe {struct airoha_vlan_probe vlan_probe;};
#define airoha_ppe_get_total_sram_num_entries(x) 1024u
'''+actual+r'''
static void be(u8*p,unsigned v){u16 b=htons(v);memcpy(p,&b,2);}
int main(void){
 u8 mem[128]={0}; struct sk_buff skb={.head=mem,.tail=mem+sizeof(mem)};
 struct airoha_foe_entry e={.ib1=0x200};struct airoha_ppe p={0};
 struct airoha_vlan_probe*o=&p.vlan_probe; unsigned cases=0;
 for(unsigned offset=0;offset<4;offset++)for(unsigned depth=0;depth<4;depth++)
 for(unsigned meta=0;meta<=(depth?1:0);meta++)for(unsigned swap=0;swap<2;swap++)
 for(unsigned target=0;target<2;target++){
  u16 tpid[]={swap?0x88a8:0x8100,swap?0x8100:0x88a8,0x8100};
  u16 tci[]={0xa00a,42,99};u16 final=target?0x800:0x86dd;
  struct airoha_vlan_sample s={0};
  skb.mac_header=offset;skb.meta=meta;skb.vlan_proto=htons(tpid[0]);skb.tci=tci[0];
  u8 *eth=mem+offset;
  memset(eth,0,sizeof(mem)-offset);unsigned j=meta,pos=12;
  for (;j<depth;j++){be(eth+pos,tpid[j]);pos+=2;be(eth+pos,tci[j]);pos+=2;}
  be(eth+pos,final);pos+=2;skb.tail=eth+pos;
  assert(airoha_vlan_probe_wire(&skb,&s));assert(s.depth==depth&&s.metadata==meta);
  for(unsigned k=0;k<depth&&k<2;k++)assert(s.tpid[k]==tpid[k]&&s.tci[k]==tci[k]);
  assert(s.inner==(depth>2?tpid[2]:final));
  for(unsigned len=0;len<(unsigned)(14+4*((depth>2?2:depth)-meta));len++){
   struct airoha_vlan_sample short_s={0};skb.tail=eth+len;assert(!airoha_vlan_probe_wire(&skb,&short_s));
  }
  cases++;
 }
 skb.mac_header=65535;skb.tail=mem+sizeof(mem);struct airoha_vlan_sample untouched={0};assert(!airoha_vlan_probe_wire(&skb,&untouched));
 skb.mac_header=127;assert(!airoha_vlan_probe_wire(&skb,&untouched));
 skb.mac_header=0;skb.meta=false;memset(mem,0,sizeof(mem));be(mem+12,0x8100);be(mem+14,11);be(mem+16,0x800);
 for(unsigned i=0;i<32;i++)if(i!=0x18)airoha_vlan_probe_sample(&p,&skb,NULL,4,i);
 assert(!o->hints);
 for(unsigned nl=0;nl<2;nl++)for(unsigned gso=0;gso<2;gso++){
  if(!nl&&!gso)continue;
  skb.nonlinear=nl;skb.gso=gso;
  airoha_vlan_probe_sample(&p,&skb,NULL,4,0x18); /* no hwe access */
  airoha_vlan_probe_sample(&p,&skb,NULL,1024,0x18);
  assert(!o->seq&&!o->native&&!o->dram&&!o->other);
 }
 assert(o->ambiguous==6&&o->hints==6);
 skb.nonlinear=skb.gso=false;
 airoha_vlan_probe_sample(&p,&skb,NULL,1024,0x18);assert(o->dram==1);
 e.ib1=0;airoha_vlan_probe_sample(&p,&skb,&e,4,0x18);assert(o->other==1&&!o->seq);
 e.ib1=0x200;skb.tail=mem+16;airoha_vlan_probe_sample(&p,&skb,&e,4,0x18);assert(o->short_hdr==1&&!o->seq);
 skb.tail=mem+18;e.native_l2.hsk=0x08000097;e.native_l2.in_vlan=11;
 for(int i=1;i<=29;i++){jiffies+=100;airoha_vlan_probe_sample(&p,&skb,&e,4,0x18);assert(o->seq==(unsigned)i);
  assert(o->row[(i-1)%8].sport==0x18&&o->row[(i-1)%8].mac_eq&&o->row[(i-1)%8].in_vlan==11);
  airoha_vlan_probe_sample(&p,&skb,&e,4,0x18);assert(o->seq==(unsigned)i);}
 e.native_l2.smac_lo=1;jiffies+=100;airoha_vlan_probe_sample(&p,&skb,&e,4,0x18);
 assert(!o->row[(o->seq-1)%8].mac_eq);
 for(unsigned i=0;i<8;i++)assert(o->row[i].seq>=23&&o->row[i].seq<=30);
 printf("%u tag wire/metadata combinations and every truncated header, 31 non-target SPORTs, skipped aggregate/DRAM without key access, ring wrap/rate/addresses: OK\n",cases);
}
'''
with tempfile.TemporaryDirectory() as d:
    srcp=Path(d)/'probe.c';out=Path(d)/'run';srcp.write_text(src)
    cmd=shlex.split(os.environ.get('CC','cc'))+['-std=gnu11','-O1','-Wall','-Wextra','-Werror']
    if a.sanitize:cmd+=['-fsanitize=address,undefined','-fno-omit-frame-pointer']
    subprocess.run(cmd+[str(srcp),'-o',str(out)],check=True);subprocess.run([str(out)],check=True)
