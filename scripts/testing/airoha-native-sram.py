#!/usr/bin/env python3
"""Compile the actual 997-72 native AP binder with host stubs; no hardware I/O."""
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
text=(root/'airoha_ppe_ap_bind.h').read_text()
bind=re.search(r'static void airoha_ap_bind\(.*?\n}\n',text,re.S).group()
# This check is local only to native AP binding; the ordinary PPE matching and
# commit logic remains outside the gate. The acknowledged SRAM read still
# precedes the call; a NULL result from a failed read cannot reach the binder.
source=(root/'airoha_ppe.c').read_text()
insert=source[source.index('static void airoha_ppe_foe_insert_entry('):]
assert insert.index('hwe = airoha_ppe_foe_get_entry_locked') < insert.index('if (!hwe)\n\t\tgoto unlock;') < insert.index('airoha_ap_bind(ppe, skb, hwe, hash, peer, sport)')
assert insert.index('airoha_ap_bind(ppe, skb, hwe, hash, peer, sport)') < insert.index('airoha_ppe_foe_compare_entry(e, hwe)')
read=source[source.index('airoha_ppe_foe_get_entry_locked(struct'):source.index('struct airoha_foe_entry *airoha_ppe_foe_get_entry(')]
poll=read.index('read_poll_timeout_atomic')
assert poll < read.index('airoha_ppe_sram_failed',poll) < read.index('return NULL;',poll) < read.index('REG_PPE_RAM_ENTRY')

stub=r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>
typedef uint8_t u8;
typedef uint32_t u32;
#define ETH_HLEN 14
#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86dd
#define AIROHA_FOE_IB1_BIND_UDP 0x200u
#define lockdep_assert_held(x) ((void)0)
#define rcu_read_lock() ((void)0)
#define rcu_read_unlock() ((void)0)
#define hlist_for_each_entry(e,h,member) for ((e)=*(h); (e); (e)=NULL)
struct ethhdr { u8 h_dest[6],h_source[6]; uint16_t h_proto; } __attribute__((packed));
struct airoha_native_l2 { u32 key[6], reserved, output; };
struct airoha_foe_entry { u32 ib1; struct airoha_native_l2 native_l2; };
struct net_device { int ifindex; };
struct sk_buff { struct net_device *dev; u8 *head,*tail; bool mac_set,vlan; };
struct airoha_flow_table_entry { u32 hash; struct airoha_foe_entry data; unsigned ingress_dev_idx; uint16_t ap_proto; u8 ap_src[6], ap_dst[6]; bool wifi_rx; };
struct airoha_ppe { unsigned ap_seen_native, ap_rx_no_identity, ap_key_mismatch, ap_binds, sram_entries; bool ap_suspended, lookup_quarantined; struct airoha_flow_table_entry *ap_rules; struct airoha_flow_table_entry *owners[2048]; };
static int init_net;
static unsigned key_checks, path_checks, swaps, commits;
static u32 airoha_ppe_get_total_sram_num_entries(struct airoha_ppe *p) {return p->sram_entries;}
#define skb_mac_header_was_set(s) ((s)->mac_set)
#define skb_vlan_tag_present(s) ((s)->vlan)
#define eth_hdr(s) ((struct ethhdr *)(s)->head)
#define skb_tail_pointer(s) ((s)->tail)
static void *dev_net(struct net_device *d) { assert(d); return &init_net; }
#define net_eq(a,b) ((a)==(b))
static bool is_valid_ether_addr(const u8 *v) { return !(*v & 1); }
#define ether_addr_equal(a,b) (!memcmp((a),(b),6))
static bool airoha_ap_hw_key(const struct airoha_foe_entry *hw,const struct ethhdr *eh) {assert(hw && eh); key_checks++; return true;}
static unsigned airoha_ppe_foe_ingress(struct sk_buff *skb){return skb->dev->ifindex;}
static bool airoha_ap_gdm4_hint_ok(struct airoha_ppe *p, const struct sk_buff *s,u32 i,const u8 *peer,int sport){(void)p;(void)s;(void)i;(void)peer;(void)sport;return true;}
static bool airoha_ap_path_current(struct airoha_ppe *p,struct airoha_flow_table_entry *e){ assert(p->ap_rules==e);path_checks++;return true;}
static void airoha_ppe_foe_invalidate_slot(struct airoha_ppe *p,struct airoha_flow_table_entry *e){ assert(p->ap_rules==e);swaps++;}
static int airoha_ppe_foe_commit_entry(struct airoha_ppe *p,struct airoha_foe_entry *e,u32 hash,bool native){assert(native && hash<p->sram_entries);assert(e->native_l2.key[0]==42 && e->native_l2.output==3);commits++;return 0;}
'''
main=r'''
int main(void) {
 struct net_device d={.ifindex=17};
 struct ethhdr eth={.h_source={2,3,4,5,6,7},.h_dest={4,5,6,7,8,9},.h_proto=htons(ETH_P_IP)};
 struct sk_buff skb={.dev=&d,.head=(u8*)&eth,.tail=(u8*)&eth+ETH_HLEN,.mac_set=true};
 struct airoha_foe_entry hw={.ib1=AIROHA_FOE_IB1_BIND_UDP,.native_l2.key={42}};
 struct airoha_flow_table_entry rule={.ap_proto=htons(ETH_P_IP),.ingress_dev_idx=17,.data.native_l2.output=3};
 struct airoha_ppe p={.ap_rules=&rule};
 unsigned cases=0;
 memcpy(rule.ap_src,eth.h_source,6);memcpy(rule.ap_dst,eth.h_dest,6);
 for(unsigned size=1024;size<=2048;size+=1024) {
  p.sram_entries=size;
  for(unsigned wifi=0;wifi<2;wifi++) {
   const u8 *peer=wifi ? eth.h_source : NULL;
   rule.wifi_rx=wifi;
   const u32 bad[]={size,size+1,0xffff,0xffffffff};
   for(unsigned i=0;i<sizeof(bad)/sizeof(*bad);i++) {
    unsigned seen=p.ap_seen_native;
    unsigned n=commits,k=key_checks,c=path_checks,s=swaps;
    /* NULL packet/key intentionally proves return before dereference. */
    airoha_ap_bind(&p,NULL,NULL,bad[i],peer,0x18);
    assert(p.ap_seen_native==seen+1 && commits==n && key_checks==k && path_checks==c && swaps==s);cases++;
   }
   for(unsigned i=0;i<2;i++) {
    u32 hash=i?size-1:0;unsigned n=commits,k=key_checks,c=path_checks,s=swaps;
    airoha_ap_bind(&p,&skb,&hw,hash,peer,0x18);
    assert(commits==n+1 && key_checks==k+1 && path_checks==c+1 && swaps==s+1);
    assert(rule.hash==hash && p.owners[hash]==&rule);cases++;
   }
  }
 }
 printf("%u native SRAM-boundary cases; DRAM never dereferences packet/key or commits; acknowledged SRAM normal gate preserved\n",cases);
 return 0;
}
'''
with tempfile.TemporaryDirectory(prefix='native-sram-') as td:
    c=Path(td)/'test.c'; exe=Path(td)/'test'; c.write_text(stub+bind+main)
    subprocess.run([*shlex.split(os.environ.get('CC','cc')), '-std=c11','-Wall','-Wextra','-Wno-sign-compare','-Werror','-O1',*shlex.split(os.environ.get('CFLAGS','')),str(c),'-o',str(exe)],check=True)
    subprocess.run([str(exe)],check=True)
