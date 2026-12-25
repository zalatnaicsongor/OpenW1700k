#!/usr/bin/env python3
"""Compile actual wired native AP admission helper and both physical SPORT decoders.
Pass expanded, patched kernel tree. Does not use any target hardware."""
from pathlib import Path
import argparse, os, re, shlex, subprocess, tempfile

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('kernel', type=Path)
a=p.parse_args()
root=a.kernel/'drivers/net/ethernet/airoha'
text=(root/'airoha_ppe_ap_bind.h').read_text()
match=re.search(r'static bool airoha_ap_gdm4_hint_ok\(.*?\n}\n',text,re.S)
assert match, 'apply 997-70 first'
# Verify helper runs only inside existing native AP bind, before publishing any entry.
bind=text[text.index('static void airoha_ap_bind('):]
assert bind.index('if (!airoha_ap_gdm4_hint_ok(ppe, skb, ingress, peer, sport))\n\t\treturn;') < bind.index('airoha_ppe_foe_commit_entry')
source=(root/'airoha_ppe.c').read_text()
assert 'airoha_ap_bind(ppe, skb, hwe, hash, peer, sport);' in source
assert 'airoha_ppe_foe_insert_entry(ppe, skb, hash, peer, sport);' in source
assert 'airoha_ppe_check_hint(dev, skb, hash, NULL, sport);' in source
assert 'airoha_ppe_check_hint(dev, skb, hash, peer, -1);' in source
eth=(root/'airoha_eth.c').read_text()
assert 'airoha_ppe_check_gdm_skb(&eth->ppe->dev, q->skb, hash,' in eth
assert 'FIELD_GET(QDMA_ETH_RXMSG_SPORT_MASK, msg1));' in eth
assert 'napi_gro_receive(&q->napi, q->skb);' in eth
rx=eth[eth.index('static int airoha_qdma_rx_process('):]
assert rx.index('q->skb->dev = netdev;') < rx.index('skb_add_rx_frag') < rx.index('if (more)') < rx.index('skb_dst_set_noref') < rx.index('hash = FIELD_GET(AIROHA_RXD4_FOE_ENTRY') < rx.index('airoha_ppe_check_gdm_skb') < rx.index('napi_gro_receive')
assert 'shinfo->gso_size = DIV_ROUND_UP(len - data_off, agg_count);' in eth
# DSA ingress is resolved from the skb metadata attached by the final descriptor.
assert 'md_dst->u.port_info.port_id' in source and 'return udp->user->ifindex;' in source
# The helper belongs only to native bind, not the general packet hint or GRO path.
assert text.count('airoha_ap_gdm4_hint_ok(')==2
assert 'airoha_ap_gdm4_hint_ok(' not in source and 'airoha_ap_gdm4_hint_ok(' not in eth
# Exercise exact decoders: their deliberate host-delivery alias is not ingress authority.
decoders='\n'.join(re.search(r'static int '+n+r'\(.*?\n}\n',eth,re.S).group() for n in ('airoha_en7581_get_dev_from_sport','airoha_an7583_get_dev_from_sport'))
# Test actual compiled helper, all 32 descriptor SPORTs plus absent (-1).
stub=r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <errno.h>
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint8_t u8;
enum { AIROHA_GDM4_IDX=4, HSGMII_LAN_7581_PCIE0_SRCPORT=0x16,
       HSGMII_LAN_7581_PCIE1_SRCPORT=0x17, HSGMII_LAN_7581_ETH_SRCPORT=0x18,
       HSGMII_LAN_7581_USB_SRCPORT=0x19, HSGMII_LAN_7583_ETH_SRCPORT=0x16,
       HSGMII_LAN_7583_PCIE_SRCPORT=0x18, HSGMII_LAN_7583_USB_SRCPORT=0x19 };
struct airoha_qdma_desc { u32 msg1; };
#define QDMA_ETH_RXMSG_SPORT_MASK (0x1fu << 21)
#define FIELD_GET(m,v) (((v)&(m))>>__builtin_ctz(m))
#define READ_ONCE(v) (v)
#define le32_to_cpu(v) (v)
#define fallthrough __attribute__((fallthrough))
struct airoha_gdm_dev;
struct airoha_gdm_port { int id; struct airoha_gdm_dev *devs[2]; };
struct airoha_gdm_dev { struct airoha_gdm_port *port; };
struct airoha_eth { bool en7581; struct airoha_gdm_dev *valid; };
struct airoha_ppe { struct airoha_eth *eth; };
struct net_device { u32 ifindex; bool dsa; struct airoha_gdm_dev *priv; };
struct sk_buff { struct net_device *dev; bool nonlinear, gso; };
static bool airoha_is_7581(const struct airoha_eth *e) {return e->en7581;}
static bool airoha_is_valid_gdm_dev(const struct airoha_eth *e,const struct airoha_gdm_dev *d) {return e->valid == d;}
static void *netdev_priv(const struct net_device *d) {return d->priv;}
static bool netdev_uses_dsa(const struct net_device *d) {return d->dsa;}
static bool skb_is_nonlinear(const struct sk_buff *s) {return s->nonlinear;}
static bool skb_is_gso(const struct sk_buff *s) {return s->gso;}
'''
main=r'''
int main(void) {
 struct airoha_gdm_port port = {.id=4};
 struct airoha_gdm_dev gdm = {.port=&port}, usb = {.port=&port}, others = {.port=&port};
 struct airoha_eth eth = {.en7581=true,.valid=&gdm};
 struct airoha_ppe ppe = {.eth=&eth};
 struct net_device netdev = {.ifindex=11,.priv=&gdm};
 struct sk_buff skb = {.dev=&netdev};
 const u8 peer[6] = {2,3,4,5,6,7};
 int cases=0, decoded=0;
 port.devs[0]=&gdm; port.devs[1]=&usb;
 for(int sport=-1;sport<32;sport++) {
  bool wired_witness=sport>=2 && sport!=7;
  if(sport>=0) {
   struct airoha_qdma_desc desc={.msg1=(u32)sport<<21};
   int (*decoder[])(struct airoha_qdma_desc*,u16*,u16*)={airoha_en7581_get_dev_from_sport,airoha_an7583_get_dev_from_sport};
   for(int soc=0;soc<2;soc++) {
    u16 p=0xffff,d=0xffff;int ret=decoder[soc](&desc,&p,&d);
    if(sport==0 || sport==1 || sport==7 || (sport>=0x10 && sport<=0x14)) {
     assert(!ret && p==0 && d==0);
    } else if(sport>=2 && sport<=4) assert(!ret && p==(unsigned)sport-1 && d==0);
    else if(sport==0x16) assert(!ret && p==2 && d==0);
    else if(sport==0x17 && soc==0) assert(!ret && p==2 && d==1);
    else if(sport==0x18 || sport==0x19) assert(!ret && p==3 && d==sport-0x18);
    else assert(ret==-EINVAL); /* includes 5/6, rejected before the hint */
    decoded++;
   }
  }
  for(int nl=0;nl<2;nl++) for(int gso=0;gso<2;gso++) {
   skb.nonlinear=nl; skb.gso=gso;
   assert(airoha_ap_gdm4_hint_ok(&ppe,&skb,11,NULL,sport) == (sport==0x18 && !nl && !gso)); cases++;
   assert(airoha_ap_gdm4_hint_ok(&ppe,&skb,11,peer,sport)); cases++; /* wifi path unchanged */
   assert(airoha_ap_gdm4_hint_ok(&ppe,&skb,12,NULL,sport) == (wired_witness && !nl && !gso)); cases++; /* DSA-resolved user port */
   netdev.dsa=true; assert(airoha_ap_gdm4_hint_ok(&ppe,&skb,11,NULL,sport) == (wired_witness && !nl && !gso)); cases++; netdev.dsa=false;
   eth.en7581=false; assert(airoha_ap_gdm4_hint_ok(&ppe,&skb,11,NULL,sport) == (wired_witness && !nl && !gso)); cases++; eth.en7581=true;
   port.id=3; assert(airoha_ap_gdm4_hint_ok(&ppe,&skb,11,NULL,sport) == (wired_witness && !nl && !gso)); cases++; port.id=4;
   netdev.priv=&usb; eth.valid=&usb; assert(airoha_ap_gdm4_hint_ok(&ppe,&skb,11,NULL,sport) == (wired_witness && !nl && !gso)); cases++;
   netdev.priv=&others; eth.valid=&gdm; assert(airoha_ap_gdm4_hint_ok(&ppe,&skb,11,NULL,sport) == (wired_witness && !nl && !gso)); cases++;
   netdev.priv=&gdm;
  }
 }
 printf("%d wired single-frame/GDM4/missing-or-internal-source and unchanged wireless-peer cases; %d decoder cases passed\n", cases, decoded);
 return 0;
}
'''
with tempfile.TemporaryDirectory(prefix='gdm4-hint-') as td:
 c=Path(td)/'test.c'; exe=Path(td)/'test'; c.write_text(stub+decoders+match.group()+main)
 subprocess.run([*shlex.split(os.environ.get('CC','cc')), '-std=c11','-Wall','-Wextra','-Werror','-O2',*shlex.split(os.environ.get('CFLAGS','')),str(c),'-o',str(exe)],check=True)
 subprocess.run([str(exe)],check=True)
