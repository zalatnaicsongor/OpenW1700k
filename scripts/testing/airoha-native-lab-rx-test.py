#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Test actual patched helper functions, with in-memory host C shims only.
Run with: script <patched linux> <patched backports> <patched mt76>."""
import argparse
import os
from pathlib import Path
import shlex
import subprocess
import tempfile


def extract(src, start):
    i = src.index(start)
    return src[i:src.index("\n}", i)+2] + "\n"


HEAD = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint16_t __le16;
#define BIT(n) (1u<<(n))
#define GENMASK(h,l) ((~0u<<(l)) & (~0u>>(31-(h))))
#define FIELD_GET(m,v) (((v)&(m))>>__builtin_ctz(m))
#define FIELD_PREP(m,v) (((v)<<__builtin_ctz(m))&(m))
#define WLAN_CIPHER_SUITE_CCMP 0x000fac04
#define WLAN_CIPHER_SUITE_GCMP 0x000fac08
#define WLAN_CIPHER_SUITE_GCMP_256 0x000fac09
#define WLAN_CIPHER_SUITE_CCMP_256 0x000fac0a
#define IEEE80211_SCTL_FRAG 15
static bool ieee80211_is_data_qos(u16 fc){return (fc&0x008c)==0x0088;}
static bool ieee80211_is_data_present(u16 fc){return (fc&0x004c)==0x0008;}
static bool ieee80211_has_tods(u16 fc){return fc&0x0100;}
static bool ieee80211_has_fromds(u16 fc){return fc&0x0200;}
static bool ieee80211_has_morefrags(u16 fc){return fc&0x0400;}
static bool ieee80211_has_protected(u16 fc){return fc&0x4000;}
#define RX_FLAG_DECRYPTED BIT(1)
#define RX_FLAG_IV_STRIPPED BIT(2)
struct mt76_rx_status{unsigned flag;bool amsdu,skip_pn_check;};
struct airoha_gdm_port{int id;};
struct airoha_gdm_dev{struct airoha_gdm_port*port;};
struct net_device{char name[16];struct airoha_gdm_dev gdm;int dsa;};
struct airoha_ppe{void*eth;};
#define netdev_priv(d) (&(d)->gdm)
#define AIROHA_GDM4_IDX 4
static int airoha_get_dsa_port(struct net_device **d){return (*d)->dsa;}
static bool is_valid_gdm;
static bool airoha_is_valid_gdm_dev(void *eth,struct airoha_gdm_dev*g){return is_valid_gdm;}
struct airoha_flow_table_entry{bool wifi_rx;int ingress_dev_idx,ap_out;u8 ap_src[6],ap_dst[6];};
static bool ether_addr_equal(const u8*a,const u8*b){return !memcmp(a,b,6);}
struct ieee80211_sta{int authorized;};
struct ieee80211_fast_rx{bool key;};
struct local{int num_sta;};
struct sta_info;
struct ieee80211_key{struct sta_info*sta;struct{u32 cipher;u8 keyidx;unsigned flags;}conf;unsigned flags;};
struct sta_info{struct ieee80211_sta sta;struct ieee80211_fast_rx*fast_rx;struct local*local;
u8 ptk_idx;struct ieee80211_key*ptk[4];};
#define KEY_FLAG_UPLOADED_TO_HARDWARE BIT(0)
#define KEY_FLAG_TAINTED BIT(1)
#define IEEE80211_KEY_FLAG_PAIRWISE BIT(0)
#define ARRAY_SIZE(x) (sizeof(x)/sizeof((x)[0]))
#define rcu_dereference(x) (x)
#define READ_ONCE(x) (x)
#define container_of(p,t,m) ((t*)((char*)(p)-offsetof(t,m)))
static struct net_device peerdev;
static struct net_device *ieee80211_sta_ap_bridge_dev(struct ieee80211_sta*sta,bool rx){
    return sta->authorized?&peerdev:NULL;
}
"""
TEST = r"""
int main(void){
    const u32 required=MT_RXD1_NORMAL_GROUP_1|MT_RXD1_NORMAL_GROUP_4|MT_RXD1_NORMAL_SEC_DONE;
    const u32 base=MT_RXD2_NORMAL_HDR_TRANS;
    const u16 fc=0x4188;
    const struct mt76_rx_status clean={.flag=RX_FLAG_DECRYPTED|RX_FLAG_IV_STRIPPED};
    unsigned samples=0;
    for(unsigned i=0;i<32;i++){
        u32 expect=0;
        switch(i){case MT_CIPHER_AES_CCMP:expect=WLAN_CIPHER_SUITE_CCMP;break;
        case MT_CIPHER_CCMP_256:expect=WLAN_CIPHER_SUITE_CCMP_256;break;
        case MT_CIPHER_GCMP:expect=WLAN_CIPHER_SUITE_GCMP;break;
        case MT_CIPHER_GCMP_256:expect=WLAN_CIPHER_SUITE_GCMP_256;break;}
        u32 w2=base|FIELD_PREP(MT_RXD2_NORMAL_SEC_MODE,i);
        assert(mt7996_ap_lab_rx_cipher(required,w2,fc,0,&clean)==expect);samples++;
    }
    const u32 w2=base|FIELD_PREP(MT_RXD2_NORMAL_SEC_MODE,MT_CIPHER_AES_CCMP);
    for(unsigned i=0;i<32;i++){
        const u32 reject=MT_RXD1_NORMAL_CM|MT_RXD1_NORMAL_CLM|
                         MT_RXD1_NORMAL_ICV_ERR|MT_RXD1_NORMAL_TKIP_MIC_ERR;
        u32 one=BIT(i);
        if((required|reject)&one){
            assert(!mt7996_ap_lab_rx_cipher(required^one,w2,fc,0,&clean));samples++;
        }
    }
    const u32 reject2[]={MT_RXD2_NORMAL_FRAG,MT_RXD2_NORMAL_HDR_TRANS_ERROR,
      MT_RXD2_NORMAL_AMSDU_ERR,MT_RXD2_NORMAL_MAX_LEN_ERROR,MT_RXD2_NORMAL_NDATA,MT_RXD2_NORMAL_NULL_FRAME};
    for(unsigned i=0;i<ARRAY_SIZE(reject2);i++){assert(!mt7996_ap_lab_rx_cipher(required,w2|reject2[i],fc,0,&clean));samples++;}
    for(unsigned flags=0;flags<8;flags++)for(unsigned frag=0;frag<16;frag++)
      for(unsigned a=0;a<2;a++)for(unsigned k=0;k<2;k++){
        struct mt76_rx_status st={.flag=flags,.amsdu=a,.skip_pn_check=k};
        bool accept=(flags&(RX_FLAG_DECRYPTED|RX_FLAG_IV_STRIPPED))==(RX_FLAG_DECRYPTED|RX_FLAG_IV_STRIPPED)
                    && !frag&&!a&&!k;
        assert(!!mt7996_ap_lab_rx_cipher(required,w2,fc,frag,&st)==accept);samples++;
      }
    for(unsigned tods=0;tods<2;tods++)for(unsigned fromds=0;fromds<2;fromds++)
      for(unsigned protected=0;protected<2;protected++)for(unsigned morefrag=0;morefrag<2;morefrag++){
         u16 f=0x88|(tods<<8)|(fromds<<9)|(protected<<14)|(morefrag<<10);
         assert(!!mt7996_ap_lab_rx_cipher(required,w2,f,0,&clean)==
               (tods&&!fromds&&protected&&!morefrag));samples++;
      }
    for(unsigned lm=0;lm<2;lm++)for(unsigned wireless=0;wireless<2;wireless++)for(unsigned hint=0;hint<2;hint++){
        bool expect=hint?(lm&&wireless):(!wireless||!lm);
        assert(airoha_ap_rx_kind_allowed(lm,wireless,hint)==expect);
    }
    struct airoha_gdm_port port;struct airoha_ppe p={0};struct net_device d={0};
    d.gdm.port=&port;
    for(unsigned good=0;good<2;good++)for(unsigned id=0;id<8;id++)
      for(int dsa=-1;dsa<3;dsa++)for(unsigned name=0;name<2;name++){
        is_valid_gdm=good;port.id=id;d.dsa=dsa;strcpy(d.name,name?"lan2":"wan");
        assert(airoha_ap_lab_lan2(&p,&d)==(good&&id==4&&dsa==-1&&name));
      }
    struct airoha_flow_table_entry a={.wifi_rx=1,.ingress_dev_idx=2,.ap_out=4,
      .ap_src={2,1,2,3,4,5},.ap_dst={4,5,4,3,2,1}};
    assert(airoha_ap_lab_same_pair(&a,&a));
    struct airoha_flow_table_entry b={.wifi_rx=0,.ingress_dev_idx=4,.ap_out=2};
    memcpy(b.ap_src,a.ap_dst,6);memcpy(b.ap_dst,a.ap_src,6);
    assert(airoha_ap_lab_same_pair(&a,&b));
    for(unsigned i=0;i<6;i++) {
      b.ap_dst[i]^=1;assert(!airoha_ap_lab_same_pair(&a,&b));b.ap_dst[i]^=1;
      b.ap_src[i]^=1;assert(!airoha_ap_lab_same_pair(&a,&b));b.ap_src[i]^=1;
    }
    b.ap_out=3;assert(!airoha_ap_lab_same_pair(&a,&b));b.ap_out=2;
    b.wifi_rx=1;assert(!airoha_ap_lab_same_pair(&a,&b));
    unsigned keycases=0;
    struct local local;struct ieee80211_fast_rx fast;struct sta_info sta={.local=&local};
    struct ieee80211_key key={.sta=&sta};sta.ptk[0]=&key;
    for(unsigned auth=0;auth<2;auth++)for(unsigned num=0;num<3;num++)
    for(unsigned hasfast=0;hasfast<2;hasfast++)for(unsigned fkey=0;fkey<2;fkey++)
    for(unsigned idx=0;idx<6;idx++)for(unsigned descidx=0;descidx<5;descidx++)
    for(unsigned flags=0;flags<4;flags++)for(unsigned pairwise=0;pairwise<2;pairwise++)
    for(unsigned cipher=0;cipher<2;cipher++){
      sta.sta.authorized=auth;local.num_sta=num;sta.fast_rx=hasfast?&fast:NULL;fast.key=fkey;
      sta.ptk_idx=idx;key.flags=flags;key.conf.flags=pairwise;key.conf.keyidx=0;key.conf.cipher=WLAN_CIPHER_SUITE_CCMP;
      bool expect=auth&&num==1&&hasfast&&fkey&&!idx&&!descidx&&flags==1&&pairwise&&cipher;
      assert(!!ieee80211_sta_ap_lab_rx_dev(&sta.sta,cipher?WLAN_CIPHER_SUITE_CCMP:WLAN_CIPHER_SUITE_GCMP,descidx)==expect);
      keycases++;
    }
    printf("%u descriptor eligibility cases; %u current-key cases; 8 hint kinds; 128 physical-port cases and pair checks passed.\n",samples,keycases);
}
"""


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("kernel", type=Path)
    p.add_argument("backports", type=Path)
    p.add_argument("mt76", type=Path)
    a = p.parse_args()
    eth = a.kernel / "drivers/net/ethernet/airoha"
    hdr = (a.mt76 / "mt76_connac3_mac.h").read_text()
    wifi = (a.mt76 / "mt7996/mac.c").read_text()
    mac = (a.backports / "net/mac80211/rx.c").read_text()
    masks = "\n".join(l for l in hdr.splitlines() if l.startswith("#define MT_RXD"))
    cipher = extract((a.mt76/"mt76.h").read_text(), "enum mt76_cipher_type {")
    pair = (eth/"airoha_ppe_ap_rule.h").read_text()
    bind = (eth/"airoha_ppe_ap_bind.h").read_text()
    fixture = (HEAD + masks + "\n" + cipher + ";\n"
            + extract(wifi, "static u32 mt7996_ap_lab_rx_cipher(")
            + extract(pair, "static bool airoha_ap_lab_lan2(")
            + extract(pair, "static bool airoha_ap_lab_same_pair(")
            + extract(bind, "static bool airoha_ap_rx_kind_allowed(")
            + extract(mac, "struct net_device *ieee80211_sta_ap_lab_rx_dev(") + TEST)
    with tempfile.TemporaryDirectory() as t:
        test = Path(t)/"test.c"
        test.write_text(fixture)
        binary = Path(t)/"test"
        subprocess.run(shlex.split(os.environ.get("CC", "cc")) +
                       ["-std=gnu11","-O2","-Wall","-Werror","-fsanitize=undefined",
                        str(test), "-o", str(binary)], check=True)
        subprocess.run([str(binary)], check=True)
