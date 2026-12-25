#!/usr/bin/env python3
"""Exercise the complete 0054 forward path against its exact predecessor."""
import argparse
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('mt76',type=Path)
a=p.parse_args()
text=(a.mt76/'mt7996/main.c').read_text()
actual=re.search(r'static int\nmt7996_net_fill_forward_path\(.*?\n}\n',text,re.S).group()
restriction='\t\t!sta->mlo && !READ_ONCE(msta->peer_mld_links) &&\n'
assert actual.count(restriction)==1
prior=actual.replace(restriction,'').replace('mt7996_net_fill_forward_path(', 'before(')

stub=r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
typedef uint8_t u8;
#define CONFIG_MT7996_NPU 1
#define CONFIG_NET_MEDIATEK_SOC_WED 1
#define DEV_PATH_MTK_WDMA 3
#define MT76_RESET 0
#define MT76_RESTART 1
#define MT_BAND1 1
#define MT_BAND2 2
#define CONN_STATE_PORT_SECURE 4
#define SUPPORTS_AMSDU_IN_AMPDU 7
#define READ_ONCE(x) (x)
#define test_bit(bit,addr) ((*addr >> (bit)) & 1)
struct net_device { int idx; };
struct net_device_path_ctx { struct net_device *dev; };
struct net_device_path { int type; struct net_device *dev; struct { int wdma_idx,bss,queue,wcid,amsdu;u8 peer[6];bool native_bridge_ok; } mtk_wdma; };
struct ieee80211_sta { bool mlo; u8 addr[6]; void *drv_priv; unsigned valid_links; };
struct ieee80211_vif { bool present; };
struct mt7996_vif_link { struct { unsigned band_idx,idx; } mt76; };
struct mtk_wed_device { bool active,amsdu;int wdma_idx; };
struct mt7996_sta_link { struct { bool sta; unsigned idx,phy_idx,amsdu; } wcid; bool connected,port_secure; struct mtk_wed_device *wed; struct net_device *native; };
struct mt7996_sta { u8 deflink_id,fw_mld_link_id; uint16_t peer_mld_links; int conn_state; struct mt7996_sta_link *link[2]; };
struct mt7996_dev { struct { bool npu,is_mt7996; } mt76; struct { unsigned long state; } mphy; bool npu_bypass_5g; struct mt7996_vif_link *link[2]; };
struct ieee80211_hw { struct mt7996_dev *dev; bool amsdu; };
static bool npu_bypass_5g_with_6g;
#define mt7996_hw_dev(hw) ((hw)->dev)
#define mt7996_vif_link(d,v,id) ((v)->present?(d)->link[(id)]:NULL)
#define mt7996_sta_link(s,id) ((s)->link[(id)])
#define mt7996_wtbl_sta_limit(d) 512u
#define mt7996_sta_wed(d,s) ((s)->wed)
#define mt76_npu_device_active(m) ((m)->npu)
#define mtk_wed_device_active(w) ((w)->active)
#define is_mt7996(m) ((m)->is_mt7996)
#define ether_addr_copy(d,s) memcpy((d),(s),6)
#define mt7996_native_bridge_peer(d,s,rx) ((s)->native)
#define ieee80211_hw_check(h,f) ((h)->amsdu)
#define mtk_wed_is_amsdu_supported(w) ((w)->amsdu)
'''
main=r'''
int main(void) {
 struct net_device iface={.idx=11};
 struct mtk_wed_device wed={.wdma_idx=7,.amsdu=true};
 struct mt7996_vif_link bss0={.mt76={1,10}},bss1={.mt76={2,11}};
 struct mt7996_sta_link c0={.wcid={true,111,1,1},.connected=true,.port_secure=true,.wed=&wed},c1={.wcid={true,112,2,1},.connected=true,.port_secure=true,.wed=&wed};
 struct mt7996_dev dev={.mt76={true,true},.link={&bss0,&bss1}};
 struct mt7996_sta msta={.conn_state=CONN_STATE_PORT_SECURE,.link={&c0,&c1}};
 struct ieee80211_sta sta={.addr={2,3,4,5,6,7},.drv_priv=&msta};
 struct ieee80211_hw hw={.dev=&dev,.amsdu=true};
 struct ieee80211_vif vif={.present=true};
 unsigned cases=0,restricted=0,legacy=0;
 for(unsigned mlo=0;mlo<2;mlo++)for(unsigned vl=0;vl<4;vl++)
 for(unsigned pair=0;pair<4;pair++)for(unsigned def=0;def<2;def++)for(unsigned fw=0;fw<2;fw++)
 for(unsigned npu=0;npu<2;npu++)for(unsigned w=0;w<2;w++)for(unsigned peer=0;peer<2;peer++)
 for(unsigned error=0;error<8;error++) {
  sta.mlo=mlo;sta.valid_links=vl;msta.peer_mld_links=pair;msta.deflink_id=def;msta.fw_mld_link_id=fw;
  dev.mt76.npu=npu;wed.active=w;c0.native=c1.native=peer?&iface:NULL;
  dev.mphy.state=error==1?1:(error==2?2:0);
  msta.conn_state=error==3?0:CONN_STATE_PORT_SECURE;
  c0.connected=c1.connected=error!=4;c0.port_secure=c1.port_secure=error!=5;
  vif.present=error!=6;c0.wcid.sta=c1.wcid.sta=error!=7;
  struct net_device_path_ctx a={.dev=&iface},b=a;
  struct net_device_path x,y;memset(&x,0,sizeof(x));memset(&y,0,sizeof(y));
  int before_ret=before(&hw,&vif,&sta,&a,&x),after_ret=mt7996_net_fill_forward_path(&hw,&vif,&sta,&b,&y);
  assert(before_ret==after_ret && a.dev==b.dev);
  assert(y.mtk_wdma.native_bridge_ok==(x.mtk_wdma.native_bridge_ok && !mlo && !pair));
  if(x.mtk_wdma.native_bridge_ok) { if(mlo||pair) restricted++; else legacy++; }
  x.mtk_wdma.native_bridge_ok=y.mtk_wdma.native_bridge_ok=false;
  assert(!memcmp(&x,&y,sizeof(x)));cases++;
 }
 assert(restricted && legacy);
 printf("%u full forward-path cases: %u native MLD permissions withheld, %u legacy native permissions kept; all return values and ordinary fields identical\n",cases,restricted,legacy);
 return 0;
}
'''
with tempfile.TemporaryDirectory(prefix='mld-native-') as d:
    c=Path(d)/'test.c'; exe=Path(d)/'test'; c.write_text(stub+prior+actual+main)
    subprocess.run([*shlex.split(os.environ.get('CC','cc')), '-std=c11','-Wall','-Wextra','-Werror','-O1',*shlex.split(os.environ.get('CFLAGS','')),str(c),'-o',str(exe)],check=True)
    subprocess.run([str(exe)],check=True)
