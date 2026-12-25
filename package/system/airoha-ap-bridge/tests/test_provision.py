#!/usr/bin/env python3
"""Exercise the shipped entry point + real ucode checker, with synthetic kernel/netlink files.
Run on Linux: python3 test_provision.py (ucode, fs module, flock and POSIX sh on PATH).
No network access or privileges required. The fixture never contacts a router.
"""
from pathlib import Path
import tempfile, os, sys, json, subprocess, shutil, unittest

FILES = Path(__file__).resolve().parents[1] / "files"
WD, WL, BR = "eth1", "phy1-ap0", "br-lan"
WM, AM = "02:22:33:44:55:66", "0a:11:22:33:44:55"
MOCK = r'''#!/usr/bin/env python3
from pathlib import Path
import json, os, sys
d=Path(os.environ['FAKE']); s=json.loads((d/'sim').read_text())
cmd=Path(sys.argv[0]).name; a=sys.argv[1:]
def out(x): print(json.dumps(x))
def die(x): sys.exit(x)
br,wd,wm,wl,am='br-lan',s.get("wd","eth1"),'02:22:33:44:55:66','phy1-ap0','0a:11:22:33:44:55'
n=a[a.index("dev")+1] if "dev" in a else ""
if cmd=="tc-full":
 if a[:3]==["-j","qdisc","show"]: out(s["q"].get(n,[{"kind":"noqueue"}]))
 elif a[:3]==["-j","filter","show"]: out(s["flt"].get(n+":"+a[-1],[]))
 elif a[:2]==["qdisc","add"]:
  s["q"][n]=s["q"].get(n,[{"kind":"noqueue"}])+[{"kind":"clsact"}]
 elif a[:2]==["filter","add"]:
  if n==s.get("faildev") or (n,a[a.index("protocol")+1])==tuple(s.get("failpair",[])): die(2)
  arg=lambda k:a[a.index(k)+1]
  if any(k.get("pref")==int(arg("pref")) and k.get("protocol")!=arg("protocol") for k in s["flt"].get(n+":ingress",[])): die(2)
  assert "skip_sw" in a and arg("indev")==n and a[-8:-5]==["action","mirred","egress"]
  assert arg("src_mac")!=arg("dst_mac") and "replace" not in a
  opts={"handle":int(arg("handle")),"skip_sw":True,"indev":arg("indev"),
        "in_hw":not s.get("notin",False),"keys":{"src_mac":arg("src_mac"),"dst_mac":arg("dst_mac"),"eth_type":{"ip":"ipv4","ipv6":"ipv6"}[arg("protocol")]},
        "actions":[{"kind":"mirred","direction":"egress","mirred_action":"redirect","to_dev":a[-3],"cookie":a[-1]}]}
  s["flt"].setdefault(n+":ingress",[]).extend([{"kind":"flower","protocol":arg("protocol"),"pref":int(arg("pref"))},
       {"kind":"flower","chain":0,"protocol":arg("protocol"),"pref":int(arg("pref")),"options":opts}])
 elif a[:2]==["filter","del"]:
  assert a[-1]=='flower' and a[a.index('pref')+1]=={'ip':'47001','ipv6':'47002'}[a[a.index('protocol')+1]]
  prot=a[a.index('protocol')+1]; before=s["flt"].get(n+":ingress",[])
  s["flt"][n+":ingress"]=[x for x in before if x.get("pref")!=int(a[a.index("pref")+1]) or x.get("protocol")!=prot]
 else: die(2)
elif cmd=="uci":
 key=a[-1].split(".")[-1]
 if key in ['flow_offloading','flow_offloading_hw']: print(s.get(key,'0'))
 else: print(dict(enabled=s.get("enabled","1"),bridge=br,wired_port=wd,wired_mac=wm,wifi_port=wl,wifi_mac=am,family=s.get("family","both"),direction=s.get("direction","both"))[key])
elif cmd=="ubus": out({"radio1":{"interfaces":[{"ifname":wl,"config":{"mode":"ap","encryption":"sae","isolate":s.get("isolate",False)}}]}})
elif cmd=="nft":
 if s.get("nftfail"): die(2)
 out({"nftables":s.get("nft",[{"metainfo":{}},{"table":{"family":"inet","name":"fw4"}}])})
elif cmd=="bpftool": out([{"xdp":s.get("xdp",[]),"tc":s.get("tcx",[]),"flow_dissector":[],"netfilter":[]}])
elif cmd=="iw":
 if a[-1]=="info": print("Interface "+wl+"\n\ttype "+s.get("iftype","AP")+("\n\t4addr: on" if s.get("four") else ""))
 else: print("Station "+am+"\n\tauthorized: "+("no" if s.get("disassoc") else "yes"))
elif cmd=="bridge":
 if a == ["-j", "-d", "vlan", "show"]: out(s["vlans"])
 else: out(s.get("fdb",[{"mac":wm,"ifname":wd,"master":br,"state":"","flags":[]},{"mac":am,"ifname":wl,"master":br,"state":"","flags":[]}]))
else: die(2)
(d/'sim').write_text(json.dumps(s))
'''

class Provision(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory(); self.addCleanup(self.t.cleanup)
  self.d=d=Path(self.t.name); self.bin=d/'bin'; self.bin.mkdir()
  for c in ["tc-full","iw","uci","ubus","nft","bridge","bpftool"]:
   f=self.bin/c; f.write_text(MOCK); f.chmod(0o755)
  env=dict(os.environ);env.update(FAKE=str(d),PATH=str(self.bin)+':'+env["PATH"]);self.env=env
  self.mode=d/"sys/bus/platform/devices/ppe/ap_bridge_mode";self.file(self.mode,"off")
  self.file(self.mode.with_name("ap_bridge_stats"),"native_hints=0 binds=0")
  net=d/"sys/class/net";(net/BR/"bridge").mkdir(parents=True)
  for n in [WD,WL]:
   (net/n/"brport").mkdir(parents=True);self.file(net/n/"brport/state",3)
   (net/BR/"brif").mkdir(exist_ok=True);(net/BR/"brif"/n).symlink_to(net/n)
  (net/WL/"phy80211").mkdir()
  for f in ["stp_state","vlan_filtering"]: self.file(net/BR/"bridge"/f,0)
  self.file(d/"proc/sys/net/ipv4/ip_forward",0); self.file(d/"proc/sys/net/ipv6/conf/all/forwarding",0)
  self.file(d/"proc/sys/kernel/random/uuid","12345678-9abc-4def-8123-456789abcdef")
  self.script=d/"script";self.script.write_text((FILES/'airoha-ap-bridge').read_text().replace(
   'STATE=/var/run/airoha-ap-bridge','STATE='+str(d/'state')).replace('SYS=/sys','SYS='+str(d/'sys')).replace(
   'PROC=/proc','PROC='+str(d/'proc')).replace('TC=/usr/libexec/tc-full','TC='+str(self.bin/'tc-full')).replace(
   'INSPECT=/usr/libexec/airoha-ap-bridge/inspect.uc','INSPECT='+str(FILES/'inspect.uc')))
  self.setsim(q={},flt={})
 def file(self,p,text):p.parent.mkdir(parents=True,exist_ok=True);p.write_text(str(text)+'\n')
 def setsim(self,**kwargs):
  p=self.d/'sim';s=self.sim() if p.exists() else {};s.update(kwargs);p.write_text(json.dumps(s))
 def sim(self):return json.loads((self.d/'sim').read_text())
 def run_cli(self,cmd,ok=True):
  p=subprocess.run([os.environ.get("AAB_TEST_SHELL","sh"),str(self.script),*cmd.split()],env=self.env,text=True,capture_output=True)
  self.assertEqual(p.returncode==0,ok,(cmd,p.stdout,p.stderr));return p.stdout
 def test_both_families_register_and_revoke(self):
  self.run_cli('check');self.assertIn("Registered the requested",self.run_cli('start'))
  self.assertEqual(self.mode.read_text().strip(),BR);self.assertEqual(self.run_cli('status').count('in_hw'),4)
  self.run_cli('stop');self.assertEqual(self.mode.read_text().strip(),'off')
  self.assertFalse(any(self.sim()['flt'].values()));self.run_cli('stop')
 def test_one_way_wpa_session_does_not_install_wlan_filter(self):
  self.setsim(direction="lan-to-wifi",family="both",faildev=WL)
  self.run_cli('start');f=self.sim()['flt']
  self.assertNotIn(WL+":ingress",f);self.assertEqual(len([x for x in f[WD+":ingress"] if "options" in x]),2)
  self.assertNotIn(WL,self.sim()['q']);self.run_cli('stop')
  self.assertFalse(any(self.sim()['flt'].values()))
 def test_partial_second_direction_rollback(self):
  self.setsim(failpair=[WL,"ipv6"]);self.run_cli('start',False)
  self.assertFalse(any(self.sim()['flt'].values()));self.assertEqual(self.mode.read_text().strip(),'off')
  self.assertFalse((self.d/'state/session').exists())
 def test_no_in_hw_rolls_back(self):
  self.setsim(notin=True);self.run_cli('start',False);self.assertFalse(any(self.sim()['flt'].values()))
 def test_default_disabled(self):
  self.setsim(enabled="0");self.run_cli('start',False);self.assertEqual(self.mode.read_text().strip(),'off')
 def test_foreign_ingress_and_egress_untouched(self):
  for direction in ['ingress','egress']:
   x={f"{WD}:{direction}":[{'kind':'bpf','pref':9}]}
   self.setsim(q={WD:[{"kind":"clsact"}]},flt=x);self.run_cli('start',False);self.assertEqual(self.sim()['flt'],x)
 def test_ownership_cookie_and_unrelated_egress_preserved(self):
  self.setsim(family="ip");self.run_cli('start');f=self.sim()['flt']
  f[WD+':ingress'][-1]['options']['actions'][0]['cookie']='cafebabe'
  f[WL+':egress']=[{'kind':'bpf','pref':7}];self.setsim(flt=f)
  self.run_cli('stop');new=self.sim()['flt'];self.assertEqual(new[WD+':ingress'],f[WD+':ingress'])
  self.assertEqual(new[WL+':egress'],f[WL+':egress']);self.assertFalse(new[WL+':ingress'])
 def test_runtime_policy_rejected(self):
  for fields in [dict(nft=[{"table":{"family":"bridge"}}]),dict(nft=[{"table":{"family":"netdev"}}]),
                 dict(nft=[{"chain":{"family":"inet","hook":"ingress"}}]),dict(nft=[{"flowtable":{"name":"f"}}]),
                 dict(nftfail=True),dict(isolate=True),dict(xdp=[{"id":7}]),dict(tcx=[{"id":9}]),
                 dict(flow_offloading_hw="1"),dict(q={WD:[{"kind":"cake"}]}),
                 dict(q={WD:[{"kind":"clsact","ingress_block":12}]}),dict(fdb=[]),dict(disassoc=True)]:
   with self.subTest(fields=fields):
    (self.d/'sim').unlink();self.setsim(q={},flt={});self.setsim(**fields)
    self.run_cli('check',False);self.assertEqual(self.mode.read_text().strip(),'off')
 def test_ip_forward_or_vlan_rejected(self):
  p=self.d/"proc/sys/net/ipv4/ip_forward";self.file(p,1);self.run_cli('start',False);self.file(p,0)
  self.file(self.d/f"sys/class/net/{BR}/bridge/vlan_filtering",1);self.run_cli('start',False)
 def test_mode_already_owned(self):
  self.file(self.mode,BR);self.run_cli('start',False);self.assertFalse((self.d/'state/session').exists())
 def vlan_fixture(self):
  d=self.d; n=d/'sys/class/net'; (n/BR/'brif'/WD).unlink()
  (n/WD).rename(n/'lan2'); (n/BR/'brif/lan2').symlink_to(n/'lan2')
  self.file(n/BR/'bridge/vlan_filtering',1); self.file(n/BR/'bridge/vlan_protocol','0x8100')
  a={'ifname':'lan2','vlans':[{'vlan':10,'vlanEnd':20,'state':'forwarding'}]}
  b={'ifname':WL,'vlans':[{'vlan':12,'flags':['PVID','Egress Untagged'],'state':'forwarding','neigh_suppress':False}]}
  f=[{'mac':m,'master':BR,'ifname':n,'vlan':12,'state':'','flags':['master']} for m,n in [(WM,'lan2'),(AM,WL)]]
  self.setsim(wd='lan2', vlans=[a,b],fdb=f)
  return a,b,f
 def test_vlan_snapshot_does_not_arm(self):
  a,b,f=self.vlan_fixture()
  # Same MAC on another VID is a different FDB key, not another candidate.
  self.setsim(fdb=f+[dict(f[0],vlan=13,ifname='lan4')])
  text=self.run_cli('check-vlan 12'); self.assertIn('No hardware rule installed.',text)
  self.assertFalse(self.sim()['flt']);self.assertFalse(self.sim()['q'])
  self.assertEqual(self.mode.read_text().strip(),'off');self.assertFalse((self.d/'state/session').exists())
  # Neither this command nor a successful snapshot changes ordinary start.
  self.run_cli('start',False)
 def test_vlan_snapshot_refuses_ambiguous_endpoints(self):
  a,b,f=self.vlan_fixture()
  for override in [
    {'wd':'br-lan.12'}, {'wd':'lan2.12'}, {'iftype':'AP/VLAN'}, {'four':True},
    {'disassoc':True}, {'isolate':True}, {'fdb':[dict(f[0],vlan=11),f[1]]},
    {'fdb':[f[0],dict(f[1],ifname='lan3')]}, {'fdb':f+[dict(f[0],ifname='lan4')]},
    {'fdb':[dict(f[0],state='stale'),f[1]]}, {'fdb':[dict(f[0],flags=['extern_learn']),f[1]]},
    {'vlans':[a]}, {'vlans':[dict(a,vlans=[dict(a['vlans'][0],flags=['PVID'])]),b]},
    {'vlans':[dict(a,vlans=[dict(a['vlans'][0],flags=['Egress Untagged'])]),b]},
    {'vlans':[a,dict(b,vlans=[dict(b['vlans'][0],flags=['PVID'])])]},
    {'vlans':[a,dict(b,vlans=b['vlans']+[{'vlan':13}])]},
    {'vlans':[a,dict(b,vlans=[dict(b['vlans'][0],state='blocking')])]},
    {'vlans':[a,dict(b,vlans=[dict(b['vlans'][0],neigh_suppress=True)])]},
    {'vlans':[dict(a,vlans=[dict(a['vlans'][0],vlanEnd='20')]),b]}]:
   with self.subTest(override=override):
    (self.d/'sim').unlink();self.setsim(wd='lan2',q={},flt={},vlans=[a,b],fdb=f);self.setsim(**override)
    self.run_cli('check-vlan 12',False);self.assertEqual(self.mode.read_text().strip(),'off')
 def test_vlan_snapshot_rejects_noncanonical_vid_and_qinq(self):
  self.vlan_fixture()
  for v in ['0','00','01','4095','60000','-1','1.1','2/2','1 2']:
   self.run_cli('check-vlan '+v,False)
  self.file(self.d/f'sys/class/net/{BR}/bridge/vlan_protocol','0x88a8')
  self.run_cli('check-vlan 12',False)
if __name__=="__main__":unittest.main(verbosity=2)
