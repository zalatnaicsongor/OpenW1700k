#!/bin/bash
# Offline actual fw4/ucode render using upstream mocklib and synthetic devices.
# Usage: test-render.sh PINNED_FW4_WITH_001_APPLIED HOST_UCODE HOST_UCODE_LIBDIR NEW_OUTPUT
set -euo pipefail
base=$(realpath "${1:?prepared fw4 source with bridge 001}")
ucode=$(realpath "${2:?actual host ucode binary}")
libs=$(realpath "${3:?host ucode module dir}")
out=${4:?new receipt output dir}; test ! -e "$out"; mkdir -p "$out"; out=$(realpath "$out")
root=$(cd "$(dirname "$0")/../.." && pwd -P)
test -f "$base/root/usr/share/ucode/fw4.uc" && test -f "$base/root/usr/share/firewall4/templates/ruleset.uc"
grep -q 'resolve_bridge_devices: function' "$base/root/usr/share/ucode/fw4.uc"
sha256sum "$base/root/usr/share/ucode/fw4.uc" "$base/root/usr/share/firewall4/templates/ruleset.uc" "$ucode" > "$out/input.sha256"
cp -a "$base" "$out/prepared"
(cd "$out/prepared" && patch --forward --batch -p1 < "$root/package/network/config/firewall4/patches/002-w1700k-l2-focused-no-flowtables.patch") > "$out/patch.log"
cat > "$out/render.uc" <<'UCODE'
{%
 include("./root/usr/share/firewall4/main.uc", {
  TRACE_CALLS: null,
  getenv: (name) => (name == 'ACTION') ? 'print' : null
 });
%}
UCODE
cat > "$out/refresh.uc" <<'UCODE'
{%
 let main = "./root/usr/share/firewall4/main.uc";
 render(() => include(main, { getenv: (name) => (name == 'ACTION') ? 'start' : null }));
 unshift(MOCK_SEARCH_PATH, `${MOCK_SEARCH_PATH[0]}/after`);
 include(main, {
  getenv: (name) => (name == 'ACTION') ? 'refresh' : null,
  exit: (code) => print(`exit ${code}\n`)
 });
%}
UCODE
python3 - "$base" "$out" <<'PY'
import json,sys
from pathlib import Path
base,out=map(Path,sys.argv[1:]);orig=json.loads((base/'tests/mocks/uci/firewall.json').read_text())
for name,marker,flow,hw,old in [
 ('normal-hw',False,1,1,False),('normal-sw',False,1,0,False),
 ('uci-off',False,0,0,False),('profile-forced-on',True,1,1,False),
 ('profile-off',True,0,0,False),('profile-stale-tables',True,1,1,True),
 ('refresh-old-table',False,1,1,True)]:
 d=out/'fixtures'/name; (d/'fs').mkdir(parents=True);(d/'uci').mkdir()
 # Tested positive-control member: actual 001 resolver will recognize eth0.
 (d/'fs/open~_sys_class_net_eth0_brport.txt').write_text('mock bridge port\n')
 fw=json.loads(json.dumps(orig));fw['defaults']['flow_offloading']=str(flow);fw['defaults']['flow_offloading_hw']=str(hw)
 (d/'uci/firewall.json').write_text(json.dumps(fw))
 if marker:(d/'fs/open~_usr_share_w1700k_l2-focused_profile.txt').write_text('w1700k-l2-focused-v1\n')
 for family,table in [('inet','ft'),('bridge','fb')]:
  data={'nftables':[{'flowtable':{'table':'fw4','name':table,'family':family,'handle':1,'hook':'ingress','prio':0,'dev':['eth0','eth1']}}] if old else []}
  (d/f'fs/popen~_usr_sbin_nft_--terse_--json_list_flowtables_{family}.txt').write_text(json.dumps(data))
 if name=='refresh-old-table':
  (d/'after/fs').mkdir(parents=True)
  (d/'after/fs/open~_usr_share_w1700k_l2-focused_profile.txt').write_text('w1700k-l2-focused-v1\n')
  (d/'fs/open~_var_run_fw4_state.txt').write_text('null\n')
  (d/'fs/popen~_usr_sbin_nft_list_flowtable_inet_fw4_ft_2_dev_null.txt').write_text('table inet fw4 {\n\tflowtable ft {\n\t\thook ingress priority filter\n\t\tdevices = { "eth0", "eth1" }\n\t\tcounter\n\t\tflags offload;\n\t}\n}\n')
PY
run_render() {
 local tree=$1 fixture=$2 result=$3 input=$4
 (cd "$tree" && "$ucode" -S -T, -L./tests/lib -L./root/usr/share/ucode -L"$libs" \
   -D "MOCK_SEARCH_PATH=[\"$out/fixtures/$fixture\",\"./tests/mocks\"]" \
   -l mocklib -l fw4 - < "$input") > "$out/$result.ruleset" 2> "$out/$result.stderr"
}
run_render "$base" normal-hw base-normal-hw "$out/render.uc"
for f in normal-hw normal-sw uci-off profile-forced-on profile-off profile-stale-tables; do
 run_render "$out/prepared" "$f" "$f" "$out/render.uc"
done
run_render "$out/prepared" refresh-old-table refresh-old-table "$out/refresh.uc"
python3 - "$out" <<'PY' | tee "$out/result.txt"
from pathlib import Path
import re,sys
p=Path(sys.argv[1]);r=lambda name:(p/(name+'.ruleset')).read_text()
assert r('base-normal-hw')==r('normal-hw'),'default non-profile ruleset changed'
def has(s):return bool(re.search(r'^\s*flowtable\s+(?:ft|fb)\s*\{|\bflow\s+offload\s+@(?:ft|fb)\b|\bflags\s+offload\b',s,re.M))
for n in ('normal-hw','normal-sw'):
 s=r(n);assert 'flowtable ft {' in s and 'flowtable fb {' in s and 'flow offload @ft;' in s and 'flow offload @fb;' in s,n
assert 'flags offload;' in r('normal-hw') and 'flags offload;' not in r('normal-sw')
for n in ('uci-off','profile-forced-on','profile-off','profile-stale-tables'):
 s=r(n);assert not has(s),n
 for required in ('table inet fw4 {','chain input {','chain forward {','chain output {','ct state vmap','masquerade','jump forward_lan'):
  assert required in s,(n,required)
assert r('profile-forced-on')==r('profile-off')==r('uci-off'),'profile must ignore preserved UCI offloading flags'
s=r('profile-stale-tables');assert 'delete flowtable inet fw4 ft' in s and 'delete flowtable bridge fw4 fb' in s
assert r('refresh-old-table').strip()=='exit 1','refresh must request full reload, not recreate existing flowtable'
print('PASS: actual pinned fw4+001+002 rendered with upstream mocklib / actual ucode; default unchanged; hw-only-off leaves both IP software flowtables; both UCI flags off or profile marker with forced UCI on create neither; ordinary filter/NAT/conntrack retain; stale ft/fb cleanup; refresh requests reload, no re-add. No nft execution.')
PY
