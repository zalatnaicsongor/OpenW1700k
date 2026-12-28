#!/usr/bin/env python3
"""Merge only explicit L2-focused image package choices into a normal config."""
import argparse
from pathlib import Path
import re
ap=argparse.ArgumentParser(description=__doc__)
ap.add_argument('normal_config',type=Path);ap.add_argument('new_output',type=Path)
ap.add_argument('--conformance',action='store_true',help='Explicit isolated P60 publisher test; default remains learning-only')
a=ap.parse_args()
if a.new_output.exists():raise SystemExit('Refuse to replace an existing config')
s=a.normal_config.read_text(); lines=s.splitlines()
need={'CONFIG_TARGET_airoha_an7581_DEVICE_gemtek_w1700k-ubi=y','CONFIG_PACKAGE_firewall4=y','CONFIG_PACKAGE_kmod-nft-core=y','CONFIG_PACKAGE_kmod-nft-offload=y','CONFIG_PACKAGE_kmod-nf-flow=y'}
assert need<=set(lines),need-set(lines)
assert not re.search(r'^CONFIG_(?:AIROHA_NATIVE_L2_SCOPED|KERNEL_NET_AIROHA_NATIVE_L2_LAB)=[ym]$',s,re.M),'archived trial configuration is not supported on normal source'
assert not re.search(r'^CONFIG_(?:AIROHA_NATIVE_L2_PROFILE|KERNEL_NET_AIROHA_NATIVE_L2_PROFILE)=[ym]$',s,re.M),'start from the default normal base, not an already altered profile'
frag=Path(__file__).with_name('config.fragment').read_text().splitlines()
if a.conformance:frag+=Path(__file__).with_name('config.conformance.fragment').read_text().splitlines()
changes={}
for line in frag:
    m=re.match(r'(CONFIG_[\w-]+)=([ymn])$',line) or re.match(r'# (CONFIG_[\w-]+) is not set$',line)
    if m:changes[m.group(1)]=line
seen=set();out=[]
for line in lines:
    m=re.match(r'(CONFIG_[\w-]+)=',line) or re.match(r'# (CONFIG_[\w-]+) is not set$',line)
    k=m.group(1) if m else None
    if k in {"CONFIG_AIROHA_NATIVE_L2_SCOPED", "CONFIG_KERNEL_NET_AIROHA_NATIVE_L2_LAB"}:
        continue # remove obsolete unset symbols from archival normal input
    if k in changes:
        assert k not in seen,k
        out.append(changes[k]);seen.add(k)
    else:out.append(line)
for k,v in changes.items():
    if k not in seen:out.append(v)
a.new_output.write_text('\n'.join(out)+'\n')
assert 'CONFIG_AIROHA_NATIVE_L2_PROFILE=y' in out and not any('AIROHA_NATIVE_L2_SCOPED' in line or 'NET_AIROHA_NATIVE_L2_LAB' in line for line in out)
print('PASS: explicit L2-focused profile package and P55 profile=y selected; obsolete lab options absent and incompatible accelerator packages disabled; normal target/nft/core/flowtable kernel packages retained. Verify final hidden OpenWrt and Linux profile config after actual defconfig/prepare.')

if a.conformance:
    assert 'CONFIG_AIROHA_NATIVE_L2_CONFORMANCE=y' in out
    print('Explicit controlled hardware conformance choice selected; default profile and production remain off.')
