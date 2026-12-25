#!/usr/bin/env python3
"""Test the offline evidence decoder with synthetic bounded witness records."""
import runpy
from pathlib import Path

analyze = runpy.run_path(str(Path(__file__).with_name('airoha-vlan-probe.py')))['analyze']
hdr='enabled=0 hints=100 dram_skipped=40 non_l2=10 native_unbind=50 short_header=1 seq=7\n'
def row(seq,depth,tpid,tci,inner,*,meta=0,mac=1,learn=0x08000097,iv=10,tpid2=0,tci2=0):
    return (f'seq={seq} pair=347ac93a sport=18 slot=1111 depth={depth} meta={meta}'
            f' tpid1={tpid:04x} tci1={tci:04x} tpid2={tpid2:04x} tci2={tci2:04x} inner={inner:04x}'
            f' mac_eq={mac} hsk={learn:08x} in_vlan={iv:04x}\n')
fixture=(hdr+row(1,1,0x8100,10,0x0800)+row(2,1,0x8100,0xa00a,0x800,meta=1,iv=0xa00a)
         +row(3,2,0x8100,10,0x0800,tpid2=0x8100,tci2=11)
         +row(4,1,0x88a8,10,0x800)+row(5,1,0x8100,11,0x800,iv=11)
         +row(6,1,0x8100,10,0x888e,mac=0)+row(7,0,0,0,0x0800))
a=analyze(fixture,10)
assert len(a['rows'])==7 and a['rows'][0]['observations']==['candidate-only']
assert a['rows'][1]['pcp']==5 and a['rows'][1]['full_tci_matches']
assert a['rows'][2]['wire']=='stacked' and a['rows'][3]['wire']=='S'
assert 'not-requested-VID' in a['rows'][4]['observations']
assert 'not-IPv4/IPv6' in a['rows'][5]['observations']
assert a['observable_aliases'] and a['expected_egress']['tags']==[]
assert a['verdict'].startswith('not qualified')
assert a['single_frame_filter'].startswith('legacy snapshot')
current=analyze(fixture.replace('short_header=1', 'short_header=1 ambiguous_skipped=3'),10)
assert current['single_frame_filter']=='nonlinear/GSO excluded'
assert current['header']['ambiguous_skipped']==3 and current['rows']==a['rows']
for invalid in ('-1','abc','0 extra=1'):
    try: analyze(fixture.replace('short_header=1', 'short_header=1 ambiguous_skipped='+invalid),10)
    except ValueError: pass
    else: raise AssertionError('malformed new counter accepted')
for text,vid in [(fixture,0),(fixture,4095),(fixture+row(1,0,0,0,0),10),('',10),
                 (hdr+'seq=bad\n',1),(hdr+row(9,1,0x8100,10,0x800),10)]:
    try: analyze(text,vid)
    except ValueError: pass
    else: raise AssertionError('malformed fixture accepted')
opaque=analyze(hdr+row(1,0,0,0,0x9100)+row(2,1,0x8100,10,0x884c),10)
assert opaque['rows'][0]['wire']=='opaque-ethertype' and opaque['rows'][1]['wire']=='C-opaque-payload'
assert opaque['observable_aliases']
pri=analyze(hdr+row(1,1,0x8100,10,0x800)+row(2,1,0x8100,0xa00a,0x800),10)
assert pri['observable_aliases']
print('11 wire cases, 9 invalid inputs; aggregate counter/legacy compatibility, full observed-wire collision and no-qualification verdict passed')
