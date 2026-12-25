#!/usr/bin/env python3
"""Explain a passive ap_vlan_probe snapshot; never arm/modify any flow.
Expected form: single-C-tag GDM4 trunk -> ordinary AP access port.
Does not read devices unless the operator supplies a file.
"""
import argparse
from collections import defaultdict
import json
from pathlib import Path

def fields(line):
    tokens = line.split()
    if any(t.count('=') != 1 for t in tokens):
        raise ValueError('malformed key=value record')
    result = dict(x.split('=', 1) for x in tokens)
    if len(result) != len(tokens):
        raise ValueError('duplicate field')
    return result

def analyze(text, vid):
    if not 1 <= vid <= 4094:
        raise ValueError('VID must be 1..4094')
    lines = text.strip().splitlines()
    if not lines:
        raise ValueError('missing probe header')
    header = fields(lines[0])
    names = {'enabled','hints','dram_skipped','non_l2','native_unbind','short_header','seq'}
    # Legacy firmware (997-69 alone) could capture ambiguous aggregates.
    single_frame = 'ambiguous_skipped' in header
    if set(header) not in (names, names | {'ambiguous_skipped'}) or len(lines) > 9:
        raise ValueError('not an ap_vlan_probe snapshot')
    header = {k:int(v) for k,v in header.items()}
    if any(v<0 for v in header.values()) or header['enabled'] not in (0,1):
        raise ValueError('invalid probe counters')
    last = header['seq']; rows = []; groups = defaultdict(list); seen = set()
    for line in lines[1:]:
        r = fields(line)
        if set(r) != {'seq','pair','sport','slot','depth','meta','tpid1','tci1','tpid2','tci2','inner','mac_eq','hsk','in_vlan'}:
            raise ValueError('unsupported row format')
        v = {k:int(x,10 if k in ('seq','depth','meta','mac_eq') else 16) for k,x in r.items()}
        seq=v['seq']
        widths=dict(sport=5,slot=16,meta=1,mac_eq=1,hsk=32,depth=2,
                    tpid1=16,tci1=16,tpid2=16,tci2=16,inner=16,in_vlan=16,pair=64)
        if any(not 0<=v[k]<(1<<width) for k,width in widths.items()):
            raise ValueError('out-of-range observation field')
        if not max(1,last-7)<=seq<=last or seq in seen:
            raise ValueError('inconsistent observation sequence or depth')
        seen.add(seq)
        h=v['hsk']; v1=v['tci1'] & 0xfff
        # Derive a *candidate* wire key. Neither UNI nor input VLAN encoding
        # is assumed, and these checks never grant a permission or encode IB1.
        shape = ('untagged' if not v['depth'] else 'stacked' if v['depth']>1
                 else 'C' if v['tpid1']==0x8100 else 'S' if v['tpid1']==0x88a8 else 'unknown')
        # Linux recognizes 0x8100 and 0x88a8 for the reported depth. A
        # site/vendor TPID may instead be left at "inner"; never claim this
        # makes an unknown payload untagged or proves stacked-tag exclusion.
        if v['inner'] not in (0x0800,0x86dd) and v['depth']<3:
            shape = 'opaque-ethertype' if not v['depth'] else shape+'-opaque-payload'
        reasons=[]
        if v['sport']!=0x18: reasons.append('not-gdm4-ethernet')
        if not v['mac_eq']: reasons.append('learned-address-mismatch')
        if shape!='C': reasons.append('not-single-C-tag')
        if not 1<=v1<=4094 or v1!=vid: reasons.append('not-requested-VID')
        if v['inner'] not in (0x0800,0x86dd): reasons.append('not-IPv4/IPv6')
        if ((h>>4)&0xf)!=9: reasons.append('native-not-C-only-IP')
        if (h>>16)!=v['inner']: reasons.append('inner-EtherType-mismatch')
        if (v['in_vlan'] & 0xfff)!=v1: reasons.append('native-VID-low-bits-differ')
        # Preserve *all* advertised input-key bits for negative comparison,
        # not just the VID. Equal hash/table index alone is not equal key.
        sig=(v['pair'],h,v['in_vlan'])
        if v['mac_eq']:
            groups[sig].append((seq,shape,(v['tpid1'],v['tci1'],v['tpid2'],v['tci2'],v['inner'])))
        rows.append(dict(seq=seq,pair='%016x'%v['pair'],wire=shape,vid=v1,
                         pcp=v['tci1']>>13,dei=(v['tci1']>>12)&1,uni=h&15,
                         full_tci_matches=v['tci1']==v['in_vlan'],observations=reasons or ['candidate-only']))
    aliases = [dict(rows=[r[0] for r in grp], reason='different visible TPID/TCI/payload-protocol tuples yielded same observed learned fields')
               for grp in groups.values() if len({(r[1],r[2]) for r in grp})>1]
    return dict(header=header,rows=sorted(rows,key=lambda x:x['seq']),observable_aliases=aliases,
                single_frame_filter=('nonlinear/GSO excluded' if single_frame else
                    'legacy snapshot: scattered or aggregated frames may be present'),
                expected_egress=dict(device='direct authorized ordinary AP',tags=[],preserve_l2_addresses=True,
                    decrement_ttl=False,radio_identity='current station BSS/WCID, never ingress VID'),
                verdict='not qualified: UNBIND samples cannot prove per-hit comparator, egress treatment or forwarding')
if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('snapshot',type=Path);ap.add_argument('--vid',type=int,required=True)
    arg=ap.parse_args()
    try: print(json.dumps(analyze(arg.snapshot.read_text(),arg.vid),indent=2))
    except (OSError,ValueError) as e: ap.exit(2,str(e)+'\n')
