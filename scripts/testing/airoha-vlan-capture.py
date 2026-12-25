#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline compare W17PROBE/REPLY frames in three independent Ethernet captures.

No router commands, network access or third-party packages. Input is *classic*
pcap, DLT_EN10MB, not pcapng/SLL/monitor mode. A TAP/SPAN with VLAN tags intact
is required for wire assertions. This does not measure silicon fast-path hits.
"""
import argparse
import collections
import dataclasses
import hashlib
import ipaddress
import json
import struct
import sys
from pathlib import Path

FRAME = struct.Struct("!8sQIBB42s")   # airoha-bridge-ttl.py
LABELS = (b"W17PROBE", b"W17REPLY")
TPIDS = (0x8100, 0x88A8)
HOPS = {1, 2, 64, 128}
MAGIC = {b'\xd4\xc3\xb2\xa1': '<', b'\x4d\x3c\xb2\xa1': '<',
         b'\xa1\xb2\xc3\xd4': '>', b'\xa1\xb2\x3c\x4d': '>'}


class EvidenceError(ValueError):
    pass


def packets(path):
    with open(path, 'rb') as f:
        hdr = f.read(24)
        if len(hdr) != 24 or hdr[:4] not in MAGIC:
            raise EvidenceError(f"{path}: expected complete classic pcap")
        fmt = MAGIC[hdr[:4]]
        major, minor, _, _, snap, link = struct.unpack(fmt + 'HHiIII', hdr[4:])
        if (major, minor) != (2, 4) or link != 1 or not 1 <= snap <= 262144:
            raise EvidenceError(f"{path}: require Ethernet pcap 2.4, no extra FCS flags")
        while head := f.read(16):
            if len(head) != 16:
                raise EvidenceError(f"{path}: incomplete record")
            sec, frac, cap, orig = struct.unpack(fmt + 'IIII', head)
            if cap != orig or cap > snap:
                raise EvidenceError(f"{path}: capture truncated or invalid lengths (need full snaplen)")
            raw = f.read(cap)
            if len(raw) != cap:
                raise EvidenceError(f"{path}: incomplete packet")
            divisor = 1_000_000_000 if hdr[:4] in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1_000_000
            if frac >= divisor:
                raise EvidenceError("invalid pcap timestamp")
            yield sec + frac / divisor, raw


def markers(nonce):
    return tuple(tag + struct.pack('!Q', nonce) for tag in LABELS)


@dataclasses.dataclass(frozen=True)
class Packet:
    direction: str
    seq: int
    # Compare complete L2, L3, L4 endpoint identity; TTL & ECN, not DSCP.
    identity: tuple
    tags: tuple


def decode(raw):
    if len(raw) < 14:
        raise EvidenceError("short Ethernet frame")
    off = 14
    proto = int.from_bytes(raw[12:14], 'big')
    tags = []
    while proto in TPIDS:
        if len(raw) < off + 4 or len(tags) >= 2:
            raise EvidenceError("unsupported tag stack")
        tci, nxt = struct.unpack_from('!HH', raw, off)
        tags.append((proto, tci))
        proto, off = nxt, off + 4
    if proto == 0x0800:
        if len(raw) < off + 20 or raw[off] != 0x45 or raw[off + 9] != 17:
            raise EvidenceError("expected plain IPv4 UDP")
        total, frag = (int.from_bytes(raw[off+i:off+i+2], 'big') for i in [2,6])
        if frag & 0x3fff or total < 28 or off + total > len(raw):
            raise EvidenceError("fragmented or incomplete IPv4 datagram")
        ttl, ecn, a, b = raw[off+8], raw[off+1] & 3, raw[off+12:off+16], raw[off+16:off+20]
        end, udp = off + total, off + 20
    elif proto == 0x86dd:
        if len(raw) < off + 40 or raw[off] >> 4 != 6 or raw[off+6] != 17:
            raise EvidenceError("expected plain IPv6 UDP")
        end = off + 40 + int.from_bytes(raw[off+4:off+6], 'big')
        if end > len(raw):
            raise EvidenceError("incomplete IPv6 datagram")
        ttl, ecn = raw[off+7], (raw[off+1] >> 4) & 3
        a, b, udp = raw[off+8:off+24], raw[off+24:off+40], off+40
    else:
        raise EvidenceError("test marker outside supported EtherType")
    if end - udp != FRAME.size + 8:
        raise EvidenceError("unexpected IP/UDP payload size")
    sp, dp, ln = struct.unpack_from('!HHH', raw, udp)
    if ln != end - udp:
        raise EvidenceError("inconsistent UDP length")
    body = raw[udp+8:end]
    tag, nonce, seq, advertised, seen, _ = FRAME.unpack(body)
    if tag not in LABELS or advertised not in HOPS or advertised != ttl:
        raise EvidenceError("invalid test marker or observed hop-limit differs from test")
    if (tag == LABELS[0] and seen != 0) or (tag == LABELS[1] and seen != advertised):
        raise EvidenceError("invalid/probe-mismatched TTL report from echo host")
    if int.from_bytes(raw[:1],'big') & 1 or int.from_bytes(raw[6:7],'big') & 1:
        raise EvidenceError("unexpected non-unicast test MAC")
    ident = (raw[:12].hex(), proto, str(ipaddress.ip_address(a)), str(ipaddress.ip_address(b)),
             sp, dp, hashlib.sha256(body[-42:]).hexdigest(), ttl, ecn, hashlib.sha256(body).hexdigest())
    return nonce, Packet(tag.decode(), seq, ident, tuple(tags))


def sample(path, nonce, expected_tags):
    result = {}
    pattern = markers(nonce)
    times = []
    for t, raw in packets(path):
        if not any(m in raw for m in pattern):
            continue
        found, p = decode(raw)
        if found != nonce:
            raise EvidenceError(f"{path}: ambiguous probe marker")
        if p.tags != expected_tags:
            raise EvidenceError(f"{path}: seq={p.seq} unexpected wire tags {p.tags}, expected {expected_tags}")
        key = (p.direction, p.seq)
        if key in result:
            raise EvidenceError(f"{path}: duplicate {key}")
        if len(result) >= 150000:
            raise EvidenceError("more records than a single bounded probe run")
        result[key] = p.identity
        times.append(t)
    return result, times


def compare(wired, wifi, witness, nonce, control, wired_tags, wifi_tags, witness_tags, witness_peers):
    if nonce == control:
        raise EvidenceError("use distinct trial and witness-control nonces")
    paths = [Path(p) for p in (wired, wifi, witness)]
    if any(p.samefile(q) for i, p in enumerate(paths) for q in paths[i+1:]):
        raise EvidenceError("wired, Wi-Fi and witness must be different captures")
    control_packets = set()
    ct = []
    for t, raw in packets(witness):
        if any(m in raw for m in markers(nonce)):
            raise EvidenceError("trial marker present on excluded VLAN capture")
        if any(m in raw for m in markers(control)):
            found, cp = decode(raw)
            if found != control:
                raise EvidenceError("ambiguous witness-control marker")
            if cp.tags != witness_tags:
                raise EvidenceError("witness positive-control tags differ from its declared wire view")
            probe_mac, echo_mac = witness_peers
            expected_mac = echo_mac + probe_mac if cp.direction == "W17PROBE" else probe_mac + echo_mac
            if cp.identity[0] != expected_mac:
                raise EvidenceError("witness positive-control MACs differ from its declared endpoints")
            key = (cp.direction, cp.seq)
            if key in control_packets:
                raise EvidenceError("witness control contained a duplicate")
            control_packets.add(key)
            if len(ct) >= 150000:
                raise EvidenceError("witness control extends beyond one bounded run")
            ct.append(t)
    for label in ('W17PROBE', 'W17REPLY'):
        if sum(d == label for d, _ in control_packets) < 3:
            raise EvidenceError("excluded VLAN witness lacks its positive control")
    a, ta = sample(wired, nonce, wired_tags)
    b, tb = sample(wifi, nonce, wifi_tags)
    ct.sort()
    if not ta or not tb or ct[0] > min(ta+tb) or ct[-1] < max(ta+tb):
        raise EvidenceError("witness controls must bracket trial at both endpoints (synchronize capture clocks)")
    lo, hi = min(ta+tb), max(ta+tb)
    if any(v-u > 3 for u,v in zip(ct,ct[1:]) if v >= lo and u <= hi):
        raise EvidenceError("gap in witness positive controls")
    if a.keys() != b.keys():
        raise EvidenceError(f"captures differ: wired-only={len(a.keys()-b.keys())}, Wi-Fi-only={len(b.keys()-a.keys())}")
    for k in a:
        if a[k] != b[k]:
            raise EvidenceError(f"changed MACs/addresses/ports/TTL/ECN/UDP payload at {k}")
    def reverse(idn):
        mac, proto, src, dst, sp, dp = idn[:6]
        return mac[12:]+mac[:12], proto, dst, src, dp, sp, idn[6], idn[7]
    # Replies without requests or with a different end-to-end tuple are not evidence.
    for (d,s), ident in a.items():
        if d == 'W17REPLY' and (('W17PROBE',s) not in a or reverse(a[('W17PROBE',s)]) != ident[:8]):
            raise EvidenceError(f"unpaired response at seq={s}")
    stats = {}
    for kind in ('W17PROBE','W17REPLY'):
        h = collections.Counter(v[-3] for (d,_),v in a.items() if d == kind)
        if any(h[n] < 3 for n in HOPS):
            raise EvidenceError(f"{kind}: need at least three examples at each TTL 1/2/64/128")
        stats[kind] = dict(sorted(h.items()))
    return dict(result="ENDPOINT_CAPTURES_MATCH", observed=stats,
                witness_control_records=len(control_packets), excluded_vlan_trial_markers_observed=0,
                hardware_hits_proven=False)


def parse_tags(arg):
    if arg == 'untagged':
        return ()
    result = []
    for layer in arg.split(','):
        tpid,tci = (int(x,0) for x in layer.split(':'))
        if tpid not in TPIDS or not 0 <= tci <= 0xffff:
            raise ValueError("use full wire TCI and TPID, e.g. 0x8100:23")
        result.append((tpid,tci))
    if len(result) > 2:
        raise ValueError("at most two tag layers")
    return tuple(result)


def parse_peers(arg):
    macs = []
    for address in arg.split(','):
        octets = address.split(':')
        if len(octets) != 6 or any(len(o) != 2 for o in octets):
            raise ValueError("use probe-MAC,echo-MAC, both colon-separated Ethernet addresses")
        raw = bytes.fromhex(''.join(octets))
        if not any(raw) or raw[0] & 1:
            raise ValueError("expected unicast endpoint MAC")
        macs.append(raw.hex())
    if len(macs) != 2 or macs[0] == macs[1]:
        raise ValueError("supply two distinct witness-control endpoint MACs")
    return macs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    if sys.argv[1:2] == ['--list-nonces']:
        parser.add_argument('--list-nonces', type=Path)
        a = parser.parse_args()
        seen = collections.Counter()
        try:
            for _,raw in packets(a.list_nonces):
                if not any(marker in raw for marker in LABELS):
                    continue
                try:
                    nonce,_ = decode(raw)
                except (ValueError,struct.error):
                    continue
                seen[hex(nonce)] += 1
        except (OSError,ValueError,struct.error) as error:
            parser.error(str(error))
        print(json.dumps(seen))
        return 0
    for name in ('wired', 'wifi', 'witness'):
        parser.add_argument('--'+name, required=True, type=Path)
    for name in ('wired-tags','wifi-tags','witness-tags'):
        parser.add_argument('--'+name, required=True, type=parse_tags)
    parser.add_argument('--witness-peers', required=True, type=parse_peers, help='probe-MAC,echo-MAC of witness control')
    for name in ('nonce','control'):
        parser.add_argument('--'+name, required=True, type=lambda s:int(s,0))
    a = parser.parse_args()
    try:
        if any(not 0 <= n < 1<<64 for n in (a.nonce,a.control)):
            raise EvidenceError("nonces must be unsigned 64-bit numbers")
        print(json.dumps(compare(a.wired,a.wifi,a.witness,a.nonce,a.control,a.wired_tags,a.wifi_tags,a.witness_tags,a.witness_peers),
                         sort_keys=True))
    except (OSError,ValueError,struct.error) as error:
        print(json.dumps(dict(result="FAIL_OR_INCONCLUSIVE",reason=str(error),hardware_hits_proven=False)))
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
