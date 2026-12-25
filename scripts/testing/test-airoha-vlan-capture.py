#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""End-to-end offline fixtures for the public CLI; no actual packet transmission."""
import ipaddress
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

TOOL = Path(__file__).with_name('airoha-vlan-capture.py')
NONCE, CTRL = 0x1234, 0x4321
MAC = [bytes.fromhex(x) for x in ('020000000101','020000000102')]
Address = ipaddress.ip_address

def packet(n, seq, reply, tags=(), ipv6=False, ecn=0, dscp=0, payload=b'.'*42):
    hop = (1,2,64,128)[seq%4]
    body=struct.pack('!8sQIBB42s',b'W17REPLY' if reply else b'W17PROBE',n,seq,hop,
                     hop if reply else 0,payload)
    src, dst = int(reply), int(not reply)
    udp=struct.pack('!HHHH',37412+src,37412+dst,len(body)+8,0)+body
    ips=['2001:db8::1','2001:db8::2'] if ipv6 else ['192.0.2.1','192.0.2.2']
    prefix = MAC[dst]+MAC[src]+b''.join(struct.pack('!HH',p,t) for p,t in tags)
    addrs = Address(ips[src]).packed + Address(ips[dst]).packed
    if ipv6:
        return prefix+b'\x86\xdd'+struct.pack('!IHBB',6<<28|((dscp<<2|ecn)<<20),len(udp),17,hop)+addrs+udp
    ip=struct.pack('!BBHHHBBH',0x45,dscp<<2|ecn,20+len(udp),0,0,hop,17,0)+addrs
    return prefix+b'\x08\x00'+ip+udp

def write_capture(path, records, big=False, link=1):
    f='>' if big else '<'
    with path.open('wb') as o:
        o.write(struct.pack(f+'IHHiIII',0xa1b2c3d4,2,4,0,0,65535,link))
        for t,raw in records:
            o.write(struct.pack(f+'IIII',int(t),int((t-int(t))*1000000),len(raw),len(raw))+raw)

class Offline(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.paths=[Path(self.temp.name)/n for n in ('wd','wl','other')]
    def run_case(self, mode='ok', ipv6=False):
        tr=[(100+i*.2 + j*.05,packet(NONCE,i,j,[(0x8100,23)],ipv6))
            for i in range(12) for j in (0,1)]
        wl=[(100+i*.2 + j*.05,packet(NONCE,i,j,[],ipv6,dscp=8)) for i in range(12) for j in (0,1)]
        witness=[(99+i*.2+j*.05,packet(CTRL,i,j,[],ipv6)) for i in range(24) for j in (0,1)]
        if mode=='wrong_witness_tag': witness[0]=(99,packet(CTRL,0,False,[(0x8100,99)],ipv6))
        if mode=='wrong_witness_peer': witness[0]=(99,witness[0][1][:11]+b'\x08'+witness[0][1][12:])
        if mode=='leak': witness.append(wl[5])
        if mode=='dead': witness=[]
        if mode=='stale': witness=[(t-20,r) for t,r in witness]
        if mode=='missing': wl.pop()
        if mode=='duplicate': wl.append(wl[-1])
        if mode=='payload': wl[0]=(100,packet(NONCE,0,False,[],ipv6,payload=b'!'*42))
        if mode=='ecn': wl[0]=(100,packet(NONCE,0,False,[],ipv6,ecn=1))
        if mode=='wrong_vid': tr[0]=(100,packet(NONCE,0,False,[(0x8100,24)],ipv6))
        if mode=='wrong_pcp': tr[0]=(100,packet(NONCE,0,False,[(0x8100,0x2017)],ipv6))
        if mode=='double': tr[0]=(100,packet(NONCE,0,False,[(0x8100,23),(0x8100,23)],ipv6))
        if mode=='spurious_reply':
            tr[0]=(100,packet(NONCE,24,False,[(0x8100,23)],ipv6))
            wl[0]=(100,packet(NONCE,24,False,[],ipv6))
        if mode=='truncated': tr[0]=(100,tr[0][1][:-1])
        if mode=='sparse': wl=wl[:2]; tr=tr[:2]
        for i,(p,records) in enumerate(zip(self.paths,(tr,wl,witness))):
            write_capture(p,records,big=i==1,link=113 if mode=='cooked' and i==0 else 1)
        p=subprocess.run([sys.executable,str(TOOL),'--nonce',hex(NONCE),'--control',hex(CTRL),
          '--wired',str(self.paths[0]),'--wifi',str(self.paths[1]),'--witness',str(self.paths[2]),
          '--wired-tags','0x8100:23','--wifi-tags','untagged','--witness-tags','untagged',
          '--witness-peers','02:00:00:00:01:01,02:00:00:00:01:02'],capture_output=True,text=True)
        self.assertIn(p.returncode,(0,1),p.stderr)
        result=json.loads(p.stdout)
        self.assertFalse(result['hardware_hits_proven'])
        return p.returncode,result
    def test_both_families(self):
        for v6 in (False,True):
            with self.subTest(v6=v6): self.assertEqual(self.run_case(ipv6=v6)[0],0)
    def test_refusals(self):
        for mode in ('leak','dead','stale','missing','duplicate','payload','ecn','wrong_vid','wrong_pcp',
                     'double','spurious_reply','truncated','sparse','cooked','wrong_witness_tag','wrong_witness_peer'):
            with self.subTest(mode=mode): self.assertEqual(self.run_case(mode)[0],1)
    def test_nonce_discovery(self):
        self.run_case()
        p=subprocess.run([sys.executable,str(TOOL),'--list-nonces',str(self.paths[0])],capture_output=True,text=True,check=True)
        self.assertEqual(json.loads(p.stdout),{hex(NONCE):24})

if __name__ == '__main__': unittest.main(verbosity=2)
