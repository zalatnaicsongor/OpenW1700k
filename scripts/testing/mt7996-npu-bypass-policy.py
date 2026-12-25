#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the actual dual-band eligibility transition and load-time policy."""
import argparse
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('mt76', type=Path, help='fully patched mt76 source tree')
a = p.parse_args()
mmio = (a.mt76 / 'mt7996/mmio.c').read_text()
source = (a.mt76 / 'mt7996/main.c').read_text()
# Linux module_param's permission argument governs sysfs visibility/writes,
# not assignment during module loading. Keep default true and no runtime setter.
assert re.findall(r'\bmodule_param\(npu_bypass_5g_with_6g,\s*bool,\s*(\d+)\);', mmio) == ['0444']
assert re.findall(r'\bbool npu_bypass_5g_with_6g\s*=\s*(\w+);', mmio) == ['true']
assert re.search(r'READ_ONCE\(npu_bypass_5g_with_6g\)\s*&&\s*READ_ONCE\(dev->npu_bypass_5g\)\s*&&\s*msta_link->wcid.phy_idx == MT_BAND1', source)
actual = '\n'.join(re.search(pattern, source, re.S).group() for pattern in (
    r'static bool\nmt7996_npu_bypass_link_active\(.*?\n}\n',
    r'static void mt7996_npu_bypass_check\(.*?\n}\n',
))

stub = r'''
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define MT_BAND1 1
#define MT_BAND2 2
#define CONN_STATE_PORT_SECURE 4
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,v) ((x)=(v))
#define lockdep_assert_held(m) assert(*(m))
#define container_of(p,type,member) ((type *)((char *)(p)-offsetof(type,member)))
struct ieee80211_sta { unsigned char addr[6]; };
struct mt7996_sta { int conn_state; };
struct mt76_wcid { bool sta, sta_disabled; unsigned phy_idx, idx; struct ieee80211_sta *peer; };
struct mt7996_sta_link { struct mt76_wcid wcid; struct mt7996_sta *sta; bool connected, port_secure; };
struct mt76_dev { bool chip, npu, mutex; struct mt76_wcid *wcid[4]; };
struct mt7996_dev { struct mt76_dev mt76; bool npu_bypass_5g; };
#define mt7996_wtbl_sta_limit(d) (sizeof((d)->mt76.wcid)/sizeof((d)->mt76.wcid[0]))
#define mt76_dereference(p,d) (p)
#define is_mt7996(d) ((d)->chip)
#define mt76_npu_device_active(d) ((d)->npu)
#define wcid_to_sta(w) ((w)->peer)
static bool npu_bypass_5g_with_6g;
static unsigned retire_mask, retire_count;
static void mt76_npu_ppe_invalidate(struct mt76_dev *dev, const unsigned char *addr, int idx)
{
    assert(idx>=0 && idx<4 && dev->wcid[idx]);
    assert(!memcmp(addr,dev->wcid[idx]->peer->addr,6));
    assert(dev->wcid[idx]->phy_idx==MT_BAND1 && !(retire_mask&(1u<<idx)));
    retire_mask |= 1u<<idx;
    retire_count++;
}
'''
main = r'''
/* States: absent; not-a-station; disconnected; unsecured; authorized;
 * authorized but disabled; authorized link but peer not port-secure. */
static void set_link(struct mt7996_dev *dev, struct mt7996_sta_link *link,
                     struct mt7996_sta *msta, struct ieee80211_sta *peer,
                     unsigned idx, unsigned band, unsigned state)
{
    *link=(struct mt7996_sta_link){.wcid={.idx=idx,.phy_idx=band,.sta=state!=1,
                .sta_disabled=state==5,.peer=peer},.sta=msta,.connected=state!=2,
                .port_secure=state!=3};
    msta->conn_state=state==6?0:CONN_STATE_PORT_SECURE;
    dev->mt76.wcid[idx]=state?&link->wcid:NULL;
}
int main(void)
{
    struct mt7996_dev dev={.mt76={.mutex=true}};
    struct mt7996_sta_link link[4]={0};
    struct mt7996_sta msta[4]={0};
    struct ieee80211_sta peer[4]={0};
    const unsigned bands[4]={0,1,1,2};
    unsigned cases=0, transitions=0;
    for (unsigned i=0;i<4;i++) peer[i].addr[0]=(unsigned char)(2+i*2);
    for (unsigned a=0;a<7;a++)for (unsigned b=0;b<7;b++)
    for (unsigned c=0;c<7;c++)for (unsigned d=0;d<7;d++)
    for (unsigned chip=0;chip<2;chip++)for (unsigned npu=0;npu<2;npu++)
    for (unsigned enable=0;enable<2;enable++)for (unsigned old=0;old<2;old++) {
        unsigned st[4]={a,b,c,d};
        dev.mt76.chip=chip;dev.mt76.npu=npu;
        npu_bypass_5g_with_6g=enable;dev.npu_bypass_5g=old;
        for (unsigned i=0;i<4;i++) set_link(&dev,&link[i],&msta[i],&peer[i],i,bands[i],st[i]);
        bool expected=chip&&npu ? enable&&d==4&&(b==4||c==4) : old;
        unsigned mask=expected!=old?((b==4?2:0)|(c==4?4:0)):0;
        retire_mask=retire_count=0;
        mt7996_npu_bypass_check(&dev);
        assert(dev.npu_bypass_5g==expected && retire_mask==mask);
        assert(retire_count==(unsigned)(((mask&2)!=0)+((mask&4)!=0)));
        transitions+=expected!=old;
        cases++;
        /* Repeated lifecycle callback without a transition is a no-op. */
        retire_mask=retire_count=0;
        mt7996_npu_bypass_check(&dev);
        assert(dev.npu_bypass_5g==expected && !retire_count && !retire_mask);
    }
    /* A single MLD with two authorized links still shares the native ring.
     * Removal of the high-band link restores eligibility via the same event
     * path; one peer address may conservatively retire both PPE endpoints. */
    dev=(struct mt7996_dev){.mt76={.mutex=true,.chip=true,.npu=true}};
    npu_bypass_5g_with_6g=true;
    set_link(&dev,&link[1],&msta[1],&peer[1],1,1,4);
    set_link(&dev,&link[3],&msta[1],&peer[1],3,2,4);
    retire_mask=retire_count=0;mt7996_npu_bypass_check(&dev);
    assert(dev.npu_bypass_5g && retire_mask==2 && retire_count==1);
    link[3].connected=false;
    retire_mask=retire_count=0;mt7996_npu_bypass_check(&dev);
    assert(!dev.npu_bypass_5g && retire_mask==2 && retire_count==1);
    printf("%u policy cases and repeated callbacks, %u transition cases, plus MLD link removal passed\n", cases, transitions);
    return 0;
}
'''
with tempfile.TemporaryDirectory(prefix='npu-bypass-policy-') as tmp:
    c = Path(tmp) / 'test.c'
    exe = Path(tmp) / 'test'
    c.write_text(stub + actual + main)
    subprocess.run([*shlex.split(os.environ.get('CC', 'cc')), '-std=c11', '-Wall', '-Wextra',
                    '-Werror', '-O1', *shlex.split(os.environ.get('CFLAGS', '')),
                    str(c), '-o', str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
