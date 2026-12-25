#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the actual firmware ring-base helper and its RX/TX callers offline."""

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
source = (a.mt76 / 'mt7996/npu.c').read_text()
assert source.count('WLAN_FUNC_GET_WAIT_RXDESC_BASE,') == 1, 'direct GET4 call outside helper'
profile_source = (a.mt76 / 'npu.c').read_text()
profile = re.search(r'bool mt76_npu_uses_en7581_mt7996_fw\(.*?\n}\n', profile_source, re.S).group()
actual = profile + '\n' + '\n'.join(re.search(r'static int '+name+r'\(.*?\n}\n', source, re.S).group()
                   for name in ('mt7996_npu_get_ring_base', 'mt7992_npu_rxd_init',
                                'mt7996_npu_rxd_init', 'mt7996_npu_txd_init'))

stub = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint32_t u32;
#define GFP_KERNEL 1
#define WLAN_FUNC_GET_WAIT_RXDESC_BASE 4
#define WLAN_FUNC_SET_WAIT_TX_BUF_SPACE_HW_BASE 21
#define IS_ALIGNED(x,a) (!((x)&((a)-1)))
#define GENMASK(h,l) ((UINT32_MAX >> (31-(h))) & (UINT32_MAX << (l)))
#define ARRAY_SIZE(x) (sizeof(x)/sizeof((x)[0]))
#define BUILD_BUG_ON(x) _Static_assert(!(x),#x)
#define dev_err(...) ((void)0)
#define dev_warn(...) ((void)0)
enum mt76_band_id { MT_BAND0=0, MT_BAND1, MT_BAND2 };
enum { MT_RXQ_RRO_BAND0, MT_RXQ_RRO_BAND1, MT_RXQ_RRO_BAND2,
       MT_RXQ_RRO_RXDMAD_C, MT_RXQ_MSDU_PAGE_BAND0,
       MT_RXQ_MSDU_PAGE_BAND1, MT_RXQ_MSDU_PAGE_BAND2, MT_RXQ_RRO_IND, NQ };
struct device_node { int rv32, data; };
struct device { struct device_node *of_node; };
struct airoha_npu { struct device *dev; };
struct queue_regs { u32 desc_base; };
struct queue { struct queue_regs *regs; };
struct phy { struct queue *q_tx[1]; };
struct mt76_dev { bool variant7996; struct device *dev; struct queue q_rx[NQ]; struct phy *phys[2]; };
struct mt7996_dev { struct mt76_dev mt76; u32 npu_txd_addr[6]; };
#define is_mt7996(m) ((m)->variant7996)
static int of_property_match_string(struct device_node *n, const char *prop, const char *value)
{
    assert(!strcmp(prop,"firmware-name"));
    if (!n) return -EINVAL;
    if (!strcmp(value,"airoha/en7581_MT7996_npu_rv32.bin")) return n->rv32;
    assert(!strcmp(value,"airoha/en7581_MT7996_npu_data.bin"));
    return n->data;
}
static unsigned gets, writes, sends, fail_at;
static int result;
static u32 response;
static int selectors[16];
static int mt76_npu_get_msg(struct airoha_npu *n, int id, int cmd, u32 *out, int gfp)
{
    (void)n;
    assert(cmd==WLAN_FUNC_GET_WAIT_RXDESC_BASE && gfp==GFP_KERNEL);
    selectors[gets++] = id;
    if (gets==fail_at) { if (result) return result; *out=response; }
    else *out = 0x1e800000 + gets*0x20;
    return 0;
}
static int mt76_npu_send_msg(struct airoha_npu *n, int id, int cmd, u32 out, int gfp)
{
    (void)n;(void)id;(void)out;
    assert(cmd==WLAN_FUNC_SET_WAIT_TX_BUF_SPACE_HW_BASE && gfp==GFP_KERNEL);
    ++sends;
    return 0;
}
static void writel(u32 value, u32 *reg) { ++writes; *reg=value; }
'''
main = r'''
int main(void)
{
    struct device_node node={0,1};
    struct device device={&node};
    struct airoha_npu npu={&device};
    struct mt7996_dev dev={.mt76={.variant7996=true,.dev=&device}};
    struct queue_regs rx[NQ]={0}, tx[2]={0};
    struct queue qtx[2]={{.regs=&tx[0]}, {.regs=&tx[1]}};
    struct phy phy[2]={{.q_tx={&qtx[0]}},{.q_tx={&qtx[1]}}};
    for (unsigned i=0;i<NQ;i++) dev.mt76.q_rx[i].regs=&rx[i];
    for (unsigned i=0;i<2;i++) dev.mt76.phys[i]=&phy[i];
    /* Sentinel, zero, alignments, lower/upper range, normal physical and
     * other firmware's wider address representation, mailbox errors. */
    struct vector { u32 value; bool generic, known; } v[]={
        {0,false,false},{0x457,false,false},{1,false,false},{0x1e800001,false,false},
        {0x1e800004,true,false},{0x1e800008,true,false},{0x1e80000c,true,false},
        {0x1e800000,true,true},{0x1e800020,true,true},{0x1e847ff0,true,true},
        {0x1ffffff0,true,true},{0x1ffffffc,true,false},{0x20000000,true,false},
        {0x84000000,true,false},{0x3e800000,true,false},{0xfffffffc,true,false},
        {0xffffffff,false,false},
    };
    unsigned unit=0,cases=0;
    for (unsigned model=0;model<2;model++)
    for (unsigned exact=0;exact<4;exact++)
    for (unsigned id=0;id<16;id++)
    for (unsigned i=0;i<ARRAY_SIZE(v);i++) {
        dev.mt76.variant7996=model;
        node.rv32=(exact&1)?0:-ENODATA;
        node.data=(exact&2)?1:-ENODATA;
        assert(mt76_npu_uses_en7581_mt7996_fw(&dev.mt76,&npu)==(model&&exact==3));
        bool pass=(model&&exact==3)?v[i].known:v[i].generic;
        u32 out=0xdeadbeef;
        gets=writes=sends=0;fail_at=1;result=0;response=v[i].value;
        assert(mt7996_npu_get_ring_base(&dev,&npu,id,&out)==(pass?0:-EIO));
        assert(out==(pass?response:0xdeadbeef));
        assert(gets==1 && selectors[0]==(int)id && !writes && !sends);
        gets=0;result=-ETIMEDOUT;out=0xdeadbeef;
        assert(mt7996_npu_get_ring_base(&dev,&npu,id,&out)==-ETIMEDOUT);
        assert(out==0xdeadbeef && gets==1 && !writes && !sends);
        unit+=2;
    }
    /* Test the unmodified callers around every error, not merely the new
     * validator. No write of the rejected base and no later ring setup. */
    struct initcase {
        int (*init)(struct mt7996_dev *,struct airoha_npu *);
        bool model; unsigned n; int ids[6]; bool tx;
    } inits[]={
        {mt7992_npu_rxd_init,false,3,{0,1,9},false},
        {mt7996_npu_rxd_init,true,6,{0,2,10,11,12,8},false},
        {mt7996_npu_txd_init,true,2,{5,7},true},
        {mt7996_npu_txd_init,false,2,{5,6},true},
    };
    node.rv32=0;node.data=1;
    for (unsigned c=0;c<ARRAY_SIZE(inits);c++) {
        const struct initcase *ic=&inits[c];
        dev.mt76.variant7996=ic->model;
        for (unsigned bad=0;bad<=ic->n;bad++)
        for (unsigned timeout=0;timeout<2;timeout++) {
            memset(rx,0,sizeof(rx));memset(tx,0,sizeof(tx));
            gets=writes=sends=0;fail_at=bad;response=0x457;result=timeout?-ETIMEDOUT:0;
            unsigned accepted=bad?bad-1:ic->n;
            assert(ic->init(&dev,&npu)==(bad?(timeout?-ETIMEDOUT:-EIO):0));
            assert(writes==accepted && sends==(ic->tx?accepted*3:0));
            assert(gets==(bad?bad:ic->n));
            for (unsigned i=0;i<gets;i++) assert(selectors[i]==ic->ids[i]);
            for (unsigned i=0;i<NQ;i++) assert(!rx[i].desc_base || rx[i].desc_base>=0x1e800020);
            for (unsigned i=0;i<2;i++) assert(!tx[i].desc_base || tx[i].desc_base>=0x1e800020);
            cases++;
        }
    }
    printf("%u validator cases and %u complete RX/TX init regressions passed\n",unit,cases);
    return 0;
}
'''

with tempfile.TemporaryDirectory(prefix='npu-get4-') as tmp:
    c = Path(tmp) / 'test.c'
    exe = Path(tmp) / 'test'
    c.write_text(stub + actual + main)
    subprocess.run([*shlex.split(os.environ.get('CC', 'cc')), '-std=c11', '-Wall', '-Wextra',
                    '-Werror', '-Wno-sign-compare', '-O1', *shlex.split(os.environ.get('CFLAGS', '')),
                    str(c), '-o', str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
