#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the complete real SET24 action serialization and call sequences."""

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
profiles = (a.mt76 / 'npu.c').read_text()
profile = re.search(r'bool mt76_npu_uses_en7581_mt7996_fw\(.*?\n}\n', profiles, re.S).group()
funcs = '\n'.join(re.search(prefix + name + r'\(.*?\n}\n', source, re.S).group()
                  for prefix, name in [('static int ', 'mt7996_npu_inode_action'),
                                       ('static int ', 'mt7996_npu_tx_done_init'),
                                       ('int ', 'mt7996_npu_hw_stop')])
for selector in (2, 4, 6, 7):
    assert source.count(f'mt7996_npu_inode_action(dev, npu, {selector})') == 1
assert not re.search(r'mt76_npu_send_msg\(npu, [2467], WLAN_FUNC_SET_WAIT_INODE_TXRX_REG_ADDR', source)

stub = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint32_t u32;
#define GFP_KERNEL 1
#define WLAN_FUNC_SET_WAIT_PCIE_ADDR 0
#define WLAN_FUNC_SET_WAIT_INODE_TXRX_REG_ADDR 24
#define WLAN_FUNC_GET_WAIT_NPU_INFO 0
#define dev_warn(...) ((void)0)
#define mt76_dereference(ptr,lock) (ptr)
struct device_node { int rv32, data; };
struct device { struct device_node *of_node; };
struct airoha_npu { struct device *dev; };
struct mt76_dev { bool variant7996,npu_dma_busy; struct { struct airoha_npu *npu; } mmio; struct device *dev; };
struct mt7996_dev { struct mt76_dev mt76; };
#define is_mt7996(m) ((m)->variant7996)
static int of_property_match_string(struct device_node *n, const char *prop, const char *value)
{
    assert(!strcmp(prop,"firmware-name"));
    if (!n) return -EINVAL;
    if (!strcmp(value,"airoha/en7581_MT7996_npu_rv32.bin")) return n->rv32;
    assert(!strcmp(value,"airoha/en7581_MT7996_npu_data.bin"));
    return n->data;
}
struct sent { int selector,cmd,len; } msg[16];
static unsigned sends, gets, delays, fail_at, ready_at, get_errors;
static void reset(void)
{
    sends=gets=delays=fail_at=0;ready_at=1;get_errors=0;
    memset(msg,0,sizeof(msg));
}
static int airoha_npu_wlan_send_msg(struct airoha_npu *n, int id, int cmd, void *val, int len, int gfp)
{
    assert(n && gfp==GFP_KERNEL && sends<16);
    assert(cmd==WLAN_FUNC_SET_WAIT_PCIE_ADDR || cmd==WLAN_FUNC_SET_WAIT_INODE_TXRX_REG_ADDR);
    assert(len==4 || len==16);
    for(int i=0;i<len;i++) assert(((unsigned char *)val)[i]==0);
    msg[sends++]=(struct sent){id,cmd,len};
    return sends==fail_at?-EIO:0;
}
static int mt76_npu_send_msg(struct airoha_npu *n, int id, int cmd, u32 val, int gfp)
{
    return airoha_npu_wlan_send_msg(n,id,cmd,&val,sizeof(val),gfp);
}
static int mt76_npu_get_msg(struct airoha_npu *n, int id, int cmd, u32 *out, int gfp)
{
    assert(n && id==3 && cmd==WLAN_FUNC_GET_WAIT_NPU_INFO && gfp==GFP_KERNEL);
    ++gets;
    if (gets<=get_errors) return -EIO;
    *out=gets>=ready_at?0:1;
    return 0;
}
static void usleep_range(int min, int max)
{
    assert(min==10000 && max==15000);
    ++delays;
}
'''
main = r'''
static void check_msg(unsigned i, int selector, int cmd, int len)
{
    assert(i<sends && msg[i].selector==selector && msg[i].cmd==cmd && msg[i].len==len);
}
int main(void)
{
    struct device_node node;
    struct device device={&node};
    struct airoha_npu npu={&device};
    struct mt7996_dev dev={.mt76={.mmio={&npu},.dev=&device}};
    unsigned init_cases=0, stop_cases=0, helper_cases=0;
    for(unsigned model=0;model<2;model++)
    for(unsigned names=0;names<7;names++) {
        dev.mt76.variant7996=model;
        node.rv32=names==1 || names==3 || names==4 ? 0 : names==5 ? 2 : -ENODATA;
        node.data=names==2 || names==3 || names==5 ? 1 : names==4 ? 0 : -ENODATA;
        device.of_node=names==6?NULL:&node;
        const bool matched=model && names==3;
        const int len=matched?16:4;
        assert(mt76_npu_uses_en7581_mt7996_fw(&dev.mt76,&npu)==matched);
        for(unsigned selector=2;selector<=7;selector++) {
            if(selector==3||selector==5)continue;
            for(unsigned fail=0;fail<2;fail++) {
                reset(); fail_at=fail;
                assert(mt7996_npu_inode_action(&dev,&npu,selector)==(fail?-EIO:0));
                assert(sends==1&&!gets&&!delays);
                check_msg(0,selector,WLAN_FUNC_SET_WAIT_INODE_TXRX_REG_ADDR,len);
                helper_cases++;
            }
        }
        /* Initial RRO index op stays four bytes; both action sends either
         * use the corrected complete payload or unchanged other-variant
         * format. Propagate each send error without issuing later commands. */
        for(unsigned step=0;step<=3;step++) {
            reset();fail_at=step;
            assert(mt7996_npu_tx_done_init(&dev,&npu)==(step?-EIO:0));
            assert(sends==(step?step:3) && !gets && !delays);
            check_msg(0,15,WLAN_FUNC_SET_WAIT_PCIE_ADDR,4);
            if(sends>1)check_msg(1,2,WLAN_FUNC_SET_WAIT_INODE_TXRX_REG_ADDR,len);
            if(sends>2)check_msg(2,7,WLAN_FUNC_SET_WAIT_INODE_TXRX_REG_ADDR,len);
            init_cases++;
        }
        /* Stop command, idle polling and final stop action have unchanged
         * ordering and error semantics. No success -> no busy clear. */
        for(unsigned absent=0;absent<2;absent++)
        for(unsigned busy=0;busy<2;busy++) {
            reset();dev.mt76.mmio.npu=absent?NULL:&npu;dev.mt76.npu_dma_busy=busy;
            assert(mt7996_npu_hw_stop(&dev)==0);
            if(absent||!busy)assert(!sends&&!gets&&!delays && dev.mt76.npu_dma_busy==busy);
            else {assert(sends==2&&gets==1&&!delays&&!dev.mt76.npu_dma_busy);
                  check_msg(0,4,WLAN_FUNC_SET_WAIT_INODE_TXRX_REG_ADDR,len);
                  check_msg(1,6,WLAN_FUNC_SET_WAIT_INODE_TXRX_REG_ADDR,len);}
            stop_cases++;
        }
        dev.mt76.mmio.npu=&npu;
        for(unsigned fail=0;fail<=2;fail++)
        for(unsigned ready=1;ready<=11;ready++)
        for(unsigned errors=0;errors<=10;errors++) {
            reset();dev.mt76.npu_dma_busy=true;fail_at=fail;ready_at=ready;get_errors=errors;
            unsigned need=ready>errors+1?ready:errors+1;
            bool timeout=need>10;
            int expected=fail==1?-EIO:timeout?-ETIMEDOUT:fail==2?-EIO:0;
            assert(mt7996_npu_hw_stop(&dev)==expected);
            assert(dev.mt76.npu_dma_busy==(expected!=0));
            assert(sends==(fail==1||timeout?1:2));
            assert(gets==(fail==1?0:timeout?10:need));
            assert(delays==(fail==1?0:timeout?10:need-1));
            check_msg(0,4,WLAN_FUNC_SET_WAIT_INODE_TXRX_REG_ADDR,len);
            if(sends>1)check_msg(1,6,WLAN_FUNC_SET_WAIT_INODE_TXRX_REG_ADDR,len);
            stop_cases++;
        }
    }
    printf("%u action payload, %u init and %u stop sequence cases passed\n",helper_cases,init_cases,stop_cases);
    return 0;
}
'''
with tempfile.TemporaryDirectory(prefix='npu-set24-') as tmp:
    c=Path(tmp)/'test.c'; exe=Path(tmp)/'test'
    c.write_text(stub+profile+funcs+main)
    subprocess.run([*shlex.split(os.environ.get('CC','cc')), '-std=gnu11', '-Wall', '-Wextra', '-Werror', '-O1',
                    *shlex.split(os.environ.get('CFLAGS','')), str(c), '-o', str(exe)],check=True)
    subprocess.run([str(exe)],check=True)
