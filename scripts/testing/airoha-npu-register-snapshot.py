#!/usr/bin/env python3
"""Compile the actual driver's bounded NPU debugfs snapshot against host mocks.

Usage: python3 .../airoha-npu-register-snapshot.py /path/to/patched/linux [--sanitize]
No device access; mock register reads are checked against an independent allowlist.
"""
import argparse
import os
import pathlib
import re
import subprocess
import tempfile

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('kernel', type=pathlib.Path)
p.add_argument('--sanitize', action='store_true')
a = p.parse_args()
s = (a.kernel / 'drivers/net/ethernet/airoha/airoha_npu.c').read_text()
h = (a.kernel / 'include/linux/soc/airoha/airoha_offload.h').read_text()
code = s[s.index('static const struct {\n\tconst char *name;\n\tu32 reg;\n} airoha_npu_diag_regs'):s.index('#else\nstatic void airoha_npu_diag_init')]
macros = '\n'.join(re.findall(r'^#define (?:NPU_EN7581_7996_FIRMWARE_\w+|NPU_\w+_BASE_ADDR|REG_\w+(?:\([^\n]*?\))?)\s+[^\n]+', s, re.M))
# Preserve actual whole #define lines, including function-like parameters.
macros = '\n'.join(line for line in s.splitlines() if line.startswith('#define NPU_EN7581_7996_FIRMWARE_') or line.startswith('#define NPU_') and '_BASE_ADDR' in line or line.startswith('#define REG_'))
state = '\n'.join(line for line in h.splitlines() if line.startswith('#define AIROHA_NPU_') or line.startswith('#define NPU_NUM_CORES'))
assert '#define AIROHA_NPU_FAULTS' in state
assert 'regmap_write' not in code and 'regmap_update_bits' not in code and 'regmap_bulk_read' not in code
assert 'airoha_npu_wlan_msg' not in code and 'debugfs_create_file(' in code
assert 'debugfs_create_file_unsafe' not in code
# Check that the existing lifecycle still drains the very lock used by the probe.
assert 'spin_lock_bh(&npu->cores[0].lock);\n\tspin_unlock_bh(&npu->cores[0].lock);' in s
assert s.count('spin_lock_bh(&npu->cores[0].lock);\n\tspin_unlock_bh(&npu->cores[0].lock);') == 2
prefix = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
typedef uint32_t u32;
#define U32_MAX UINT32_MAX
#define BIT(n) (1UL << (n))
#define GENMASK(h,l) (((1UL << ((h)+1)) - 1) & ~((1UL << (l))-1))
#define ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))
#define READ_ONCE(x) (x)
#define atomic_long_read_acquire(x) (*(x))
#define CAP_SYS_ADMIN 21
#define IORESOURCE_MEM 0x200
#define GFP_KERNEL 0
#define IS_ERR_OR_NULL(x) (!(x) || (x) == (void *)-1)
#define DEFINE_SHOW_ATTRIBUTE(name) static int name##_fops
struct device { void *of_node; };
struct platform_device { struct device dev; };
struct dentry { int unused; };
struct resource { uint64_t start, end; };
struct airoha_npu_core { int lock; };
struct airoha_npu { struct device *dev; void *regmap, *reset; unsigned long state; u32 generation; struct airoha_npu_core cores[8]; };
struct seq_file { void *private; char buf[8192]; size_t used; };
static const u32 allowed[] = {0x306004, 0x30c000, 0x30c038, 0x30c03c, 0x30c0b8, 0x30c0bc, 0x30d030, 0x30d034, 0x30d038, 0x30d0a4, 0x30d0a8, 0x30d0ac, 0x30d0b4, 0x30d0b8, 0x30d0bc, 0x30d184, 0x30d188, 0x30d18c, 0x30d194, 0x30d198, 0x30d19c, 0x310100, 0x310200, 0x310300, 0x310400, 0x310500, 0x310600, 0x310700, 0x310800};
static struct airoha_npu n;
static struct seq_file m;
static struct platform_device pdev;
static struct resource aperture;
static struct dentry dir, file;
static bool permitted, busy, changed_on_lock, have_res, machine_ok, dev_ok;
static int read_count, locked, lock_attempts, event, event_at, fw_count, fw_rv, fw_data, created, removed, actions, create_failure;
static unsigned long fault_bits;
static bool capable(int cap) { assert(cap == CAP_SYS_ADMIN); return permitted; }
static bool spin_trylock_bh(int *lock) {
    assert(lock==&n.cores[0].lock && !locked); ++lock_attempts;
    if (busy) return false;
    locked=1;
    if (changed_on_lock) n.state |= fault_bits;
    return true;
}
static void spin_unlock_bh(int *lock) { assert(lock==&n.cores[0].lock && locked); locked=0; }
static int regmap_read(void *map, u32 reg, u32 *val) {
    assert(locked && map==&n && read_count < ARRAY_SIZE(allowed));
    assert(reg==allowed[read_count]);
    *val = 42 + (u32)read_count;
    ++read_count;
    if (event_at == read_count) {
        switch (event) {
        case 1: n.state |= fault_bits; break;
        case 2: ++n.generation; break;
        case 3: return -EFAULT;
        case 4: *val=UINT32_MAX; break;
        }
    }
    return 0;
}
static void seq_printf(struct seq_file *m, const char *fmt, ...) {
    va_list ap; int r;
    assert(!locked);
    va_start(ap, fmt); r=vsnprintf(m->buf+m->used, sizeof(m->buf)-m->used, fmt, ap); va_end(ap);
    assert(r>=0 && (size_t)r<sizeof(m->buf)-m->used); m->used+=r;
}
static void seq_puts(struct seq_file *m, const char *s) { seq_printf(m, "%s", s); }
static uint64_t resource_size(const struct resource *r) { return r->end-r->start+1; }
static int of_reserved_mem_region_to_resource_byname(void *np, const char *name, struct resource *r) {
    assert(!locked && np==&pdev);
    if (strcmp(name,"tx-bufid")) return -ENOENT;
    *r = (struct resource){.start=0x90000000,.end=0x9000dfff}; return 0;
}
static bool of_machine_is_compatible(const char *id) { assert(!strcmp(id,"gemtek,w1700k-ubi")); return machine_ok; }
static bool of_device_is_compatible(void *np,const char *id) { assert(np==&pdev && !strcmp(id,"airoha,en7581-npu")); return dev_ok; }
static int of_property_count_strings(void *np,const char *key) { assert(np==&pdev && !strcmp(key,"firmware-name")); return fw_count; }
static int of_property_match_string(void *np,const char *key,const char *value) {
    assert(np==&pdev && !strcmp(key,"firmware-name"));
    if (!strcmp(value,"airoha/en7581_MT7996_npu_rv32.bin")) return fw_rv;
    assert(!strcmp(value,"airoha/en7581_MT7996_npu_data.bin")); return fw_data;
}
static struct resource *platform_get_resource(struct platform_device *p,int type,int id) { assert(p==&pdev && type==IORESOURCE_MEM && id==0); return have_res ? &aperture : NULL; }
static const char *dev_name(struct device *d) { assert(d==&pdev.dev); return "1e900000.npu"; }
static const char *devm_kasprintf(struct device *d, int gfp, const char *fmt, ...) { assert(d==&pdev.dev && !strcmp(fmt,"airoha-npu-%s")); return create_failure==1 ? NULL : "airoha-npu-1e900000.npu"; }
static struct dentry *debugfs_create_dir(const char *name, void *parent) { assert(!strcmp(name,"airoha-npu-1e900000.npu") && !parent); if (create_failure==2) return (void *)-1; ++created; return &dir; }
static struct dentry *debugfs_create_file(const char *name,int mode,struct dentry *p,void *data,void *fops) { assert(!strcmp(name,"registers") && mode==0400 && p==&dir && data==&n && fops); if (create_failure==3) return (void *)-1; ++created; return &file; }
static void debugfs_remove(void *d) { assert(d==&dir); ++removed; }
static int devm_add_action_or_reset(struct device *d,void(*fn)(void *),void *data) { assert(d==&pdev.dev && data==&dir); ++actions; if (create_failure==4) { fn(data); return -ENOMEM; } return 0; }
'''
suffix = r'''
static void fresh(void) {
    memset(&n,0,sizeof(n)); memset(&m,0,sizeof(m));
    n.dev=&pdev.dev; pdev.dev.of_node=&pdev; n.regmap=&n; n.reset=&n;
    m.private=&n; n.generation=7; n.state=AIROHA_NPU_ONLINE;
    permitted=have_res=machine_ok=dev_ok=true; busy=changed_on_lock=false;
    read_count=locked=lock_attempts=event=event_at=created=removed=actions=create_failure=0;
    fault_bits=AIROHA_NPU_STOPPING;
    fw_count=2; fw_rv=0; fw_data=1;
    aperture=(struct resource){.start=0x1e900000,.end=0x1ec12fff};
}
static void check_unavailable(int err) {
    char marker[32]; snprintf(marker,sizeof(marker),"mmio_error=%d",err);
    assert(!airoha_npu_diag_show(&m,NULL) && !locked);
    assert(strstr(m.buf,marker) && !strstr(m.buf,"boot_config_raw=") && !strstr(m.buf,"watchdog7_ctrl="));
}
int main(void) {
    int tests=0;
    assert(ARRAY_SIZE(allowed)==ARRAY_SIZE(airoha_npu_diag_regs));
    for(int i=0;i<ARRAY_SIZE(allowed);i++) assert(allowed[i]==airoha_npu_diag_regs[i].reg);
    for (unsigned long state=0;state<8192;state++) {
        fresh(); n.state=state;
        if(state==AIROHA_NPU_ONLINE) {
            assert(!airoha_npu_diag_show(&m,NULL) && !locked && read_count==ARRAY_SIZE(allowed));
            assert(strstr(m.buf,"mmio_error=0") && strstr(m.buf,"boot_config_raw=0x0000002a") && strstr(m.buf,"watchdog7_ctrl=0x00000046") && strstr(m.buf,"dt_tx-bufid_bytes=57344"));
        } else { check_unavailable(-EAGAIN); assert(!read_count && !lock_attempts); }
        ++tests;
    }
    fresh(); permitted=false; assert(airoha_npu_diag_show(&m,NULL)==-EPERM && !m.used && !read_count && !lock_attempts); ++tests;
    fresh(); busy=true; check_unavailable(-EAGAIN); assert(!read_count && lock_attempts==1); ++tests;
    for(int b=0;b<=12;b++) {
        if (BIT(b)==AIROHA_NPU_ONLINE) continue;
        fresh(); changed_on_lock=true; fault_bits=BIT(b); check_unavailable(-EAGAIN); assert(!read_count && lock_attempts==1); ++tests;
    }
    for(int j=1;j<=ARRAY_SIZE(allowed);j++) {
        for(int b=0;b<=12;b++) {
            if(BIT(b)==AIROHA_NPU_ONLINE) continue;
            fresh(); event=1; event_at=j; fault_bits=BIT(b); check_unavailable(-EAGAIN); assert(read_count==j); ++tests;
        }
        for(int mode=2;mode<=4;mode++) {
            fresh(); event=mode; event_at=j; check_unavailable(mode==2?-EAGAIN:mode==3?-EFAULT:-EIO); assert(read_count==j); ++tests;
        }
    }
    for(int j=0;j<13;j++) {
        fresh();
        switch (j) {
        case 1: machine_ok=false; break; case 2: dev_ok=false; break;
        case 3: fw_count=1; break; case 4: fw_rv=1; break; case 5: fw_data=0; break;
        case 6: n.reset=NULL; break; case 7: have_res=false; break;
        case 8: aperture.start++; break; case 9: aperture.end=aperture.start+0x310803-1; break;
        case 10: create_failure=1; break; case 11: create_failure=2; break; case 12: aperture.end=aperture.start+0x310803; break;
        }
        airoha_npu_diag_init(&pdev,&n);
        assert(!read_count && !locked && !removed);
        if(j==0 || j==12) assert(created==2 && actions==1); else assert(!created && !actions);
        ++tests;
    }
    for(int fail=3;fail<=4;fail++) {
        fresh(); create_failure=fail; airoha_npu_diag_init(&pdev,&n);assert(!read_count && removed==1 && created==fail-2 && actions==fail-3); ++tests;
    }
    printf("PASS %d actual-function NPU snapshot permission, state, interleaving, register and creation cases\n",tests); return 0;
}
'''
# Deterministic host fixture; no real MMIO.
with tempfile.TemporaryDirectory() as d:
    src = pathlib.Path(d) / 'test.c'; exe = pathlib.Path(d) / 'test'
    src.write_text(prefix + '\n' + macros + '\n' + state + '\n' + code + '\n' + suffix)
    opts = ['-std=gnu11','-O1','-Wall','-Werror','-Wno-sign-compare','-Wno-unused-parameter']
    if a.sanitize: opts += ['-fsanitize=address,undefined','-fno-omit-frame-pointer','-no-pie']
    subprocess.run([os.environ.get('CC','cc'),*opts,str(src),'-o',str(exe)],check=True)
    subprocess.run([str(exe)],check=True,env={**os.environ,'ASAN_OPTIONS':'detect_leaks=0'})
