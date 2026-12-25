#!/usr/bin/env python3
"""Compile the actual applied native parser signature against synthetic registers."""
import argparse
import os
import pathlib
import re
import subprocess
import tempfile

p=argparse.ArgumentParser(description=__doc__)
p.add_argument("header",type=pathlib.Path,help="applied airoha_ppe_l2_classifier.h")
p.add_argument("--cc",default=os.environ.get("CC","cc"))
p.add_argument("--sanitizers",action="store_true")
a=p.parse_args()
h=a.header.read_text()
macros="\n".join(l for l in h.splitlines() if l.startswith("#define AP_L2_"))
fn=re.search(r"static bool airoha_ap_classifier_signature\(.*?\n\}", h, re.S)
assert fn, "missing actual function"
prefix='#include <assert.h>\n#include <stdbool.h>\n#include <stdint.h>\n#include <stdio.h>\ntypedef uint32_t u32;\n#define BIT(n) (1u << (n))\n#define GENMASK(h,l) (((~0u) << (l)) & (~0u >> (31-(h))))\n#define PPE1_BASE 0xc00\n#define PPE2_BASE 0x1c00\n#define REG_PPE_PPE_FLOW_CFG(i) (((i) ? PPE2_BASE : PPE1_BASE) + 0x204)\n#define ETH_P_IP 0x0800u\n#define ETH_P_IPV6 0x86ddu\n'
stubs = "\nstruct airoha_eth { u32 regs[0x2000/4]; };\nstatic u32 airoha_fe_rr(struct airoha_eth *e, unsigned r) { assert(r<sizeof(e->regs)); return e->regs[r/4]; }\n"
main='int main(void) {\nstruct airoha_eth e={0}; unsigned n=0;\nassert(AP_L2_CFG_MASK==0x001f0f7fu);\nassert(AP_L2_CFG_EXPECT==0x001d077fu);\nfor(int p=0; p<2; ++p) {\n e.regs[AP_L2_CFG(p)/4]=0x001d077fu;\n e.regs[REG_PPE_PPE_FLOW_CFG(p)/4]=AP_L2_FLOW_EN;\n e.regs[AP_L2_ETYPE_PAIR(p,1)/4]=ETH_P_IP<<16;\n e.regs[AP_L2_ETYPE_PAIR(p,2)/4]=ETH_P_IPV6;\n assert(airoha_ap_classifier_signature(&e,p)); ++n;\n for(unsigned b=0;b<32;++b) {e.regs[AP_L2_CFG(p)/4]=0x001d077fu ^ BIT(b); assert(airoha_ap_classifier_signature(&e,p)==!(AP_L2_CFG_MASK & BIT(b))); ++n;}\n e.regs[AP_L2_CFG(p)/4]=0x001d077fu;\n e.regs[REG_PPE_PPE_FLOW_CFG(p)/4]=0;assert(!airoha_ap_classifier_signature(&e,p));++n; e.regs[REG_PPE_PPE_FLOW_CFG(p)/4]=AP_L2_FLOW_EN;\n e.regs[AP_L2_ETYPE_PAIR(p,1)/4]=0x86ddu <<16;assert(!airoha_ap_classifier_signature(&e,p));++n;e.regs[AP_L2_ETYPE_PAIR(p,1)/4]=ETH_P_IP<<16;\n e.regs[AP_L2_ETYPE_PAIR(p,2)/4]=0x0800u;assert(!airoha_ap_classifier_signature(&e,p));++n;e.regs[AP_L2_ETYPE_PAIR(p,2)/4]=ETH_P_IPV6;\n}\nprintf("%u signature cases passed (actual extracted classifier function).\\n",n);return 0;}\n'
with tempfile.TemporaryDirectory(prefix="airoha-profile-test-") as tmp:
    tmp=pathlib.Path(tmp)
    src=tmp/"test.c"; out=tmp/"test"
    src.write_text(prefix+macros+stubs+fn.group(0)+"\n"+main)
    argv=[a.cc,"-std=c11","-Wall","-Wextra","-Werror"]
    if a.sanitizers:
        argv += ["-fsanitize=address,undefined"]
    subprocess.run(argv+["-o",str(out),str(src)], check=True)
    env=os.environ.copy()
    if a.sanitizers:
        env.setdefault("ASAN_OPTIONS","detect_leaks=0")
    subprocess.run([str(out)],check=True,env=env)
