#!/usr/bin/env python3
"""Host-only check of the actual before/after mt7996 recover predicates."""
from pathlib import Path
import re, subprocess, tempfile, argparse
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('mt76',type=Path,help='Path to mt76 after patch preparation')
args=parser.parse_args()
def expr(file):
    s=file.read_text()
    m=re.search(r'recover = \(stale\[0\] \|\| stale\[1\]\) &&\s*\(.*?\);',s,re.S)
    assert m, file
    return m.group(0)
new=expr(args.mt76/'mt7996/mac.c')
assert 'oldest' not in new
old=new.replace('mc >= MT7996_TOKEN_MC_STALL_LIMIT);','mc >= MT7996_TOKEN_MC_STALL_LIMIT || oldest >= MT7996_TOKEN_STALE_GRACE);')
assert old!=new
src=r'''
#include <stdbool.h>
#include <stdio.h>
#include <assert.h>
#define MT7996_TOKEN_STALL_LIMIT 8
#define MT7996_TOKEN_MC_STALL_LIMIT 2
#define MT7996_TOKEN_STALE_GRACE 600
struct q { bool blocked; };
struct phy { struct q *q_tx[1]; };
struct mdev { struct phy phy; };
'''
for name,body in [('before',old),('after',new)]:
    src+=f'''
static bool {name}(unsigned u,unsigned t,unsigned mc,bool block,unsigned oldest) {{
    unsigned stale[2]={{u,t}}; struct q q={{block}}; struct mdev m={{{{ {{&q}} }}}}; struct mdev *mdev=&m;
    bool recover; (void)oldest;
    {body}
    return recover;
}}
'''
src+=r'''
int main(void) {
    unsigned cases=0, prevented=0, preserved=0;
    for(unsigned u=0;u<=16;u++)for(unsigned t=0;t<=16;t++)
    for(unsigned mc=0;mc<=u+t;mc++)for(unsigned block=0;block<=1;block++)
    for(unsigned age=30;age<=1800;age+=30) {
        bool expected=(u||t)&&(block||u+t>=8||mc>=2);
        bool a=after(u,t,mc,block,age), b=before(u,t,mc,block,age);
        assert(a==expected); assert(!a||b);
        if(b&&!a) {assert(age>=600 && !block && u+t<8 && mc<2); prevented++;}
        if(a&&b) preserved++;
        cases++;
    }
    assert(before(1,0,0,false,600)&&!after(1,0,0,false,600));
    assert(!after(1,0,1,false,3600));
    assert(after(1,0,0,true,600));
    assert(after(0,8,0,false,30));
    assert(after(2,0,2,false,30));
    printf("PASS %u cases; %u age-only resets prevented; %u pressure recoveries preserved\n",cases,prevented,preserved);
}
'''
with tempfile.TemporaryDirectory() as d:
    p=Path(d)/'policy.c'; p.write_text(src)
    exe=Path(d)/'policy'
    subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-fsanitize=undefined',str(p),'-o',str(exe)],check=True)
    subprocess.run([str(exe)],check=True)
