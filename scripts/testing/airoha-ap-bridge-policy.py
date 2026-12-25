#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Test the actual bridge policy helpers from an OpenWrt-prepared kernel.

Usage: python3 scripts/testing/airoha-ap-bridge-policy.py /path/to/linux-6.18.68
The host substitutes concrete FDB, port and hook objects, not PPE or RF hardware.
Notifier ordering is exercised synchronously; this is not a concurrency proof.
"""
import argparse
import os
from pathlib import Path
import shlex
import subprocess
import tempfile


PRELUDE = r"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#define CONFIG_NF_FLOW_TABLE 1
#define CONFIG_NETFILTER_FAMILY_BRIDGE 1
#define CONFIG_NETFILTER_INGRESS 1
#define CONFIG_NETFILTER_EGRESS 1
#define IS_ENABLED(x) (x)
#define EXPORT_SYMBOL_GPL(x)
#define ARRAY_SIZE(x) (sizeof(x)/sizeof(*(x)))
#define READ_ONCE(x) (x)
#define rcu_access_pointer(x) (x)
#define BIT(x) (1ul << (x))
#define test_bit(bit,x) (!!(*(x) & BIT(bit)))
#define BR_NO_STP 0
#define BR_STATE_FORWARDING 3
enum { BROPT_VLAN_ENABLED, BROPT_MST_ENABLED, BROPT_MRP_ENABLED,
       BROPT_CFM_ENABLED, BROPT_NF_CALL_IPTABLES, BROPT_NF_CALL_IP6TABLES,
       BROPT_NF_CALL_ARPTABLES };
enum { BR_FDB_LOCAL, BR_FDB_LOCKED, BR_FDB_STATIC, BR_FDB_ADDED_BY_EXT_LEARN };
enum { BR_HAIRPIN_MODE=1, BR_PROXYARP=2, BR_PROXYARP_WIFI=4, BR_VLAN_TUNNEL=8,
       BR_NEIGH_SUPPRESS=16, BR_ISOLATED=32, BR_MRP_AWARE=64, BR_PORT_LOCKED=128,
       BR_PORT_MAB=256, BR_NEIGH_VLAN_SUPPRESS=512, BR_LEARNING=1024 };
typedef int atomic_t;
#define ATOMIC_INIT(x) (x)
#define atomic_read_acquire(x) (*(x))
#define atomic_inc(x) (++*(x))
#define atomic_dec(x) (--*(x))
#define smp_mb__before_atomic() ((void)0)
#define smp_mb__after_atomic() ((void)0)
struct net_bridge;
struct net_bridge_port { struct net_bridge *br; unsigned long flags; int state;
                         void *backup_port; unsigned backup_redirected_cnt; };
struct net_device { struct net *net; struct net_device *next; struct net_bridge *br;
                    struct net_bridge_port *port; bool master, running, carrier, vlan;
                    void *nf_hooks_ingress, *nf_hooks_egress, *ieee80211_ptr; };
struct net { struct { void *hooks_bridge[7]; } nf; struct net_device *head; };
struct net_bridge_fdb_entry { struct net_bridge_port *dst; unsigned long flags, updated; };
struct net_bridge { struct net_device *dev; atomic_t ap_path_changes; unsigned stp_enabled;
                    unsigned long options; bool topology_change; unsigned long forward_delay, ageing_time; };
static struct net init_net, other_net;
static struct net_bridge bridge;
static struct net_device master, eth, wlan, extra;
static struct net_bridge_port wired, radio;
static const unsigned char a[6]={2,0,0,0,0,1}, b[6]={2,0,0,0,0,2};
static struct net_bridge_fdb_entry fa, fb;
static unsigned long jiffies=100;
#define netif_is_bridge_master(d) ((d)->master)
#define netif_running(d) ((d)->running)
#define netif_carrier_ok(d) ((d)->carrier)
#define dev_net(d) ((d)->net)
#define net_eq(a,b) ((a)==(b))
#define netdev_priv(d) ((d)->br)
#define is_vlan_dev(d) ((d)->vlan)
#define br_opt_get(b,n) test_bit(n,&(b)->options)
#define ether_addr_equal(a,b) (memcmp(a,b,6)==0)
#define br_port_get_check_rcu(d) ((d)->port)
#define for_each_netdev_rcu(n,d) for (d=(n)->head;d;d=d->next)
#define time_before_eq(a,b) ((long)((a)-(b))<=0)
static bool is_valid_ether_addr(const unsigned char *p) {
    static const unsigned char zero[6]; return !(p[0] & 1) && memcmp(p,zero,6);
}
static struct net_bridge_fdb_entry *br_fdb_find_rcu(struct net_bridge *br,
        const unsigned char *mac, unsigned vid) {
    assert(br==&bridge && !vid); return ether_addr_equal(mac,a)?&fa:ether_addr_equal(mac,b)?&fb:NULL;
}
static atomic_t br_ap_filter_changes;
static int expect_notify, notifies;
static const unsigned char *expected_mac;
static bool br_ap_bridge_eligible_rcu(const struct net_device *);
static void br_ap_notify(struct net_device *dev, const unsigned char *addr) {
    assert(expect_notify && dev==&master && addr==expected_mac);
    assert(!br_ap_bridge_eligible_rcu(dev)); ++notifies;
}
"""

CASES = r"""
#define PAIR() br_ap_pair_eligible_rcu(&master,&eth,&wlan,a,b)
#define REJECT_WHILE(x,v) do { __typeof__(x) saved=(x); (x)=(v); assert(!PAIR()); (x)=saved; assert(PAIR()); ++denied; } while(0)
int main(void) {
    unsigned denied=0;
    static const unsigned char unknown[6]={2,1}, multicast[6]={1,1};
    master=(struct net_device){.net=&init_net,.br=&bridge,.master=true,.running=true,.next=&eth};
    eth=(struct net_device){.net=&init_net,.port=&wired,.running=true,.carrier=true,.next=&wlan};
    wlan=(struct net_device){.net=&init_net,.port=&radio,.running=true,.carrier=true,.ieee80211_ptr=&wlan,.next=&extra};
    init_net.head=&master;
    bridge=(struct net_bridge){.dev=&master,.ageing_time=20,.forward_delay=2};
    wired=(struct net_bridge_port){.br=&bridge,.flags=BR_LEARNING,.state=BR_STATE_FORWARDING};
    radio=wired;
    fa=(struct net_bridge_fdb_entry){.dst=&wired,.updated=99};
    fb=(struct net_bridge_fdb_entry){.dst=&radio,.updated=99};
    assert(PAIR());
    assert(br_ap_pair_eligible_rcu(&master,&wlan,&eth,b,a));
    assert(!br_ap_pair_eligible_rcu(&master,&wlan,&eth,a,b));
    assert(!br_ap_pair_eligible_rcu(&master,&eth,&eth,a,b));
    assert(!br_ap_pair_eligible_rcu(&master,&eth,&wlan,a,a));
    assert(!br_ap_pair_eligible_rcu(&master,&eth,&wlan,a,unknown));
    assert(!br_ap_pair_eligible_rcu(&master,&eth,&wlan,multicast,b));
    assert(!br_ap_pair_eligible_rcu(NULL,&eth,&wlan,a,b));
    REJECT_WHILE(master.net,&other_net); REJECT_WHILE(master.running,false);
    REJECT_WHILE(extra.master,true); REJECT_WHILE(extra.vlan,true);
    REJECT_WHILE(bridge.stp_enabled,1);
    for (unsigned i=0;i<=BROPT_NF_CALL_ARPTABLES;++i) REJECT_WHILE(bridge.options,BIT(i));
    for (unsigned i=0;i<ARRAY_SIZE(init_net.nf.hooks_bridge);++i)
        REJECT_WHILE(init_net.nf.hooks_bridge[i],&eth);
    REJECT_WHILE(eth.nf_hooks_ingress,&eth); REJECT_WHILE(extra.nf_hooks_egress,&extra);
    REJECT_WHILE(wlan.ieee80211_ptr,NULL); REJECT_WHILE(eth.ieee80211_ptr,&eth);
    REJECT_WHILE(eth.port,NULL); REJECT_WHILE(radio.br,NULL);
    REJECT_WHILE(eth.running,false); REJECT_WHILE(wlan.carrier,false);
    REJECT_WHILE(wired.state,0); REJECT_WHILE(radio.flags,0);
    for (unsigned bit=1;bit<BR_LEARNING;bit<<=1) REJECT_WHILE(wired.flags, BR_LEARNING|bit);
    REJECT_WHILE(radio.backup_port,&wired); REJECT_WHILE(radio.backup_redirected_cnt,1);
    REJECT_WHILE(fa.dst,&radio); REJECT_WHILE(fa.dst,NULL);
    REJECT_WHILE(fb.flags,BIT(BR_FDB_LOCAL)); REJECT_WHILE(fb.flags,BIT(BR_FDB_LOCKED));
    REJECT_WHILE(fa.updated,80);
    fa.updated=0; fa.flags=BIT(BR_FDB_STATIC); assert(PAIR());
    fa.flags=BIT(BR_FDB_ADDED_BY_EXT_LEARN); assert(PAIR()); fa.updated=99; fa.flags=0;
    expect_notify=1; expected_mac=a; br_ap_change_begin(&bridge,a);
    assert(!PAIR() && notifies==1); expected_mac=NULL;
    br_ap_change_begin(&bridge,NULL); br_ap_change_end(&bridge);
    assert(!PAIR() && notifies==2);
    br_ap_filter_change(&init_net,true); assert(!PAIR() && notifies==3);
    br_ap_change_end(&bridge); assert(!PAIR()); init_net.nf.hooks_bridge[0]=&eth;
    br_ap_filter_change(&init_net,false); assert(!PAIR());
    init_net.nf.hooks_bridge[0]=NULL; assert(PAIR());
    printf("bridged AP policy: both directions, %u isolated negative cases, three nested pre-change callbacks: PASS\n",denied);
    return 0;
}
"""


def function(text, start):
    block = text.split(start, 1)[1]
    return start + block.split("\n}", 1)[0] + "\n}\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kernel", type=Path)
    parser.add_argument("--sanitize", action="store_true")
    args = parser.parse_args()
    fdb = (args.kernel / "net/bridge/br_fdb.c").read_text()
    helpers = [
        "static inline unsigned long hold_time(", "static inline int has_expired(",
        "void br_ap_change_begin(", "void br_ap_change_end(", "void br_ap_filter_change(",
        # Keep the exported symbol external in the real kernel, but give it
        # internal linkage in our single test TU through the prior declaration.
        "bool br_ap_bridge_eligible_rcu(", "static bool br_ap_endpoint_rcu(",
        "bool br_ap_pair_eligible_rcu(",
    ]
    with tempfile.TemporaryDirectory() as folder:
        src, exe = Path(folder) / "policy.c", Path(folder) / "policy-test"
        src.write_text(PRELUDE + "".join(function(fdb, head) for head in helpers) + CASES)
        cc = shlex.split(os.environ.get("CC", "cc"))
        flags = ["-fsanitize=address,undefined"] if args.sanitize else []
        subprocess.run(cc + ["-std=gnu11", "-Wall", "-Wextra", "-Werror", *flags,
                            str(src), "-o", str(exe)], check=True)
        subprocess.run([str(exe)], check=True)


if __name__ == "__main__":
    main()
