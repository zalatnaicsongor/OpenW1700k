/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_AP_NATIVE_POLICY_H
#define _LINUX_AP_NATIVE_POLICY_H

#include <linux/cleanup.h>
#include <linux/types.h>

struct net;
struct notifier_block;

/* Writers close existing entries before changing policy. Count overlapping
 * writers to block new entries until the last update ends. Pair end() only
 * with a successful begin().
 */
int net_ap_native_policy_begin(struct net *net);
void net_ap_native_policy_end(struct net *net);
bool net_ap_native_policy_busy(struct net *net);
u64 net_ap_native_policy_generation(struct net *net);
int net_ap_native_policy_register(struct notifier_block *nb);
void net_ap_native_policy_unregister(struct notifier_block *nb);

/* A NULL network denotes a read-only request. begin() unwinds its own
 * failures. A successful writer stays counted across internal retries.
 */
struct ap_policy_change {
	struct net *net;
	int err;
};

DEFINE_CLASS(ap_policy, struct ap_policy_change,
		if (_T.net && !_T.err)
			net_ap_native_policy_end(_T.net),
	     ((struct ap_policy_change) {
		.net = net,
		.err = net ? net_ap_native_policy_begin(net) : 0,
	     }), struct net *net)

#endif
