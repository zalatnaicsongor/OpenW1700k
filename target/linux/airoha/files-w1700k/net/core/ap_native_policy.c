// SPDX-License-Identifier: GPL-2.0-only
#include <linux/ap_native_policy.h>
#include <linux/atomic.h>
#include <linux/export.h>
#include <linux/notifier.h>
#include <net/net_namespace.h>

static ATOMIC_NOTIFIER_HEAD(net_ap_policy_chain);
static atomic_t net_ap_policy_mutations = ATOMIC_INIT(0);
static atomic64_t net_ap_policy_generation = ATOMIC64_INIT(1);

int net_ap_native_policy_register(struct notifier_block *nb)
{
	return atomic_notifier_chain_register(&net_ap_policy_chain, nb);
}
EXPORT_SYMBOL_GPL(net_ap_native_policy_register);

void net_ap_native_policy_unregister(struct notifier_block *nb)
{
	atomic_notifier_chain_unregister(&net_ap_policy_chain, nb);
}
EXPORT_SYMBOL_GPL(net_ap_native_policy_unregister);

bool net_ap_native_policy_busy(struct net *net)
{
	return net == &init_net && atomic_read_acquire(&net_ap_policy_mutations);
}
EXPORT_SYMBOL_GPL(net_ap_native_policy_busy);

u64 net_ap_native_policy_generation(struct net *net)
{
	return net == &init_net ? atomic64_read_acquire(&net_ap_policy_generation) : 0;
}
EXPORT_SYMBOL_GPL(net_ap_native_policy_generation);

void net_ap_native_policy_end(struct net *net)
{
	if (net != &init_net)
		return;
	/* Publish the new policy before the last writer leaves. */
	smp_mb__before_atomic();
	atomic_dec(&net_ap_policy_mutations);
}
EXPORT_SYMBOL_GPL(net_ap_native_policy_end);

int net_ap_native_policy_begin(struct net *net)
{
	int err;

	if (net != &init_net)
		return 0;
	/* Count the writer before notifying drivers. A concurrent bind must be
	 * closed before this function returns.
	 */
	atomic_inc(&net_ap_policy_mutations);
	atomic64_inc(&net_ap_policy_generation);
	/* Expose both counters before closing existing paths. */
	smp_mb__after_atomic();
	err = notifier_to_errno(atomic_notifier_call_chain(&net_ap_policy_chain,
							   0, net));
	if (err)
		net_ap_native_policy_end(net);
	return err;
}
EXPORT_SYMBOL_GPL(net_ap_native_policy_begin);
