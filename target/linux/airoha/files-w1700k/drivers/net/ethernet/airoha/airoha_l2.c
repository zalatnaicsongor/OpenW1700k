// SPDX-License-Identifier: GPL-2.0-only

/* W1700K bridge offload
 *
 * RX supplies the slot and the learned MAC pair. The worker resolves the
 * bridge path, stops lookups, checks the slot again and programs its action.
 * A policy change can stop lookups synchronously. Removing the forwarding
 * entry does not release a WCID still in use by the radio.
 *
 * Take RTNL, flow_offload_mutex and airoha_ppe_lock in that order.
 * Drop the spinlock for station lookup and all three locks while waiting
 * for the engine to idle.
 */
#include <linux/ap_native_policy.h>
#include <linux/bitmap.h>
#include <linux/if_bridge.h>
#include <linux/if_vlan.h>
#include <linux/vmalloc.h>
#include <net/net_namespace.h>

#include "airoha_regs.h"
#include "airoha_ppe.h"

static bool airoha_ap_is_wifi(const struct net_device *dev)
{
#if IS_ENABLED(CONFIG_CFG80211_HEADERS)
	return !!dev->ieee80211_ptr;
#else
	return false;
#endif
}

/* The WDMA action encodes the radio and WCID but has no queue field. */
static bool airoha_ap_wdma_action_fits(const struct airoha_wdma_info *wifi, const u8 *dst)
{
	return wifi->native_bridge_ok && !wifi->queue && wifi->bss <= 127 &&
	       wifi->wcid <= FIELD_MAX(AIROHA_FOE_MAC_WDMA_WCID) &&
	       wifi->idx <= FIELD_MAX(AIROHA_FOE_MAC_WDMA_BAND) && is_valid_ether_addr(dst) &&
	       ether_addr_equal(wifi->peer, dst);
}

#define AIROHA_L2_KEY_LEN 20

static bool airoha_l2_same_key(const struct airoha_foe_entry *a, const struct airoha_foe_entry *b)
{
	static_assert(offsetof(struct airoha_native_l2, reserved) == AIROHA_L2_KEY_LEN,
		      "native L2 opaque prefix");
	return !((a->ib1 ^ b->ib1) & AIROHA_FOE_IB1_BIND_UDP) &&
	       !memcmp(&a->native_l2, &b->native_l2, AIROHA_L2_KEY_LEN);
}

static bool airoha_l2_is_learned(const struct airoha_foe_entry *entry)
{
	return FIELD_GET(AIROHA_FOE_IB1_BIND_STATE, entry->ib1) == AIROHA_FOE_STATE_UNBIND &&
	       FIELD_GET(AIROHA_FOE_IB1_BIND_PACKET_TYPE, entry->ib1) == PPE_PKT_TYPE_BRIDGE &&
	       !(entry->ib1 & (AIROHA_FOE_IB1_BIND_STATIC | AIROHA_FOE_IB1_UNBIND_PREBIND));
}

/* Snapshots expire when either dynamic FDB entry ages out. */
struct airoha_l2_candidate {
	u8 src[ETH_ALEN], dst[ETH_ALEN];
	u16 vid, wire_vid;
	u32 br_idx, in_idx, out_idx, npu_generation;
	bool ip_frame, upstream;
	u64 path_epoch, policy_epoch;
	unsigned long fdb_until;
	struct airoha_wdma_info wifi;
};

static int airoha_l2_snapshot_locked(struct airoha_ppe *ppe, u32 ingress, const u8 *src,
				     const u8 *dst, u16 wire_vid, bool upstream, bool frozen,
				     struct net_device **wifi_dev, struct airoha_l2_candidate *c)
{
	struct net_device *in, *out, *br;
	struct airoha_gdm_dev *gdm;
	struct airoha_npu *npu;
	unsigned long deadline;
	u16 vid = wire_vid;

	lockdep_assert_held(&airoha_ppe_lock);
	if (ppe->invalidating != frozen || (frozen && !ppe->l2_window) || ppe->stopping ||
	    ppe->lookup_quarantined || !ppe->ap_registered ||
	    !ppe->l2_path_epoch || ppe->l2_path_epoch == U64_MAX ||
	    net_ap_native_policy_busy(&init_net))
		return -EAGAIN;
	npu = rcu_dereference(ppe->eth->npu);
	if (!npu || npu != READ_ONCE(ppe->npu) || !airoha_npu_is_online(npu))
		return -ENODEV;
	if (!ingress || !is_valid_ether_addr(src) || !is_valid_ether_addr(dst) ||
	    ether_addr_equal(src, dst) || vid >= VLAN_VID_MASK || (upstream && vid))
		return -EINVAL;
	in = dev_get_by_index_rcu(&init_net, ingress);
	if (!in || netdev_uses_dsa(in) || is_vlan_dev(in) || airoha_ap_is_wifi(in) != upstream)
		return -EOPNOTSUPP;
	br = netdev_master_upper_dev_get_rcu(in);
	if (!br || !netif_is_bridge_master(br))
		return -ESTALE;
	if (upstream && br_vlan_enabled(br) &&
	    (br_vlan_get_pvid_rcu(in, &vid) || !vid || vid >= VLAN_VID_MASK))
		return -EOPNOTSUPP;
	out = br_fdb_find_port(br, dst, vid);
	if (!out || out == in || airoha_ap_is_wifi(out) == upstream || is_vlan_dev(out) ||
	    netdev_uses_dsa(out))
		return -EOPNOTSUPP;
	gdm = netdev_priv(upstream ? out : in);
	if (!airoha_is_valid_gdm_dev(ppe->eth, gdm) || gdm->port->id != AIROHA_GDM4_IDX ||
	    gdm->port->devs[0] != gdm || (upstream && !airoha_is_lan_gdm_dev(gdm)))
		return -EOPNOTSUPP;
	if (!br_ap_pair_fdb_deadline_rcu(br, in, out, src, dst, vid, &deadline))
		return -ESTALE;
	*c = (struct airoha_l2_candidate){
		.vid = vid,
		.wire_vid = wire_vid,
		.upstream = upstream,
		.br_idx = br->ifindex,
		.in_idx = ingress,
		.out_idx = out->ifindex,
		.npu_generation = READ_ONCE(npu->generation),
		.path_epoch = ppe->l2_path_epoch,
		.policy_epoch = net_ap_native_policy_generation(&init_net),
		.fdb_until = deadline,
	};
	ether_addr_copy(c->src, src);
	ether_addr_copy(c->dst, dst);
	*wifi_dev = upstream ? in : out;
	return 0;
}

static bool airoha_l2_same_path(const struct airoha_l2_candidate *a,
				const struct airoha_l2_candidate *b)
{
	return a->br_idx == b->br_idx && a->in_idx == b->in_idx && a->out_idx == b->out_idx &&
	       a->vid == b->vid && a->wire_vid == b->wire_vid && a->upstream == b->upstream &&
	       a->npu_generation == b->npu_generation && a->path_epoch == b->path_epoch &&
	       a->policy_epoch == b->policy_epoch && ether_addr_equal(a->src, b->src) &&
	       ether_addr_equal(a->dst, b->dst);
}

static bool airoha_l2_same_rx(const struct net_device_path_mtk_rx *a,
			      const struct net_device_path_mtk_rx *b)
{
	return a->assoc_at == b->assoc_at && a->key_color == b->key_color && a->wcid == b->wcid &&
	       a->key_idx == b->key_idx && a->radio == b->radio && a->bss == b->bss;
}

static bool airoha_l2_peer_matches(const struct airoha_wdma_info *wifi,
				   const struct net_device_path_mtk_rx *rx, const u8 *src,
				   const u8 *dst)
{
	if (wifi->idx != 1)
		return false;
	if (!rx)
		return airoha_ap_wdma_action_fits(wifi, dst);

	return airoha_l2_same_rx(rx, &wifi->rx) && wifi->wcid == rx->wcid && wifi->bss == rx->bss &&
	       ether_addr_equal(wifi->peer, src);
}

/* Station lookup drops the PPE lock. Check the bridge path on both sides. */
static int airoha_l2_resolve(struct airoha_ppe *ppe, u32 ingress, const u8 *src, const u8 *dst,
			     u16 wire_vid, const struct net_device_path_mtk_rx *rx, bool frozen,
			     struct airoha_l2_candidate *out)
{
	struct airoha_l2_candidate before;
	struct net_device *dev, *now;
	struct airoha_wdma_info wifi = { .wcid = U16_MAX };
	int err;

	ASSERT_RTNL();
	lockdep_assert_held(&flow_offload_mutex);
	rcu_read_lock();
	spin_lock_bh(&airoha_ppe_lock);
	err = airoha_l2_snapshot_locked(ppe, ingress, src, dst, wire_vid, !!rx, frozen, &dev,
					&before);
	spin_unlock_bh(&airoha_ppe_lock);
	if (err)
		goto done;
	err = airoha_ppe_get_wdma_info(dev, rx ? src : dst, &wifi);
	if (err)
		goto done;
	if (!airoha_l2_peer_matches(&wifi, rx, src, dst)) {
		err = -EOPNOTSUPP;
		goto done;
	}

	spin_lock_bh(&airoha_ppe_lock);
	err = airoha_l2_snapshot_locked(ppe, ingress, src, dst, wire_vid, !!rx, frozen, &now,
					out);
	if (!err && (now != dev || !airoha_l2_same_path(&before, out)))
		err = -ESTALE;
	if (!err) {
		if (time_before(before.fdb_until, out->fdb_until))
			out->fdb_until = before.fdb_until;
		out->wifi = wifi;
		if (!time_after(out->fdb_until, jiffies))
			err = -ESTALE;
	}
	spin_unlock_bh(&airoha_ppe_lock);
done:
	rcu_read_unlock();
	return err;
}

/* The host checks the sampled frame. The radio must reject replayed frames
 * before PPE lookup.
 */
static bool airoha_l2_rx_valid(const struct net_device_path_mtk_rx *rx)
{
	return rx && rx->assoc_at && airoha_native_radio_valid(rx->radio) &&
	       rx->key_idx < 4 && rx->key_color && rx->bss <= 127;
}

static bool airoha_l2_action_ok(const struct airoha_l2_candidate *c)
{
	const struct airoha_wdma_info *wifi = &c->wifi;

	if (c->upstream)
		return airoha_l2_rx_valid(&wifi->rx) && wifi->rx.wcid == wifi->wcid &&
		       wifi->rx.bss == wifi->bss && wifi->idx == 1 && !c->wire_vid &&
		       c->vid < VLAN_VID_MASK && ether_addr_equal(wifi->peer, c->src);
	return c->wire_vid == c->vid && airoha_ap_wdma_action_fits(wifi, c->dst) &&
	       airoha_native_wdma_protected(wifi);
}

static bool airoha_l2_admit(const struct airoha_l2_candidate *c, unsigned long now)
{
	if (!c->br_idx || !c->in_idx || !c->out_idx || c->in_idx == c->out_idx ||
	    c->vid >= VLAN_VID_MASK || !c->path_epoch || !c->policy_epoch ||
	    !time_after(c->fdb_until, now))
		return false;
	if (!is_valid_ether_addr(c->src) || !is_valid_ether_addr(c->dst) ||
	    ether_addr_equal(c->src, c->dst))
		return false;
	return c->ip_frame && airoha_l2_action_ok(c);
}

/* Only attempted writes own slots. A new row starts disabled and must
 * be cleared on failure. Once lookup has been attempted, clearing the
 * SRAM row alone cannot release the radio identity.
 */
enum airoha_l2_owner_state {
	AIROHA_L2_OWNER_CLOSING,
	AIROHA_L2_OWNER_ACTIVE,
	AIROHA_L2_OWNER_DETACHED,
};

/* A replacement key completes a key revocation. A station revocation
 * requires removal even when the forwarding engine has stopped.
 */
enum airoha_l2_radio_lifetime {
	AIROHA_L2_RADIO_CURRENT,
	AIROHA_L2_RADIO_KEY_REVOKED,
	AIROHA_L2_RADIO_REVOKED,
	AIROHA_L2_RADIO_COMPLETED,
};

struct airoha_l2_owner {
	struct airoha_l2_candidate scope;
	struct airoha_foe_entry post;
	u64 cookie;
	u32 slot;
	enum airoha_l2_owner_state state;
	bool lookup_attempted;
	u8 radio_state;
};

static bool airoha_l2_owner_radio_complete_allowed(const struct airoha_l2_owner *o,
						   bool station_removed)
{
	return o->radio_state == AIROHA_L2_RADIO_COMPLETED ||
	       o->radio_state == AIROHA_L2_RADIO_KEY_REVOKED ||
	       (station_removed && o->radio_state == AIROHA_L2_RADIO_REVOKED);
}

static bool airoha_l2_same_station(const struct airoha_l2_candidate *a,
				   const struct airoha_l2_candidate *b)
{
	if (!airoha_l2_same_path(a, b) || a->ip_frame != b->ip_frame || a->wifi.wcid != b->wifi.wcid ||
	    a->wifi.idx != b->wifi.idx || a->wifi.bss != b->wifi.bss ||
	    !ether_addr_equal(a->wifi.peer, b->wifi.peer))
		return false;
	if (a->upstream)
		return airoha_l2_same_rx(&a->wifi.rx, &b->wifi.rx);
	return a->wifi.native_bridge_ok && b->wifi.native_bridge_ok &&
	       a->wifi.queue == b->wifi.queue &&
	       a->wifi.native_protected_radio == b->wifi.native_protected_radio &&
	       a->wifi.native_key_idx == b->wifi.native_key_idx;
}

static bool airoha_l2_learned_key(const struct airoha_foe_entry *learned, const u8 *src,
				  const u8 *dst, u16 vid)
{
	const struct airoha_native_l2 *n = &learned->native_l2;

	return airoha_l2_is_learned(learned) && n->in_vlan == vid &&
	       n->dmac_hi == get_unaligned_be32(dst) && n->dmac_lo == get_unaligned_be16(dst + 4) &&
	       n->smac_hi == get_unaligned_be32(src) && n->smac_lo == get_unaligned_be16(src + 4);
}

struct airoha_l2_sample {
	struct airoha_l2_candidate observed;
	struct airoha_foe_entry learned;
	u64 cookie;
	u32 slot;
};

/* Keep the 20-byte hardware key and bit 30 intact. */
static int airoha_l2_encode(struct airoha_foe_entry *post, const struct airoha_foe_entry *old,
			    const struct airoha_l2_candidate *c, u32 ts)
{
	const struct airoha_wdma_info *wifi = &c->wifi;
	struct airoha_native_l2 *n = &post->native_l2;

	if (post == old || ts > FIELD_MAX(AIROHA_FOE_IB1_BIND_TIMESTAMP) ||
	    !airoha_l2_action_ok(c) || !airoha_l2_learned_key(old, c->src, c->dst, c->wire_vid))
		return -EOPNOTSUPP;

	memset(post, 0, sizeof(*post));
	memcpy(n, &old->native_l2, AIROHA_L2_KEY_LEN);
	post->ib1 = FIELD_PREP(AIROHA_FOE_IB1_BIND_STATE, AIROHA_FOE_STATE_BIND) |
		    FIELD_PREP(AIROHA_FOE_IB1_BIND_PACKET_TYPE, PPE_PKT_TYPE_BRIDGE) |
		    FIELD_PREP(AIROHA_FOE_IB1_BIND_TIMESTAMP, ts) |
		    (old->ib1 & AIROHA_FOE_IB1_BIND_UDP);
	/* Both native directions retain the default shaper field. */
	n->data = FIELD_PREP(AIROHA_FOE_SHAPER_ID, 0x7f);
	n->ib2 = FIELD_PREP(AIROHA_FOE_IB2_PORT_AG, 0x1f);
	if (c->upstream) {
		/* Upload goes directly to LAN GDM4, without QDMA QoS. */
		n->ib2 |= FIELD_PREP(AIROHA_FOE_IB2_PSE_PORT, FE_PSE_PORT_GDM4);
		if (c->vid) {
			post->ib1 |= FIELD_PREP(AIROHA_FOE_IB1_BIND_VLAN_LAYER, 1) |
				     FIELD_PREP(AIROHA_FOE_IB1_BIND_VPM, 1);
			n->vlan1 = c->vid;
		}
	} else {
		n->data |= FIELD_PREP(AIROHA_FOE_ACTDP, wifi->bss);
		n->ib2 |= FIELD_PREP(AIROHA_FOE_IB2_NBQ, wifi->idx) |
			  FIELD_PREP(AIROHA_FOE_IB2_PSE_PORT, FE_PSE_PORT_CDM4);
		n->etype = FIELD_PREP(AIROHA_FOE_MAC_WDMA_BAND, wifi->idx) |
			   FIELD_PREP(AIROHA_FOE_MAC_WDMA_WCID, wifi->wcid);
	}
	return 0;
}

static bool airoha_l2_owner_relearn_key(const struct airoha_l2_owner *o,
					const struct airoha_foe_entry *learned)
{
	return o->radio_state == AIROHA_L2_RADIO_CURRENT &&
	       (o->state == AIROHA_L2_OWNER_ACTIVE || o->state == AIROHA_L2_OWNER_DETACHED) &&
	       o->cookie && o->lookup_attempted &&
	       airoha_l2_learned_key(learned, o->scope.src, o->scope.dst, o->scope.wire_vid) &&
	       airoha_l2_same_key(&o->post, learned);
}

static bool airoha_l2_owner_same_post(const struct airoha_l2_owner *o,
				      const struct airoha_foe_entry *post)
{
	return !((post->ib1 ^ o->post.ib1) & ~AIROHA_FOE_IB1_BIND_TIMESTAMP) &&
	       !memcmp(&post->native_l2, &o->post.native_l2, sizeof(post->native_l2));
}

/* A new AP PVID changes the wired output tag but not the WLAN key. */
static bool airoha_l2_rebind_path(const struct airoha_l2_owner *o,
				  const struct airoha_l2_candidate *fresh)
{
	struct airoha_l2_candidate prior = o->scope;

	if (prior.vid != fresh->vid) {
		if (o->state != AIROHA_L2_OWNER_DETACHED ||
		    o->radio_state != AIROHA_L2_RADIO_CURRENT || !prior.upstream ||
		    prior.wire_vid || !prior.vid || !fresh->vid || prior.vid >= VLAN_VID_MASK ||
		    fresh->vid >= VLAN_VID_MASK)
			return false;
		prior.vid = fresh->vid;
	}
	return airoha_l2_same_station(&prior, fresh);
}

static bool airoha_l2_rebind_post(const struct airoha_l2_owner *o,
				  const struct airoha_l2_candidate *fresh,
				  const struct airoha_foe_entry *post)
{
	struct airoha_foe_entry prior;

	if (!airoha_l2_rebind_path(o, fresh))
		return false;
	if (o->scope.vid == fresh->vid)
		return airoha_l2_owner_same_post(o, post);
	if (o->post.native_l2.vlan1 != o->scope.vid || post->native_l2.vlan1 != fresh->vid)
		return false;
	prior = *post;
	prior.native_l2.vlan1 = o->scope.vid;
	return airoha_l2_owner_same_post(o, &prior);
}

#define AIROHA_NATIVE_WINDOW_ACK_US 5000
#define AIROHA_NATIVE_WINDOW_SENTINELS 8

struct airoha_native_window_anchor {
	struct airoha_foe_entry sentinel;
	u16 slot, sentinel_slot;
};

/* BUSY can change while both lookup enables are clear. */
static void airoha_native_window_pin_config(struct airoha_ppe *ppe)
{
	struct airoha_native_window *d = &ppe->native_window;
	const u32 en = PPE_SRAM_TABLE_EN_MASK | PPE_DRAM_TABLE_EN_MASK;
	unsigned int i;

	lockdep_assert_held(&airoha_ppe_lock);
	for (i = 0; i < AIROHA_L2_PPE_COUNT; i++) {
		d->frozen_hash[i] = airoha_fe_rr(ppe->eth, REG_PPE_TB_HASH_CFG(i)) & ~en;
		d->frozen_table[i] = airoha_fe_rr(ppe->eth, REG_PPE_TB_CFG(i));
		d->frozen_flow[i] = airoha_fe_rr(ppe->eth, REG_PPE_PPE_FLOW_CFG(i));
		d->frozen_global[i] = airoha_fe_rr(ppe->eth, REG_PPE_GLO_CFG(i)) &
				      ~PPE_GLO_CFG_BUSY_MASK;
	}
	d->frozen_valid = true;
}

static bool airoha_native_window_config_stable(struct airoha_ppe *ppe)
{
	struct airoha_native_window *d = &ppe->native_window;
	unsigned int i;

	if (!d->frozen_valid)
		return false;
	for (i = 0; i < AIROHA_L2_PPE_COUNT; i++)
		if (airoha_fe_rr(ppe->eth, REG_PPE_TB_HASH_CFG(i)) != d->frozen_hash[i] ||
		    airoha_fe_rr(ppe->eth, REG_PPE_TB_CFG(i)) != d->frozen_table[i] ||
		    airoha_fe_rr(ppe->eth, REG_PPE_PPE_FLOW_CFG(i)) != d->frozen_flow[i] ||
		    (airoha_fe_rr(ppe->eth, REG_PPE_GLO_CFG(i)) & ~PPE_GLO_CFG_BUSY_MASK) !=
			    d->frozen_global[i])
			return false;
	return true;
}

enum airoha_native_window_hw {
	AIROHA_WINDOW_HW_IDLE,
	AIROHA_WINDOW_HW_BUSY,
	AIROHA_WINDOW_HW_LOOKUP,
};

static unsigned int airoha_native_window_hw_state(struct airoha_ppe *ppe)
{
	const u32 en = PPE_SRAM_TABLE_EN_MASK | PPE_DRAM_TABLE_EN_MASK;
	bool busy = false;
	int i;

	for (i = 0; i < AIROHA_L2_PPE_COUNT; i++) {
		if (airoha_fe_rr(ppe->eth, REG_PPE_TB_HASH_CFG(i)) & en)
			return AIROHA_WINDOW_HW_LOOKUP;
		busy |= !!(airoha_fe_rr(ppe->eth, REG_PPE_GLO_CFG(i)) & PPE_GLO_CFG_BUSY_MASK);
	}
	return busy ? AIROHA_WINDOW_HW_BUSY : AIROHA_WINDOW_HW_IDLE;
}

static bool airoha_native_window_slot(struct airoha_ppe *ppe, u16 slot)
{
	u32 shift, expected = PPE_SRAM_NUM_ENTRIES;
	int stats;

	shift = FIELD_GET(PPE_SRAM_TB_NUM_ENTRY_MASK, airoha_fe_rr(ppe->eth, REG_PPE_TB_CFG(0)));
	stats = airoha_ppe_get_num_stats_entries(ppe);
	if (stats > 0) {
		if ((u32)stats >= expected)
			return false;
		expected -= stats;
	}
	return shift <= 3 && (1024U << shift) == expected && slot < expected;
}

/* A command ACK can precede the end of a BUSY pulse. A lookup enable
 * during either wait ends the transaction immediately.
 */
static bool airoha_l2_wait_idle(struct airoha_ppe *ppe, unsigned int state)
{
	int err;

	if (state == AIROHA_WINDOW_HW_BUSY) {
		err = read_poll_timeout_atomic(airoha_native_window_hw_state, state,
					       state != AIROHA_WINDOW_HW_BUSY, 10,
					       AIROHA_NATIVE_WINDOW_ACK_US, false, ppe);
		if (err)
			return false;
	}
	return state == AIROHA_WINDOW_HW_IDLE;
}

static bool airoha_native_window_frozen(struct airoha_ppe *ppe, u16 slot)
{
	unsigned int state;

	lockdep_assert_held(&flow_offload_mutex);
	lockdep_assert_held(&airoha_ppe_lock);
	if (!ppe->l2_window || !airoha_ap_classifier_target(ppe->eth) || !ppe->invalidating ||
	    ppe->stopping || ppe->sram_cmd_pending || ppe->lookup_quarantined ||
	    !airoha_native_window_slot(ppe, slot))
		return false;

	state = airoha_native_window_hw_state(ppe);
	if (state == AIROHA_WINDOW_HW_LOOKUP || !airoha_native_window_config_stable(ppe) ||
	    !airoha_l2_wait_idle(ppe, state))
		return false;

	/* Recheck after the wait. Reading the table configuration can race
	 * another BUSY pulse, so allow one more bounded wait.
	 */
	return airoha_native_window_slot(ppe, slot) &&
	       airoha_l2_wait_idle(ppe, airoha_native_window_hw_state(ppe)) &&
	       airoha_native_window_slot(ppe, slot) && airoha_native_window_config_stable(ppe);
}

/* Bank 0 either echoes the slot and direction or returns zero. A read
 * of slot zero cannot distinguish the two modes.
 */
bool airoha_l2_sram_ack(struct airoha_native_window *d, u32 cmd, u32 val)
{
	const u32 mask = PPE_SRAM_CTRL_ENTRY_MASK | PPE_SRAM_CTRL_WR_MASK;
	u32 expected = cmd & mask, echoed = val & mask;

	if (!d->echo_mode && expected) {
		if (echoed && echoed != expected)
			return false;
		d->echo_mode = echoed ? 1 : 2;
	}

	return echoed == (d->echo_mode == 2 ? 0 : expected);
}

static int airoha_native_window_command(struct airoha_ppe *ppe, u16 slot, bool wr)
{
	struct airoha_native_window *d = &ppe->native_window;
	u32 cmd = FIELD_PREP(PPE_SRAM_CTRL_ENTRY_MASK, slot) | PPE_SRAM_CTRL_REQ_MASK;
	u32 val;
	int err = 0;

	if (!airoha_native_window_frozen(ppe, slot) || (wr && !d->echo_mode))
		return -ESTALE;
	if (wr)
		cmd |= PPE_SRAM_CTRL_WR_MASK;
	airoha_fe_wr(ppe->eth, REG_PPE_RAM_CTRL(0), cmd);
	val = airoha_fe_rr(ppe->eth, REG_PPE_RAM_CTRL(0));
	if (!(val & PPE_SRAM_CTRL_ACK_MASK))
		err = read_poll_timeout_atomic(airoha_fe_rr, val, val & PPE_SRAM_CTRL_ACK_MASK, 10,
					       AIROHA_NATIVE_WINDOW_ACK_US, false, ppe->eth,
					       REG_PPE_RAM_CTRL(0));
	if (err)
		d->pending_cmd = cmd; /* REQ distinguishes a read of slot zero. */
	else if (!airoha_l2_sram_ack(d, cmd, val))
		err = -EIO;
	if (err)
		airoha_ppe_sram_failed(ppe, slot, wr, err);
	return err;
}

static int airoha_native_window_read(struct airoha_ppe *ppe, u16 slot, struct airoha_foe_entry *row)
{
	u32 words[sizeof(*row) / sizeof(u32)];
	unsigned int i;
	int err;

	static_assert(sizeof(*row) == 80);
	err = airoha_native_window_command(ppe, slot, false);
	if (err)
		return err;
	for (i = 0; i < ARRAY_SIZE(words); i++)
		words[i] = airoha_fe_rr(ppe->eth, REG_PPE_RAM_ENTRY(0, i));
	memcpy(row, words, sizeof(words));
	return 0;
}

/* Use a distinct INVALID slot for readback. Never write this slot. */
static int airoha_native_window_sentinel(struct airoha_ppe *ppe, u16 slot,
					 const struct airoha_foe_entry *owned,
					 struct airoha_native_window_anchor *a)
{
	unsigned int i;
	int err;

	a->slot = slot;
	for (i = 0; i < AIROHA_NATIVE_WINDOW_SENTINELS; i++) {
		a->sentinel_slot = slot ^ BIT(i);
		err = airoha_native_window_read(ppe, a->sentinel_slot, &a->sentinel);
		if (err)
			return err;
		if (FIELD_GET(AIROHA_FOE_IB1_BIND_STATE, a->sentinel.ib1) ==
			    AIROHA_FOE_STATE_INVALID &&
		    memcmp(owned, &a->sentinel, sizeof(*owned)))
			return 0;
	}
	return -ENOSPC;
}

/* Read a distinct row first so stale data cannot pass verification. */
static int airoha_native_window_readback(struct airoha_ppe *ppe, u16 slot,
					 const struct airoha_native_window_anchor *a,
					 struct airoha_foe_entry *row)
{
	struct airoha_foe_entry witness;
	int err;

	if (slot != a->slot || a->sentinel_slot == slot)
		return -EINVAL;
	err = airoha_native_window_read(ppe, a->sentinel_slot, &witness);
	if (err)
		return err;
	if (memcmp(&witness, &a->sentinel, sizeof(witness)))
		return -EIO;
	err = airoha_native_window_read(ppe, slot, row);
	if (err)
		return err;
	return memcmp(row, &witness, sizeof(*row)) ? 0 : -EIO;
}

/* One worker owns the table window. QUEUED can be cancelled while
 * waiting for idle. During PUBLISH a notifier must abort the transaction.
 * DETACH retires selected rows. STOP is the fallback for an unknown
 * change. If any row was exposed, HOLD keeps lookup off until teardown.
 */
enum airoha_l2_phase {
	L2_IDLE,
	L2_QUEUED,
	L2_PUBLISH,
	L2_DETACH,
	L2_STOP,
	L2_HOLD,
	L2_QUARANTINE,
};

struct airoha_l2_hw {
	struct airoha_ppe *ppe;
	u32 prior_hash[AIROHA_L2_PPE_COUNT];
	u64 next_cookie, window_cookie;
	enum airoha_l2_phase phase;
	bool idle_ready, radio_reset_pending;
	struct airoha_l2_sample sample; /* cookie zero for a first bind */
	DECLARE_BITMAP(reserved, PPE_SRAM_NUM_ENTRIES);
	struct airoha_l2_owner owner[];
};

static struct airoha_l2_hw *airoha_l2_hw_alloc(struct airoha_ppe *ppe)
{
	struct airoha_l2_hw *hw;

	hw = kvzalloc(struct_size(hw, owner, PPE_SRAM_NUM_ENTRIES), GFP_KERNEL);
	if (hw)
		hw->ppe = ppe;
	return hw;
}

/* A revoked action still owns its peer address and WCID until completion. */
static bool airoha_l2_hw_revoked_alias_locked(const struct airoha_l2_hw *hw,
					      const struct airoha_l2_candidate *c)
{
	unsigned long i;

	lockdep_assert_held(&airoha_ppe_lock);
	for_each_set_bit(i, hw->reserved, PPE_SRAM_NUM_ENTRIES) {
		const struct airoha_l2_owner *o = &hw->owner[i];

		if (o->radio_state != AIROHA_L2_RADIO_CURRENT &&
		    (o->scope.wifi.wcid == c->wifi.wcid ||
		     ether_addr_equal(o->scope.wifi.peer, c->wifi.peer)))
			return true;
	}
	return false;
}

struct airoha_l2_hint {
	struct net_device_path_mtk_rx rx;
	u8 src[ETH_ALEN], dst[ETH_ALEN];
	u32 ingress, npu_generation;
	u16 wire_vid;
	bool ip_frame;
	struct airoha_foe_entry learned;
	u64 path_epoch, policy_epoch;
};

struct airoha_l2_queue_slot {
	struct airoha_l2_hint hint;
	bool processing;
};

struct airoha_l2_queue {
	struct airoha_ppe *ppe;
	struct delayed_work work;
	struct airoha_l2_hw *hw;
	struct notifier_block policy_nb;
	DECLARE_BITMAP(pending, PPE_SRAM_NUM_ENTRIES);
	unsigned int next;
	struct airoha_l2_queue_slot slot[];
};

/* A completed radio lifetime permits verified STOP retirement, but still
 * counts as exposed for the existing quarantined-provider recovery gate.
 */
static bool airoha_l2_exposed(const struct airoha_l2_hw *hw, bool retired_ok)
{
	unsigned long slot;

	lockdep_assert_held(&airoha_ppe_lock);
	for_each_set_bit(slot, hw->reserved, PPE_SRAM_NUM_ENTRIES)
		if (hw->owner[slot].lookup_attempted &&
		    (!retired_ok || hw->owner[slot].radio_state != AIROHA_L2_RADIO_COMPLETED))
			return true;
	return false;
}

/* Disable both lookups synchronously, including in an atomic notifier.
 * Only the worker waits for idle. Save the original enables just once.
 */
static int airoha_l2_freeze(struct airoha_l2_hw *hw)
{
	struct airoha_ppe *ppe = hw->ppe;
	int i, err;

	lockdep_assert_held(&airoha_ppe_lock);
	if (hw->phase == L2_QUARANTINE)
		return -EIO;
	if (!ppe->l2_window) {
		if (ppe->invalidating || ppe->stopping ||
		    ppe->lookup_quarantined || ppe->sram_cmd_pending)
			return -EBUSY;
		if (hw->window_cookie == U64_MAX)
			return -EOVERFLOW;
		hw->window_cookie++;
		for (i = 0; i < AIROHA_L2_PPE_COUNT; i++)
			hw->prior_hash[i] = airoha_fe_rr(ppe->eth, REG_PPE_TB_HASH_CFG(i));
		airoha_native_window_pin_config(ppe);
		ppe->native_window.echo_mode = 0;
		ppe->invalidating = true;
		ppe->l2_window = true;
		hw->idle_ready = false;
	}
	err = airoha_ppe_disable_tables(ppe);
	if (err)
		airoha_ppe_quarantine_tables(ppe);
	return err;
}

static int airoha_l2_stop(struct airoha_l2_hw *hw)
{
	unsigned long slot;
	int err;

	/* Verify both banks are off without disturbing quarantined owners. */
	if (hw->phase == L2_QUARANTINE)
		return airoha_ppe_disable_tables(hw->ppe);
	if (hw->phase == L2_IDLE && bitmap_empty(hw->reserved, PPE_SRAM_NUM_ENTRIES))
		return 0;
	err = airoha_l2_freeze(hw);
	if (err) {
		airoha_ppe_quarantine_tables(hw->ppe);
		return err;
	}
	hw->phase = L2_STOP;
	for_each_set_bit(slot, hw->reserved, PPE_SRAM_NUM_ENTRIES)
		if (hw->owner[slot].state == AIROHA_L2_OWNER_ACTIVE)
			hw->owner[slot].state = AIROHA_L2_OWNER_CLOSING;
	return 0;
}

static bool airoha_l2_window_ready(struct airoha_l2_hw *hw, u32 slot)
{
	return hw->phase != L2_QUARANTINE && hw->idle_ready &&
	       airoha_l2_classifier_ready_locked(hw->ppe) &&
	       airoha_native_window_frozen(hw->ppe, slot);
}

static bool airoha_l2_current(struct airoha_l2_hw *hw, const struct airoha_l2_candidate *c)
{
	struct airoha_ppe *ppe = hw->ppe;

	return !net_ap_native_policy_busy(&init_net) && c->path_epoch == ppe->l2_path_epoch &&
	       c->policy_epoch == net_ap_native_policy_generation(&init_net) &&
	       c->npu_generation == ppe->l2_parser_generation &&
	       airoha_l2_classifier_ready_locked(ppe) &&
	       !airoha_l2_hw_revoked_alias_locked(hw, c);
}

/* The PPE lock serializes software changes with both enable writes.
 * Firmware faults and FDB expiry can still race the register accesses.
 */
static int airoha_l2_restore(struct airoha_l2_hw *hw, struct airoha_l2_owner *bind)
{
	const u32 en = PPE_SRAM_TABLE_EN_MASK | PPE_DRAM_TABLE_EN_MASK;
	struct airoha_ppe *ppe = hw->ppe;
	int i;

	if (!airoha_l2_window_ready(hw, hw->sample.slot))
		goto fail;
	if (bind) {
		if (!airoha_l2_current(hw, &bind->scope) ||
		    !time_after(bind->scope.fdb_until, jiffies))
			return -ESTALE;
		bind->lookup_attempted = true;
	}
	for (i = 0; i < AIROHA_L2_PPE_COUNT; i++) {
		u32 reg = REG_PPE_TB_HASH_CFG(i);

		airoha_fe_rmw(ppe->eth, reg, en, hw->prior_hash[i] & en);
		if (airoha_fe_rr(ppe->eth, reg) != hw->prior_hash[i])
			goto fail;
	}
	if (!airoha_l2_classifier_ready_locked(ppe))
		goto fail;
	ppe->native_window.frozen_valid = false;
	ppe->l2_window = false;
	ppe->invalidating = false;
	hw->idle_ready = false;
	hw->phase = L2_IDLE;
	if (bind) {
		if (!time_after(bind->scope.fdb_until, jiffies))
			return -ESTALE;
		bind->state = AIROHA_L2_OWNER_ACTIVE;
	}
	return 0;
fail:
	airoha_ppe_quarantine_tables(ppe);
	return -EIO;
}

/* Always bracket reads and writes with a distinct INVALID row. */
static int airoha_l2_read(struct airoha_l2_hw *hw, u32 slot, struct airoha_foe_entry *row,
			  struct airoha_native_window_anchor *anchor)
{
	struct airoha_ppe *ppe = hw->ppe;
	struct airoha_foe_entry verify;
	int err;

	if (!airoha_l2_window_ready(hw, slot))
		return -ESTALE;
	err = airoha_native_window_read(ppe, slot, row);
	if (!err)
		err = airoha_native_window_sentinel(ppe, slot, row, anchor);
	if (!err)
		err = airoha_native_window_readback(ppe, slot, anchor, &verify);
	return err ?: (memcmp(&verify, row, sizeof(*row)) ? -ESTALE : 0);
}

/* The only writes are the owner's exact action and that action with
 * IB1 cleared. Write the state word last and verify all 80 bytes.
 */
static int airoha_l2_write(struct airoha_l2_hw *hw, struct airoha_l2_owner *o, bool bind,
			   const struct airoha_native_window_anchor *anchor)
{
	struct airoha_ppe *ppe = hw->ppe;
	struct airoha_foe_entry verify;
	u32 words[sizeof(o->post) / sizeof(u32)];
	unsigned int i;
	int err;

	if (!airoha_l2_window_ready(hw, o->slot) || !ppe->native_window.echo_mode)
		return -ESTALE;
	memcpy(words, &o->post, sizeof(words));
	if (!bind)
		words[0] = 0;
	for (i = 1; i < ARRAY_SIZE(words); i++)
		airoha_fe_wr(ppe->eth, REG_PPE_RAM_ENTRY(0, i), words[i]);
	airoha_fe_wr(ppe->eth, REG_PPE_RAM_ENTRY(0, 0), words[0]);
	/* Publish the payload before the SRAM write request. */
	wmb();
	err = airoha_native_window_command(ppe, o->slot, true);
	if (!err)
		err = airoha_native_window_readback(ppe, o->slot, anchor, &verify);
	return err ?: (memcmp(words, &verify, sizeof(words)) ? -EIO : 0);
}

/* A queued observation is not an owner. The single worker can only have
 * one outstanding publication while both PPEs are stopped.
 */
static int airoha_l2_begin(struct airoha_l2_hw *hw, const struct airoha_l2_candidate *c,
			   u32 slot, const struct airoha_foe_entry *learned)
{
	u64 cookie = 0;
	int err;

	if (hw->phase != L2_IDLE || slot >= PPE_SRAM_NUM_ENTRIES ||
	    !airoha_l2_admit(c, jiffies) || !airoha_l2_current(hw, c) ||
	    !airoha_native_window_slot(hw->ppe, slot))
		return -EOPNOTSUPP;
	if (test_bit(slot, hw->reserved)) {
		const struct airoha_l2_owner *o = &hw->owner[slot];

		if (o->slot != slot || !airoha_l2_owner_relearn_key(o, learned) ||
		    !airoha_l2_rebind_path(o, c)) {
			if (o->state != AIROHA_L2_OWNER_DETACHED)
				airoha_l2_stop(hw);
			return -ESTALE;
		}
		cookie = o->cookie;
	} else if (hw->next_cookie == U64_MAX) {
		return -EOVERFLOW;
	}
	err = airoha_l2_freeze(hw);
	if (err)
		return err;
	hw->sample = (struct airoha_l2_sample) {
		.observed = *c, .learned = *learned, .cookie = cookie, .slot = slot,
	};
	hw->phase = L2_QUEUED;
	return -EINPROGRESS;
}

/* Revalidate on both sides of the SRAM update. A notifier can stop the
 * publication during either station lookup. Never extend the FDB snapshot.
 */
static bool airoha_l2_recheck(struct airoha_l2_hw *hw, struct airoha_l2_candidate *c)
{
	struct airoha_l2_candidate fresh;
	int err;

	spin_unlock_bh(&airoha_ppe_lock);
	err = airoha_l2_resolve(hw->ppe, c->in_idx, c->src, c->dst, c->wire_vid,
				c->upstream ? &c->wifi.rx : NULL, true, &fresh);
	spin_lock_bh(&airoha_ppe_lock);
	if (err || hw->phase != L2_PUBLISH)
		return false;
	fresh.ip_frame = c->ip_frame;
	if (time_before(fresh.fdb_until, c->fdb_until))
		c->fdb_until = fresh.fdb_until;
	return airoha_l2_same_station(c, &fresh) && airoha_l2_admit(c, jiffies) &&
	       airoha_l2_current(hw, c);
}

static int airoha_l2_stage(struct airoha_l2_hw *hw, const struct airoha_l2_candidate *c)
{
	const struct airoha_l2_sample *s = &hw->sample;
	struct airoha_l2_owner *o = &hw->owner[s->slot];
	struct airoha_native_window_anchor anchor;
	struct airoha_foe_entry row, post;
	int err;

	err = airoha_l2_read(hw, s->slot, &row, &anchor);
	if (err)
		return err;
	if (!airoha_l2_admit(c, jiffies) || !airoha_l2_same_station(c, &s->observed) ||
	    !time_after(s->observed.fdb_until, jiffies) ||
	    !airoha_l2_is_learned(&s->learned) ||
	    !!s->cookie != !!test_bit(s->slot, hw->reserved))
		return -ESTALE;
	if (s->cookie) {
		if (o->slot != s->slot || o->cookie != s->cookie ||
		    !airoha_l2_owner_relearn_key(o, &s->learned))
			return -ESTALE;
		/* A delayed hint can refer to an already bound action. */
		if (o->state == AIROHA_L2_OWNER_ACTIVE && airoha_l2_owner_same_post(o, &row) &&
		    airoha_l2_same_station(&o->scope, c)) {
			o->scope = *c;
			return 0;
		}
	}
	if (!airoha_l2_same_key(&row, &s->learned) ||
	    airoha_l2_encode(&post, &row, c, airoha_ppe_get_timestamp(hw->ppe)) ||
	    (s->cookie && !airoha_l2_rebind_post(o, c, &post)))
		return -ESTALE;

	/* Even a failed write may have reached SRAM. Preserve any previous
	 * exposure on rebind and own the new action before issuing the write.
	 */
	if (!s->cookie) {
		*o = (struct airoha_l2_owner){ .slot = s->slot, .cookie = ++hw->next_cookie };
		__set_bit(s->slot, hw->reserved);
	}
	o->state = AIROHA_L2_OWNER_CLOSING;
	o->scope = *c;
	o->post = post;
	return airoha_l2_write(hw, o, true, &anchor);
}

/* No notifier precedes an expired learn. In that case the surviving
 * active rows must still have live FDB entries before we resume lookup.
 */
static int airoha_l2_resume(struct airoha_l2_hw *hw, bool expired)
{
	struct airoha_ppe *ppe = hw->ppe;
	u64 policy = net_ap_native_policy_generation(&init_net);
	unsigned long i;

	if (net_ap_native_policy_busy(&init_net))
		return -EAGAIN;
	for_each_set_bit(i, hw->reserved, PPE_SRAM_NUM_ENTRIES) {
		const struct airoha_l2_owner *o = &hw->owner[i];

		if (o->scope.path_epoch != ppe->l2_path_epoch || o->scope.policy_epoch != policy ||
		    o->scope.npu_generation != ppe->l2_parser_generation || !o->cookie ||
		    o->slot != i || !o->lookup_attempted ||
		    o->radio_state == AIROHA_L2_RADIO_COMPLETED)
			return airoha_l2_stop(hw);
		if (o->state == AIROHA_L2_OWNER_DETACHED)
			continue;
		if (o->state != AIROHA_L2_OWNER_ACTIVE || o->radio_state != AIROHA_L2_RADIO_CURRENT ||
		    (expired && !airoha_l2_admit(&o->scope, jiffies)))
			return airoha_l2_stop(hw);
	}
	return airoha_l2_restore(hw, NULL);
}

static void airoha_l2_publish(struct airoha_l2_hw *hw)
{
	struct airoha_l2_candidate c = hw->sample.observed;
	struct airoha_l2_owner *o = &hw->owner[hw->sample.slot];

	hw->phase = L2_PUBLISH;
	if (!airoha_l2_current(hw, &c))
		goto stop;
	if (!time_after(c.fdb_until, jiffies) || !airoha_l2_recheck(hw, &c) ||
	    airoha_l2_stage(hw, &c)) {
		/* If no write was attempted, a failed first bind only discards
		 * the sample. A failed rebind may have exposed a previous row.
		 */
		if (hw->phase == L2_PUBLISH && !hw->sample.cookie &&
		    !test_bit(hw->sample.slot, hw->reserved) && airoha_l2_current(hw, &c) &&
		    !airoha_l2_resume(hw, !time_after(c.fdb_until, jiffies)))
			return;
		goto stop;
	}
	if (airoha_l2_recheck(hw, &o->scope) && !airoha_l2_restore(hw, o))
		return;
stop:
	if (hw->phase != L2_QUARANTINE)
		airoha_l2_stop(hw);
}

/* Retire at most one row per invocation. On an unknown change, even an
 * idle FE does not prove that the radio has released its references.
 */
static int airoha_l2_retire(struct airoha_l2_hw *hw)
{
	struct airoha_ppe *ppe = hw->ppe;
	struct airoha_native_window_anchor anchor;
	struct airoha_foe_entry row;
	unsigned long i;
	bool stop = hw->phase == L2_STOP;
	bool retired = false;

	if (stop && airoha_l2_exposed(hw, true)) {
		hw->phase = L2_HOLD;
		return 0;
	}
	for_each_set_bit(i, hw->reserved, PPE_SRAM_NUM_ENTRIES) {
		struct airoha_l2_owner *o = &hw->owner[i];
		bool done = o->radio_state == AIROHA_L2_RADIO_COMPLETED;
		u32 state;

		if (!stop && o->state != AIROHA_L2_OWNER_CLOSING && !done)
			continue;
		if (retired)
			return 0;
		if (o->scope.npu_generation != ppe->l2_parser_generation ||
		    o->slot != i || !o->cookie || (!stop && !o->lookup_attempted) ||
		    (o->state != AIROHA_L2_OWNER_CLOSING && o->state != AIROHA_L2_OWNER_DETACHED))
			goto fail;
		hw->sample.slot = i;
		if (airoha_l2_read(hw, i, &row, &anchor))
			goto fail;
		state = FIELD_GET(AIROHA_FOE_IB1_BIND_STATE, row.ib1);
		if (state != AIROHA_FOE_STATE_INVALID && state != AIROHA_FOE_STATE_UNBIND &&
		    (o->state != AIROHA_L2_OWNER_CLOSING || !airoha_l2_owner_same_post(o, &row) ||
		     airoha_l2_write(hw, o, false, &anchor)))
			goto fail;
		if (stop || done) {
			memzero_explicit(o, sizeof(*o));
			__clear_bit(i, hw->reserved);
		} else {
			o->state = AIROHA_L2_OWNER_DETACHED;
		}
		retired = true;
	}
	return stop ? airoha_l2_restore(hw, NULL) : airoha_l2_resume(hw, false);
fail:
	airoha_ppe_quarantine_tables(ppe);
	return -EIO;
}

/* Accept untagged frames and a single C-tag without PCP or DEI. */
static bool airoha_l2_frame_hint(const struct sk_buff *skb, struct airoha_l2_hint *hint)
{
	const struct ethhdr *eh;
	__be16 proto;
	u16 tci = 0;

	if (!skb->dev || !skb_mac_header_was_set(skb) ||
	    (unsigned int)skb->mac_header + ETH_HLEN > skb_tail_pointer(skb) - skb->head)
		return false;
	eh = eth_hdr(skb);
	if (!is_valid_ether_addr(eh->h_source) || !is_valid_ether_addr(eh->h_dest) ||
	    ether_addr_equal(eh->h_source, eh->h_dest))
		return false;
	proto = eh->h_proto;
	if (skb_vlan_tag_present(skb)) {
		if (skb->vlan_proto != htons(ETH_P_8021Q) || eth_type_vlan(proto))
			return false;
		tci = skb_vlan_tag_get(skb);
		if (!tci)
			return false;
	} else if (eth_type_vlan(proto)) {
		const u8 *p = (const u8 *)(eh + 1);

		if (proto != htons(ETH_P_8021Q) || p + VLAN_HLEN > skb_tail_pointer(skb))
			return false;
		tci = get_unaligned_be16(p);
		proto = get_unaligned((const __be16 *)(p + 2));
		if (!tci || eth_type_vlan(proto))
			return false;
	}
	if ((tci & ~VLAN_VID_MASK) || tci == VLAN_VID_MASK)
		return false;
	*hint = (struct airoha_l2_hint){
		.ingress = skb->dev->ifindex,
		.wire_vid = tci,
		.ip_frame = proto == htons(ETH_P_IP) || proto == htons(ETH_P_IPV6),
	};
	ether_addr_copy(hint->src, eh->h_source);
	ether_addr_copy(hint->dst, eh->h_dest);
	return !!hint->ingress;
}

static bool airoha_l2_hint_same(const struct airoha_l2_hint *a, const struct airoha_l2_hint *b)
{
	return airoha_l2_same_rx(&a->rx, &b->rx) && a->ingress == b->ingress &&
	       a->wire_vid == b->wire_vid && a->ip_frame == b->ip_frame &&
	       airoha_l2_same_key(&a->learned, &b->learned) && a->path_epoch == b->path_epoch &&
	       a->policy_epoch == b->policy_epoch && a->npu_generation == b->npu_generation &&
	       ether_addr_equal(a->src, b->src) && ether_addr_equal(a->dst, b->dst);
}

static bool airoha_l2_running(struct airoha_l2_queue *q)
{
	struct airoha_ppe *ppe = q->ppe;

	return ppe->l2 == q && !ppe->stopping && !ppe->l2_parser_stop &&
	       !q->hw->radio_reset_pending &&
	       q->hw->phase != L2_QUARANTINE && q->hw->phase != L2_HOLD;
}

static void airoha_l2_queue_again_locked(struct airoha_l2_queue *q, unsigned long delay)
{
	lockdep_assert_held(&airoha_ppe_lock);
	if (airoha_l2_running(q) &&
	    (q->hw->phase != L2_IDLE || !bitmap_empty(q->pending, PPE_SRAM_NUM_ENTRIES)))
		mod_delayed_work(system_wq, &q->work, delay);
}

/* Take the next hint. RX can replace or cancel it during station lookup. */
static void airoha_l2_learn(struct airoha_l2_queue *q)
{
	struct airoha_ppe *ppe = q->ppe;
	struct airoha_l2_candidate c;
	struct airoha_l2_hint h;
	unsigned int i;
	int err;

	i = find_next_bit(q->pending, PPE_SRAM_NUM_ENTRIES, q->next);
	if (i == PPE_SRAM_NUM_ENTRIES)
		i = find_first_bit(q->pending, PPE_SRAM_NUM_ENTRIES);
	q->next = (i + 1) % PPE_SRAM_NUM_ENTRIES;
	h = q->slot[i].hint;
	clear_bit(i, q->pending);
	if (h.path_epoch != ppe->l2_path_epoch)
		return;
	q->slot[i].processing = true;
	spin_unlock_bh(&airoha_ppe_lock);
	err = airoha_l2_resolve(ppe, h.ingress, h.src, h.dst, h.wire_vid,
				h.rx.assoc_at ? &h.rx : NULL, false, &c);
	spin_lock_bh(&airoha_ppe_lock);
	q->slot[i].processing = false;
	if (!airoha_l2_running(q) || test_bit(i, q->pending) ||
	    h.path_epoch != ppe->l2_path_epoch || !airoha_l2_hint_same(&h, &q->slot[i].hint))
		return;

	if (!err && c.path_epoch == h.path_epoch && c.npu_generation == h.npu_generation &&
	    c.policy_epoch == h.policy_epoch &&
	    c.policy_epoch == net_ap_native_policy_generation(&init_net) &&
	    !net_ap_native_policy_busy(&init_net)) {
		c.ip_frame = h.ip_frame;
		if (airoha_l2_admit(&c, jiffies)) {
			airoha_l2_begin(q->hw, &c, i, &h.learned);
			return;
		}
	}
	if (test_bit(i, q->hw->reserved) && q->hw->owner[i].state != AIROHA_L2_OWNER_DETACHED)
		airoha_l2_stop(q->hw);
}

/* The worker is the sole publisher. A notifier may cancel the queued
 * operation while we wait without locks. A reset invalidates the wait.
 */
static void airoha_l2_work(struct work_struct *work)
{
	struct airoha_l2_queue *q =
		container_of(to_delayed_work(work), struct airoha_l2_queue, work);
	struct airoha_l2_hw *hw = q->hw;
	unsigned int n;
	int err = 0;

	spin_lock_bh(&airoha_ppe_lock);
	if (!airoha_l2_running(q))
		goto out;
	if (hw->phase != L2_IDLE && !hw->idle_ready) {
		u64 cookie = hw->window_cookie;

		spin_unlock_bh(&airoha_ppe_lock);
		err = airoha_ppe_wait_idle(q->ppe);
		spin_lock_bh(&airoha_ppe_lock);
		if (!airoha_l2_running(q) || cookie != hw->window_cookie)
			goto out;
		if (err) {
			airoha_ppe_quarantine_tables(q->ppe);
			goto out;
		}
		hw->idle_ready = true;
	}

	/* Teardown may hold RTNL while waiting for this worker. */
	for (n = 0; n < 32; n++) {
		spin_unlock_bh(&airoha_ppe_lock);
		if (!rtnl_trylock())
			goto retry;
		if (!mutex_trylock(&flow_offload_mutex)) {
			rtnl_unlock();
			goto retry;
		}
		spin_lock_bh(&airoha_ppe_lock);
		if (!airoha_l2_running(q)) {
			err = -ESHUTDOWN;
		} else if (hw->phase == L2_IDLE) {
			if (!bitmap_empty(q->pending, PPE_SRAM_NUM_ENTRIES))
				airoha_l2_learn(q);
		} else if (hw->idle_ready) {
			if (hw->phase == L2_QUEUED)
				airoha_l2_publish(hw);
			else
				err = airoha_l2_retire(hw);
		}
		spin_unlock_bh(&airoha_ppe_lock);
		mutex_unlock(&flow_offload_mutex);
		rtnl_unlock();
		cond_resched();
		spin_lock_bh(&airoha_ppe_lock);
		if (err || hw->phase != L2_IDLE || bitmap_empty(q->pending, PPE_SRAM_NUM_ENTRIES))
			break;
	}
out:
	airoha_l2_queue_again_locked(q, err == -EAGAIN);
	spin_unlock_bh(&airoha_ppe_lock);
	return;
retry:
	spin_lock_bh(&airoha_ppe_lock);
	err = -EAGAIN;
	goto out;
}

static void airoha_l2_enqueue_hint_locked(struct airoha_ppe *ppe, struct airoha_l2_hint hint,
					  u32 hash)
{
	struct airoha_l2_queue *q;
	struct airoha_l2_queue_slot *s;
	struct airoha_npu *npu;

	lockdep_assert_held(&airoha_ppe_lock);
	q = ppe->l2;
	if (!q || q->hw->radio_reset_pending || ppe->invalidating || ppe->stopping ||
	    ppe->lookup_quarantined || net_ap_native_policy_busy(&init_net))
		return;
	rcu_read_lock();
	npu = rcu_dereference(ppe->eth->npu);
	if (!npu || npu != READ_ONCE(ppe->npu) || !airoha_npu_is_online(npu)) {
		rcu_read_unlock();
		return;
	}
	hint.npu_generation = READ_ONCE(npu->generation);
	rcu_read_unlock();
	hint.path_epoch = ppe->l2_path_epoch;
	hint.policy_epoch = net_ap_native_policy_generation(&init_net);
	s = &q->slot[hash];
	if ((test_bit(hash, q->pending) || s->processing) && airoha_l2_hint_same(&s->hint, &hint))
		return;
	s->hint = hint;
	set_bit(hash, q->pending);
	airoha_l2_queue_again_locked(q, 0);
}

static int airoha_l2_prechange_locked(struct airoha_ppe *ppe)
{
	struct airoha_l2_queue *q = ppe->l2;
	int err;

	if (!q)
		return 0;
	err = airoha_l2_stop(q->hw);
	airoha_l2_queue_again_locked(q, 0);
	return err;
}

static void airoha_l2_path_changed_locked(struct airoha_ppe *ppe)
{
	lockdep_assert_held(&airoha_ppe_lock);
	if (ppe->l2_path_epoch != U64_MAX)
		ppe->l2_path_epoch++;
	airoha_l2_prechange_locked(ppe);
}

/* Called with the radio mutex held, before stopping the old NPU rings.
 * Do not publish or retire rows until the paired successful full reset.
 */
static bool airoha_l2_full_reset_pre_locked(struct airoha_ppe *ppe)
{
	struct airoha_l2_hw *hw = ppe->l2 ? ppe->l2->hw : NULL;

	lockdep_assert_held(&airoha_ppe_lock);
	if (!hw)
		return false;
	hw->radio_reset_pending = true;
	airoha_l2_path_changed_locked(ppe);
	return hw->phase == L2_STOP;
}

/* FULL_RESET_DONE describes the whole radio, not an ordinary invalidation
 * or a peer's inactivity.  Keep the original reservation until the worker
 * verifies and retires its SRAM row; never thaw a quarantined command port.
 */
static void airoha_l2_full_reset_done_locked(struct airoha_ppe *ppe)
{
	struct airoha_l2_hw *hw = ppe->l2 ? ppe->l2->hw : NULL;
	unsigned long i;

	lockdep_assert_held(&flow_offload_mutex);
	lockdep_assert_held(&airoha_ppe_lock);
	if (!hw || !hw->radio_reset_pending)
		return;
	hw->radio_reset_pending = false;
	if (hw->phase == L2_QUARANTINE)
		return;
	if (hw->phase == L2_IDLE && bitmap_empty(hw->reserved, PPE_SRAM_NUM_ENTRIES))
		goto complete;
	if ((hw->phase != L2_STOP && hw->phase != L2_HOLD) ||
	    !ppe->invalidating || !ppe->l2_window ||
	    !airoha_l2_classifier_ready_locked(ppe) ||
	    airoha_native_window_hw_state(ppe) == AIROHA_WINDOW_HW_LOOKUP ||
	    !airoha_native_window_config_stable(ppe))
		goto quarantine;
	for_each_set_bit(i, hw->reserved, PPE_SRAM_NUM_ENTRIES) {
		const struct airoha_l2_owner *o = &hw->owner[i];

		if (!o->cookie || o->slot != i ||
		    o->scope.npu_generation != ppe->l2_parser_generation ||
		    (o->state != AIROHA_L2_OWNER_CLOSING &&
		     o->state != AIROHA_L2_OWNER_DETACHED))
			goto quarantine;
	}
	if (airoha_l2_stop(hw))
		goto quarantine;
	for_each_set_bit(i, hw->reserved, PPE_SRAM_NUM_ENTRIES)
		hw->owner[i].radio_state = AIROHA_L2_RADIO_COMPLETED;
complete:
	airoha_l2_queue_again_locked(ppe->l2, 0);
	return;
quarantine:
	airoha_ppe_quarantine_tables(ppe);
}

enum l2_change_kind {
	L2_DOMAIN, L2_POLICY, L2_VLAN_PRE, L2_VLAN_POST,
	L2_FDB, L2_FDB_VID, L2_AGED, L2_FORWARDING,
	L2_REVOKE, L2_KEY_PRE, L2_KEY_INSTALLED, L2_REMOVED,
};

struct l2_change {
	enum l2_change_kind kind;
	const u8 *addr;
	int wcid;
	u32 br_idx;
	u16 vid, slot;
};

static bool l2_peer_match(const struct airoha_l2_candidate *c, const struct l2_change *e)
{
	return ether_addr_equal(e->addr, c->wifi.peer) &&
	       (e->wcid < 0 || e->wcid == c->wifi.wcid);
}

static bool l2_peer_alias(const struct airoha_l2_candidate *c, const struct l2_change *e)
{
	return ether_addr_equal(e->addr, c->wifi.peer) || e->wcid == c->wifi.wcid;
}

static bool l2_matches(const struct airoha_l2_candidate *c, u32 slot, const struct l2_change *e)
{
	if (e->br_idx && c->br_idx != e->br_idx)
		return false;

	switch (e->kind) {
	case L2_AGED:
		return e->slot == slot;
	case L2_FDB_VID:
		if (c->vid != e->vid)
			return false;
		fallthrough;
	case L2_FDB:
	case L2_FORWARDING:
	case L2_REVOKE:
		return ether_addr_equal(e->addr, c->src) || ether_addr_equal(e->addr, c->dst) ||
		       (e->kind == L2_REVOKE && e->wcid == c->wifi.wcid);
	case L2_KEY_PRE:
	case L2_KEY_INSTALLED:
	case L2_REMOVED:
		return l2_peer_alias(c, e);
	default:
		return true;
	}
}

/* Check the supplier without taking flow_offload_mutex in an atomic notifier. */
static bool airoha_l2_can_revoke(struct airoha_l2_hw *hw, bool policy)
{
	struct airoha_ppe *ppe = hw->ppe;
	bool frozen = hw->phase != L2_IDLE;
	struct airoha_npu *npu;
	bool online;

	if (ppe->invalidating != frozen || ppe->l2_window != frozen ||
	    !ppe->l2_path_epoch || ppe->l2_path_epoch >= U64_MAX - 1 || !ppe->ap_registered ||
	    ppe->stopping || ppe->lookup_quarantined || ppe->sram_cmd_pending ||
	    !ppe->l2_parser_ready || ppe->l2_parser_stop ||
	    ppe->l2_parser_owned != GENMASK(AIROHA_L2_PPE_COUNT - 1, 0) ||
	    net_ap_native_policy_busy(&init_net) != policy)
		return false;
	rcu_read_lock();
	npu = rcu_dereference(ppe->eth->npu);
	online = npu && npu == READ_ONCE(ppe->npu) &&
		 airoha_npu_same_boot(npu, ppe->l2_parser_generation);
	rcu_read_unlock();
	return online;
}

static bool l2_scope_valid(struct airoha_l2_hw *hw, const struct airoha_l2_candidate *c,
			   const struct l2_change *e, u64 policy)
{
	return c->br_idx && c->path_epoch == hw->ppe->l2_path_epoch &&
	       c->npu_generation == hw->ppe->l2_parser_generation &&
	       (e->kind == L2_POLICY ? c->policy_epoch && c->policy_epoch <= policy :
				       c->policy_epoch == policy) &&
	       airoha_l2_action_ok(c);
}

/* A scoped FDB or VLAN event on another bridge cannot change this path.
 * Include the in-flight sample while its station lookup drops the lock.
 */
static bool airoha_l2_bridge_disjoint(struct airoha_l2_hw *hw,
				    const struct l2_change *e, u64 epoch)
{
	const struct airoha_l2_sample *s = &hw->sample;
	bool publishing = hw->phase == L2_PUBLISH;
	bool sampled = publishing || hw->phase == L2_QUEUED;
	unsigned long i;

	if (!e->br_idx)
		return false;
	if (sampled) {
		if (s->slot >= PPE_SRAM_NUM_ENTRIES ||
		    !l2_scope_valid(hw, &s->observed, e, epoch) ||
		    s->observed.br_idx == e->br_idx ||
		    (!publishing && !!s->cookie != !!test_bit(s->slot, hw->reserved)) ||
		    (s->cookie && (!test_bit(s->slot, hw->reserved) ||
				   hw->owner[s->slot].cookie != s->cookie)))
			return false;
	}

	for_each_set_bit(i, hw->reserved, PPE_SRAM_NUM_ENTRIES) {
		const struct airoha_l2_owner *o = &hw->owner[i];

		if (!o->cookie || o->slot != i ||
		    !l2_scope_valid(hw, &o->scope, e, epoch) ||
		    o->scope.br_idx == e->br_idx)
			return false;
		if (publishing && i == s->slot) {
			if (o->scope.br_idx != s->observed.br_idx ||
			    (s->cookie ? !o->lookup_attempted :
			     o->lookup_attempted || o->state != AIROHA_L2_OWNER_CLOSING))
				return false;
			continue;
		}
		if (!o->lookup_attempted ||
		    (o->state == AIROHA_L2_OWNER_CLOSING && hw->phase != L2_DETACH))
			return false;
	}

	return sampled || !bitmap_empty(hw->reserved, PPE_SRAM_NUM_ENTRIES);
}

/* No change is committed until every reservation has been checked.
 * An alias is sufficient to revoke forwarding, never to release a WCID.
 */
static bool airoha_l2_revoke_locked(struct airoha_ppe *ppe, const struct l2_change *e)
{
	struct airoha_l2_hw *hw = ppe->l2 ? ppe->l2->hw : NULL;
	bool radio = e->kind == L2_REVOKE || e->kind == L2_KEY_PRE ||
		     e->kind == L2_KEY_INSTALLED || e->kind == L2_REMOVED;
	bool complete = e->kind == L2_KEY_INSTALLED || e->kind == L2_REMOVED;
	bool policy = e->kind == L2_POLICY;
	bool affected = false, cancel = false;
	unsigned long i;
	u64 epoch;

	lockdep_assert_held(&airoha_ppe_lock);
	if (!hw || (hw->phase != L2_IDLE && hw->phase != L2_QUEUED &&
		    hw->phase != L2_DETACH && hw->phase != L2_PUBLISH) ||
	    !airoha_l2_can_revoke(hw, policy) ||
	    (hw->phase == L2_IDLE && bitmap_empty(hw->reserved, PPE_SRAM_NUM_ENTRIES)) ||
	    (e->kind == L2_AGED && hw->phase != L2_IDLE))
		return false;

	epoch = net_ap_native_policy_generation(&init_net);
	if (airoha_l2_bridge_disjoint(hw, e, epoch))
		return true;
	if (hw->phase == L2_PUBLISH)
		return false;
	if (hw->phase == L2_QUEUED) {
		const struct airoha_l2_sample *s = &hw->sample;
		const struct airoha_l2_candidate *c = &s->observed;

		if (s->slot >= PPE_SRAM_NUM_ENTRIES ||
		    !!s->cookie != !!test_bit(s->slot, hw->reserved) ||
		    (s->cookie && hw->owner[s->slot].cookie != s->cookie))
			return false;
		if (e->br_idx && c->br_idx != e->br_idx) {
			if (!l2_scope_valid(hw, c, e, epoch))
				return false;
		} else if (radio || e->kind == L2_FORWARDING) {
			lockdep_assert_held(&flow_offload_mutex);
			if (!l2_scope_valid(hw, c, e, epoch))
				return false;
			cancel = l2_matches(c, s->slot, e);
			if (cancel && s->cookie && l2_peer_alias(c, e) && !l2_peer_match(c, e))
				return false;
		} else if (policy || e->kind == L2_DOMAIN || e->kind == L2_FDB_VID) {
			cancel = true;
		} else {
			return false;
		}
	}
	for_each_set_bit(i, hw->reserved, PPE_SRAM_NUM_ENTRIES) {
		const struct airoha_l2_owner *o = &hw->owner[i];
		const struct airoha_l2_candidate *c = &o->scope;

		if (!o->cookie || o->slot != i || !o->lookup_attempted ||
		    !l2_scope_valid(hw, c, e, epoch) ||
		    (o->state == AIROHA_L2_OWNER_CLOSING && hw->phase != L2_DETACH) ||
		    (e->kind == L2_VLAN_POST && o->state == AIROHA_L2_OWNER_ACTIVE &&
		     l2_matches(c, i, e)))
			return false;
		if (!l2_matches(c, i, e))
			continue;
		if (radio && l2_peer_alias(c, e) && o->radio_state == AIROHA_L2_RADIO_CURRENT) {
			if (!l2_peer_match(c, e) || complete)
				return false;
			if (hw->phase == L2_QUEUED)
				cancel = true;
		}
		if (o->state == AIROHA_L2_OWNER_ACTIVE ||
		    (complete && l2_peer_match(c, e) &&
		     airoha_l2_owner_radio_complete_allowed(o, e->kind == L2_REMOVED)))
			affected = true;
	}
	if (e->kind == L2_AGED && !affected)
		return false;
	if (affected && airoha_l2_freeze(hw))
		return false;
	if (affected || cancel)
		hw->phase = L2_DETACH;

	ppe->l2_path_epoch++;
	for_each_set_bit(i, hw->reserved, PPE_SRAM_NUM_ENTRIES) {
		struct airoha_l2_owner *o = &hw->owner[i];

		if (radio && l2_peer_match(&o->scope, e)) {
			if (complete) {
				if (airoha_l2_owner_radio_complete_allowed(o, e->kind == L2_REMOVED))
					o->radio_state = AIROHA_L2_RADIO_COMPLETED;
			} else if (o->radio_state == AIROHA_L2_RADIO_CURRENT) {
				o->radio_state = e->kind == L2_KEY_PRE ? AIROHA_L2_RADIO_KEY_REVOKED :
								       AIROHA_L2_RADIO_REVOKED;
			} else if (e->kind != L2_KEY_PRE &&
				   o->radio_state == AIROHA_L2_RADIO_KEY_REVOKED) {
				o->radio_state = AIROHA_L2_RADIO_REVOKED;
			}
		}
		if (o->state == AIROHA_L2_OWNER_ACTIVE && l2_matches(&o->scope, i, e))
			o->state = AIROHA_L2_OWNER_CLOSING;
		o->scope.path_epoch = ppe->l2_path_epoch;
		if (policy)
			o->scope.policy_epoch = epoch;
	}
	if (hw->phase == L2_QUEUED)
		hw->sample.observed.path_epoch = ppe->l2_path_epoch;
	if (hw->phase == L2_DETACH)
		airoha_l2_queue_again_locked(ppe->l2, 0);
	return true;
}

static void airoha_l2_enqueue_locked(struct airoha_ppe *ppe, const struct sk_buff *skb, u32 hash,
				     const struct airoha_foe_entry *learned,
				     const struct net_device_path_mtk_rx *rx)
{
	struct airoha_l2_hint hint;
	const struct l2_change aged = { .kind = L2_AGED, .slot = hash };
	bool matches;

	lockdep_assert_held(&airoha_ppe_lock);
	if (!ppe->l2 || hash >= PPE_SRAM_NUM_ENTRIES || !skb->dev || netdev_uses_dsa(skb->dev) ||
	    is_vlan_dev(skb->dev) || !net_eq(dev_net(skb->dev), &init_net))
		return;
	if (!airoha_l2_frame_hint(skb, &hint))
		goto cancel_unreserved;
	if (rx) {
		if (!airoha_ap_is_wifi(skb->dev) || hint.wire_vid || !hint.ip_frame)
			goto cancel_unreserved;
		hint.rx = *rx;
	}

	matches = airoha_l2_learned_key(learned, hint.src, hint.dst, hint.wire_vid);
	hint.learned = *learned;
	if (test_bit(hash, ppe->l2->hw->reserved)) {
		struct airoha_l2_hw *hw = ppe->l2->hw;
		struct airoha_l2_owner *o = &hw->owner[hash];
		u32 state = FIELD_GET(AIROHA_FOE_IB1_BIND_STATE, learned->ib1);

		/* A detached slot remains reserved for its original key. */
		if ((o->state == AIROHA_L2_OWNER_DETACHED ||
		     (o->radio_state != AIROHA_L2_RADIO_CURRENT &&
		      o->state == AIROHA_L2_OWNER_CLOSING)) &&
		    (state == AIROHA_FOE_STATE_INVALID || state == AIROHA_FOE_STATE_UNBIND) &&
		    (!matches || !airoha_l2_owner_relearn_key(o, &hint.learned)))
			return;
		if (matches && o->state == AIROHA_L2_OWNER_ACTIVE &&
		    o->radio_state == AIROHA_L2_RADIO_CURRENT &&
		    !airoha_l2_same_key(&o->post, &hint.learned) &&
		    airoha_l2_revoke_locked(ppe, &aged))
			return;
		if (!matches || hw->phase != L2_IDLE ||
		    o->scope.path_epoch != ppe->l2_path_epoch ||
		    o->scope.npu_generation != ppe->l2_parser_generation ||
		    o->scope.policy_epoch != net_ap_native_policy_generation(&init_net) ||
		    !airoha_l2_owner_relearn_key(o, &hint.learned)) {
			airoha_l2_prechange_locked(ppe);
			return;
		}
	} else if (!matches || !hint.ip_frame) {
		goto cancel_unreserved;
	}

	/* The worker must still close a reserved slot on a non-IP learn. */
	airoha_l2_enqueue_hint_locked(ppe, hint, hash);
	return;

cancel_unreserved:
	/* Cancel a stale observation even if the worker has already taken it. */
	if (!test_bit(hash, ppe->l2->hw->reserved)) {
		clear_bit(hash, ppe->l2->pending);
		ppe->l2->slot[hash].hint.ingress = 0;
	}
}

/* RX can skip recent slots before taking the lock. Only the locked check
 * updates the timestamp.
 */
static bool airoha_ppe_hint_due(struct airoha_ppe *ppe, u16 slot, u16 now)
{
	return (u16)(now - READ_ONCE(ppe->foe_check_time[slot])) >= HZ / 10;
}

/* Even a non-bridge GDM learn can invalidate a reservation. */
static void airoha_ppe_check_hint(struct airoha_ppe *ppe, struct sk_buff *skb, u16 slot,
				  const struct net_device_path_mtk_rx *rx)
{
	struct airoha_foe_entry *row;
	u16 now;

	if (slot >= airoha_ppe_get_total_sram_num_entries(ppe) ||
	    !airoha_ppe_hint_due(ppe, slot, (u16)jiffies))
		return;

	spin_lock_bh(&airoha_ppe_lock);
	now = (u16)jiffies;
	if (!airoha_ppe_hint_due(ppe, slot, now))
		goto unlock;
	WRITE_ONCE(ppe->foe_check_time[slot], now);
	row = airoha_ppe_foe_get_entry_locked(ppe, slot);
	if (!row || FIELD_GET(AIROHA_FOE_IB1_BIND_STATE, row->ib1) != AIROHA_FOE_STATE_UNBIND)
		goto unlock;
	if (rx && FIELD_GET(AIROHA_FOE_IB1_BIND_PACKET_TYPE, row->ib1) != PPE_PKT_TYPE_BRIDGE)
		goto unlock;

	airoha_l2_enqueue_locked(ppe, skb, slot, row, rx);
unlock:
	spin_unlock_bh(&airoha_ppe_lock);
}

void airoha_ppe_check_gdm_skb(struct airoha_ppe *ppe, struct sk_buff *skb, u16 slot)
{
	if (slot < PPE_SRAM_NUM_ENTRIES)
		airoha_ppe_check_hint(ppe, skb, slot, NULL);
}

static void airoha_ppe_check_wlan_rx(struct airoha_ppe_dev *dev, struct sk_buff *skb, u16 slot,
				     const struct net_device_path_mtk_rx *rx)
{
	if (airoha_l2_rx_valid(rx) && slot < PPE_SRAM_NUM_ENTRIES)
		airoha_ppe_check_hint(dev->priv, skb, slot, rx);
}

static int airoha_l2_policy_event(struct notifier_block *nb, unsigned long event, void *data)
{
	struct airoha_l2_queue *q = container_of(nb, struct airoha_l2_queue, policy_nb);
	const struct l2_change change = { .kind = L2_POLICY };
	int err = 0;

	spin_lock_bh(&airoha_ppe_lock);
	if (!airoha_l2_revoke_locked(q->ppe, &change))
		err = airoha_l2_prechange_locked(q->ppe);
	spin_unlock_bh(&airoha_ppe_lock);
	return notifier_from_errno(err);
}

/* A failed station allocation can still alias an old radio identity. */
static bool airoha_l2_unstarted_disjoint(struct airoha_l2_hw *hw, const u8 *addr, int wcid)
{
	unsigned long i;

	if (hw->phase == L2_QUEUED &&
	    (hw->sample.cookie || hw->sample.observed.wifi.wcid == wcid))
		return false;
	for_each_set_bit(i, hw->reserved, PPE_SRAM_NUM_ENTRIES) {
		const struct airoha_l2_owner *o = &hw->owner[i];

		if (o->scope.wifi.wcid == wcid || (ether_addr_equal(addr, o->scope.wifi.peer) &&
						   o->radio_state != AIROHA_L2_RADIO_CURRENT))
			return false;
	}
	return true;
}

static void airoha_ppe_wlan_action_event(struct airoha_ppe_dev *dev, const u8 *addr, int wcid,
					 enum airoha_ppe_wlan_action event)
{
	struct l2_change change = { .addr = addr, .wcid = wcid };
	struct airoha_ppe *ppe = dev->priv;

	mutex_lock(&flow_offload_mutex);
	spin_lock_bh(&airoha_ppe_lock);
	if (!addr && wcid == -1) {
		if (event == AIROHA_PPE_WLAN_FULL_RESET_PRE) {
			if (airoha_l2_full_reset_pre_locked(ppe)) {
				int err;

				/* Drain FE before the radio stops its NPU rings. */
				spin_unlock_bh(&airoha_ppe_lock);
				err = airoha_ppe_wait_idle(ppe);
				spin_lock_bh(&airoha_ppe_lock);
				if (err)
					airoha_ppe_quarantine_tables(ppe);
			}
			goto out;
		}
		if (event == AIROHA_PPE_WLAN_FULL_RESET_DONE) {
			airoha_l2_full_reset_done_locked(ppe);
			goto out;
		}
	}
	if (!addr || !is_valid_ether_addr(addr) || wcid < -1 ||
	    wcid > (int)FIELD_MAX(AIROHA_FOE_MAC_WDMA_WCID))
		goto stop;
	switch (event) {
	case AIROHA_PPE_WLAN_UNSTARTED_PRE:
	case AIROHA_PPE_WLAN_UNSTARTED_FINAL:
		if (wcid >= 0 && ppe->l2 && airoha_l2_unstarted_disjoint(ppe->l2->hw, addr, wcid)) {
			change.kind = L2_FORWARDING;
			change.wcid = -1;
		} else {
			change.kind = L2_REVOKE;
			if (event == AIROHA_PPE_WLAN_UNSTARTED_PRE)
				change.wcid = -1;
		}
		break;
	case AIROHA_PPE_WLAN_INVALIDATE:
		change.kind = L2_REVOKE;
		break;
	case AIROHA_PPE_WLAN_FORWARDING:
	case AIROHA_PPE_WLAN_KEY_PRECHANGE:
		if (wcid != -1)
			goto stop;
		change.kind = event == AIROHA_PPE_WLAN_FORWARDING ? L2_FORWARDING : L2_KEY_PRE;
		break;
	case AIROHA_PPE_WLAN_KEY_INSTALLED:
	case AIROHA_PPE_WLAN_STA_REMOVED:
		if (wcid < 0)
			goto stop;
		change.kind = event == AIROHA_PPE_WLAN_STA_REMOVED ? L2_REMOVED : L2_KEY_INSTALLED;
		break;
	default:
		goto out;
	}
	if (airoha_l2_revoke_locked(ppe, &change))
		goto out;
stop:
	airoha_l2_path_changed_locked(ppe);
out:
	spin_unlock_bh(&airoha_ppe_lock);
	mutex_unlock(&flow_offload_mutex);
}

static void airoha_l2_bridge_change(struct airoha_ppe *ppe, const struct l2_change *e)
{
	spin_lock_bh(&airoha_ppe_lock);
	if (!e || !airoha_l2_revoke_locked(ppe, e))
		airoha_l2_path_changed_locked(ppe);
	spin_unlock_bh(&airoha_ppe_lock);
}

static int airoha_ap_bridge_event(struct notifier_block *nb, unsigned long event, void *ptr)
{
	struct airoha_ppe *ppe = container_of(nb, struct airoha_ppe, ap_nb);
	const struct br_ap_change *br = ptr;
	struct l2_change change = { .addr = br->addr, .br_idx = br->br->ifindex, .vid = br->vid };

	if (!net_eq(dev_net(br->br), &init_net))
		return NOTIFY_DONE;
	switch (br->kind) {
	case BR_AP_CHANGE_GENERIC:
		if (!br->addr) {
			change.kind = L2_DOMAIN;
			change.br_idx = 0;
			break;
		}
		fallthrough;
	case BR_AP_CHANGE_FDB_VID:
		if (!change.br_idx || !br->addr || !is_valid_ether_addr(br->addr) ||
		    (br->kind == BR_AP_CHANGE_FDB_VID && br->vid >= VLAN_VID_MASK))
			goto stop;
		change.kind = br->kind == BR_AP_CHANGE_GENERIC ? L2_FDB : L2_FDB_VID;
		break;
	case BR_AP_CHANGE_VLAN_POLICY_ONLY:
		if (!change.br_idx || br->addr)
			goto stop;
		change.kind = L2_VLAN_PRE;
		break;
	default:
		goto stop;
	}
	airoha_l2_bridge_change(ppe, &change);
	return NOTIFY_DONE;
stop:
	airoha_l2_bridge_change(ppe, NULL);
	return NOTIFY_DONE;
}

static int airoha_ppe_vlan_event(struct notifier_block *nb, unsigned long event, void *ptr)
{
	struct airoha_ppe *ppe = container_of(nb, struct airoha_ppe, vlan_notifier);
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);
	struct l2_change change = { .kind = L2_DOMAIN };
	bool local = net_eq(dev_net(dev), &init_net);

	/* The bridge issues this after the VLAN update, still under RTNL.
	 * An ordinary NETDEV_CHANGE may follow and invalidates the domain.
	 */
	if (event == NETDEV_BRIDGE_VLAN_POLICY_CHANGE) {
		change.kind = L2_VLAN_POST;
		if (local && netif_is_bridge_master(dev))
			change.br_idx = dev->ifindex;
		mutex_lock(&flow_offload_mutex);
		airoha_l2_bridge_change(ppe, change.br_idx ? &change : NULL);
		mutex_unlock(&flow_offload_mutex);
		return NOTIFY_DONE;
	}
	if (!local)
		return NOTIFY_DONE;
	switch (event) {
	case NETDEV_PRE_UP:
	case NETDEV_UP:
	case NETDEV_GOING_DOWN:
	case NETDEV_DOWN:
	case NETDEV_REGISTER:
	case NETDEV_UNREGISTER:
	case NETDEV_PRE_CHANGEADDR:
	case NETDEV_CHANGEADDR:
	case NETDEV_CHANGENAME:
	case NETDEV_PRECHANGEMTU:
	case NETDEV_CHANGEMTU:
	case NETDEV_PRECHANGEUPPER:
	case NETDEV_CHANGEUPPER:
	case NETDEV_CHANGE:
	case NETDEV_CHANGELOWERSTATE:
	case NETDEV_VLAN_CHANGE:
		airoha_l2_bridge_change(ppe, &change);
		break;
	}
	return NOTIFY_DONE;
}

/* The worker can hold the last reference while the queue is stopping. */
void airoha_l2_quarantine_locked(struct airoha_ppe *ppe)
{
	struct airoha_l2_queue *q = ppe->l2;
	struct airoha_l2_hw *hw = q ? q->hw : ppe->l2_hw_detached;

	if (hw)
		hw->phase = L2_QUARANTINE;
	ppe->l2_window = false;
}

/* An NPU reset cannot retire a binding already exposed to the radio. */
int airoha_l2_can_reset_locked(struct airoha_ppe *ppe)
{
	lockdep_assert_held(&airoha_ppe_lock);
	if (!ppe->l2 || ppe->l2_parser_stop || ppe->stopping)
		return -ESHUTDOWN;
	return airoha_l2_exposed(ppe->l2->hw, false) ? -EBUSY : 0;
}

/* Invalidate pending observations and a worker waiting for idle. */
int airoha_l2_reset_locked(struct airoha_ppe *ppe)
{
	struct airoha_l2_queue *q = ppe->l2;
	struct airoha_l2_hw *hw;
	unsigned long i;
	int err = airoha_l2_can_reset_locked(ppe);

	if (err)
		return err;
	hw = q->hw;
	if (hw->window_cookie == U64_MAX || ppe->l2_path_epoch == U64_MAX)
		return -EOVERFLOW;
	ppe->l2_path_epoch++;
	hw->window_cookie++;
	bitmap_zero(q->pending, PPE_SRAM_NUM_ENTRIES);
	for_each_set_bit(i, hw->reserved, PPE_SRAM_NUM_ENTRIES)
		memzero_explicit(&hw->owner[i], sizeof(hw->owner[i]));
	bitmap_zero(hw->reserved, PPE_SRAM_NUM_ENTRIES);
	hw->idle_ready = false;
	hw->phase = L2_IDLE;
	return 0;
}

static void airoha_l2_queue_init(struct airoha_ppe *ppe)
{
	struct airoha_l2_queue *q;

	q = kvzalloc(struct_size(q, slot, PPE_SRAM_NUM_ENTRIES), GFP_KERNEL);
	if (!q)
		return;
	q->ppe = ppe;
	INIT_DELAYED_WORK(&q->work, airoha_l2_work);
	q->hw = airoha_l2_hw_alloc(ppe);
	q->policy_nb.notifier_call = airoha_l2_policy_event;
	if (!q->hw || net_ap_native_policy_register(&q->policy_nb)) {
		kvfree(q->hw);
		kvfree(q);
		return;
	}

	spin_lock_bh(&airoha_ppe_lock);
	ppe->l2 = q;
	spin_unlock_bh(&airoha_ppe_lock);
}

static void airoha_l2_queue_shutdown(struct airoha_ppe *ppe)
{
	struct airoha_l2_queue *q;

	spin_lock_bh(&airoha_ppe_lock);
	q = ppe->l2;
	if (q) {
		airoha_l2_prechange_locked(ppe);
		/* Keep the hardware state until DMA stops. */
		ppe->l2_hw_detached = q->hw;
		ppe->l2_window = false;
	}
	ppe->l2 = NULL;
	spin_unlock_bh(&airoha_ppe_lock);
	if (q) {
		net_ap_native_policy_unregister(&q->policy_nb);
		cancel_delayed_work_sync(&q->work);
		kvfree(q);
	}
}

void airoha_l2_init_ops(struct airoha_ppe *ppe, struct airoha_eth *eth)
{
	if (airoha_ap_classifier_target(eth))
		ppe->dev.ops.check_wlan_rx = airoha_ppe_check_wlan_rx;
	ppe->dev.ops.wlan_action_event = airoha_ppe_wlan_action_event;
	ppe->vlan_notifier.notifier_call = airoha_ppe_vlan_event;
}

void airoha_l2_register(struct airoha_ppe *ppe)
{
	struct airoha_eth *eth = ppe->eth;
	int err;

	if (!IS_REACHABLE(CONFIG_BRIDGE) || !IS_ENABLED(CONFIG_CFG80211_HEADERS) ||
	    !airoha_ap_classifier_target(eth))
		return;

	ppe->ap_nb.notifier_call = airoha_ap_bridge_event;
	rtnl_lock();
	err = br_ap_register_notifier(&ppe->ap_nb);
	rtnl_unlock();
	if (err) {
		dev_warn(eth->dev, "Bridge offload unavailable: %d\n", err);
		return;
	}
	ppe->ap_registered = true;
	airoha_l2_queue_init(ppe);
}

void airoha_l2_unregister(struct airoha_ppe *ppe)
{
	airoha_l2_queue_shutdown(ppe);
	if (ppe->ap_registered) {
		rtnl_lock();
		br_ap_unregister_notifier(&ppe->ap_nb);
		rtnl_unlock();
	}
}
