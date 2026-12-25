// SPDX-License-Identifier: GPL-2.0-only
// Consume only local command JSON; never print potentially secret Wi-Fi config.
'use strict';
import { stdin } from 'fs';
const [kind, ...args] = ARGV;
const data = json(stdin.read('all'));
function reject(reason) { warn(reason, '\n'); exit(1); }
function must(ok, reason) { if (!ok) reject(reason); }
function array(a) { return type(a) == 'array'; }
function object(a) { return type(a) == 'object'; }

switch (kind) {
case 'nft':
	must(array(data?.nftables), 'invalid nft ruleset');
	for (let entry in data.nftables) {
		let t = entry.table, c = entry.chain;
		if (entry.flowtable || (t && (t.family == 'bridge' || t.family == 'netdev')) ||
		    (c && (c.hook == 'ingress' || c.hook == 'egress')))
			reject('bridge/netdev/ingress policy or flowtable is present');
	}
	break;
case 'bpf':
	// bpftool net show includes XDP, tc/TCX, flow dissector, netfilter and
	// other hook families. Reject unknown nonempty fields rather than guessing.
	must(array(data) && length(data) == 1 && object(data[0]) &&
	     array(data[0].xdp) && array(data[0].tc), 'unknown bpftool net JSON');
	for (let name, entries in data[0])
		must(array(entries) && length(entries) == 0, 'active or unknown network BPF attachment');
	break;
case 'qdiscs': {
	must(array(data) && length(data), 'cannot inspect qdiscs');
	let clsact = false;
	for (let q in data) {
		must(index(['noqueue','mq','fq_codel','pfifo_fast','clsact'], q.kind) >= 0 &&
		     !q.ingress_block && !q.egress_block, 'unsupported qdisc or shared block');
		clsact ||= q.kind == 'clsact';
	}
	print(clsact ? 'clsact\n' : 'none\n');
	break;
}
case 'has-clsact':
	must(array(data), 'cannot inspect qdiscs');
	exit(length(filter(data, q => q.kind == 'clsact')) ? 0 : 2);
case 'empty':
	must(array(data) && !length(data), 'existing traffic control policy');
	break;
case 'wifi': {
	let found = false;
	must(object(data), 'cannot inspect wireless configuration');
	for (let radio in values(data)) {
		for (let iface in (radio.interfaces ?? [])) {
			if (iface.ifname != args[0]) continue;
			let c = iface.config;
			must(object(c) && c.mode == 'ap' && !length(iface.vlans ?? []) &&
			     !length(iface.stations ?? []), 'non-AP or AP VLAN/station configuration');
			for (let flag in ['isolate','bridge_isolate','dynamic_vlan','wds',
			                  'proxy_arp','per_sta_vif','multicast_to_unicast_all'])
				must(!c[flag] || c[flag] === '0', 'incompatible wireless option: ' + flag);
			must(index(['psk2','sae','sae-mixed','sae-compat','sae-ext-key',
			            'sae-ext-key-mixed'], split(c.encryption ?? '', '+')[0]) >= 0,
			     'requires a protected personal AP (no dynamic enterprise VLANs)');
			found = true;
		}
	}
	must(found, 'Wi-Fi device not found in netifd runtime configuration');
	break;
}
case 'vlan-ports': {
	let [rawvid, wired, wifi] = args;
	let vid = +rawvid;
	must(array(data) && wired != wifi && vid > 0 && vid < 4095, 'invalid bridge VLAN request');
	for (let port in [wired, wifi]) {
		let devs = filter(data, d => d.ifname == port);
		must(length(devs) == 1 && array(devs[0].vlans), 'missing or duplicated port: ' + port);
		let rows = devs[0].vlans, hit = null;
		for (let row in rows) {
			let lo = row.vlan, hi = row.vlanEnd ?? lo;
			must(type(lo) == 'int' && type(hi) == 'int' && lo > 0 && hi < 4095 && lo <= hi,
			     'malformed VLAN/range');
			if (vid < lo || vid > hi) continue;
			must(!hit && row.state === 'forwarding', 'duplicate or non-forwarding VLAN membership');
			let flags = row.flags ?? [];
			must(array(flags), 'bad VLAN flags');
			if (port == wired)
				must(!length(flags), 'trunk must be tagged on selected VID (not PVID)');
			else
				must(length(rows) == 1 && lo == hi && length(flags) == 2 &&
				     index(flags, 'PVID') >= 0 && index(flags, 'Egress Untagged') >= 0,
				     'BSS needs one exact PVID, egress untagged');
			for (let key in ['neigh_suppress', 'neigh_forward_grat'])
				must(row[key] === false || row[key] === 'off' || row[key] == null,
				     'incompatible neighbour policy on selected VID');
			hit = row;
		}
		must(hit, 'missing VLAN on ' + port);
	}
	break;
}
case 'vlan-fdb': {
	let [rawvid, br, wired, wm, wifi, am] = args;
	must(array(data), 'invalid FDB response');
	for (let pair in [[wired, wm], [wifi, am]]) {
		let [port, mac] = pair;
		let rows = filter(data, f => f.master === br && lc(f.mac ?? '') === mac && f.vlan === +rawvid);
		must(length(rows) == 1 && rows[0].ifname === port && rows[0].state === '' &&
		     array(rows[0].flags), 'endpoint not uniquely learned on VID at ' + port);
		for (let flag in rows[0].flags)
			must(flag === 'master' || flag === 'offload', 'unsupported FDB flag: ' + flag);
	}
	break;
}
case 'fdb': {
	let [br, port, mac] = args;
	let entries = filter(data ?? [], f => lc(f.mac ?? '') == mac && f.master == br);
	must(length(entries) == 1 && entries[0].ifname == port && !entries[0].vlan &&
	     index(['', 'stale'], entries[0].state) >= 0 &&
	     index(entries[0].flags ?? [], 'self') < 0, 'endpoint missing, ambiguous, local or tagged in FDB: ' + mac);
	break;
}
case 'rule': {
	// Four outcomes: absent, owned, alien, or in_hw (owned and checked).
	let [pref, hd, proto, inif, src, dst, out, cookie] = args;
	must(array(data), 'invalid tc filter response');
	let r = filter(data, x => x.pref == +pref && x.protocol == proto && (!x.chain || x.chain == 0) &&
	              x.options?.handle == +hd);
	if (!length(r)) { print('absent\n'); break; }
	let o = r[0].options, a = o?.actions;
	if (length(r) != 1 || r[0].kind != 'flower' || !array(a) || length(a) != 1 ||
	    lc(a[0].cookie ?? '') != cookie) { print('alien\n'); break; }
	let confirmed = o.skip_sw === true && o.in_hw === true && !o.not_in_hw &&
		o.indev == inif && length(o.keys ?? {}) == 3 &&
		o.keys?.eth_type == (proto == 'ip' ? 'ipv4' : 'ipv6') && lc(o.keys?.src_mac ?? '') == src &&
		lc(o.keys?.dst_mac ?? '') == dst && a[0].kind == 'mirred' &&
		a[0].mirred_action == 'redirect' && a[0].direction == 'egress' && a[0].to_dev == out;
	print(confirmed ? 'in_hw\n' : 'owned\n');
	break;
}
default: reject('unknown inspection request');
}
