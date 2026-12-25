# Airoha AP bridge: one explicit endpoint pair

This manual helper is **off by default**, including after reboot or sysupgrade.
There is no boot service, firewall-reload handler, discovery daemon or auto-rearm.
A firewall reload is **not** a substitute for explicitly stopping an active session.
It targets the W1700K native L2 PPE experiment, not general-purpose
nftables/conntrack acceleration. It does not configure or flash the router.

## What you authorize

An IPv4 and/or IPv6 Ethernet frame from A's MAC to B's MAC on the specified
ingress port may be redirected directly to the other port. You authorize
the *entire selected MAC direction and EtherType*, not one connection, port or application.
DSCP/priority preservation is not promised. This mode is for a trusted,
untagged, non-routing AP only. It is not appropriate for guests, untrusted or
spoofable endpoints, client isolation, traffic shaping, VPN gateways, policy
routing or networks that enforce per-flow firewall policy. Broadcast ARP and
multicast neighbor discovery do not match these exact unicast templates.

The earlier transparent nft bridge flowtable remains disabled; do not add an
nft flowtable, masquerade pass-through, or software TC redirect as a workaround.

## Before arming

1. Keep a working management path that does not depend on the pair. Identify
   the actual runtime bridge/port names from `bridge link` and `iw dev`.
   Use the **station MAC and wired peer MAC as seen in the bridge FDB**, not
   the AP's own Ethernet/BSS addresses. An upstream router MAC authorizes all
   that station's selected IP traffic to/from that gateway, not just one host.
   Generate ordinary local traffic first so both FDB records are current.
2. Select a dedicated AP without IP forwarding, STP, VLANs, guest VIFs,
   bridge/netdev netfilter hooks, nft flowtables, XDP/TC policy or SQM. Routes,
   firewall rules, sysctls and Wi-Fi settings are **not changed for you**.
   If a check fails, keep the software bridge unless you independently want to
   reconfigure the AP. A bridged AP can have IPv4 forwarding enabled by default
   even when it isn't acting as the household router.
3. Edit `/etc/config/airoha_ap_bridge`, section `main`:
   `bridge`, `wired_port`, `wired_mac`, `wifi_port`, `wifi_mac`, and `family`
   (`ip` = IPv4 only, default; `ipv6`; or `both`). Leave `direction` at
   `lan-to-wifi` for WPA2/SAE, including MLO. The mt76 receive path needs the
   host packet-number/replay check, so protected Wi-Fi **uplink stays on the
   CPU**. Do not remove Wi-Fi security. The optional `direction 'both'`
   registers reverse permission as well; on protected Wi-Fi it cannot turn that
   direction into a safe hardware bind. Run:
   ```sh
   airoha-ap-bridge check
   uci set airoha_ap_bridge.main.enabled='1'
   uci commit airoha_ap_bridge
   airoha-ap-bridge start
   airoha-ap-bridge status
   ```
   The flag authorizes manual start; it does not start anything on reboot.
   A failed preflight prints the reason. If either interface does not support
   hardware-only flower on a requested ingress, the transaction is revoked. Do not retry a DSA port
   via its CPU/conduit interface or remove `skip_sw`. Not every physical port
   that bridges in software is necessarily TC/PPE-capable.

## Reading the result

- `in_hw` means the driver accepted that directional filter template. A
  native PPE entry can only bind if the hardware later reports a compatible
  native L2 candidate. An accepted filter or candidate alone proves **no**
  packets were accelerated. The dynamic source/destination learning and exact
  MAC/EtherType checks can legitimately leave traffic on the CPU.
- `status` displays the driver's cheap aggregate sysfs statistics and the
  actual per-direction `tc` results. `owned_lan_to_wifi` and
  `owned_wifi_to_lan` count currently owned hardware slots, not packets;
  `wifi_rx_unattested` counts native hints declined for lack of receive
  attestation. On WPA2/SAE, uplink remains on the CPU. A rising bind count is evidence of a
  bind, not a byte/packet counter. Test *both directions*, separately, with
  direct wired and Wi-Fi stations. Compare payload, source/destination MACs
  and TTL/hop limit against software baseline; also compare actual hit/traffic
  evidence where supported, throughput and CPU at equal load. Never use
  throughput or dissimilar CPU load alone as proof. Do not scrape raw PPE
  tables or radio debugfs to poll for hits.
- To revoke:
  ```sh
  airoha-ap-bridge stop
  uci set airoha_ap_bridge.main.enabled='0'
  uci commit airoha_ap_bridge
  ```
  Hardware mode is disarmed **before** removing only our recorded filters.
  The random action cookie and class/protocol/priority identify them across
  interruptions. Retry `stop` after an interrupted start or cleanup. Existing
  qdiscs are never replaced or deleted: a newly installed, empty `clsact` is
  intentionally left as an inert attachment point. This avoids tearing down
  another user's filters. Do not reconfigure the same TC hooks concurrently.
- **Stop before** changing firewall, QoS, XDP/BPF, VLANs, VIFs, bridge ports
  or wireless/port isolation. Kernel revocation guards are a second line of
  defense, not permission to change policies under a running fast path. After
  station movement, FDB ageing or another invalidation, check status, revoke
  and rerun checks before manually arming again. Never auto-reapply on a timer.

## Dependencies and tests

The helper pulls tc-full and ip-bridge, kmod-sched-flower (and sched-core
including act-mirred), bpftool-minimal and the existing nftables-json/ucode
stack; these are not part of the small shell script's size. tc-full uses the
standard OpenWrt alternatives path; the helper invokes its exact binary.
A host-only regression can be run with `python3 tests/test_provision.py`
(Linux, flock, ucode with fs module). It exercises the real installed script
and JSON checks against mocked kernel/network commands without an AP.

## Protected uplink experiment

For the optional host-side Wi-Fi→LAN2 microbatch and rollback procedure, see
[the NPU RX A/B guide](../../../scripts/testing/airoha-npu-rx-batch.md).
It does not require this helper and does not enable native hardware RX binding.

### A static SSID in a bridge VLAN

Set the normal five endpoint options (`bridge`, `wired_port=lan2`, `wired_mac`, `wifi_port`, `wifi_mac`) to the bridge, the real two ports and two *client* MACs. After both clients have exchanged traffic, run:

    airoha-ap-bridge check-vlan 12

Replace 12 with the actual VID. This command works with `enabled=0`; it reads port, station, VLAN and FDB state. It does **not** install a filter, change any radio, or turn acceleration on. A positive snapshot means a direct LAN2 trunk tags the selected VLAN, a normal AP BSS is its single-VLAN untagged access port, and Linux currently knows both endpoints on **that VID**. A station need not send any VLAN tag over Wi-Fi. An unrelated occurrence of the same MAC on another VID is not the selected FDB entry. No claim is made about PPE counters or physical port ID.

| Configuration | Linux-side support in this change |
| --- | --- |
| LAN2 tagged member of VID N; direct static AP port, PVID N + egress untagged | Exact MAC+VID snapshot and kernel eligibility predicate. Hardware activation separately gated. |
| LAN2's own PVID/untagged LAN or priority-tagged VID 0 | Not the tagged trunk case. Never infer an ingress wire tag from PVID. |
| Per-SSID bridge containing lan2.N or br-lan.N as one port | Unsupported stacked upper. A VID on the Linux interface does not identify a physical switch ingress. |
| Hostapd dynamic station VLAN, AP_VLAN, WDS/4addr, Q-in-Q, 802.1ad, or multi-VLAN BSS | Unsupported; use the software bridge. |
| Additional VLAN netdev/bridge (including a management br-lan.N), STP, routing/flowtables or packet policies | A pair snapshot can still be informative; it is **not** admission. Conservative runtime isolation/policy gates remain. |

The kernel change adds a VID-aware bridge-policy building block, not a way to relax the old flat-mode guard. Device drivers subscribe to synchronous invalidation using a **separate** notifier block under RTNL before pair admission. Without a VLAN-policy subscriber the predicate always refuses, and no new VLAN mutation takes the notifier/PPE-lock path. Scoped pre-change guards enclose switchdev programming, rollback, membership/flag/protocol changes and per-VLAN options. FDB deletion, moves (including replacement on another port), and changes from learned to user/external entries revoke affected MACs conservatively across VIDs. Existing STP, attachment and peer/key lifecycle checks remain mandatory.

A hardware consumer must also verify the DSA ingress identity, on-wire tag count and TPID, native lookup key, VID removal on output, peer and rekey handling, MAC-policy hook and synchronous hardware drain. The bridge helper deliberately does not dereference backported wireless internals: the mac80211 station helper must separately qualify the actual ordinary AP BSS and live station. The existing `start` is unchanged and **still rejects VLAN filtering**. Protected Wi-Fi RX must pass normal per-frame validation; a learned pair is not permission to skip that step.
