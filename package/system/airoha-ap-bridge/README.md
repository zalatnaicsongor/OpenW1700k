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

## Separate protected-native RX lab experiment

Ordinary `start` and the default configuration retain the protected receive
refusal above. This image also has an explicitly separate `start-lab-rx`
command, restricted to an **isolated spare W1700K**, direct LAN2 (GDM4), a
single secured three-address AP/station and one wired peer. The kernel checks
its exact hardware/board and native-key prerequisites. Do not use this on a
serving household AP, guest network, or uplink carrying other clients' data.
Set `direction 'wifi-to-lan'` for the first RX-only experiment; `both` is
optional and can fail independently because the downlink path has its own
requirements. An ordinary `start` cannot opt into lab RX just because this
configuration value was saved. No mode is automatically armed.

This mode deliberately allows actual autonomous native radio→PPE→GDM4 binds
when a *sampled host-received* frame passes strict eligibility. Subsequent
hardware hits do **not** go through the normal host RX replay, ordering or
all other frame-admission checks. The native key is a MAC/physical-origin/IP
EtherType class, not a per-packet cryptographic, TID, MLO-link or key-epoch
credential. The radio firmware may independently enforce some of those
checks; equivalent coverage is unverified. In particular **replay, ordering,
security or data-integrity failures are possible**, including replay exposure
after stopping until a fresh key is installed. No claim is made that this
matches vendor security or that any packets accelerate on real silicon.

Operational details and acceptance criteria are in
[`scripts/testing/airoha-protected-native-lab-rx.md`](../../../scripts/testing/airoha-protected-native-lab-rx.md).
`start-lab-rx` requires the existing `enabled=1`, checks one station and two
bridge ports, verifies explicit driver lab mode and refuses startup if the
kernel reports suspended/quarantined. `status` and `stop` distinguish lab
sessions from ordinary mode. Stop, confirm hardware revocation, then remove
and reauthenticate the test client with a genuinely fresh PTK (prefer
rebooting the spare AP) before returning it to normal service. Do this even
after a failed or interrupted start, because some packets may already have
bypassed the host PN watermark. Never auto-rearm following invalidation.

## Dependencies and tests

The helper pulls tc-full and ip-bridge, kmod-sched-flower (and sched-core
including act-mirred), bpftool-minimal and the existing nftables-json/ucode
stack; these are not part of the small shell script's size. tc-full uses the
standard OpenWrt alternatives path; the helper invokes its exact binary.
A host-only regression can be run with `python3 tests/test_provision.py`
(Linux, flock, ucode with fs module). It exercises the real installed script
and JSON checks against mocked kernel/network commands without an AP.
