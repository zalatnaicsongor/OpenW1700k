# W1700K Wi-Fi ↔ Ethernet: how to tell *what* was accelerated

Use a spare test network. Do not start by updating a serving AP. These checks are
for a future hardware run, not measurements from a W1700K. The host script
does not configure, connect to, or flash a router. A second host is required;
two applications talking to the same host's own address are not a bridge test.

## Endpoints and the first pass

First use the directly attached `lan2` (GDM4) on a spare W1700K, not a
DSA user port whose hardware callback has not been demonstrated. Put one
computer on this port and one on the AP Wi-Fi. All running wireless/GDM
endpoints, including WAN if up, must belong to the same trusted bridge;
otherwise leave the feature off rather than repurposing a serving WAN port.
Custom kernels with `CONFIG_NET_AIROHA_FLOW_STATS=y` are excluded from
native mode; do not turn off other services on a live AP to force eligibility.
Both should use the same subnet, without a gateway hop. Make sure a second
Ethernet/Wi-Fi route, mesh, WAN, or VPN cannot carry the traffic. Record the
board build, configuration, physical LAN port, transmitting station and BSS,
MACs, actual MLO link(s), channel/width, and wired link rate. Run the same
test with the candidate feature **off** first. Then change **only** that
feature. Keep ordinary firewall, station authorization, switch and radio
acceleration unchanged between runs.

The included Python 3 UDP probe measures packet-by-packet TTL/hop-limit and
validates echoed payload in both directions. It uses one fixed tuple and
sends at most 80 probes/second by default. It requires no root privileges,
no special packages, and no server on the AP. It warms at TTL 64 for up to
5 seconds, then interleaves TTL 1, 2, 64, and 128 for the rest of the run.
Both hosts must allow the selected UDP ports from the other peer. Start the
wired echo first (example addresses only):

    python3 airoha-bridge-ttl.py echo --bind 192.0.2.10 --peer 192.0.2.20 --local-port 37412 --peer-port 37413 --seconds 110

On Wi-Fi:

    python3 airoha-bridge-ttl.py probe --bind 192.0.2.20 --peer 192.0.2.10 --local-port 37413 --peer-port 37412 --seconds 90

Swap roles on a fresh pair of ports and repeat. Repeat with IPv6 unicast
addresses if the implementation claims IPv6. In an IPv4-only candidate,
IPv6 must continue to work in software. The actual TTL observed at the echo
host travels back in its reply; the probe also reads the return packet's
actual TTL from the kernel. A transparent bridge must preserve both.
Each TTL group requires ≥3 replies, ≥90% delivery, matching TTL and payload,
and no observed mismatches. Poor radio conditions, routing or an endpoint
firewall can cause a failed/inconclusive result; compare against the
feature-off baseline. A PASS is **not** a throughput or hardware-hit test.
Use the same IP family and unscoped LAN addresses; Linux and macOS support
the required ancillary data.

## Prove the hardware path separately

1. Keep test flows alive while inspecting them. In this tree,
   `/usr/libexec/airoha-ppe-snapshot get` prints the path to a shared,
   rate-limited PPE table snapshot (or `/dev/null` if unavailable).
   `/usr/libexec/airoha-ppe-snapshot age` reports its age in seconds.
   Collect it once per interval, check age/validity, and find the **exact
   unicast MAC pair in each direction**. An opted-in W1700K native binding
   reads `BND L2B` with `eth=SRC->DST`, input `etype=0800` or `86dd`,
   `in_port` (legacy label for the raw four-bit HSK UNI code; neither
   physical five-bit QDMA SPORT nor Linux ifindex), raw `in_vlan`, full
   `hsk` key word and separate action data. `out_tag` is the legacy label
   for the output action etype word: it can carry WDMA WCID/band or DSA
   metadata, not necessarily a tag. Labels remain unchanged for parsers.
   `UNB` is not a bound rule. The intended native permission covers all
   selected unicast IP traffic between its two MACs in that direction,
   not the UDP tuple alone; exact silicon comparison still needs proof. A class change can select
   a different hardware key even for the same IP tuple. Never infer actual
   packets/bytes from the array index; native accounting is unavailable.
   `ap_bridge_stats` reports armed/owned templates, hints, binds and revokes;
   none of these count payload hits. Track `owned_lan_to_wifi` and
   `owned_wifi_to_lan` independently; `wifi_rx_unattested` means the
   radio hint could not be tied to a trusted ingress. The normal protected
   AP test is wired→Wi-Fi candidate with Wi-Fi→wired software fallback;
   do not require or imply both directions accelerate. Keep snapshots private; they include
   other clients' addresses. Don't poll raw debugfs or read hardware registers.
   Never read mt76 `token_info` here.
2. On two distinct test endpoints capture ingress/egress (e.g. `tcpdump -eni
   IFACE 'udp and (port 37412 or port 37413)'`); compare matched payloads,
   endpoint MACs, VLAN/tag behaviour, IPv4 TTL/IPv6 hop-limit and ECN after
   warmup. DSCP remarking is acceptable for this experiment; ECN is not
   the same as DSCP. Compare checksums at the receiving side; transmit
   capture checksum warnings can be pre-offload artifacts. Wi-Fi monitor
   802.11 transmitter/receiver addressing is not the reconstructed Ethernet
   header; use ordinary managed interfaces or a reliable bridge tap.
3. For throughput, run an iperf3 TCP server on the wired endpoint and two
   sequential 60-second tests from Wi-Fi, normal and `-R`. Repeat each
   three times in each mode; report medians, CPU softirq/load, actual PHY
   rates, retransmissions and packet drops. Compare equal offered load
   as well as unconstrained throughput; radio airtime or Ethernet can cap
   both runs. A throughput gain, lower CPU, radio DMA, switch forwarding,
   or an installed BND entry **alone does not prove a packet hit**. Require
   per-flow/per-port hit or equivalent path evidence correlated with the
   active test; the firmware may not implement per-flow accounting. If
   no such instrument exists, label the result *installed; hits unverified*.

## Pinned TLB7.7.0.0_v08 readiness and evidence ledger

* Record image/source revision and NPU RV32/data hashes, correct 0xe000-byte
  tx-bufid reservation and FLOW_STATS=n for this ABI. The service-5 stats
  ID4 is unsupported in the actual blob. The opt-in mode checks both PPE
  parser profiles (documented mask 0x001f0f7f, expected 0x001d077f), flow
  enable and IP EtherType pair. It refuses an unknown profile. Do not
  override the refusal, read raw registers, or use this configuration
  signature as proof of silicon TPID/stack/UNI comparison.
* Start with feature off and preserve an independent working recovery path.
  The passive `ap_vlan_probe` can correlate ordinary LAN2 SPORT 0x18
  with acknowledged UNBIND SRAM snapshots, with no new register access
  or bind. `native_hints`, `key_mismatch`, `ambiguous_skipped`, `dram_skipped`
  and sample sequence numbers establish what was observed, not hits. A
  missing sample proves nothing. Raw table snapshots are diagnostic and
  may change during display. Keep the fixture trace and snapshots private.
* A flat single ordinary non-MLD peer and directly attached LAN2 is the
  first candidate, not an already qualified hardware path. Protected
  Wi-Fi uplink remains software. Report each direction, and each other
  external port, separately. Internal/pingpong SPORT0/1/7, missing wired
  source witnesses, and aggregate hints cannot establish physical ingress.
* Actual consumption evidence, synchronized endpoint captures, baseline
  delivery and negative policy witnesses must agree. Distinguish normal
  NPU TX DMA and DSA switching from native L2 PPE hits. When no independent
  documented hit/path instrument is available, retain the result as
  **installed; payload hits unverified**, regardless of BND or throughput.
* With unknown hardware state or unacknowledged SRAM command, stop native
  qualification and do not reuse the command window. A software quarantine
  flag does not by itself establish physical quiescence if FE disable
  readback fails. Treat that state as unavailable until a verified safe
  lifecycle restores it. No fault injection on a serving AP.
* Tagged/SSID VLAN endpoints still require the independent conditions in
  `airoha-vlan-acceptance.md` and `airoha-vlan-tx.md`. Do not create native
  VLAN rules merely because an UNBIND sample matches the intended VID.
  Obtain separate, authorized fixture qualification before extending any
  claimed support.

## Correctness boundaries to verify before broad use

Use only isolated, authorized lab segments and normal endpoint traffic.
Repeat the software baseline for each configuration. Exact expectations
depend on the declared eligibility envelope; an unsupported case should
fall back, not silently use a stale or broader hardware action.

| Case | Expected |
|---|---|
| Eligible, ordinary unicast TCP and UDP, each direction and Ethernet port | Endpoints see the same flow contents and forwarding outcome as baseline; verify actual acceleration separately per supported port and direction. |
| Change Ethernet destination without changing IP tuple, or move an endpoint's IP to another NIC/MAC through legitimate neighbor/FDB updates | No packet continues to the old destination, and offload either follows the verified new mapping or withdraws. Test normal same-subnet first; repeat with the same address plan on disjoint lab segments if supported. |
| Same address plan/ports in distinct VLANs, guest/VIF or station-isolated segments | No cross-domain delivery. If hardware lacks the corresponding key, the domain must be excluded *before* hit, not after a second flow happens to install. |
| VLAN filtering or PVID change, tagged access, bridge port state changes (including STP), FDB move/delete, policy reload | Confirm forward/drop matches software at each transition, stale actions are revoked, and unsupported paths remain in software. |
| Wi-Fi disassociate, reassociate, change MLO link, move between BSSs, swap wired port | No delivery to old WCID/BSS/port; new authorization and forwarding decisions precede subsequent acceleration. |
| Non-IP frames, multicast/broadcast, local/AP traffic, unknown or different MACs, or an unselected address family | Known unaccepted keys must not acquire an explicit native binding. Ordinary forwarding, native switch behaviour, or policy drop must match baseline. |
| Unicast fragments/options or IPv6 extensions, unicast DHCP/ND or other IP protocols for the *explicitly allowed MAC pair* | These are **not guaranteed software-only**. The hardware key does not identify L3/L4 subtypes, application or services. Test normal required traffic for baseline-equivalent delivery and headers. If any subflow requires a different policy, do not enable this peer pair. |
| Deliberately route between two lab subnets on the AP | Routable traffic still decrements TTL/hop-limit by one, and inbound TTL 1 is not forwarded. A transparent bridge must do neither. Confirm NAT/firewall behaviour separately when configured. |
| Stop the feature or tear down its flowtable | All bridge-only bindings are gone before changing topology or reusing a test address. Normal routing, wired switch forwarding and station connectivity still work. |

This is a fixed, trusted lab network, not an inline policy enforcement point.
**Stop before** attaching XDP/TC/BPF programs, changing qdiscs, firewall, BSS isolation, per-station VLAN, or
netifd configuration, or introducing a VLAN, guest SSID, or namespace. A
startup preflight is not a lock against later administrative changes. Do
not assume automatic rearm after a station/FDB move, policy or recovery event.

If any isolation/forwarding test disagrees, disable the experimental path
on the lab device and retain evidence; do not broaden enrollment or deploy.
Do not infer production safety from a clean two-endpoint throughput test.
