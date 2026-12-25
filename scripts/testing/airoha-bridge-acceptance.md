# W1700K Wi-Fi ↔ Ethernet: how to tell *what* was accelerated

Use a spare test network. Do not start by updating a serving AP. These checks are
for a future hardware run, not measurements from a W1700K. The host script
does not configure, connect to, or flash a router. A second host is required;
two applications talking to the same host's own address are not a bridge test.

## Endpoints and the first pass

Put one computer directly on a W1700K Ethernet port and one on its Wi-Fi.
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
   endpoint addresses, ports and direction**, not a box-wide BND count.
   Different flows or a previous cached entry do not identify this flow.
   If a native Ethernet-keyed implementation is used, match its port/key,
   MACs and VLAN representation instead; a tuple-only view cannot validate
   it. Keep dumps private; they include other clients' addresses. Don't poll
   raw debugfs or read hardware registers. Never read mt76 `token_info` here.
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
| Multicast, ARP/ND, DHCP, unknown unicast, local/AP traffic, fragments/options/extensions or other excluded protocols | Existing slow-path or native switch behaviour matches the baseline. Do not count this as transparent PPE success. |
| Deliberately route between two lab subnets on the AP | Routable traffic still decrements TTL/hop-limit by one, and inbound TTL 1 is not forwarded. A transparent bridge must do neither. Confirm NAT/firewall behaviour separately when configured. |
| Stop the feature or tear down its flowtable | All bridge-only bindings are gone before changing topology or reusing a test address. Normal routing, wired switch forwarding and station connectivity still work. |

If any isolation/forwarding test disagrees, disable the experimental path
on the lab device and retain evidence; do not broaden enrollment or deploy.
Do not infer production safety from a clean two-endpoint throughput test.
