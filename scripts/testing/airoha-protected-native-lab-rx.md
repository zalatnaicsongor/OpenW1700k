# W1700K: protected native Wi-Fi → LAN2 laboratory experiment

This is **not the production setting**. Ordinary `airoha-ap-bridge start`
continues refusing native hardware binding on protected Wi-Fi RX. The
following deliberately separates an actual autonomous native L2 experiment
from the regular software-forwarding/upload path. It requires an image
containing the lab-specific driver patches; it is not an instruction to
change a current household access point. No physical silicon measurement is
claimed.

## Eligibility and what is deliberately unproven

- Use a spare Gemtek W1700K, directly connected `lan2` / GDM4, one secured
  infrastructure AP interface, one authorized Wi-Fi station (one MLD counts
  as one station), and one directly connected wired computer. Use a separate
  safe local management path and a non-production network with no route to
  unrelated users or sensitive services. Remove other clients and active
  bridge endpoints **before** enabling; never bridge an untrusted segment.
- The kernel accepts the lab mode separately, checks the exact board and
  both native PPE key signatures, and bounds templates to one ordered MAC
  pair (at most one template per pair/direction/IP family). A candidate needs
  real current PTK, CCMP/GCMP cipher/key index, live unambiguous active AP
  station and link/WCID, normal protected three-address QoS data, security
  completion/decrypt indications, no reported FCS/MIC/other relevant error,
  fragment or A-MSDU. It retains the hardware-learned native type-2 entry and
  the established direct GDM4 action. No routed IPv4 fake bridge substitution.
- These are *candidate* checks only. Autonomous subsequent hits do not go
  through host per-packet PN/replay, ordering, A-MSDU/other admission and
  forwarding logic. The learned hardware key does not encode the station's
  key epoch, cipher, TID, BA session or Linux BSS. Firmware equivalence for all
  later packets and MLO exception paths is unverified. Replay, data integrity,
  isolation and ordering failures are possible. Do not remove Wi-Fi security
  to make the experiment work, and do not test it against other networks.
- The host PN counter does not see packets handled autonomously. Even after
  stopping or a failed start, the *old association/old PTK* may still have
  replay exposure. Disarm and verify revocation, disconnect and reauthenticate
  the isolated client with a fresh PTK, preferably reboot the spare AP, before
  returning to normal use. No automatic rearm. Station, key, bridge or other
  invalidation may suspend a run; manual restart requires a fresh session.

## Manual operation (isolated spare only)

Warm the ordinary software bridge first (both endpoints on the same subnet;
no gateway needed). Configure the existing `/etc/config/airoha_ap_bridge`
fields with the actual bridge/VIF device names and endpoint FDB MACs, not the
AP's own BSS/Ethernet MAC. Set `wired_port` to `lan2`, `family` to `ip` for
an initial IPv4 trial, and `direction` to `wifi-to-lan`. Optional `both`
additionally attempts the normal LAN→Wi-Fi direction, which has independent
requirements; it may be unsupported on an MLO setup even when uplink works.

The runtime commands intentionally require both the existing config enable
flag and explicit lab action:

```sh
uci set airoha_ap_bridge.main.enabled='1'
uci set airoha_ap_bridge.main.wired_port='lan2'
uci set airoha_ap_bridge.main.direction='wifi-to-lan'
uci commit airoha_ap_bridge
# Only after all other endpoint fields are set and the isolated topology verified:
airoha-ap-bridge check-lab-rx
airoha-ap-bridge start-lab-rx
```

A report of `LAB RX ARMED` means the lab-specific mode and template permission
were accepted, not that any packet hit. `status` reports the explicit
`lab-rx:<bridge>` mode and `lab_rx`, `lab_rx_binds`, `owned_wifi_to_lan`,
`suspended`, `quarantined` fields. `lab_rx_binds` is cumulative bind events;
use deltas and actual current slot ownership, not a historical number. If
`lab_rx=0`, `suspended=1`, `quarantined=1`, or setup fails, leave off and
inspect; do not broaden the permitted path or use a routed rule instead.
A cookie-protected session file records the mode, pair/direction/family and
only the helper's own TC template identifiers so cleanup does not remove
unrelated filters. Do not mutate topology, TC/BPF, radio, or firewall while
armed.

## Prove actual acceleration, not just registration

Compare feature-off baseline, normal AP mode and the lab mode on the *same*
spare topology with identical offered load. Use legitimate ordinary UDP
or TCP between your controlled endpoints, and the existing
[`airoha-bridge-ttl.py`](airoha-bridge-ttl.py) endpoint test. Preserve MACs,
EtherType, payload/checksum and IP TTL/hop limit (including 1). The selected
wireless endpoint's ordinary untagged traffic must reach the intended direct
wired peer once. Count sequence losses, duplicates, reordering, RTT tail and
actual payload received. Repeat IPv6 separately if requested; use single-link
then isolated MLO, each with a fresh controlled association.

A true hardware hit needs independent correlated evidence:

1. An active native type-2 `BND L2B` for the exact pair/physical learned
   key/EtherType (see the existing bounded PPE snapshot and `status`), with
   new `lab_rx_binds` and `owned_wifi_to_lan` rather than the TC `in_hw`
   acknowledgment alone.
2. Use a numbered, fixed-size stream below MTU, low enough to distinguish
   baseline traffic. The endpoint receives the expected sequence/payload.
   `ip -s link show dev lan2` can evidence physical GDM TX good frames/bytes
   (the Airoha driver reports the hardware GDM counters), contrasted with a
   validated, bounded software LAN2 TX submission counter/tracepoint if
   available. Ordinary software forwarding already uses QDMA; it must
   register software TX activity in the baseline. Genuine native forwarding
   should sustain physical TX and endpoint delivery with fewer software TX
   submissions after warm-up. Account for background traffic and GRO/GSO.
   If that comparison cannot be made, report **bound, hits unverified**.
3. Compare iperf/CPU softirq/latency at equal delivered offered load, then
   throughput under the same radio and MLO links. Lower CPU or higher
   throughput alone cannot distinguish native hits from DMA or batching.

Never read unsafe radio `token_info`, repeatedly scrape raw hardware registers,
or infer hit counters from PPE array indexes. The existing bounded snapshots
are diagnostic inputs only and contain other endpoint addresses; keep them
private. Stop on any loss/stall/ordering/translation/security discrepancy or
unexplained result. Do not use replay injection or unauthorized networks as a
benchmark. A legitimate controlled rekey/disconnect and FDB/port transition
must invalidate the native slot and prevent automatic rearm; perform those
on the spare only. Any normal lab session may end on FDB ageing or another
invalidation rather than silently persisting stale forwarding.

## Stop and return to normal service

```sh
airoha-ap-bridge stop
airoha-ap-bridge status
uci set airoha_ap_bridge.main.enabled='0'
uci set airoha_ap_bridge.main.direction='lan-to-wifi'
uci commit airoha_ap_bridge
```

Confirm mode `off` and no owned native slots. If revocation cannot be
confirmed, keep isolated and restart the spare before normal service. A
mode string without a successful slot retirement is not proof of safe
shutdown. After stopping, **fresh PTK or reboot is still required** because
hardware hits bypass host replay state. It is not safe to treat stopping
alone as complete replay restoration. Do not auto-apply the lab setting,
remove the explicit checks, or deploy it to a serving router.
