# AN7581 transparent bridge acceleration policy

## W1700K in bridged AP mode

The bridge-family nftables flowtable (`table bridge fw4`, `fb`) is
intentionally disabled. This is a correctness containment, **not** a new
transparent PPE fast path. Ordinary routed flow offloading, Linux bridge
forwarding, native DSA/switch forwarding, and the Wi-Fi NPU data path remain
available under their existing configuration and hardware capabilities.

These datapaths are distinct:

| Path | Expected behavior after the guard |
| --- | --- |
| LAN3 ↔ LAN4, both ports in the same internal DSA bridge | Native MT753x switch FDB/VLAN/MDB forwarding, subject to normal bridge/switch configuration. A PPE BND entry is unnecessary. |
| Separate MACs (WAN/GDM2, LAN2/GDM4, DSA/GDM1) bridged together | Ordinary Linux bridge where there is no native switch path. No bridge-family accelerated TCP/UDP connection. |
| Wi-Fi ↔ wired, or Wi-Fi ↔ Wi-Fi across the Linux bridge | Normal Linux/mac80211 forwarding. No end-to-end PPE cut-through based on the bridge-family IP connection. Do not equate this with disabling the radio's NPU DMA datapath, hardware reorder or normal Wi-Fi operations. |
| Genuine routed/NAT IPv4/IPv6 connections | Existing inet nftables flowtable and eligible PPE/NPU/WDMA offload remain controlled by the usual firewall and driver settings. No changes to routed TTL or NAT actions. |
| Tagged or VLAN-filtering transparent bridge | Normal bridge VLAN admission, PVID, egress tag policy and per-packet priority bits remain authoritative; no bridge flowtable reconstruction. |

The W1700K topology is in `dts/an7581-gemtek-common.dtsi` (GDM1, GDM2,
GDM4 and LAN3/LAN4) and `dts/an7581.dtsi` (GDM1 switch CPU connection).
The distinction between NPU Wi-Fi DMA and PPE forwarding is visible in the
pinned mt76 source (`package/kernel/mt76/Makefile`):
`mt76_npu_init()` acquires the NPU and PPE handles, initializes reserved
memory and sets HW-RRO; `mt76_npu_rx_process_entry()` delivers received skb
data to the host driver; `mt76_npu_dma_add_buf()` supplies the TX NPU DMA
queue; `mt76_npu_check_ppe()` separately attempts a PPE bind on a matching
unbind reason. No NPU attach, initialization, ring, or RRO code is altered
by this bridge policy.

The existing MT7996 safeguard (patches 0007 and 0031)
(`npu_bypass_5g_with_6g`, enabled by default) blocks the WDMA forwarding-path
query for 5 GHz when connected, authorized links exist on both 5 and 6 GHz.
Patch 0056 keeps this a module-load policy: sysfs is read-only because a
runtime parameter write cannot recompute cached per-device link state or
retire existing PPE flows. The original module-load override remains valid
for controlled, physically recoverable testing; it is not a guarantee of
independent 5 and 6 GHz NPU cut-through.
Likewise, actual Wi-Fi NPU availability still depends on firmware,
initialization, radio state and other driver safeguards.

For a pure AP, bulk Wi-Fi ↔ Ethernet traffic may consequently use more CPU
and reach lower aggregate throughput than the previous BND path. Verify
correctness and real endpoint throughput instead of optimizing BND counts.
This does not make the radio itself a CPU-only device.

## Why bridge-family offload is disabled

The generic bridge-flowtable patch reuses the inet flow action builder,
which creates IPv4 and IPv6 five-tuple rules rather than native L2 rules.
Consequently the old path did the following:

- The software path in `nf_flow_table_ip.c` decremented TTL/Hop Limit and
  overwrote DSCP from the admission packet. `915-01` seeds both directions
  from that same packet, not necessarily what was on the wire in each
  direction.
- The PPE path selected HNAPT / IPv6-5T, and set the TTL-decrement bit even
  with patch 960 (which only tests the native bridge packet type).
  For Ethernet egress from an IPv6 entry it also selected the egress port's
  source-MAC-table index instead of retaining the client MAC.
- Patch 994 excluded VLAN-dependent traffic, but this did not protect
  normal untagged traffic against those header changes or cached bridge
  path/topology changes.

The local vendor SDK has separate bridge semantics. In
`airoha_sdk/private/hw_nat/ra_nat_entry.c`, `PpeSetEntryBind()` clears
the TTL bit when `skb->bridge_flag` is set, irrespective of entry type;
`PpeFillInL2Info()` compares original and egress source MACs. The
AN7581-specific `foe_fdb_7581_64Byte.h` encodes 0xf as "keep source MAC".
These confirm the problem, not a fully validated independent forwarding
path: the ingress domain, DSCP treatment, true L2 lookup/action format and
bridge lifetime behavior still need to be established.

In particular, the SDK defines **two** native L2 layouts. Its active binding
path uses `_l2_bridge32`: byte 44 is IB2 and byte 48 is VLAN1. The Linux
overlay matches the other `_l2_bridge` layout (IB2 byte 16, VLAN1 byte 44).
The selected NPU firmware ABI for native L2 packets is not established.
Forcing type 2 to avoid TTL decrement could therefore overwrite the native
lookup key with forwarding actions. The driver now rejects native L2
flower templates and leaves type-2 hardware-learned entries unbound
before interpreting their payload. These are conservative restrictions;
no new FOE bitfield or magic hardware format is introduced.

Genuine routed offload still needs its TTL decrement and L2 address rewrite.
Do not globally clear the TTL bit or force the preserve-source-MAC index
for every IPv6 entry.

## What changes in fw4 and the kernel

- The patched firewall4 no longer generates the bridge fb table/rule.
  Existing `flow_offloading` and `flow_offloading_hw` UCI settings still
  control the normal inet flowtable. A cold-start ruleset matches the
  pinned unmodified firewall4 ruleset.
- On the new Airoha kernel an attempt to create any bridge-family flowtable
  returns EOPNOTSUPP and logs one warning. Ordinary bridge-family nftables
  chains, matches and filtering are still supported.
- For `br_netfilter` users, a pure bridge packet can be reinjected through
  NF_INET_FORWARD. The guard checks `nf_bridge_get_physoutdev()` there;
  that field is populated by the purely bridged `br_nf_forward_ip()`
  path, not genuine routing. Such bridged packets do not enter inet
  flowtable admission. A synthetic bridge route is only constructed for
  the bridge family, never an inet routing rule.
- The package's in-place reload cleanup (for an older kernel with the old
  fb already installed) checks nftables JSON. It removes only the exact
  generated `meta l4proto { tcp, udp } flow offload @fb` rule by handle.
  If custom bridge rules still refer to that flowtable, it warns and leaves
  fb to the operator rather than deleting unrelated policy. Without such
  references it deletes fb. It does not flush the bridge table or chains.
  A new kernel prevents recreating fb, so do not restore the old bridge
  creation rule through custom includes.

## Verification to perform on an authorized test AP

After installing the new firmware and loading the desired AP configuration,
read-only inspection can initially confirm the policy:

```sh
nft list flowtables bridge
nft list flowtables inet
bridge link show
bridge vlan show
```

The generated `bridge fw4 fb` must not exist; inet `fw4 ft` is expected
only when routing offload is enabled and eligible devices exist. NPU
initialization and per-radio status are separate from PPE BND state.
Avoid whole-PPE-table polling while benchmarking: it issues many MMIO
reads, and the baseline AN7581 config does not enable per-flow accounting.

Use endpoint (not AP) packet captures and both-direction long-lived TCP and
UDP traffic for IPv4 and IPv6. Use different DSCP values per direction and
across packets, a known TTL/Hop Limit greater than one, and compare source
and destination Ethernet MACs. Exercise:

1. Wi-Fi clients on 5 GHz and 6 GHz separately and simultaneously towards
   a wired host. Repeat downlink/uplink, documenting CPU load and actual
   aggregate throughput.
2. LAN3↔LAN4 on one DSA bridge, and cross-MAC WAN/LAN2/LAN3 paths.
3. VLAN-filtered and untagged ports; verify tags/PCP/DEI on the wire and
   isolation after topology/association changes.
4. A genuinely routed/NAT flow in a separate router test configuration;
   verify one IP hop decrement, correct routed MACs and continued inet
   offload for eligible connections.

Success means transparent bridge packet headers and policies are preserved,
and genuine routing still works. There must be no requirement for bridge
PPE BND entries. This change is source-reviewed and compile/render tested;
wire captures and throughput on W1700K were not performed.

## PPE teardown failure containment

The FE's programmed FOE DRAM base and the optional firmware-visible
statistics DMA buffer are tracked independently from Linux's publication
of the NPU handle. If PPE initialization timed out, either DMA address
may already have been exposed. On Ethernet removal the driver blocks new
binds, unregisters callbacks/debugfs and retires software rules. For an
attempted PPE initialization it disables table lookups, requests
`PPE_DEINIT` from the linked NPU supplier, then verifies table-disable
readback and polls the existing FE PPE busy status bit with a bounded
wait for each engine. It rechecks table enables once idle. It does not
reset the shared NPU from the Ethernet driver.

If the supplier is unavailable, the command fails, either PPE remains
busy, or the lookup enable cannot be verified clear, exposed coherent
buffers are retained until reboot rather than freed to potentially active
DMA. Allocations that were never exposed can still be freed. This can
intentionally retain memory on repeated unbind/rebind following a failed
stop; fix the power/reset fault and reboot rather than repeatedly
unbinding the driver. This is a conservative ACK/status-based source
contract, not proof of on-silicon DMA drain timing. AN7581's default
configuration leaves `CONFIG_NET_AIROHA_FLOW_STATS` disabled, so the
statistics-buffer hazard is conditional on a different configuration.
