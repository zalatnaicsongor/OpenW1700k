# W1700K: experimental protected Wi-Fi → LAN2 host RX batching

**What this changes:** Airoha NPU RX used to call the host completion path after
each complete input. Size 2, 4 or 8 lets one NAPI poll deliver a short FIFO group of ordinary CCMP/GCMP translated unicast inputs
through the existing host path, amortizing mt76 list setup and the shared RX
lock. There is no timer waiting for the group to fill. Size **1 is the default**
and retains per-input completion. No persistent configuration, service or reset
is required. The experimental setting is global to supported MT7996/MT7992 NPU
RX queues, not a MAC-pair permit or a LAN2-only filter. Other clients on these
queues can experience its latency/loss effects. Normal DMA queues are untouched.

**What this does not change:** all original station checks, packet-number
validation, A-MSDU handling, mac80211 admission, GRO, bridge FDB learning and
egress processing still run. It does not install a PPE entry, skip a security
check, or inject a packet. In particular, existing protected radio-ingress
hardware binding remains refused; this is a CPU-side optimization to the NPU
receive path, not demonstrated Wi-Fi→Ethernet wire-speed offload. GDM4/NIC
offloads already available for LAN2 are unchanged.

**One isolated A/B test** (run manually only on an image containing this change):

1. Leave native bridge off, use a wired station/server on LAN2 and a secured
   Wi-Fi client. Confirm both endpoints' interface, link and chosen band.
   Record the normal client→server throughput, UDP sequence loss/reordering,
   idle and loaded p95/p99 ping, and AP softirq CPU **at equal offered load**.
   Include repeated single-link and SAE/MLO runs in both orders. Record
   ordinary interface drops/errors via `ip -s link`; do not read `token_info`.
2. As root on the AP, check the feature and take a short test session:
   ```sh
   P=/sys/module/mt76/parameters
   cat "$P/npu_rx_batch"             # should initially be 1
   cat "$P/npu_rx_batch_stats"
   echo 2 > "$P/npu_rx_batch"       # first trial; then repeat with 4, optionally 8
   cat "$P/npu_rx_batch"
   # Run the same Wi-Fi-client→LAN2-server traffic and compare endpoints.
   cat "$P/npu_rx_batch_stats"
   echo 1 > "$P/npu_rx_batch"       # immediate setting rollback; no radio restart
   cat "$P/npu_rx_batch"
   ```
   Missing parameter means this module lacks the experiment; do not hot-unload
   modules on a working AP. The value is read once per poll; an in-flight poll
   finishes with its old size. No test in this document requires changing
   wireless security or running the separate AP bridge provisioner.
3. `inputs` and `data_drains` are approximate module-wide, monotonically
   increasing software counters for batch-eligible driver submissions and
   their grouped host completions. Take before/after differences while the
   device is quiet except for the test. They do **not** count successful PN
   checks, delivered packets, bytes, or PPE hits. They do not increment for
   size 1. If the deltas are both positive, inputs/data_drains above 1 shows
   grouping happened, not that throughput improved. For example, 800/200
   means four candidate inputs per group on average. If inputs stay flat, the
   test may be on a non-NPU band or use ineligible frame types; don't tune for
   an idle counter.
4. Goodput, loss, reordering and latency matter more than batch size. Test
   both idle and competing traffic; reassociate and rekey during active traffic.
   Run long enough to cross the bridge FDB ageing interval. A group never
   spans NAPI polls; candidates are separated by WCID, band, cipher and key slot. Plaintext, mesh and control/MCU formats use the old schedule.
   On MLO, two rings can still be polled in different orders against a shared
   PN state: delayed valid frames may be dropped even though replay checking
   stays on. Restore 1 on loss, stalls, CPU/latency regressions, or no benefit.
   No physical W1700K measurements are claimed by the host tests.
