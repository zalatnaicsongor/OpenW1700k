# W1700K read-only PPE and QDMA hardware snapshot

Scope: experimental diagnostics only, on the W1700K AN7581 target. No background polling, arbitrary register input, MMIO writes, counter reset, forwarding action, SRAM/UPDMEM command or data access, firmware mailbox command, DMA pointer disclosure, or per-flow accounting claim.

The new debugfs file `/sys/kernel/debug/ppe/hardware` exists when the driver's debugfs support is enabled. It is mode 0400 and also checks CAP_SYS_ADMIN in the initial user namespace on read. Normal debugfs entries and existing forwarding are unchanged. The new file is removed/drained before QDMA teardown, including a failed late probe; FE/PPE snapshot locking follows flow_offload_mutex then ppe_lock. No table scan. A read before initialization or registration, or during stopping, recovery or a mode transition, reports unavailable rather than touches registers. A quarantine or pending SRAM flag is observable without using the command window. All-ones critical bank config is rejected. Formatting occurs after releasing locks.

## Proven register sources

| Register | Current-driver evidence | Interpretation |
| --- | --- | --- |
| PPE GLO_CFG (+0x200) | `airoha_ppe_is_enabled`, `airoha_ppe_wait_idle` | Read-only observation of enable/busy/status/config; busy is instantaneous, not proof of persistent idle |
| PPE FLOW_CFG (+0x204) | `airoha_ppe_wait_for_npu_init`, AP classifier signature and hw init RMW | Raw flow configuration |
| PPE TB_CFG (+0x21c), TB_HASH_CFG (+0x250) | `airoha_ppe_hw_init`, table disable/readback and AP mode transition | Raw table size/mode fields and lookup enable state; not occupancy or hits |
| PPE L2_CFG (+0x288), ETYPE_EN (+0x28c), ETYPE_PAIR(1/2) (+0x2d4, +0x2d8) | Existing classifier helpers, actual TLB7.7.0.0_v08 init/selector disassembly | Configured native classifier identity; L2 documented mask match is not a hardware VLAN/TPID comparator proof |
| PPE BIND_RATE (+0x228), BND_AGE0/1 (+0x23c/+0x240) | Current driver RMW in `airoha_ppe_hw_init` | Configured admission thresholds and timers, not event counts |
| FE_FOE_TS (+0x10) | Current driver `airoha_ppe_get_timestamp` | Existing 15-bit age clock modulo 32768, not packet count |
| Existing QDMA REG_CNTR_CFG/VAL(index) (+0x400/+0x404 + index×8) | `airoha_qdma_init_qos_stats` configures index 2×channel for CPU_TX and 2×channel+1 for FWD_TX, `airoha_dev_set_qdma` and `airoha_qdma_get_tx_ets_stats` read the values | Hardware **aggregate transferred packet counter** per QDMA block/channel/source, modulo 2³²; not per-port, per-flow or PPE-specific |

All PPE bank registers use the current driver reg macros, two known banks on this target. The QDMA counter selector config is compared exactly to the current initialized config before and after each value read; mismatch suppresses the value. Raw packet counts may validly be 0xffffffff. An all-ones configuration cannot qualify. No QDMA selector or reset write is done. Both QDMA blocks and all four existing QoS channels are sampled. A channel can be shared by multiple ports/flows (for example channel0), and FWD_TX is not intrinsically one PPE flow. Avoid direct raw GDM MIB reads alongside the driver's existing statistics accounting.

**Not included:** PPE direct accounting is guarded for other SoCs in the SDK; legacy FCNT aliases overlap current FE configuration and old stats routines require selector writes. TLB7.7.0.0_v08 service5 stats ID4 is unsupported. No documented, validated current per-flow PPE payload-hit/byte counter exists here. The snapshot reports that fact explicitly. The host_events line is software bookkeeping only.

## Suggested future use (not performed)

On an independently recoverable, isolated, authorized test network, first observe baseline and leave forwarding mode/security unchanged. Save one snapshot before and after a sufficiently long interval of separately captured endpoint traffic. Record source/firmware, boot identity, instance_epoch_ns, NPU generation, actual direction, wired port/channel, offered load and test configuration. The snapshot uses monotonic capture time, driver-instance epoch and NPU generation; it is bounded sequential readback, not a simultaneous hardware latch. Do not compare across reboot, driver rebind, generation/reset change, selector mismatch, or unavailable result.

Compare modulo-32 differences only if credible single-wrap intervals of the same counters and generation. An increase in aggregate FWD_TX for an otherwise isolated wired egress is useful correlated path evidence, not proof of which selected PPE entry carried bytes. Compare CPU_TX/FWD_TX with idle and feature-off controls and independent endpoint capture. Combine with existing NPU host TX/RX completion counters, packet delivery, preserved headers, VLAN isolation and lifecycle checks; do not infer native L2 hits from an owned/BND entry, a configured parser signature or throughput alone. If protected uplink is unsupported, leave it host-forwarded.

For native VLAN qualification follow the existing bridge/VLAN acceptance docs. This diagnostics patch deliberately leaves all admission/policy safeguards untouched.

## Offline source tests

Run `python3 scripts/testing/airoha-hw-diag.py /path/to/expanded/kernel/drivers/net/ethernet/airoha --sanitizers` against the applied source. The test extracts the actual collector helpers, macros and structures, asserts fixed whitelist/no writes, root/capability and teardown order, and exercises synthetic register values, all QDMA config-bit mismatches for every existing counter, changed config, uninitialized/stopping/recovering cases, NPU generation change and all-ones bus failure. ASan+UBSan passed 542 cases in the isolated review. Actual ARM64 `airoha_eth.o` and `airoha_ppe.o` also compiled with the prepared Airoha Kbuild configuration and exact final-tree header overlay. No physical measurement or live AP action was performed.

