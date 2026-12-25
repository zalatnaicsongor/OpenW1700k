# W1700K wireless firmware and stock host VLAN behavior
**Scope:** independent offline examination of the pinned OpenWrt MT7996 blobs and original WXK001-05.00.31.10 stock wireless host driver. No target access, no firmware execution or modification. This is not a proof of autonomous protected wireless ingress forwarding.

## 1. Exact file identification

OpenWrt source `83dc0b3e`, `target/linux/airoha/image/an7581.mk:89–91` chooses `kmod-mt7996-firmware` and `airoha-en7581-mt7996-npu-firmware`. The MT76 package pins public repository [OpenWRT-fanboy/mt76-firmware at 02da847aac25c72b4b3ea863f09721de432c1d4a](https://github.com/OpenWRT-fanboy/mt76-firmware/tree/02da847aac25c72b4b3ea863f09721de432c1d4a/firmware/mt7996). The package installs `mt7996_wa.bin`, `mt7996_wm.bin`, `mt7996_rom_patch.bin` and shared `mt7996_dsp.bin` plus EEPROM defaults. This establishes build inputs, not what the unreachable device actually loaded (the driver can select other variant files).

`inventory.json` contains exact file sizes, SHA-256, build dates, RAM region addresses and outer container metadata:
- WA: 510,064 bytes, build 2026-12-09 20:16:22, SHA-256 488a44c82e580085ad4e7858d19b43b5a66dc24003352c3a00eab6ad0ee5db21; 3/3 regions marked encrypted.
- WM: 2,666,168 bytes, build 2026-12-09 20:16:57, SHA-256 a259a7110f7ec7cf94b4159349b755db9b4676da96faa439142089dcb4373784; 9/9 marked encrypted.
- DSP: 192,688 bytes, build 2026-12-09 20:16:10, SHA-256 bd12f941e61130ff657f5b74cce8e0ce47484f501fd7547d1a18b14bbf0230e6; 6/6 marked encrypted.
- ROM patch: 37,152 bytes, SHA-256 12ca9046b6afa250c6c765be1ac4c1a4e161e892a64d01b85712bea7016a51ed. This is not a normal RAM-code blob and was not interpreted as one.

The packed 36-byte trailer and 40-byte region format are directly from the actual loader `mt7996/mcu.c:79–104`; `FW_FEATURE_SET_ENCRYPT` is defined in `mt76_connac_mcu.h:11`. Normal loader selection of WA is called `FW_START_WORKING_PDA_CR4`; that name alone is not machine-ISA evidence. Firmware architecture is **not independently verified** for encrypted WM/WA/DSP payloads. Treating random ciphertext as instructions would be misleading. No attempts were made to decrypt, modify, or circumvent protected containers.

The original stock files (extracted from the owner's WXK001-05.00.31.10 image by the parallel stock agent), `WIFI_MT7990_WACPU_RAM_CODE_1_1.bin` and `WIFI_RAM_CODE_MT7990_1_1.bin`, have different hashes and 2024 build dates, likewise 3/3 and 9/9 protected load regions. Do not equate their different naming and version with the 2026 OpenWrt blob. Even a verified stock host contract does not prove a specific 2026 radio microcode implementation.

Airoha's companion NPU is a separate image pair selected by the firmware package's local override:
- `en7581_MT7996_npu_rv32.bin`: 125,832 bytes, SHA-256 7068a987bb95e89129a69de10d598f234a4400023eb23aacc8eb377e5f0fe0ea. Exact source-tree blob 9cd37441d90685cb0caed8ba3efbb373f8c680b7.
- `en7581_MT7996_npu_data.bin`: 3,092 bytes, SHA-256 6fd9506e399ebb309801ac2ecc74d3e10fa66731afc828c76fde8a67b2153f49.
These are handled by the NPU/PPE lane, which can inspect separately the native RV32 NPU code.

## 2. Positive evidence from executable stock host driver

The stock image includes unstripped AArch64 ET_REL kernel module `mt_wifi.ko`, SHA-256 bb1ce7dbc3f151c61bf59a82435c334ff41bc0cbe6d97f2880a6162c7c398506. Capstone **5.0.7** actually disassembled named normal VLAN and host-receive functions; pyelftools resolved ELF relocations to named call targets. Addresses below are module .text-relative, not runtime memory addresses. `stock-host-calls.txt` and the script `inspect_stock_host.py` preserve the evidence. Ghidra/Ghidra-RPC was unavailable in this execution environment.

| Actual function | Observed instructions / static call chain | What it establishes |
|---|---|---|
| `announce_or_forward_802_3_pkt` +0x13f190 (920 bytes) | 0x13f304 calls chip capability query, conditional checks follow; 0x13f31c loads VID and 0x13f320 combines PCP shifted 13 with VID; 0x13f324 calls `RtmpOsVLANInsertTag` | Actual stock binary has software tag insertion path for received Ethernet frames. |
| `RtmpOsVLANInsertTag` +0x39c770 | 0x39c7c4 -> skb_push; 0x39c7d8 -> memmove; 0x39c7f4/0x39c7f8 write TPID/TCI | Insertion is real SKB mutation, not telemetry. |
| `announce_802_3_packet` +0x3a21e0 | 0x3a2238 -> RtmpOsPktProtocolAssign, 0x3a2244 -> RtmpOsPktRcvHandle | Host receives normalized Ethernet frames. |
| `RtmpOsPktRcvHandle` +0x39cee0 | 0x39cf48 -> netif_rx, 0x39cf64 -> napi_gro_receive | A genuine Linux receive path exists; a vendor fast path does not eliminate fallback. |
| `UniCmdVLANUpdate` +0xc9e90 | Common header and tag-value payload appended at 0xc9f5c/0xc9f9c; chip_cmd_tx at 0xc9fa8 | Stock sends a dedicated MCU VLAN-value update. Vendor source identifies it as per-band/OMAC configuration. |
| `ConfigVlanRxPolicy` +0x28b74 | 0x28c74 -> VlanRxPolicyToFw; 0x28c90 -> hc_get_chip_bcn_max_num | Adapter-level policy update plus iteration over wdevs, consistent with documented shared RX policy. |
| `APMloVlanParamProcessed` +0x28ef0 | 0x28f90 -> bss_mngr_query_group_wdev_by_link; 0x28fa8 -> ProcessVlanParam | Stock handles MLO VLAN configuration across links, not one static station index. |

The SDK wireless source revision [828414b3](https://github.com/Sirherobrine23/airoha_sdk_wireless/tree/828414b3db0af4ada1ddf086c9a13e3b57ce626d) explains these exact functions:
- [mt_wifi/common/cmm_data.c, 2975–3027](https://github.com/Sirherobrine23/airoha_sdk_wireless/blob/828414b3db0af4ada1ddf086c9a13e3b57ce626d/mt_wifi/common/cmm_data.c#L2975-L3027): tagged-frame handling and replacement/drop/allow depend on policy and device capability; software insertion path is explicit.
- [mt_wifi/ap/ap_cfg.c, 12878–12935](https://github.com/Sirherobrine23/airoha_sdk_wireless/blob/828414b3db0af4ada1ddf086c9a13e3b57ce626d/mt_wifi/ap/ap_cfg.c#L12878-L12935): the RX **policy** is shared across the adapter. The driver deliberately synchronizes all configured wdevs, rather than treating each SSID as an independent hardware policy endpoint.
- [mt_wifi/ap/ap_cfg.c, 12974–13005](https://github.com/Sirherobrine23/airoha_sdk_wireless/blob/828414b3db0af4ada1ddf086c9a13e3b57ce626d/mt_wifi/ap/ap_cfg.c#L12974-L13005): MLO propagation to link devices.
- [mt_wifi/chip/mcu/cmm_fw_uni_cmd.c, 27990–28069](https://github.com/Sirherobrine23/airoha_sdk_wireless/blob/828414b3db0af4ada1ddf086c9a13e3b57ce626d/mt_wifi/chip/mcu/cmm_fw_uni_cmd.c#L27990-L28069) and the [packed VLAN structures](https://github.com/Sirherobrine23/airoha_sdk_wireless/blob/828414b3db0af4ada1ddf086c9a13e3b57ce626d/mt_wifi/include/hw_ctrl/cmm_fw_uni_cmd.h#L6946-L6981): individual VID/CFI/PCP values addressed to a band/OMAC. This is a **configuration** facility, not evidence that every autonomous hardware-forwarded frame has passed the correct VLAN/admission processing.

## 3. Consequence for the OpenWrt implementation

The pinned mt76 `mt7996_mcu_set_hdr_trans()` in `mcu.c:8982–9020` sends header translation control with a zero-initialized `hdr_trans_vlan` TLV, not the vendor per-OMAC VID/CFI/PCP configuration above. That difference is real. But copying adapter-wide hardware RX VLAN policy into OpenWrt would alter frames ahead of mac80211/Linux VLAN processing. It cannot substitute for Linux bridge VLAN membership and separate station/AP_VLAN/MLO lifecycle correctness.

Use **Linux bridge as the policy owner** unless independent narrow hardware per-input and per-frame guarantees exist. The existing host-approved Wi-Fi→LAN2 path already hands packet bytes to Ethernet QDMA/GDM4; the 0052 patch reduces its host DMA-maintenance work. This does not claim that PPE autonomously made the L2 forwarding decision. No actual RF/LAN hardware counters or throughput were observed in this offline examination.

## 4. Host wireless/NPU descriptor contract, independently from radio microcode

The actual corrected mt76 postimage `mt7996/npu.c` (function `mt7996_npu_rxd_init`) obtains ordinary NPU-managed RRO and MSDU-page ring bases by mailbox, including the indication ring. This proves an explicit DMA/reordering interface. In `airoha_offload.h`, the RX host descriptor exposes length/completion, FOE/status information, and a separate data word with SID, radio ID, VAP ID, priority and frame type. The current receive callback consumes the completion/length and pass-through packet metadata, then runs the existing MT7996/mac80211 RX path. A declared radio/VAP field alone does not establish a Linux bridge VID or an authenticated forwarding decision.

On transmit, `mt7996_net_fill_forward_path` in the exact patched `mt7996/main.c` constructs `DEV_PATH_MTK_WDMA` using the active NPU/WED device, station link, VIF/BSS index, WDMA index, queue, and hardware station index. The wireless hardware output path is a separate link-aware forwarding endpoint; it is not itself a Linux SSID VLAN-membership map. The wired bridge layer must therefore remain authoritative for VLAN selection and its lifecycle. The advertised Airoha NPU ABI does not turn an ordinary path object into a proof that a protected wireless RX packet may bypass standard host processing.
