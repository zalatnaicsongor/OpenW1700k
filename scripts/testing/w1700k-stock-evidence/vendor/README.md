# W1700K AN7581 PPE firmware and stock host contract

Scope: offline inspection of the owner-provided stock firmware and the fork's pinned current NPU. No blobs executed or changed. No physical hardware test. Actual tools: LLVM 19 C disassembler (RV32IMAC, via ctypes); Capstone 5.0.9 and pyelftools for ARM64 stock modules, resolving actual ELF relocations. Ghidra RPC was not exposed in the connected environment.

## Exact image identities

Current corrective OpenWrt source `83dc0b3ea83f9173bfa5af5f36443fd8f7c23c5a`, `package/firmware/linux-firmware/files/airoha/en7581_MT7996_npu_*`, selected by the DTS firmware patch:
- RV32: 125,832 bytes, SHA-256 `7068a987bb95e89129a69de10d598f234a4400023eb23aacc8eb377e5f0fe0ea`, Git blob `9cd37441d90685cb0caed8ba3efbb373f8c680b7`.
- Data: 3,092 bytes, SHA-256 `6fd9506e399ebb309801ac2ecc74d3e10fa66731afc828c76fde8a67b2153f49`, Git blob `b75747a176fb0ecf0b7ecff219e3714933012a8b`.

Stock WXK001-05.00.31.10, extracted from user-provided firmware:
- RV32: 88,900 bytes, SHA-256 `41a305afcab044a6ee590f1f3cedf75c1af854e76d89a538dfa8bb64922e69ba`.
- Data: 2,724 bytes, SHA-256 `3d2b1349dab76300f6b1ed4540608ee4df4dffc0806fdeb7af2ea68834223002`.
They differ from current code, and corresponding firmware behavior must not be inferred simply from identical SoC names.

## Current NPU parser and mailbox

Offsets are file-relative, not live addresses. Initial RV32 compressed NOPs/fences/hart dispatch at offsets 0x0000–0x0090 and calculated GP consistent with the hypothesized DRAM link location. LLVM and Capstone independently decode native instructions in the configuration path. At 0x08568 initializes a mask 0x7f; family14 branch at 0x08582 goes to 0x085a2, then 0x085ce loads bit20 (SECOND_VLAN), ORs it, and 0x085e2 merges 0x700. Initial family14 PPE L2B config is 0x0010077f; stores at 0x085ea and 0x08600 write the two PPE parser configuration registers (0x1fb50e88 and 0x1fb51e88). At 0x0878c–0x087e2 code clears multicast bit17 and sets blacklist bit16; 0x08d70–0x08db2 enables no-IP/broadcast bits18/19. These establish firmware parser configuration, not complete per-packet silicon-key semantics. No equivalent direct writes found in initial scan of the shorter stock blob.

The exact current `sram_set_entry` string xref is at 0x06108; `sram_set_entry_value` at 0x05f4c. Actual copy function 0x060c8 rejects non-80-byte size, 0x060ea–0x060f8 loops raw 32-bit loads and stores for exactly 80 bytes. Wrapper 0x06126–0x06136 selects PPE0 staging-window; 0x06144–0x06154 PPE1. `sram_set_entry_value` 0x05ecc–0x05f2c reads size4 and hash index, selects PPE1 only family14/enabled/index≥0x2000, otherwise PPE0; bounded table command polling. This strongly corroborates the host's separate `airoha_npu_foe_commit_entry` staging and hash transaction. The firmware does not transform or derive VLAN/HSK keys in this mailbox path: comparison is in the hardware lookup, not validated by these host or firmware routines.

## Exact stock host positive evidence

Stock `hsgmii_lan.ko` ARM64 `hsgmii_lan_mac_rx` .text+0x1da4 `ubfx x2,x2,#0x35,#5`; 0x1dc4 compare `#0x18`, branches to 0x1f78; relocations at 0x1f7c/0x1f88 reference `hsgmii_eth_dev`. Stock `eth.ko:eth_rx` 0x2550 masks a 5-bit source field and 0x2554 tests 0x18. This is corroborated by the actual AN7581 host SDK and Linux mapping, not by comparing egress selector values. QDMA SPORT is five bits, native type-2 HSK.UNI four bits, and cannot be equated. In stock `fe_core.ko`, `fe_api_set_vlan_check` 0xf734–f768 chooses GDM1 or GDM2 only; `fe_api_set_L2U_key` 0xe0e0 is `mov w0,#0; ret` (stub). No GDM4 exact-tag comparator identified by these APIs.

Stock `hw_nat.ko:FoeHashFun`, packet type 2 at .text+0x7ce0–0x7d60, checks both full MACs and exact 16-bit `in_vlan` at FOE byte8 vs key byte0x54 (0x7d40–0x7d4c), and full 32-bit HSK at FOE byte12 vs key byte0x58 (0x7d50–0x7d5c). .text+0x7fdc–0x8048 computes MAC hash words; XOR of full in_vlan/HSK is chip-conditional. `PpeClearEntryInfo` .text+0x3ea68–0x3ea7c clears the action tail for type 2 while preserving the first 24 bytes. Existing OpenWrt 997-63 similarly preserves the learned ingress key at bytes 4–23, but rebuilds the bind IB1 control word. This is stock host canonical software key matching and preservation; still not proof of silicon comparator.

## Vendor host model and limits

The model is ingress learning + egress completion under lock, rather than a static FDB rule fabricated in userspace. SDK `ra_nat_adp.c:627–640` registers PpeRxHandler/PpeTxHandler; QDMA `qdma_api.c:1367–1383` and WiFi `wlan_hwifi/bus/arht_npu.c:npu_pci_dma_tx_data_queue:1378–1421` feed TX hook with physical and link/station/BSS metadata. `ra_nat_entry.c:PpeTxHandler:7743–7993` retrieves learned entry through patched skb fields, parses actual final output Ethernet/VLAN and builds action; commits BIND 7933–7969. The legacy SendToPpe function selects only special tunnel/speed/VPN/APP_SHORTCUT virtual endpoints and is not the ordinary AP data path.

The SDK `Makefile` links closed BSP `foe_fdb.o`, `ra_nat_dev.o`, `ra_nat_ety.o`, `util.o`; sources and matching object files absent from SDK mirror, but exact stock modules contain executable host evidence. See [SDK revision](https://github.com/OpenWRT-fanboy/airoha_sdk/tree/32b5aa356c2406edef8806aaf75451ff0a5286f2), [makefile](https://github.com/OpenWRT-fanboy/airoha_sdk/blob/32b5aa356c2406edef8806aaf75451ff0a5286f2/private/hw_nat/Makefile#L8-L15), [TLS classifier](https://github.com/OpenWRT-fanboy/airoha_sdk/blob/32b5aa356c2406edef8806aaf75451ff0a5286f2/private/hw_nat/ppe_api.c#L943-L980), [allowed input ports](https://github.com/OpenWRT-fanboy/airoha_sdk/blob/32b5aa356c2406edef8806aaf75451ff0a5286f2/private/hw_nat/ppe_api.h#L117-L125).

Practical path: carry real descriptor identity and observed L2 key through Linux metadata; preserve the complete learned ingress bytes and derive egress from actual bridge admission, station/link generation, VID membership and tag state. Retire on FDB/VLAN/STP/station/key changes synchronously. Validate same MAC cross VID, C-tag vs S-tag vs double tag, PCP/DEI and source port with isolated fixture. The data plane remains host-validated until native lookup and security/admission guarantees are established. Old stock code, encrypted radio firmware and parser registers alone do not provide such a proof.
