# Stock AN7581 / MT7990 and current OpenWrt MT7996 L2 evidence

The four original stock releases and the pinned current NPU/MT7996 images were examined offline using the public SDK source, relocatable ARM64 module disassembly and native RV32 NPU disassembly. No firmware code was executed; only metadata, selected observations and analysis scripts are in this repository.

- [Stock host forwarding and exact input identities](stock/w1700k-stock-l2-contract.md): verified QDMA physical-source identity, stock software key comparison, learned ingress vs output WLAN metadata, and the scoped 997-70 guard.
- [PPE firmware and mailbox](vendor/README.md): exact NPU parser configuration and 80-byte SRAM entry copy in the current binary, not a proof of the silicon's per-hit comparator.
- [Wireless firmware containers and stock VLAN calls](wireless/README.md): all examined WM/WA RAM regions declare encryption, while the actual stock AArch64 host reveals per-band/OMAC configuration and shared RX policy.

The change in 997-70 only rejects an ambiguous physical ingress witness in the existing opt-in external GDM4 flat bridge path. The default-disabled native mode, ordinary Linux bridge and wireless validation remain unchanged. No autonomous tagged mode or new firmware binary is provided.

Run `python3 ../airoha-native-gdm4-hint.py PATH_TO_PREPARED_KERNEL` from this directory after applying the complete kernel patch stack. This compiles the actual scoped driver function and 1,056 identity/aggregation cases. For optional reproduction of the offline findings, install compatible Capstone 5.x and pyelftools on a research machine, obtain the exact listed binary inputs yourself, and run the local read-only scripts. Radio payloads remain protected; the metadata inspector does not decrypt them. These checks do not demonstrate hardware payload hits, performance or device stability.

The evidence needed to turn on normal hardware forwarding for a tagged LAN2 trunk and SSID VLAN endpoints is documented in [the acceptance matrix](../airoha-vlan-acceptance.md). Confirm source-port/TPID/stacked-tag matching, VLAN isolation and lifecycle revocation on an isolated fixture before changing native admission. Existing host-approved NPU DMA remains in place.
