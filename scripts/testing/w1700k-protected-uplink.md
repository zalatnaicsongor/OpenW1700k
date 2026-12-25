# Protected Wi-Fi to LAN2 on a VLAN bridge

**Scope:** source inspection on W1700K ubi2 corrective base `83dc0b3e`; no radio or wired peer available. Patch 0052 reduces the CPU-facing receive DMA range. It does **not** make protected wireless ingress autonomously switch to LAN2.

## Exactly where the packet goes

1. Airoha NPU DMA writes a packet (possibly several fragments). mt76's `mt76_npu_rx_check()` consumes the published completion and bounds-checks all segment lengths. The ordinary MT7996 receive handler and `mt76_rx_complete()` still deliver every packet through the established receive validation and mac80211 processing. The existing NPU path includes hardware data movement; a CPU callback still runs.
2. On the host, the Linux bridge selects the LAN2 port and handles its egress VLAN in `__br_forward()`/`br_handle_vlan()`. Forward/postrouting hooks and the final qdisc are not skipped. If LAN2 is represented by a VLAN upper, Linux handles its tagging and transmits through the lower netdev.
3. `br_dev_queue_push_xmit()` calls `dev_queue_xmit()`. In `airoha_dev_xmit()`, `airoha_get_fe_port()` selects the physical forward port, written into QDMA TX message 1. The board DTS maps `lan2` to GDM4, PSE port **9**. This **already** uses QDMA to send the host-approved bytes to the physical MAC. It is not evidence that the hardware independently made the L2 forwarding decision. SG and TCP segmentation capability on VLAN devices are already present in the base.
4. Adding a second transmit at bridge completion would risk duplicates. The donor's `SendToPpe()` is a private reinjection path using proprietary virtual-interface IDs, skb metadata and `offload_eth_fast_tx_hook`; it is not an implemented per-entry steering API in this branch. Reinjection after the normal host checks would also not eliminate them.
5. The donor's `vlanEn` field readily found in old QDMA examples is not part of the AN7581 layout of that host TX descriptor. Do not copy the older mask to change egress VLAN. The separate PPE flow-entry format can express some tags, but that alone does not establish trusted input classification for every SSID/station/link.

## What 0052 actually does

Previously every completed NPU RX fragment requested CPU synchronization over its full posted capacity. Valid descriptors now synchronize the exact prefix later added via `__skb_put()` or `skb_add_rx_frag()`. Discard and teardown still synchronize the entire originally posted area. SKB ownership, page-pool recycling, validation, QoS and bridge policy are unchanged. Linux's single-mapping DMA API permits partial synchronization. On coherent mappings the real-world difference may be negligible.

Run `python3 scripts/testing/mt76-npu-rx-sync-test.py <prepared-mt76-directory>`; use `--baseline` against the pre-0052 tree. The test compiles the actual receive entry and chain-checker with a stub DMA/stack boundary. It checks bytes *requested* from the DMA API, not cache traffic, on-wire VLANs, security-protection correctness, silicon flow hits, or throughput.

## Source trail

- [Board mapping](https://github.com/zalatnaicsongor/OpenW1700k/blob/83dc0b3ea83f9173bfa5af5f36443fd8f7c23c5a/target/linux/airoha/dts/an7581-gemtek-common.dtsi#L300-L310); [target patch stack](https://github.com/zalatnaicsongor/OpenW1700k/tree/83dc0b3ea83f9173bfa5af5f36443fd8f7c23c5a/target/linux/airoha/patches-6.18), especially 920-15, 997-30 and 997-36.
- [Linux bridge forward path](https://github.com/gregkh/linux/blob/v6.18.68/net/bridge/br_forward.c), [DMA API](https://docs.kernel.org/core-api/dma-api.html).
- [Firmware SDK Ethernet TX descriptor selection](https://github.com/OpenWRT-fanboy/airoha_sdk/blob/32b5aa356c2406edef8806aaf75451ff0a5286f2/private/ether/en7512/tcphy/tcswitch.h#L293-L398), [vendor reinjection](https://github.com/OpenWRT-fanboy/airoha_sdk/blob/32b5aa356c2406edef8806aaf75451ff0a5286f2/private/hw_nat/ra_nat_offload.c#L2927-L3189).
