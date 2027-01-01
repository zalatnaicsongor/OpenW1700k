/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __AIROHA_PPE_H
#define __AIROHA_PPE_H

#include "airoha_eth.h"

#define AIROHA_L2_PPE_COUNT 2

extern spinlock_t airoha_ppe_lock;

bool airoha_ap_classifier_target(struct airoha_eth *eth);
int airoha_ap_steer_other_ports(struct airoha_eth *eth);
bool airoha_l2_classifier_ready_locked(struct airoha_ppe *ppe);
int airoha_ppe_get_num_stats_entries(struct airoha_ppe *ppe);
u32 airoha_ppe_get_timestamp(struct airoha_ppe *ppe);
u32 airoha_ppe_get_total_sram_num_entries(struct airoha_ppe *ppe);
int airoha_ppe_get_wdma_info(struct net_device *dev, const u8 *addr, struct airoha_wdma_info *info);
int airoha_ppe_disable_tables(struct airoha_ppe *ppe);
int airoha_ppe_wait_idle(struct airoha_ppe *ppe);
struct airoha_foe_entry *airoha_ppe_foe_get_entry_locked(struct airoha_ppe *ppe, u32 hash);
void airoha_ppe_sram_failed(struct airoha_ppe *ppe, u32 hash, bool write, int err);
void airoha_ppe_quarantine_tables(struct airoha_ppe *ppe);

void airoha_l2_init_ops(struct airoha_ppe *ppe, struct airoha_eth *eth);
void airoha_l2_register(struct airoha_ppe *ppe);
void airoha_l2_unregister(struct airoha_ppe *ppe);
bool airoha_l2_sram_ack(struct airoha_native_window *d, u32 cmd, u32 val);
void airoha_l2_quarantine_locked(struct airoha_ppe *ppe);
int airoha_l2_can_reset_locked(struct airoha_ppe *ppe);
int airoha_l2_reset_locked(struct airoha_ppe *ppe);

#endif
