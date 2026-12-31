/*	$OpenBSD: if_iwxreg.h,v 1.75 2026/05/28 10:51:52 kirill Exp $	*/

/*-
 * Based on BSD-licensed source modules in the Linux iwlwifi driver,
 * which were used as the reference documentation for this implementation.
 *
 ******************************************************************************
 *
 * This file is provided under a dual BSD/GPLv2 license.  When using or
 * redistributing this file, you may do so under either license.
 *
 * GPL LICENSE SUMMARY
 *
 * Copyright(c) 2017 Intel Deutschland GmbH
 * Copyright(c) 2018 - 2019 Intel Corporation
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of version 2 of the GNU General Public License as
 * published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 *
 * BSD LICENSE
 *
 * Copyright(c) 2017 Intel Deutschland GmbH
 * Copyright(c) 2018 - 2019 Intel Corporation
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *  * Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 *  * Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in
 *    the documentation and/or other materials provided with the
 *    distribution.
 *  * Neither the name Intel Corporation nor the names of its
 *    contributors may be used to endorse or promote products derived
 *    from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 * A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 *****************************************************************************
 */

/*
 * ShizukuOS Kernel64: the definitions above are the licence notices of OpenBSD sys/dev/pci/if_iwxreg.h v1.75. What
 * follows is the subset of that file the driver uses, extracted verbatim (comments removed), after a few shims for
 * the OpenBSD names it relies on. The device and firmware are little-endian, as is x86-64.
 */
#ifndef K64_NIC_IWX_REG_H
#define K64_NIC_IWX_REG_H
#include <stddef.h>
#include <stdint.h>

#ifndef __packed
#define __packed __attribute__((packed))
#endif
#ifndef __aligned
#define __aligned(x) __attribute__((aligned(x)))
#endif
#ifndef le16toh                                    /* a host test may already have <endian.h> */
#define le16toh(x) ((uint16_t)(x))
#define le32toh(x) ((uint32_t)(x))
#define le64toh(x) ((uint64_t)(x))
#define htole16(x) ((uint16_t)(x))
#define htole32(x) ((uint32_t)(x))
#define htole64(x) ((uint64_t)(x))
#endif
#define ETHER_ADDR_LEN     6
#define IEEE80211_ADDR_LEN 6
#define IEEE80211_NWID_LEN 32
struct ieee80211_frame {
    uint8_t i_fc[2];
    uint8_t i_dur[2];
    uint8_t i_addr1[6];
    uint8_t i_addr2[6];
    uint8_t i_addr3[6];
    uint8_t i_seq[2];
} __packed;

#define IWX_MAX_DRAM_ENTRY	64
#define IWX_CSR_CTXT_INFO_BA	0x40
enum iwx_context_info_flags {
	IWX_CTXT_INFO_AUTO_FUNC_INIT	= (1 << 0),
	IWX_CTXT_INFO_EARLY_DEBUG	= (1 << 1),
	IWX_CTXT_INFO_ENABLE_CDMP	= (1 << 2),
	IWX_CTXT_INFO_RB_CB_SIZE_POS	= 4,
	IWX_CTXT_INFO_TFD_FORMAT_LONG	= (1 << 8),
	IWX_CTXT_INFO_RB_SIZE_POS	= 9,
	IWX_CTXT_INFO_RB_SIZE_1K	= 0x1,
	IWX_CTXT_INFO_RB_SIZE_2K	= 0x2,
	IWX_CTXT_INFO_RB_SIZE_4K	= 0x4,
	IWX_CTXT_INFO_RB_SIZE_8K	= 0x8,
	IWX_CTXT_INFO_RB_SIZE_12K	= 0x9,
	IWX_CTXT_INFO_RB_SIZE_16K	= 0xa,
	IWX_CTXT_INFO_RB_SIZE_20K	= 0xb,
	IWX_CTXT_INFO_RB_SIZE_24K	= 0xc,
	IWX_CTXT_INFO_RB_SIZE_28K	= 0xd,
	IWX_CTXT_INFO_RB_SIZE_32K	= 0xe,
};
struct iwx_context_info_version {
	uint16_t mac_id;
	uint16_t version;
	uint16_t size;
	uint16_t reserved;
} __packed;
struct iwx_context_info_control {
	uint32_t control_flags;
	uint32_t reserved;
} __packed;
struct iwx_context_info_dram {
	uint64_t umac_img[IWX_MAX_DRAM_ENTRY];
	uint64_t lmac_img[IWX_MAX_DRAM_ENTRY];
	uint64_t virtual_img[IWX_MAX_DRAM_ENTRY];
} __packed;
struct iwx_pnvm_info_dram {
	uint64_t pnvm_img[IWX_MAX_DRAM_ENTRY];
} __packed;
struct iwx_context_info_rbd_cfg {
	uint64_t free_rbd_addr;
	uint64_t used_rbd_addr;
	uint64_t status_wr_ptr;
} __packed;
struct iwx_context_info_hcmd_cfg {
	uint64_t cmd_queue_addr;
	uint8_t cmd_queue_size;
	uint8_t reserved[7];
} __packed;
struct iwx_context_info_dump_cfg {
	uint64_t core_dump_addr;
	uint32_t core_dump_size;
	uint32_t reserved;
} __packed;
struct iwx_context_info_pnvm_cfg {
	uint64_t platform_nvm_addr;
	uint32_t platform_nvm_size;
	uint32_t reserved;
} __packed;
struct iwx_context_info_early_dbg_cfg {
	uint64_t early_debug_addr;
	uint32_t early_debug_size;
	uint32_t reserved;
} __packed;
struct iwx_context_info {
	struct iwx_context_info_version version;
	struct iwx_context_info_control control;
	uint64_t reserved0;
	struct iwx_context_info_rbd_cfg rbd_cfg;
	struct iwx_context_info_hcmd_cfg hcmd_cfg;
	uint32_t reserved1[4];
	struct iwx_context_info_dump_cfg dump_cfg;
	struct iwx_context_info_early_dbg_cfg edbg_cfg;
	struct iwx_context_info_pnvm_cfg pnvm_cfg;
	uint32_t reserved2[16];
	struct iwx_context_info_dram dram;
	uint32_t reserved3[16];
} __packed;
#define IWX_CSR_CTXT_INFO_BOOT_CTRL         0x0
#define IWX_CSR_CTXT_INFO_ADDR              0x118
#define IWX_CSR_IML_DATA_ADDR               0x120
#define IWX_CSR_IML_SIZE_ADDR               0x128
#define IWX_CSR_AUTO_FUNC_BOOT_ENA          (1 << 1)
#define IWX_PRPH_MTR_FORMAT_256B	0xC0000
#define IWX_PRPH_SCRATCH_IMR_DEBUG_EN		(1 << 1)
#define IWX_PRPH_SCRATCH_RB_SIZE_4K		(1 << 16)
#define IWX_PRPH_SCRATCH_MTR_MODE		(1 << 17)
#define IWX_PRPH_SCRATCH_MTR_FORMAT		((1 << 18) | (1 << 19))
struct iwx_prph_scratch_version {
	uint16_t mac_id;
	uint16_t version;
	uint16_t size;
	uint16_t reserved;
} __packed;
struct iwx_prph_scratch_control {
	uint32_t control_flags;
	uint32_t reserved;
} __packed;
struct iwx_prph_scratch_pnvm_cfg {
	uint64_t pnvm_base_addr;
	uint32_t pnvm_size;
	uint32_t reserved;
} __packed;
struct iwx_prph_scratch_hwm_cfg {
	uint64_t hwm_base_addr;
	uint32_t hwm_size;
	uint32_t debug_token_config;
} __packed;
struct iwx_prph_scratch_rbd_cfg {
	uint64_t free_rbd_addr;
	uint32_t reserved;
} __packed;
struct iwx_prph_scratch_uefi_cfg {
	uint64_t base_addr;
	uint32_t size;
	uint32_t reserved;
} __packed;
struct iwx_prph_scratch_ctrl_cfg {
	struct iwx_prph_scratch_version version;
	struct iwx_prph_scratch_control control;
	struct iwx_prph_scratch_pnvm_cfg pnvm_cfg;
	struct iwx_prph_scratch_hwm_cfg hwm_cfg;
	struct iwx_prph_scratch_rbd_cfg rbd_cfg;
	struct iwx_prph_scratch_uefi_cfg reduce_power_cfg;
} __packed;
struct iwx_prph_scratch {
	struct iwx_prph_scratch_ctrl_cfg ctrl_cfg;
	uint32_t reserved[12];
	struct iwx_context_info_dram dram;
} __packed;
struct iwx_context_info_gen3 {
	uint16_t version;
	uint16_t size;
	uint32_t config;
	uint64_t prph_info_base_addr;
	uint64_t cr_head_idx_arr_base_addr;
	uint64_t tr_tail_idx_arr_base_addr;
	uint64_t cr_tail_idx_arr_base_addr;
	uint64_t tr_head_idx_arr_base_addr;
	uint16_t cr_idx_arr_size;
	uint16_t tr_idx_arr_size;
	uint64_t mtr_base_addr;
	uint64_t mcr_base_addr;
	uint16_t mtr_size;
	uint16_t mcr_size;
	uint16_t mtr_doorbell_vec;
	uint16_t mcr_doorbell_vec;
	uint16_t mtr_msi_vec;
	uint16_t mcr_msi_vec;
	uint8_t mtr_opt_header_size;
	uint8_t mtr_opt_footer_size;
	uint8_t mcr_opt_header_size;
	uint8_t mcr_opt_footer_size;
	uint16_t msg_rings_ctrl_flags;
	uint16_t prph_info_msi_vec;
	uint64_t prph_scratch_base_addr;
	uint32_t prph_scratch_size;
	uint32_t reserved;
} __packed;
#define IWX_MGMT_TID		15
#define IWX_CSR_HW_IF_CONFIG_REG    (0x000)
#define IWX_CSR_INT_COALESCING      (0x004)
#define IWX_CSR_INT                 (0x008)
#define IWX_CSR_INT_MASK            (0x00c)
#define IWX_CSR_FH_INT_STATUS       (0x010)
#define IWX_CSR_RESET               (0x020)
#define IWX_CSR_GP_CNTRL            (0x024)
#define IWX_CSR_HW_REV              (0x028)
#define IWX_CSR_HW_RF_ID		(0x09c)
#define IWX_CSR_GIO_REG		(0x03C)
#define IWX_CSR_UCODE_DRV_GP1_CLR   (0x05c)
#define IWX_CSR_MBOX_SET_REG		(0x088)
#define IWX_CSR_MBOX_SET_REG_OS_ALIVE	0x20
#define IWX_CSR_MAC_SHADOW_REG_CTRL	(0x0A8)
#define IWX_CSR_LTR_LONG_VAL_AD				(0x0d4)
#define IWX_CSR_LTR_LONG_VAL_AD_NO_SNOOP_REQ		0x80000000
#define IWX_CSR_LTR_LONG_VAL_AD_NO_SNOOP_SCALE_MASK	0x1c000000
#define IWX_CSR_LTR_LONG_VAL_AD_NO_SNOOP_SCALE_SHIFT	24
#define IWX_CSR_LTR_LONG_VAL_AD_NO_SNOOP_VAL_MASK	0x03ff0000
#define IWX_CSR_LTR_LONG_VAL_AD_NO_SNOOP_VAL_SHIFT	16
#define IWX_CSR_LTR_LONG_VAL_AD_SNOOP_REQ		0x00008000
#define IWX_CSR_LTR_LONG_VAL_AD_SNOOP_SCALE_MASK	0x00001c00
#define IWX_CSR_LTR_LONG_VAL_AD_SNOOP_SCALE_SHIFT	8
#define IWX_CSR_LTR_LONG_VAL_AD_SNOOP_VAL		0x000003ff
#define IWX_CSR_LTR_LONG_VAL_AD_SCALE_USEC		2
#define IWX_CSR_GIO_CHICKEN_BITS    (0x100)
#define IWX_CSR_DBG_HPET_MEM_REG	(0x240)
#define IWX_CSR_DBG_LINK_PWR_MGMT_REG	(0x250)
#define IWX_CSR_HW_IF_CONFIG_REG_MSK_MAC_DASH	(0x00000003)
#define IWX_CSR_HW_IF_CONFIG_REG_MSK_MAC_STEP	(0x0000000C)
#define IWX_CSR_HW_IF_CONFIG_REG_BIT_MAC_SI	(0x00000100)
#define IWX_CSR_HW_IF_CONFIG_REG_BIT_RADIO_SI	(0x00000200)
#define IWX_CSR_HW_IF_CONFIG_REG_MSK_PHY_TYPE	(0x00000C00)
#define IWX_CSR_HW_IF_CONFIG_REG_MSK_PHY_DASH	(0x00003000)
#define IWX_CSR_HW_IF_CONFIG_REG_MSK_PHY_STEP	(0x0000C000)
#define IWX_CSR_HW_IF_CONFIG_REG_POS_MAC_DASH	(0)
#define IWX_CSR_HW_IF_CONFIG_REG_POS_MAC_STEP	(2)
#define IWX_CSR_HW_IF_CONFIG_REG_POS_PHY_TYPE	(10)
#define IWX_CSR_HW_IF_CONFIG_REG_POS_PHY_DASH	(12)
#define IWX_CSR_HW_IF_CONFIG_REG_POS_PHY_STEP	(14)
#define IWX_CSR_HW_IF_CONFIG_REG_BIT_HAP_WAKE_L1A	(0x00080000)
#define IWX_CSR_HW_IF_CONFIG_REG_BIT_NIC_READY	(0x00400000)
#define IWX_CSR_HW_IF_CONFIG_REG_PREPARE	(0x08000000)
#define IWX_CSR_HW_IF_CONFIG_REG_ENABLE_PME	(0x10000000)
#define IWX_CSR_INT_BIT_HW_ERR	(1 << 29)
#define IWX_CSR_INT_BIT_SW_ERR	(1 << 25)
#define IWX_CSR_INT_BIT_RF_KILL	(1 << 7)
#define IWX_CSR_INT_BIT_ALIVE	(1 << 0)
struct iwx_rx_transfer_desc {
	uint16_t rbid;
	uint16_t reserved[3];
	uint64_t addr;
};
struct iwx_rx_completion_desc {
	uint32_t reserved1;
	uint16_t rbid;
	uint8_t flags;
	uint8_t reserved2[25];
};
#define IWX_CSR_RESET_REG_FLAG_SW_RESET                  (0x00000080)
#define IWX_CSR_RESET_REG_FLAG_MASTER_DISABLED           (0x00000100)
#define IWX_CSR_RESET_REG_FLAG_STOP_MASTER               (0x00000200)
#define IWX_CSR_RESET_LINK_PWR_MGMT_DISABLED             (0x80000000)
#define IWX_CSR_GP_CNTRL_REG_FLAG_MAC_CLOCK_READY        (0x00000001)
#define IWX_CSR_GP_CNTRL_REG_FLAG_INIT_DONE              (0x00000004)
#define IWX_CSR_GP_CNTRL_REG_FLAG_MAC_ACCESS_REQ         (0x00000008)
#define IWX_CSR_GP_CNTRL_REG_FLAG_GOING_TO_SLEEP         (0x00000010)
#define IWX_CSR_GP_CNTRL_REG_VAL_MAC_ACCESS_EN           (0x00000001)
#define IWX_CSR_GP_CNTRL_REG_FLAG_HW_RF_KILL_SW          (0x08000000)
#define IWX_CSR_HW_REV_DASH(_val)          (((_val) & 0x0000003) >> 0)
#define IWX_CSR_HW_REV_STEP(_val)          (((_val) & 0x000000C) >> 2)
#define IWX_CSR_HW_REV_TYPE(_val)          (((_val) & 0x000FFF0) >> 4)
#define IWX_CSR_HW_REV_TYPE_QU_C0	(0x0000338)
#define IWX_CSR_HW_REV_TYPE_QUZ		(0x0000354)
#define IWX_CSR_HW_RFID_TYPE(_val)         (((_val) & 0x0FFF000) >> 12)
#define IWX_CSR_HW_RFID_IS_CDB(_val)       (((_val) & 0x10000000) >> 28)
#define IWX_CSR_GIO_REG_VAL_L0S_DISABLED	(0x00000002)
#define IWX_CSR_UCODE_SW_BIT_RFKILL                     (0x00000002)
#define IWX_CSR_UCODE_DRV_GP1_BIT_CMD_BLOCKED           (0x00000004)
#define IWX_CSR_GIO_CHICKEN_BITS_REG_BIT_L1A_NO_L0S_RX  (0x00800000)
#define IWX_CSR_DBG_HPET_MEM_REG_VAL	(0xFFFF0000)
#define IWX_RFH_Q0_FRBDCB_WIDX_TRG 0x1C80
#define IWX_RFH_GEN_STATUS          0xA09808
#define IWX_RFH_GEN_STATUS_GEN3     0xA07824
#define IWX_RXF_DMA_IDLE    (1U << 31)
#define IWX_RFH_RXF_DMA_CFG         0xA09820
#define IWX_RFH_RXF_DMA_CFG_GEN3    0xA07880
#define IWX_UREG_CPU_INIT_RUN		(0xa05c44)
#define IWX_HBUS_BASE	(0x400)
#define IWX_HBUS_TARG_PRPH_WADDR    (IWX_HBUS_BASE+0x044)
#define IWX_HBUS_TARG_PRPH_RADDR    (IWX_HBUS_BASE+0x048)
#define IWX_HBUS_TARG_PRPH_WDAT     (IWX_HBUS_BASE+0x04c)
#define IWX_HBUS_TARG_PRPH_RDAT     (IWX_HBUS_BASE+0x050)
#define IWX_PREG_PRPH_WPROT_22000		0xa04d00
#define IWX_UREG_CHICK				0xa05c00
#define IWX_UREG_CHICK_MSI_ENABLE		(1 << 24)
#define IWX_HPM_DEBUG			0xa03440
#define IWX_PERSISTENCE_BIT		(1 << 12)
#define IWX_PREG_WFPM_ACCESS		(1 << 12)
#define IWX_HPM_HIPM_GEN_CFG			0xa03458
#define IWX_HPM_HIPM_GEN_CFG_CR_PG_EN		(1 << 0)
#define IWX_HPM_HIPM_GEN_CFG_CR_SLP_EN		(1 << 1)
#define IWX_HPM_HIPM_GEN_CFG_CR_FORCE_ACTIVE	(1 << 10)
#define IWX_UREG_DOORBELL_TO_ISR6		0xa05c04
#define IWX_UREG_DOORBELL_TO_ISR6_PNVM		(1 << 20)
#define IWX_HPM_MAC_LTR_CSR			0xa0348c
#define IWX_HPM_MAC_LRT_ENABLE_ALL		0xf
#define IWX_HPM_UMAC_LTR			0xa03480
#define IWX_HBUS_TARG_WRPTR         (IWX_HBUS_BASE+0x060)
#define IWX_HOST_INT_TIMEOUT_DEF	(0x40)
#define IWX_UCODE_TLV_API_WIFI_MCC_UPDATE	9
#define IWX_UCODE_TLV_API_REGULATORY_NVM_INFO	48
#define IWX_UCODE_TLV_API_REDUCED_SCAN_CONFIG	56
#define IWX_UCODE_TLV_API_SCAN_EXT_CHAN_VER	58
#define IWX_UCODE_TLV_API_SMART_FIFO_OFFLOAD	68
#define IWX_NUM_UCODE_TLV_API			128
#define IWX_UCODE_TLV_CAPA_LAR_SUPPORT			1
#define IWX_UCODE_TLV_CAPA_DS_PARAM_SET_IE_SUPPORT	9
#define IWX_UCODE_TLV_CAPA_DQA_SUPPORT			12
#define IWX_UCODE_TLV_CAPA_LAR_MULTI_MCC		29
#define IWX_UCODE_TLV_CAPA_FRAGMENTED_PNVM_IMG		32
#define IWX_UCODE_TLV_CAPA_CDB_SUPPORT			40
#define IWX_UCODE_TLV_CAPA_ULTRA_HB_CHANNELS		48
#define IWX_UCODE_TLV_CAPA_MULTI_QUEUE_RX_SUPPORT	68
#define IWX_UCODE_TLV_CAPA_CT_KILL_BY_FW		74
#define IWX_UCODE_TLV_CAPA_MLD_API_SUPPORT		110
#define IWX_NUM_UCODE_TLV_CAPA 160
#define IWX_CPU1_CPU2_SEPARATOR_SECTION		0xFFFFCCCC
#define IWX_PAGING_SEPARATOR_SECTION		0xAAAABBBB
#define IWX_UCODE_MAJOR(ver)	(((ver) & 0xFF000000) >> 24)
#define IWX_UCODE_MINOR(ver)	(((ver) & 0x00FF0000) >> 16)
#define IWX_UCODE_API(ver)	(((ver) & 0x0000FF00) >> 8)
#define IWX_FW_PHY_CFG_RADIO_TYPE_POS	0
#define IWX_FW_PHY_CFG_RADIO_TYPE	(0x3 << IWX_FW_PHY_CFG_RADIO_TYPE_POS)
#define IWX_FW_PHY_CFG_RADIO_STEP_POS	2
#define IWX_FW_PHY_CFG_RADIO_STEP	(0x3 << IWX_FW_PHY_CFG_RADIO_STEP_POS)
#define IWX_FW_PHY_CFG_RADIO_DASH_POS	4
#define IWX_FW_PHY_CFG_RADIO_DASH	(0x3 << IWX_FW_PHY_CFG_RADIO_DASH_POS)
#define IWX_FW_PHY_CFG_TX_CHAIN_POS	16
#define IWX_FW_PHY_CFG_TX_CHAIN		(0xf << IWX_FW_PHY_CFG_TX_CHAIN_POS)
#define IWX_FW_PHY_CFG_RX_CHAIN_POS	20
#define IWX_FW_PHY_CFG_RX_CHAIN		(0xf << IWX_FW_PHY_CFG_RX_CHAIN_POS)
#define IWX_UCODE_TLV_PROBE_MAX_LEN	6
#define IWX_UCODE_TLV_FLAGS		18
#define IWX_UCODE_TLV_SEC_RT		19
#define IWX_UCODE_TLV_DEF_CALIB		22
#define IWX_UCODE_TLV_PHY_SKU		23
#define IWX_UCODE_TLV_API_CHANGES_SET	29
#define IWX_UCODE_TLV_ENABLED_CAPABILITIES 30
#define IWX_UCODE_TLV_N_SCAN_CHANNELS	31
#define IWX_UCODE_TLV_FW_VERSION	36
#define IWX_UCODE_TLV_CMD_VERSIONS	48
#define IWX_UCODE_TLV_IML		52
#define IWX_UCODE_TLV_HW_TYPE		58
#define IWX_UCODE_TLV_PNVM_VERSION		62
#define IWX_UCODE_TLV_PNVM_SKU			64
#define IWX_UCODE_TLV_PNVM_DATA			74
struct iwx_ucode_tlv {
	uint32_t type;
	uint32_t length;
	uint8_t data[0];
};
#define IWX_TLV_UCODE_MAGIC	0x0a4c5749
struct iwx_tlv_ucode_header {
	uint32_t zero;
	uint32_t magic;
	uint8_t human_readable[64];
	uint32_t ver;
	uint32_t build;
	uint64_t ignore;
	uint8_t data[0];
};
#define IWX_TFD_QUEUE_SIZE_MAX		(256)
#define IWX_TFD_QUEUE_SIZE_MAX_GEN3	(65536)
#define IWX_TFD_QUEUE_SIZE_BC_DUP	(64)
#define IWX_TFD_QUEUE_BC_SIZE		(IWX_TFD_QUEUE_SIZE_MAX + \
					IWX_TFD_QUEUE_SIZE_BC_DUP)
#define IWX_TFH_NUM_TBS		25
struct iwx_tfh_tb {
	uint16_t tb_len;
	uint64_t addr;
} __packed;
struct iwx_tfh_tfd {
	uint16_t num_tbs;
	struct iwx_tfh_tb tbs[IWX_TFH_NUM_TBS];
	uint32_t __pad;
} __packed;
struct iwx_agn_scd_bc_tbl {
	uint16_t tfd_offset[IWX_TFD_QUEUE_BC_SIZE];
} __packed;
struct iwx_gen3_bc_tbl_entry {
	uint16_t tfd_offset;
} __packed;
#define IWX_DQA_CMD_QUEUE		0
enum iwx_gen2_tx_fifo {
	IWX_GEN2_TX_FIFO_CMD = 0,
	IWX_GEN2_EDCA_TX_FIFO_BK,
	IWX_GEN2_EDCA_TX_FIFO_BE,
	IWX_GEN2_EDCA_TX_FIFO_VI,
	IWX_GEN2_EDCA_TX_FIFO_VO,
	IWX_GEN2_TRIG_TX_FIFO_BK,
	IWX_GEN2_TRIG_TX_FIFO_BE,
	IWX_GEN2_TRIG_TX_FIFO_VI,
	IWX_GEN2_TRIG_TX_FIFO_VO,
};
#define IWX_TX_QUEUE_CFG_ENABLE_QUEUE		(1 << 0)
struct iwx_tx_queue_cfg_cmd {
	uint8_t sta_id;
	uint8_t tid;
	uint16_t flags;
	uint32_t cb_size;
	uint64_t byte_cnt_addr;
	uint64_t tfdq_addr;
} __packed;
struct iwx_tx_queue_cfg_rsp {
	uint16_t queue_number;
	uint16_t flags;
	uint16_t write_pointer;
	uint16_t reserved;
} __packed;
#define IWX_ALIVE		0x1
#define IWX_REPLY_ERROR		0x2
#define IWX_INIT_COMPLETE_NOTIF	0x4
#define IWX_PHY_CONTEXT_CMD	0x8
#define IWX_SCAN_CFG_CMD			0xc
#define IWX_SCAN_REQ_UMAC			0xd
#define IWX_SCAN_ABORT_UMAC			0xe
#define IWX_SCAN_COMPLETE_UMAC			0xf
#define IWX_ADD_STA_KEY	0x17
#define IWX_ADD_STA	0x18
#define IWX_REMOVE_STA	0x19
#define IWX_TX_CMD		0x1c
#define IWX_TXPATH_FLUSH	0x1e
#define IWX_MGMT_MCAST_KEY	0x1f
#define IWX_SCD_QUEUE_CFG	0x1d
#define IWX_MAC_CONTEXT_CMD		0x28
#define IWX_BINDING_CONTEXT_CMD		0x2b
#define IWX_PHY_CONFIGURATION_CMD		0x6a
#define IWX_POWER_TABLE_CMD				0x77
#define IWX_LTR_CONFIG					0xee
#define IWX_TX_ANT_CONFIGURATION_CMD	0x98
#define IWX_BT_CONFIG			0x9b
#define IWX_MISSED_BEACONS_NOTIFICATION	0xa2
#define IWX_MAC_PM_POWER_TABLE	0xa9
#define IWX_REPLY_RX_MPDU_CMD	0xc1
#define IWX_MCC_UPDATE_CMD	0xc8
#define IWX_REPLY_SF_CFG_CMD		0xd1
#define IWX_REPLY_BEACON_FILTERING_CMD	0xd2
#define IWX_MCAST_FILTER_CMD	0xd0
#define IWX_TEMP_REPORTING_THRESHOLDS_CMD	0x04
#define IWX_CT_KILL_NOTIFICATION		0xFE
#define IWX_LEGACY_GROUP	0x0
#define IWX_LONG_GROUP		0x1
#define IWX_SYSTEM_GROUP	0x2
#define IWX_MAC_CONF_GROUP	0x3
#define IWX_PHY_OPS_GROUP	0x4
#define IWX_DATA_PATH_GROUP	0x5
#define IWX_REGULATORY_AND_NVM_GROUP	0xc
#define IWX_SOC_CONFIGURATION_CMD	0x01
#define IWX_INIT_EXTENDED_CFG_CMD	0x03
#define IWX_SESSION_PROTECTION_CMD	0x05
#define IWX_MAC_CONFIG_CMD		0x08
#define IWX_LINK_CONFIG_CMD		0x09
#define IWX_STA_CONFIG_CMD		0x0a
#define IWX_STA_REMOVE_CMD		0x0c
#define IWX_SESSION_PROTECTION_NOTIF	0xfb
#define IWX_MISSED_BEACONS_NOTIF	0xf6
#define IWX_DQA_ENABLE_CMD	0x00
#define IWX_RLC_CONFIG_CMD	0x08
#define IWX_TLC_MNG_CONFIG_CMD	0x0f
#define IWX_SCD_QUEUE_CONFIG_CMD	0x17
#define IWX_SEC_KEY_CMD		0x18
#define IWX_NVM_ACCESS_COMPLETE	0x00
#define IWX_NVM_GET_INFO	0x02
#define IWX_PNVM_INIT_COMPLETE	0xfe
struct iwx_dqa_enable_cmd {
	uint32_t cmd_queue;
} __packed;
struct iwx_cmd_response {
	uint32_t status;
};
struct iwx_tx_ant_cfg_cmd {
	uint32_t valid;
} __packed;
struct iwx_calib_ctrl {
	uint32_t flow_trigger;
	uint32_t event_trigger;
} __packed;
struct iwx_phy_cfg_cmd {
	uint32_t	phy_cfg;
	struct iwx_calib_ctrl calib_control;
} __packed;
#define IWX_MAX_DTS_TRIPS	8
struct iwx_temp_report_ths_cmd {
	uint32_t num_temps;
	uint16_t thresholds[IWX_MAX_DTS_TRIPS];
} __packed;
#define IWX_NVM_CHANNEL_VALID	(1 << 0)
struct iwx_nvm_access_complete_cmd {
	uint32_t reserved;
} __packed;
struct iwx_nvm_get_info {
	uint32_t reserved;
} __packed;
struct iwx_nvm_get_info_general {
	uint32_t flags;
	uint16_t nvm_version;
	uint8_t board_type;
	uint8_t n_hw_addrs;
} __packed;
#define IWX_NVM_MAC_SKU_FLAGS_BAND_2_4_ENABLED	(1 << 0)
#define IWX_NVM_MAC_SKU_FLAGS_BAND_5_2_ENABLED	(1 << 1)
struct iwx_nvm_get_info_sku {
	uint32_t mac_sku_flags;
} __packed;
struct iwx_nvm_get_info_phy {
	uint32_t tx_chains;
	uint32_t rx_chains;
} __packed;
#define IWX_NUM_CHANNELS_V1	51
#define IWX_NUM_CHANNELS	110
struct iwx_nvm_get_info_regulatory_v1 {
	uint32_t lar_enabled;
	uint16_t channel_profile[IWX_NUM_CHANNELS_V1];
	uint16_t reserved;
} __packed;
struct iwx_nvm_get_info_regulatory {
	uint32_t lar_enabled;
	uint32_t n_channels;
	uint32_t channel_profile[IWX_NUM_CHANNELS];
} __packed;
struct iwx_nvm_get_info_rsp_v3 {
	struct iwx_nvm_get_info_general general;
	struct iwx_nvm_get_info_sku mac_sku;
	struct iwx_nvm_get_info_phy phy_sku;
	struct iwx_nvm_get_info_regulatory_v1 regulatory;
} __packed;
struct iwx_nvm_get_info_rsp {
	struct iwx_nvm_get_info_general general;
	struct iwx_nvm_get_info_sku mac_sku;
	struct iwx_nvm_get_info_phy phy_sku;
	struct iwx_nvm_get_info_regulatory regulatory;
} __packed;
#define IWX_ALIVE_STATUS_OK 0xCAFE
struct iwx_lmac_debug_addrs {
	uint32_t error_event_table_ptr;
	uint32_t log_event_table_ptr;
	uint32_t cpu_register_ptr;
	uint32_t dbgm_config_ptr;
	uint32_t alive_counter_ptr;
	uint32_t scd_base_ptr;
	uint32_t st_fwrd_addr;
	uint32_t st_fwrd_size;
} __packed;
struct iwx_lmac_alive {
	uint32_t ucode_major;
	uint32_t ucode_minor;
	uint8_t ver_subtype;
	uint8_t ver_type;
	uint8_t mac;
	uint8_t opt;
	uint32_t timestamp;
	struct iwx_lmac_debug_addrs dbg_ptrs;
} __packed;
struct iwx_umac_debug_addrs {
	uint32_t error_info_addr;
	uint32_t dbg_print_buff_addr;
} __packed;
struct iwx_umac_alive {
	uint32_t umac_major;
	uint32_t umac_minor;
	struct iwx_umac_debug_addrs dbg_ptrs;
} __packed;
struct iwx_alive_resp_v4 {
	uint16_t status;
	uint16_t flags;
	struct iwx_lmac_alive lmac_data[2];
	struct iwx_umac_alive umac_data;
} __packed;
struct iwx_sku_id {
	uint32_t data[3];
} __packed;
struct iwx_alive_resp_v5 {
	uint16_t status;
	uint16_t flags;
	struct iwx_lmac_alive lmac_data[2];
	struct iwx_umac_alive umac_data;
	struct iwx_sku_id sku_id;
} __packed;
struct iwx_imr_alive_info {
	uint64_t base_addr;
	uint32_t size;
	uint32_t enabled;
} __packed;
struct iwx_alive_resp_v6 {
	uint16_t status;
	uint16_t flags;
	struct iwx_lmac_alive lmac_data[2];
	struct iwx_umac_alive umac_data;
	struct iwx_sku_id sku_id;
	struct iwx_imr_alive_info imr;
} __packed;
#define IWX_SOC_CONFIG_CMD_FLAGS_DISCRETE	(1 << 0)
#define IWX_SOC_CONFIG_CMD_FLAGS_LOW_LATENCY	(1 << 1)
#define IWX_SOC_FLAGS_LTR_APPLY_DELAY_MASK		0xc
#define IWX_SOC_FLAGS_LTR_APPLY_DELAY_NONE		0
#define IWX_SOC_FLAGS_LTR_APPLY_DELAY_200		1
#define IWX_SOC_FLAGS_LTR_APPLY_DELAY_2500		2
#define IWX_SOC_FLAGS_LTR_APPLY_DELAY_1820		3
struct iwx_soc_configuration_cmd {
	uint32_t flags;
	uint32_t latency;
} __packed;
#define IWX_INIT_NVM		(1 << 1)
struct iwx_init_extended_cfg_cmd {
	uint32_t init_flags;
} __packed;
struct iwx_error_resp {
	uint32_t error_type;
	uint8_t cmd_id;
	uint8_t reserved1;
	uint16_t bad_cmd_seq_num;
	uint32_t error_service;
	uint64_t timestamp;
} __packed;
#define IWX_FW_CMD_VER_UNKNOWN 99
struct iwx_fw_cmd_version {
	uint8_t cmd;
	uint8_t group;
	uint8_t cmd_ver;
	uint8_t notif_ver;
} __packed;
#define IWX_MAX_MACS_IN_BINDING	(3)
#define IWX_FW_CTXT_ID_POS	(0)
#define IWX_FW_CTXT_COLOR_POS	(8)
#define IWX_FW_CTXT_INVALID	(0xffffffff)
#define IWX_FW_CMD_ID_AND_COLOR(_id, _color) ((_id << IWX_FW_CTXT_ID_POS) |\
					  (_color << IWX_FW_CTXT_COLOR_POS))
#define IWX_FW_CTXT_ACTION_ADD		1
#define IWX_FW_CTXT_ACTION_MODIFY	2
#define IWX_FW_CTXT_ACTION_REMOVE	3
enum iwx_session_prot_conf_id {
	IWX_SESSION_PROTECT_CONF_ASSOC,
	IWX_SESSION_PROTECT_CONF_GO_CLIENT_ASSOC,
	IWX_SESSION_PROTECT_CONF_P2P_DEVICE_DISCOV,
	IWX_SESSION_PROTECT_CONF_P2P_GO_NEGOTIATION,
	IWX_SESSION_PROTECT_CONF_MAX_ID,
};
struct iwx_session_prot_cmd {
	uint32_t id_and_color;
	uint32_t action;
	uint32_t conf_id;
	uint32_t duration_tu;
	uint32_t repetition_count;
	uint32_t interval;
} __packed;
struct iwx_session_prot_notif {
	uint32_t mac_id;
	uint32_t status;
	uint32_t start;
	uint32_t conf_id;
} __packed;
struct iwx_binding_cmd {
	uint32_t id_and_color;
	uint32_t action;
	uint32_t macs[IWX_MAX_MACS_IN_BINDING];
	uint32_t phy;
	uint32_t lmac_id;
} __packed;
#define IWX_LMAC_24G_INDEX		0
#define IWX_LMAC_5G_INDEX		1
#define IWX_PHY_BAND_5  (0)
#define IWX_PHY_BAND_24 (1)
#define IWX_PHY_VHT_CHANNEL_MODE20	(0x0)
#define IWX_PHY_VHT_CTRL_POS_1_BELOW  (0x0)
struct iwx_fw_channel_info_v1 {
	uint8_t band;
	uint8_t channel;
	uint8_t width;
	uint8_t ctrl_pos;
} __packed;
struct iwx_fw_channel_info {
	uint32_t channel;
	uint8_t band;
	uint8_t width;
	uint8_t ctrl_pos;
	uint8_t reserved;
} __packed;
#define IWX_PHY_RX_CHAIN_VALID_POS		(1)
#define IWX_PHY_RX_CHAIN_CNT_POS		(10)
#define IWX_PHY_RX_CHAIN_MIMO_CNT_POS	(12)
struct iwx_phy_context_cmd_uhb {
	uint32_t id_and_color;
	uint32_t action;
	struct iwx_fw_channel_info ci;
	uint32_t lmac_id;
	uint32_t rxchain_info;
	uint32_t dsp_cfg_flags;
	uint32_t reserved;
} __packed;
struct iwx_phy_context_cmd {
	uint32_t id_and_color;
	uint32_t action;
	struct iwx_fw_channel_info_v1 ci;
	uint32_t lmac_id;
	uint32_t rxchain_info;
	uint32_t dsp_cfg_flags;
	uint32_t reserved;
} __packed;
#define IWX_RX_MPDU_RES_STATUS_CRC_OK			(1 << 0)
#define IWX_RX_MPDU_RES_STATUS_OVERRUN_OK		(1 << 1)
#define IWX_RX_MPDU_RES_STATUS_MIC_OK			(1 << 6)
#define IWX_RX_MPDU_RES_STATUS_SEC_CCM_ENC		(2 << 8)
#define IWX_RX_MPDU_RES_STATUS_SEC_ENC_MSK		(7 << 8)
#define IWX_RX_MPDU_RES_STATUS_DEC_DONE			(1 << 11)
#define IWX_RX_MPDU_MFLG1_MIC_CRC_LEN_MASK	0xf0
#define IWX_RX_MPDU_MFLG1_MIC_CRC_LEN_SHIFT	3
#define	IWX_RX_MPDU_MFLG2_PAD			0x20
#define IWX_RX_MPDU_MFLG2_AMSDU			0x40
#define IWX_RX_MPDU_AMSDU_SUBFRAME_IDX_MASK	0x7f
struct iwx_rx_mpdu_desc_v3 {
	union {
		uint32_t filter_match;
		uint32_t phy_data3;
	};
	union {
		uint32_t rss_hash;
		uint32_t phy_data2;
	};
	uint32_t partial_hash;
	uint16_t raw_xsum;
	uint16_t reserved_xsum;
	uint32_t rate_n_flags;
	uint8_t energy_a;
	uint8_t energy_b;
	uint8_t channel;
	uint8_t mac_context;
	uint32_t gp2_on_air_rise;
	union {
		struct {
			uint32_t tsf_on_air_rise0;
			uint32_t tsf_on_air_rise1;
		};
		struct {
			uint32_t phy_data0;
			uint32_t phy_data1;
		};
	};
	uint32_t reserved[2];
} __packed;
struct iwx_rx_mpdu_desc_v1 {
	union {
		uint32_t rss_hash;
		uint32_t phy_data2;
	};
	union {
		uint32_t filter_match;
		uint32_t phy_data3;
	};
	uint32_t rate_n_flags;
	uint8_t energy_a;
	uint8_t energy_b;
	uint8_t channel;
	uint8_t mac_context;
	uint32_t gp2_on_air_rise;
	union {
		struct {
			uint32_t tsf_on_air_rise0;
			uint32_t tsf_on_air_rise1;
		};
		struct {
			uint32_t phy_data0;
			uint32_t phy_data1;
		};
	};
} __packed;
struct iwx_rx_mpdu_desc {
	uint16_t mpdu_len;
	uint8_t mac_flags1;
	uint8_t mac_flags2;
	uint8_t amsdu_info;
	uint16_t phy_info;
	uint8_t mac_phy_idx;
	uint16_t raw_csum;
	union {
		uint16_t l3l4_flags;
		uint16_t phy_data4;
	};
	uint32_t status;
	uint32_t reorder_data;
	union {
		struct iwx_rx_mpdu_desc_v1 v1;
		struct iwx_rx_mpdu_desc_v3 v3;
	};
} __packed;
#define IWX_RX_DESC_SIZE_V1 ((sizeof(struct iwx_rx_mpdu_desc) - \
    sizeof(struct iwx_rx_mpdu_desc_v3)) + sizeof(struct iwx_rx_mpdu_desc_v1))
struct iwx_missed_beacons_notif {
	uint32_t mac_id;
	uint32_t consec_missed_beacons_since_last_rx;
	uint32_t consec_missed_beacons;
	uint32_t num_expected_beacons;
	uint32_t num_recvd_beacons;
} __packed;
struct iwx_mcast_filter_cmd {
	uint8_t filter_own;
	uint8_t port_id;
	uint8_t count;
	uint8_t pass_all;
	uint8_t bssid[6];
	uint8_t reserved[2];
	uint8_t addr_list[0];
} __packed;
#define IWX_SF_LONG_DELAY_ON	0
#define IWX_SF_FULL_ON		1
#define IWX_SF_INIT_OFF		3
#define IWX_SF_NUM_SCENARIO		5
#define IWX_SF_TRANSIENT_STATES_NUMBER 2
#define IWX_SF_NUM_TIMEOUT_TYPES 2
#define IWX_SF_W_MARK_MIMO2 8192
#define IWX_SF_W_MARK_LEGACY 4096
#define IWX_SF_W_MARK_SCAN 4096
#define IWX_SF_SINGLE_UNICAST_IDLE_TIMER_DEF 160
#define IWX_SF_SINGLE_UNICAST_AGING_TIMER_DEF 400
#define IWX_SF_AGG_UNICAST_IDLE_TIMER_DEF 160
#define IWX_SF_AGG_UNICAST_AGING_TIMER_DEF 400
#define IWX_SF_MCAST_IDLE_TIMER_DEF 160
#define IWX_SF_MCAST_AGING_TIMER_DEF 400
#define IWX_SF_BA_IDLE_TIMER_DEF 160
#define IWX_SF_BA_AGING_TIMER_DEF 400
#define IWX_SF_TX_RE_IDLE_TIMER_DEF 160
#define IWX_SF_TX_RE_AGING_TIMER_DEF 400
#define IWX_SF_SINGLE_UNICAST_IDLE_TIMER 320
#define IWX_SF_SINGLE_UNICAST_AGING_TIMER 2016
#define IWX_SF_AGG_UNICAST_IDLE_TIMER 320
#define IWX_SF_AGG_UNICAST_AGING_TIMER 2016
#define IWX_SF_MCAST_IDLE_TIMER 2016
#define IWX_SF_MCAST_AGING_TIMER 10016
#define IWX_SF_BA_IDLE_TIMER 320
#define IWX_SF_BA_AGING_TIMER 2016
#define IWX_SF_TX_RE_IDLE_TIMER 320
#define IWX_SF_TX_RE_AGING_TIMER 2016
#define IWX_SF_LONG_DELAY_AGING_TIMER 1000000
struct iwx_sf_cfg_cmd {
	uint32_t state;
	uint32_t watermark[IWX_SF_TRANSIENT_STATES_NUMBER];
	uint32_t long_delay_timeouts[IWX_SF_NUM_SCENARIO][IWX_SF_NUM_TIMEOUT_TYPES];
	uint32_t full_on_timeouts[IWX_SF_NUM_SCENARIO][IWX_SF_NUM_TIMEOUT_TYPES];
} __packed;
#define IWX_AC_NUM	4
#define IWX_MAC_FLG_SHORT_SLOT		(1 << 4)
#define IWX_MAC_FLG_SHORT_PREAMBLE	(1 << 5)
#define IWX_FW_MAC_TYPE_BSS_STA		5
#define IWX_TSF_ID_A	0
struct iwx_mac_data_ap {
	uint32_t beacon_time;
	uint64_t beacon_tsf;
	uint32_t bi;
	uint32_t bi_reciprocal;
	uint32_t dtim_interval;
	uint32_t dtim_reciprocal;
	uint32_t mcast_qid;
	uint32_t beacon_template;
} __packed;
struct iwx_mac_data_ibss {
	uint32_t beacon_time;
	uint64_t beacon_tsf;
	uint32_t bi;
	uint32_t bi_reciprocal;
	uint32_t beacon_template;
} __packed;
struct iwx_mac_data_sta {
	uint32_t is_assoc;
	uint32_t dtim_time;
	uint64_t dtim_tsf;
	uint32_t bi;
	uint32_t reserved1;
	uint32_t dtim_interval;
	uint32_t data_policy;
	uint32_t listen_interval;
	uint32_t assoc_id;
	uint32_t assoc_beacon_arrive_time;
} __packed;
struct iwx_mac_data_go {
	struct iwx_mac_data_ap ap;
	uint32_t ctwin;
	uint32_t opp_ps_enabled;
} __packed;
struct iwx_mac_data_p2p_sta {
	struct iwx_mac_data_sta sta;
	uint32_t ctwin;
} __packed;
struct iwx_mac_data_pibss {
	uint32_t stats_interval;
} __packed;
struct iwx_mac_data_p2p_dev {
	uint32_t is_disc_extended;
} __packed;
#define IWX_MAC_FILTER_ACCEPT_GRP		(1 << 2)
#define IWX_MAC_FILTER_IN_BEACON		(1 << 6)
#define IWX_MAC_QOS_FLG_UPDATE_EDCA	(1 << 0)
struct iwx_ac_qos {
	uint16_t cw_min;
	uint16_t cw_max;
	uint8_t aifsn;
	uint8_t fifos_mask;
	uint16_t edca_txop;
} __packed;
struct iwx_mac_ctx_cmd {
	uint32_t id_and_color;
	uint32_t action;
	uint32_t mac_type;
	uint32_t tsf_id;
	uint8_t node_addr[6];
	uint16_t reserved_for_node_addr;
	uint8_t bssid_addr[6];
	uint16_t reserved_for_bssid_addr;
	uint32_t cck_rates;
	uint32_t ofdm_rates;
	uint32_t protection_flags;
	uint32_t cck_short_preamble;
	uint32_t short_slot;
	uint32_t filter_flags;
	uint32_t qos_flags;
	struct iwx_ac_qos ac[IWX_AC_NUM+1];
	union {
		struct iwx_mac_data_ap ap;
		struct iwx_mac_data_go go;
		struct iwx_mac_data_sta sta;
		struct iwx_mac_data_p2p_sta p2p_sta;
		struct iwx_mac_data_p2p_dev p2p_dev;
		struct iwx_mac_data_pibss pibss;
		struct iwx_mac_data_ibss ibss;
	};
} __packed;
struct iwx_mac_client_data {
	uint8_t is_assoc;
	uint8_t esr_transition_timeout;
	uint16_t medium_sync_delay;
	uint16_t assoc_id;
	uint16_t reserved1;
	uint16_t data_policy;
	uint16_t reserved2;
	uint32_t ctwin;
} __packed;
struct iwx_mac_p2p_dev_data {
	uint32_t is_disc_extended;
} __packed;
enum iwx_mac_config_filter_flags {
	IWX_MAC_CFG_FILTER_PROMISC			= (1 << 0),
	IWX_MAC_CFG_FILTER_ACCEPT_CONTROL_AND_MGMT	= (1 << 1),
	IWX_MAC_CFG_FILTER_ACCEPT_GRP			= (1 << 2),
	IWX_MAC_CFG_FILTER_ACCEPT_BEACON		= (1 << 3),
	IWX_MAC_CFG_FILTER_ACCEPT_BCAST_PROBE_RESP	= (1 << 4),
	IWX_MAC_CFG_FILTER_ACCEPT_PROBE_REQ		= (1 << 5),
};
struct iwx_mac_config_cmd {
	uint32_t id_and_color;
	uint32_t action;
	uint32_t mac_type;
	uint8_t local_mld_addr[6];
	uint16_t reserved_for_local_mld_addr;
	uint32_t filter_flags;
	uint16_t he_support;
	uint16_t he_ap_support;
	uint32_t eht_support;
	uint32_t nic_not_ack_enabled;
	union {
		struct iwx_mac_client_data client;
		struct iwx_mac_p2p_dev_data p2p_dev;
	};
} __packed;
struct iwx_he_backoff_conf {
	uint16_t cwmin;
	uint16_t cwmax;
	uint16_t aifsn;
	uint16_t mu_time;
} __packed;
enum iwx_link_ctx_modify_flags {
	IWX_LINK_CONTEXT_MODIFY_ACTIVE		= (1 << 0),
	IWX_LINK_CONTEXT_MODIFY_RATES_INFO	= (1 << 1),
	IWX_LINK_CONTEXT_MODIFY_PROTECT_FLAGS	= (1 << 2),
	IWX_LINK_CONTEXT_MODIFY_QOS_PARAMS	= (1 << 3),
	IWX_LINK_CONTEXT_MODIFY_BEACON_TIMING	= (1 << 4),
	IWX_LINK_CONTEXT_MODIFY_HE_PARAMS	= (1 << 5),
	IWX_LINK_CONTEXT_MODIFY_BSS_COLOR_DISABLE	= (1 << 6),
	IWX_LINK_CONTEXT_MODIFY_EHT_PARAMS	= (1 << 7),
	IWX_LINK_CONTEXT_MODIFY_ALL		= 0xff,
};
struct iwx_link_config_cmd {
	uint32_t action;
	uint32_t link_id;
	uint32_t mac_id;
	uint32_t phy_id;
	uint8_t local_link_addr[6];
	uint16_t reserved_for_local_link_addr;
	uint32_t modify_mask;
	uint32_t active;
	uint32_t listen_lmac;
	uint32_t cck_rates;
	uint32_t ofdm_rates;
	uint32_t cck_short_preamble;
	uint32_t short_slot;
	uint32_t protection_flags;
	uint32_t qos_flags;
	struct iwx_ac_qos ac[IWX_AC_NUM + 1];
	uint8_t htc_trig_based_pkt_ext;
	uint8_t rand_alloc_ecwmin;
	uint8_t rand_alloc_ecwmax;
	uint8_t ndp_fdbk_buff_th_exp;
	struct iwx_he_backoff_conf trig_based_txf[IWX_AC_NUM];
	uint32_t bi;
	uint32_t dtim_interval;
	uint16_t puncture_mask;
	uint16_t frame_time_rts_th;
	uint32_t flags;
	uint32_t flags_mask;
	uint8_t ref_bssid_addr[6];
	uint16_t reserved_for_ref_bssid_addr;
	uint8_t bssid_index;
	uint8_t bss_color;
	uint8_t spec_link_id;
	uint8_t reserved;
	uint8_t ibss_bssid_addr[6];
	uint16_t reserved_for_ibss_bssid_addr;
	uint32_t reserved1[8];
} __packed;
#define MAX_HE_SUPP_NSS	2
#define MAX_CHANNEL_BW_INDX_API_D_VER_3	5
struct iwx_he_pkt_ext_v2 {
	uint8_t pkt_ext_qam_th[MAX_HE_SUPP_NSS][MAX_CHANNEL_BW_INDX_API_D_VER_3][2];
} __packed;
struct iwx_mvm_sta_cfg_cmd {
	uint32_t sta_id;
	uint32_t link_id;
	uint8_t peer_mld_address[6];
	uint16_t reserved_for_peer_mld_address;
	uint8_t peer_link_address[6];
	uint16_t reserved_for_peer_link_address;
	uint32_t station_type;
	uint32_t assoc_id;
	uint32_t beamform_flags;
	uint32_t mfp;
	uint32_t mimo;
	uint32_t mimo_protection;
	uint32_t ack_enabled;
	uint32_t trig_rnd_alloc;
	uint32_t tx_ampdu_spacing;
	uint32_t tx_ampdu_max_size;
	uint32_t sp_length;
	uint32_t uapsd_acs;
	struct iwx_he_pkt_ext_v2 pkt_ext;
	uint32_t htc_flags;
} __packed;
struct iwx_sta_cfg_cmd_v2 {
	uint32_t sta_id;
	uint32_t link_id;
	uint8_t peer_mld_address[ETHER_ADDR_LEN];
	uint16_t reserved_for_peer_mld_address;
	uint8_t peer_link_address[ETHER_ADDR_LEN];
	uint16_t reserved_for_peer_link_address;
	uint32_t station_type;
	uint32_t assoc_id;
	uint32_t beamform_flags;
	uint32_t mfp;
	uint32_t mimo;
	uint32_t mimo_protection;
	uint32_t ack_enabled;
	uint32_t trig_rnd_alloc;
	uint32_t tx_ampdu_spacing;
	uint32_t tx_ampdu_max_size;
	uint32_t sp_length;
	uint32_t uapsd_acs;
	struct iwx_he_pkt_ext_v2 pkt_ext;
	uint32_t htc_flags;
	uint8_t use_ldpc_x2_cw;
	uint8_t use_icf;
	uint8_t dps_pad_time;
	uint8_t dps_trans_delay;
	uint8_t mic_prep_pad_delay;
	uint8_t mic_compute_pad_delay;
	uint8_t reserved[2];
} __packed;
struct iwx_mvm_remove_sta_cmd {
	uint32_t sta_id;
} __packed;
#define IWX_LTR_CFG_FLAG_FEATURE_ENABLE			0x00000001
#define IWX_LTR_VALID_STATES_NUM 4
struct iwx_ltr_config_cmd {
	uint32_t flags;
	uint32_t static_long;
	uint32_t static_short;
	uint32_t ltr_cfg_values[IWX_LTR_VALID_STATES_NUM];
	uint32_t ltr_short_idle_timeout;
} __packed;
struct iwx_device_power_cmd {
	uint16_t flags;
	uint16_t reserved;
} __packed;
struct iwx_mac_power_cmd {
	uint32_t id_and_color;
	uint16_t flags;
	uint16_t keep_alive_seconds;
	uint32_t rx_data_timeout;
	uint32_t tx_data_timeout;
	uint32_t rx_data_timeout_uapsd;
	uint32_t tx_data_timeout_uapsd;
	uint8_t lprx_rssi_threshold;
	uint8_t skip_dtim_periods;
	uint16_t snooze_interval;
	uint16_t snooze_window;
	uint8_t snooze_step;
	uint8_t qndp_tid;
	uint8_t uapsd_ac_flags;
	uint8_t uapsd_max_sp;
	uint8_t heavy_tx_thld_packets;
	uint8_t heavy_rx_thld_packets;
	uint8_t heavy_tx_thld_percentage;
	uint8_t heavy_rx_thld_percentage;
	uint8_t limited_ps_threshold;
	uint8_t reserved;
} __packed;
struct iwx_beacon_filter_cmd {
	uint32_t bf_energy_delta;
	uint32_t bf_roaming_energy_delta;
	uint32_t bf_roaming_state;
	uint32_t bf_temp_threshold;
	uint32_t bf_temp_fast_filter;
	uint32_t bf_temp_slow_filter;
	uint32_t bf_enable_beacon_filter;
	uint32_t bf_debug_flag;
	uint32_t bf_escape_timer;
	uint32_t ba_escape_timer;
	uint32_t ba_enable_beacon_abort;
	uint32_t bf_threshold_absolute_low[2];
	uint32_t bf_threshold_absolute_high[2];
} __packed;
enum {
	IWX_RATE_1M_INDEX = 0,
	IWX_FIRST_CCK_RATE = IWX_RATE_1M_INDEX,
	IWX_RATE_2M_INDEX,
	IWX_RATE_5M_INDEX,
	IWX_RATE_11M_INDEX,
	IWX_LAST_CCK_RATE = IWX_RATE_11M_INDEX,
	IWX_RATE_6M_INDEX,
	IWX_FIRST_OFDM_RATE = IWX_RATE_6M_INDEX,
	IWX_RATE_MCS_0_INDEX = IWX_RATE_6M_INDEX,
	IWX_FIRST_HT_RATE = IWX_RATE_MCS_0_INDEX,
	IWX_FIRST_VHT_RATE = IWX_RATE_MCS_0_INDEX,
	IWX_RATE_9M_INDEX,
	IWX_RATE_12M_INDEX,
	IWX_RATE_MCS_1_INDEX = IWX_RATE_12M_INDEX,
	IWX_RATE_MCS_8_INDEX,
	IWX_FIRST_HT_MIMO2_RATE = IWX_RATE_MCS_8_INDEX,
	IWX_RATE_18M_INDEX,
	IWX_RATE_MCS_2_INDEX = IWX_RATE_18M_INDEX,
	IWX_RATE_24M_INDEX,
	IWX_RATE_MCS_3_INDEX = IWX_RATE_24M_INDEX,
	IWX_RATE_MCS_9_INDEX,
	IWX_RATE_36M_INDEX,
	IWX_RATE_MCS_4_INDEX = IWX_RATE_36M_INDEX,
	IWX_RATE_MCS_10_INDEX,
	IWX_RATE_48M_INDEX,
	IWX_RATE_MCS_5_INDEX = IWX_RATE_48M_INDEX,
	IWX_RATE_MCS_11_INDEX,
	IWX_RATE_54M_INDEX,
	IWX_RATE_MCS_6_INDEX = IWX_RATE_54M_INDEX,
	IWX_LAST_NON_HT_RATE = IWX_RATE_54M_INDEX,
	IWX_RATE_MCS_7_INDEX,
	IWX_LAST_HT_SISO_RATE = IWX_RATE_MCS_7_INDEX,
	IWX_RATE_MCS_12_INDEX,
	IWX_RATE_MCS_13_INDEX,
	IWX_RATE_MCS_14_INDEX,
	IWX_RATE_MCS_15_INDEX,
	IWX_LAST_HT_RATE = IWX_RATE_MCS_15_INDEX,
	IWX_LAST_VHT_RATE = IWX_RATE_MCS_9_INDEX,
	IWX_RATE_COUNT_LEGACY = IWX_LAST_NON_HT_RATE + 1,
	IWX_RATE_COUNT = IWX_LAST_HT_RATE + 1,
};
#define IWX_RATE_BIT_MSK(r) (1 << (IWX_RATE_##r##M_INDEX))
#define IWX_RATE_6M_PLCP 	13
#define IWX_RATE_1M_PLCP 	10
#define IWX_RATE_MCS_CCK_POS_V1 9
#define IWX_RATE_MCS_CCK_MSK_V1 (1 << IWX_RATE_MCS_CCK_POS_V1)
#define IWX_RATE_MCS_ANT_POS		14
#define IWX_RATE_MCS_ANT_A_MSK		(1 << IWX_RATE_MCS_ANT_POS)
#define IWX_RATE_MCS_MOD_TYPE_POS	8
#define IWX_RATE_MCS_CCK_MSK		(0 << IWX_RATE_MCS_MOD_TYPE_POS)
#define IWX_RATE_MCS_LEGACY_OFDM_MSK	(1 << IWX_RATE_MCS_MOD_TYPE_POS)
struct iwx_rlc_properties {
	uint32_t rx_chain_info;
	uint32_t reserved;
} __packed;
struct iwx_sad_properties {
	uint32_t chain_a_sad_mode;
	uint32_t chain_b_sad_mode;
	uint32_t mac_id;
	uint32_t reserved;
} __packed;
struct iwx_rlc_config_cmd {
	uint32_t phy_id;
	struct iwx_rlc_properties rlc;
	struct iwx_sad_properties sad;
	uint8_t flags;
	uint8_t reserved[3];
} __packed;
#define IWX_SCD_QUEUE_ADD	0
#define IWX_SCD_QUEUE_REMOVE	1
struct iwx_scd_queue_cfg_cmd {
	uint32_t operation;
	union {
		struct {
			uint32_t sta_mask;
			uint8_t tid;
			uint8_t reserved[3];
			uint32_t flags;
			uint32_t cb_size;
			uint64_t bc_dram_addr;
			uint64_t tfdq_dram_addr;
		} __packed add;
		struct {
			uint32_t sta_mask;
			uint32_t tid;
		} __packed remove;
		struct {
			uint32_t old_sta_mask;
			uint32_t tid;
			uint32_t new_sta_mask;
		} __packed modify;
	} __packed u;
} __packed;
enum iwx_sec_key_flags {
	IWX_SEC_KEY_FLAG_CIPHER_MASK	= 0x07,
	IWX_SEC_KEY_FLAG_CIPHER_WEP	= 0x01,
	IWX_SEC_KEY_FLAG_CIPHER_CCMP	= 0x02,
	IWX_SEC_KEY_FLAG_CIPHER_TKIP	= 0x03,
	IWX_SEC_KEY_FLAG_CIPHER_GCMP	= 0x05,
	IWX_SEC_KEY_FLAG_NO_TX		= 0x08,
	IWX_SEC_KEY_FLAG_KEY_SIZE	= 0x10,
	IWX_SEC_KEY_FLAG_MFP		= 0x20,
	IWX_SEC_KEY_FLAG_MCAST_KEY	= 0x40,
	IWX_SEC_KEY_FLAG_SPP_AMSDU	= 0x80,
};
struct iwx_sec_key_cmd {
	uint32_t action;
	union {
		struct {
			uint32_t sta_mask;
			uint32_t key_id;
			uint32_t key_flags;
			uint8_t key[32];
			uint8_t tkip_mic_rx_key[8];
			uint8_t tkip_mic_tx_key[8];
			uint64_t rx_seq;
			uint64_t tx_seq;
		} __packed add;
		struct {
			uint32_t old_sta_mask;
			uint32_t new_sta_mask;
			uint32_t key_id;
			uint32_t key_flags;
		} __packed modify;
		struct {
			uint32_t sta_mask;
			uint32_t key_id;
			uint32_t key_flags;
		} __packed remove;
	} __packed u;
} __packed;
enum iwx_tlc_mng_cfg_cw {
	IWX_TLC_MNG_CH_WIDTH_20MHZ,
	IWX_TLC_MNG_CH_WIDTH_40MHZ,
	IWX_TLC_MNG_CH_WIDTH_80MHZ,
	IWX_TLC_MNG_CH_WIDTH_160MHZ,
	IWX_TLC_MNG_CH_WIDTH_320MHZ,
};
#define IWX_TLC_MNG_CHAIN_A_MSK	(1 << 0)
enum iwx_tlc_mng_cfg_mode {
	IWX_TLC_MNG_MODE_CCK = 0,
	IWX_TLC_MNG_MODE_OFDM_NON_HT = IWX_TLC_MNG_MODE_CCK,
	IWX_TLC_MNG_MODE_NON_HT = IWX_TLC_MNG_MODE_CCK,
	IWX_TLC_MNG_MODE_HT,
	IWX_TLC_MNG_MODE_VHT,
	IWX_TLC_MNG_MODE_HE,
	IWX_TLC_MNG_MODE_EHT,
};
#define IWX_TLC_NSS_MAX	2
#define IWX_TLC_MCS_PER_BW_160	1
#define IWX_TLC_MCS_PER_BW_320  2
#define IWX_TLC_MCS_PER_BW_NUM_V3	(IWX_TLC_MCS_PER_BW_160 + 1)
#define IWX_TLC_MCS_PER_BW_NUM_V4	(IWX_TLC_MCS_PER_BW_320 + 1)
struct iwx_tlc_config_cmd_v3 {
	uint8_t sta_id;
	uint8_t reserved1[3];
	uint8_t max_ch_width;
	uint8_t mode;
	uint8_t chains;
	uint8_t amsdu;
	uint16_t flags;
	uint16_t non_ht_rates;
	uint16_t ht_rates[IWX_TLC_NSS_MAX][IWX_TLC_MCS_PER_BW_NUM_V3];
	uint16_t max_mpdu_len;
	uint8_t sgi_ch_width_supp;
	uint8_t reserved2;
	uint32_t max_tx_op;
} __packed;
struct iwx_tlc_config_cmd_v4 {
	uint8_t sta_id;
	uint8_t reserved1[3];
	uint8_t max_ch_width;
	uint8_t mode;
	uint8_t chains;
	uint8_t sgi_ch_width_supp;
	uint16_t flags;
	uint16_t non_ht_rates;
	uint16_t ht_rates[IWX_TLC_NSS_MAX][IWX_TLC_MCS_PER_BW_NUM_V4];
	uint16_t max_mpdu_len;
	uint16_t max_tx_op;
} __packed;
#define IWX_FIRST_TB_SIZE	20
#define IWX_TX_CMD_OFFLD_MH_SIZE(x)	((x) << 8)
#define IWX_TX_CMD_OFFLD_PAD		(1 << 13)
#define IWX_TX_CMD_OFFLD_MH_MASK	0x1f
struct iwx_dram_sec_info {
	uint32_t pn_low;
	uint16_t pn_high;
	uint16_t aux_info;
} __packed;
#define IWX_TX_FLAGS_CMD_RATE		(1 << 0)
#define IWX_TX_FLAGS_ENCRYPT_DIS	(1 << 1)
#define IWX_TX_FLAGS_HIGH_PRI		(1 << 2)
struct iwx_tx_cmd_gen2 {
	uint16_t len;
	uint16_t offload_assist;
	uint32_t flags;
	struct iwx_dram_sec_info dram_info;
	uint32_t rate_n_flags;
	struct ieee80211_frame hdr[0];
} __packed;
struct iwx_tx_cmd_gen3 {
	uint16_t len;
	uint16_t flags;
	uint32_t offload_assist;
	struct iwx_dram_sec_info dram_info;
	uint32_t rate_n_flags;
	uint8_t reserved[8];
	struct ieee80211_frame hdr[];
} __packed;
struct iwx_agg_tx_status {
	uint16_t status;
	uint16_t sequence;
} __packed;
struct iwx_tx_resp {
	uint8_t frame_count;
	uint8_t bt_kill_count;
	uint8_t failure_rts;
	uint8_t failure_frame;
	uint32_t initial_rate;
	uint16_t wireless_media_time;
	uint8_t pa_status;
	uint8_t pa_integ_res_a[3];
	uint8_t pa_integ_res_b[3];
	uint8_t pa_integ_res_c[3];
	uint16_t measurement_req_id;
	uint8_t reduced_tpc;
	uint8_t reserved;
	uint32_t tfd_info;
	uint16_t seq_ctl;
	uint16_t byte_cnt;
	uint8_t tlc_info;
	uint8_t ra_tid;
	uint16_t frame_ctrl;
	uint16_t tx_queue;
	uint16_t reserved2;
	struct iwx_agg_tx_status status;
} __packed;
struct iwx_tx_path_flush_cmd {
	uint32_t sta_id;
	uint16_t tid_mask;
	uint16_t reserved;
} __packed;
#define IWX_PROBE_OPTION_MAX		20
struct iwx_ssid_ie {
	uint8_t id;
	uint8_t len;
	uint8_t ssid[IEEE80211_NWID_LEN];
} __packed;
#define IWX_SCAN_OFFLOAD_PROBE_REQ_SIZE	512
#define IWX_MAX_SCHED_SCAN_PLANS 2
struct iwx_scan_probe_segment {
	uint16_t offset;
	uint16_t len;
} __packed;
struct iwx_scan_probe_req {
	struct iwx_scan_probe_segment mac_header;
	struct iwx_scan_probe_segment band_data[3];
	struct iwx_scan_probe_segment common_data;
	uint8_t buf[IWX_SCAN_OFFLOAD_PROBE_REQ_SIZE];
} __packed;
#define IWX_SCAN_CHANNEL_FLAG_ENABLE_CHAN_ORDER	(1 << 5)
enum iwx_scan_priority_ext {
	IWX_SCAN_PRIORITY_EXT_0_LOWEST,
	IWX_SCAN_PRIORITY_EXT_1,
	IWX_SCAN_PRIORITY_EXT_2,
	IWX_SCAN_PRIORITY_EXT_3,
	IWX_SCAN_PRIORITY_EXT_4,
	IWX_SCAN_PRIORITY_EXT_5,
	IWX_SCAN_PRIORITY_EXT_6,
	IWX_SCAN_PRIORITY_EXT_7_HIGHEST,
};
#define IWX_SCAN_TWO_LMACS 2
struct iwx_scan_config {
	uint8_t enable_cam_mode;
	uint8_t enable_promiscuous_mode;
	uint8_t bcast_sta_id;
	uint8_t reserved;
	uint32_t tx_chains;
	uint32_t rx_chains;
} __packed;
#define IWX_UMAC_SCAN_GEN_FLAGS_V2_PASS_ALL             (1 << 1)
#define IWX_UMAC_SCAN_GEN_FLAGS_V2_NTFY_ITER_COMPLETE   (1 << 2)
#define IWX_UMAC_SCAN_GEN_FLAGS_V2_ADAPTIVE_DWELL       (1 << 7)
#define IWX_UMAC_SCAN_GEN_FLAGS_V2_FORCE_PASSIVE        (1 << 11)
struct iwx_scan_channel_cfg_umac {
	uint32_t flags;
	union {
		struct {
			uint8_t channel_num;
			uint8_t iter_count;
			uint16_t iter_interval;
		} v1;
		struct {
			uint8_t channel_num;
			uint8_t band;
			uint8_t iter_count;
			uint8_t iter_interval;
		} v2;
	};
} __packed;
struct iwx_scan_channel_cfg_umac_v5 {
	uint32_t flags;
	uint8_t channel_num;
	uint8_t psd_20;
	uint8_t iter_count;
	uint8_t iter_interval;
} __packed;
#define IWX_CHAN_CFG_FLAGS_BAND_POS 30
struct iwx_scan_umac_schedule {
	uint16_t interval;
	uint8_t iter_count;
	uint8_t reserved;
} __packed;
struct iwx_scan_general_params_v10 {
	uint16_t flags;
	uint8_t reserved;
	uint8_t scan_start_mac_id;
	uint8_t active_dwell[IWX_SCAN_TWO_LMACS];
	uint8_t adwell_default_2g;
	uint8_t adwell_default_5g;
	uint8_t adwell_default_social_chn;
	uint8_t reserved1;
	uint16_t adwell_max_budget;
	uint32_t max_out_of_time[IWX_SCAN_TWO_LMACS];
	uint32_t suspend_time[IWX_SCAN_TWO_LMACS];
	uint32_t scan_priority;
	uint8_t passive_dwell[IWX_SCAN_TWO_LMACS];
	uint8_t num_of_fragments[IWX_SCAN_TWO_LMACS];
} __packed;
struct iwx_scan_channel_params_v6 {
	uint8_t flags;
	uint8_t count;
	uint8_t n_aps_override[2];
	struct iwx_scan_channel_cfg_umac channel_config[67];
} __packed;
struct iwx_scan_periodic_parms_v1 {
	struct iwx_scan_umac_schedule schedule[IWX_MAX_SCHED_SCAN_PLANS];
	uint16_t delay;
	uint16_t reserved;
} __packed;
#define IWX_SCAN_SHORT_SSID_MAX_SIZE        8
#define IWX_SCAN_BSSID_MAX_SIZE             16
struct iwx_scan_probe_params_v4 {
	struct iwx_scan_probe_req preq;
	uint8_t short_ssid_num;
	uint8_t bssid_num;
	uint16_t reserved;
	struct iwx_ssid_ie direct_scan[IWX_PROBE_OPTION_MAX];
	uint32_t short_ssid[IWX_SCAN_SHORT_SSID_MAX_SIZE];
	uint8_t bssid_array[IWX_SCAN_BSSID_MAX_SIZE][ETHER_ADDR_LEN];
} __packed;
struct iwx_scan_req_params_v14 {
	struct iwx_scan_general_params_v10 general_params;
	struct iwx_scan_channel_params_v6 channel_params;
	struct iwx_scan_periodic_parms_v1 periodic_params;
	struct iwx_scan_probe_params_v4 probe_params;
} __packed;
struct iwx_scan_req_umac_v14 {
	uint32_t uid;
	uint32_t ooc_priority;
	struct iwx_scan_req_params_v14 scan_params;
} __packed;
struct iwx_scan_general_params_v11 {
	uint16_t flags;
	uint8_t reserved;
	uint8_t scan_start_mac_or_link_id;
	uint8_t active_dwell[IWX_SCAN_TWO_LMACS];
	uint8_t adwell_default_2g;
	uint8_t adwell_default_5g;
	uint8_t adwell_default_social_chn;
	uint8_t flags2;
	uint16_t adwell_max_budget;
	uint32_t max_out_of_time[IWX_SCAN_TWO_LMACS];
	uint32_t suspend_time[IWX_SCAN_TWO_LMACS];
	uint32_t scan_priority;
	uint8_t passive_dwell[IWX_SCAN_TWO_LMACS];
	uint8_t num_of_fragments[IWX_SCAN_TWO_LMACS];
} __packed;
struct iwx_scan_channel_params_v7 {
	uint8_t flags;
	uint8_t count;
	uint8_t n_aps_override[2];
	struct iwx_scan_channel_cfg_umac_v5 channel_config[67];
} __packed;
struct iwx_scan_req_params_v17 {
	struct iwx_scan_general_params_v11 general_params;
	struct iwx_scan_channel_params_v7 channel_params;
	struct iwx_scan_periodic_parms_v1 periodic_params;
	struct iwx_scan_probe_params_v4 probe_params;
} __packed;
struct iwx_scan_req_umac_v17 {
	uint32_t uid;
	uint32_t ooc_priority;
	struct iwx_scan_req_params_v17 scan_params;
} __packed;
struct iwx_umac_scan_abort {
	uint32_t uid;
	uint32_t flags;
} __packed;
#define IWX_STA_FLG_DRAIN_FLOW		(1 << 12)
#define IWX_STA_FLG_FAT_EN_MSK		(3 << 26)
#define IWX_STA_FLG_MIMO_EN_MSK		(3 << 28)
#define IWX_STA_KEY_FLG_NO_ENC		(0 << 0)
#define IWX_STA_KEY_FLG_CCM		(2 << 0)
#define IWX_STA_KEY_FLG_WEP_KEY_MAP	(1 << 3)
#define IWX_STA_KEY_FLG_KEYID_POS	8
#define IWX_STA_KEY_FLG_KEYID_MSK	(3 << IWX_STA_KEY_FLG_KEYID_POS)
#define IWX_STA_KEY_NOT_VALID		(1 << 11)
#define IWX_STA_KEY_MULTICAST		(1 << 14)
#define IWX_STA_KEY_MFP			(1 << 15)
#define IWX_STA_MODE_MODIFY	1
#define IWX_ADD_STA_STATUS_MASK		0xFF
struct iwx_add_sta_cmd {
	uint8_t add_modify;
	uint8_t awake_acs;
	uint16_t tid_disable_tx;
	uint32_t mac_id_n_color;
	uint8_t addr[ETHER_ADDR_LEN];
	uint16_t reserved2;
	uint8_t sta_id;
	uint8_t modify_mask;
	uint16_t reserved3;
	uint32_t station_flags;
	uint32_t station_flags_msk;
	uint8_t add_immediate_ba_tid;
	uint8_t remove_immediate_ba_tid;
	uint16_t add_immediate_ba_ssn;
	uint16_t sleep_tx_count;
	uint8_t sleep_state_flags;
	uint8_t station_type;
	uint16_t assoc_id;
	uint16_t beamform_flags;
	uint32_t tfd_queue_msk;
	uint16_t rx_ba_window;
	uint8_t sp_length;
	uint8_t uapsd_acs;
} __packed;
#define IWX_STA_LINK		0
struct iwx_add_sta_key_common {
	uint8_t sta_id;
	uint8_t key_offset;
	uint16_t key_flags;
	uint8_t key[32];
	uint8_t rx_secur_seq_cnt[16];
} __packed;
struct iwx_add_sta_key_cmd {
	struct iwx_add_sta_key_common common;
	uint64_t rx_mic_key;
	uint64_t tx_mic_key;
	uint64_t transmit_seq_cnt;
} __packed;
#define IWX_ADD_STA_SUCCESS			0x1
struct iwx_rm_sta_cmd {
	uint8_t sta_id;
	uint8_t reserved[3];
} __packed;
struct iwx_mgmt_mcast_key_cmd_v1 {
	uint32_t ctrl_flags;
	uint8_t igtk[16];
	uint8_t k1[16];
	uint8_t k2[16];
	uint32_t key_id;
	uint32_t sta_id;
	uint64_t receive_seq_cnt;
} __packed;
struct iwx_mgmt_mcast_key_cmd {
	uint32_t ctrl_flags;
	uint8_t igtk[32];
	uint32_t key_id;
	uint32_t sta_id;
	uint64_t receive_seq_cnt;
} __packed;
#define IWX_BT_COEX_WIFI		0x3
struct iwx_bt_coex_cmd {
	uint32_t mode;
	uint32_t enabled_modules;
} __packed;
struct iwx_mcc_update_cmd {
	uint16_t mcc;
	uint8_t source_id;
	uint8_t reserved;
	uint32_t key;
	uint32_t reserved2[5];
} __packed;
struct iwx_mcc_update_resp {
	uint32_t status;
	uint16_t mcc;
	uint16_t cap;
	uint16_t time;
	uint16_t geo_info;
	uint8_t source_id;
	uint8_t reserved[3];
	uint32_t n_channels;
	uint32_t channels[0];
} __packed;
#define IWX_MCC_SOURCE_OLD_FW			0
#define IWX_MCC_SOURCE_GET_CURRENT		0x10
static inline uint8_t
iwx_cmd_opcode(uint32_t cmdid)
{
	return cmdid & 0xff;
}
static inline uint8_t
iwx_cmd_groupid(uint32_t cmdid)
{
	return ((cmdid & 0Xff00) >> 8);
}
static inline uint8_t
iwx_cmd_version(uint32_t cmdid)
{
	return ((cmdid & 0xff0000) >> 16);
}
static inline uint32_t
iwx_cmd_id(uint8_t opcode, uint8_t groupid, uint8_t version)
{
	return opcode + (groupid << 8) + (version << 16);
}
#define IWX_WIDE_ID(grp, opcode) ((grp << 8) | opcode)
struct iwx_cmd_header {
	uint8_t code;
	uint8_t flags;
	uint8_t idx;
	uint8_t qid;
} __packed;
struct iwx_cmd_header_wide {
	uint8_t opcode;
	uint8_t group_id;
	uint8_t idx;
	uint8_t qid;
	uint16_t length;
	uint8_t reserved;
	uint8_t version;
} __packed;
#define IWX_CMD_FAILED_MSK 0x40
struct iwx_rx_packet {
	uint32_t len_n_flags;
	struct iwx_cmd_header hdr;
	uint8_t data[];
} __packed;
#define	IWX_FH_RSCSR_FRAME_SIZE_MSK	0x00003fff
#define	IWX_FH_RSCSR_FRAME_INVALID	0x55550000
#define	IWX_FH_RSCSR_FRAME_ALIGN	0x40

/* Layout checks: sizes and offsets of what is exchanged with the device and firmware, cross-checked against the
 * firmware API headers (OpenBSD if_iwxreg.h; spot checks against Linux iwlwifi fw/api). */
#define IWX_SIZE(s, n) _Static_assert(sizeof(struct s) == (n), "layout of " #s)
#define IWX_AT(s, f, n) _Static_assert(offsetof(struct s, f) == (n), "layout of " #s "." #f)
IWX_SIZE(iwx_tfh_tb, 10);
IWX_SIZE(iwx_tfh_tfd, 256);
IWX_AT(iwx_tfh_tfd, tbs, 2);
IWX_SIZE(iwx_cmd_header, 4);
IWX_SIZE(iwx_cmd_header_wide, 8);
IWX_AT(iwx_rx_packet, hdr, 4);
IWX_SIZE(iwx_context_info, 1792);
IWX_AT(iwx_context_info, rbd_cfg, 24);
IWX_AT(iwx_context_info, hcmd_cfg, 48);
IWX_AT(iwx_context_info, dram, 192);
IWX_SIZE(iwx_context_info_dram, 1536);
IWX_SIZE(iwx_context_info_gen3, 104);
IWX_SIZE(iwx_prph_scratch, 1660);
IWX_SIZE(iwx_prph_scratch_ctrl_cfg, 76);
IWX_AT(iwx_prph_scratch, dram, 124);
IWX_SIZE(iwx_pnvm_info_dram, 512);
IWX_SIZE(iwx_rx_transfer_desc, 16);
IWX_SIZE(iwx_rx_completion_desc, 32);
IWX_SIZE(iwx_rx_mpdu_desc, 64);
IWX_AT(iwx_rx_mpdu_desc, status, 12);
IWX_AT(iwx_rx_mpdu_desc, v1, 20);
IWX_AT(iwx_rx_mpdu_desc, v3, 20);
IWX_SIZE(iwx_rx_mpdu_desc_v1, 28);
IWX_SIZE(iwx_rx_mpdu_desc_v3, 44);
IWX_SIZE(iwx_alive_resp_v4, 116);
IWX_SIZE(iwx_alive_resp_v5, 128);
IWX_SIZE(iwx_alive_resp_v6, 144);
IWX_SIZE(iwx_init_extended_cfg_cmd, 4);
IWX_SIZE(iwx_nvm_access_complete_cmd, 4);
IWX_SIZE(iwx_nvm_get_info, 4);
IWX_SIZE(iwx_nvm_get_info_rsp_v3, 128);
IWX_SIZE(iwx_nvm_get_info_rsp, 468);
IWX_AT(iwx_nvm_get_info_rsp, regulatory.channel_profile, 28);
IWX_AT(iwx_nvm_get_info_rsp_v3, regulatory.channel_profile, 24);
IWX_SIZE(iwx_mcc_update_cmd, 28);
IWX_SIZE(iwx_mcc_update_resp, 20);
IWX_AT(iwx_mcc_update_resp, n_channels, 16);
IWX_SIZE(iwx_tx_ant_cfg_cmd, 4);
IWX_SIZE(iwx_phy_cfg_cmd, 12);
IWX_SIZE(iwx_bt_coex_cmd, 8);
IWX_SIZE(iwx_soc_configuration_cmd, 8);
IWX_SIZE(iwx_dqa_enable_cmd, 4);
IWX_SIZE(iwx_device_power_cmd, 4);
IWX_SIZE(iwx_scan_config, 12);
IWX_SIZE(iwx_beacon_filter_cmd, 60);
IWX_SIZE(iwx_phy_context_cmd, 28);
IWX_SIZE(iwx_phy_context_cmd_uhb, 32);
IWX_AT(iwx_phy_context_cmd, lmac_id, 12);
IWX_AT(iwx_phy_context_cmd_uhb, lmac_id, 16);
IWX_SIZE(iwx_rlc_config_cmd, 32);
IWX_SIZE(iwx_mac_ctx_cmd, 148);
IWX_SIZE(iwx_ac_qos, 8);
IWX_SIZE(iwx_mac_data_sta, 44);
IWX_SIZE(iwx_mac_config_cmd, 52);
IWX_SIZE(iwx_link_config_cmd, 208);
IWX_SIZE(iwx_binding_cmd, 28);
IWX_SIZE(iwx_add_sta_cmd, 48);
IWX_AT(iwx_add_sta_cmd, sta_id, 16);
IWX_AT(iwx_add_sta_cmd, station_flags, 20);
IWX_AT(iwx_add_sta_cmd, station_type, 35);
IWX_SIZE(iwx_rm_sta_cmd, 4);
IWX_SIZE(iwx_mvm_sta_cfg_cmd, 96);
IWX_SIZE(iwx_sta_cfg_cmd_v2, 104);
IWX_SIZE(iwx_mvm_remove_sta_cmd, 4);
IWX_SIZE(iwx_tx_queue_cfg_cmd, 24);
IWX_SIZE(iwx_tx_queue_cfg_rsp, 8);
IWX_SIZE(iwx_scd_queue_cfg_cmd, 36);
IWX_AT(iwx_scd_queue_cfg_cmd, u.add.bc_dram_addr, 20);
IWX_AT(iwx_scd_queue_cfg_cmd, u.add.tfdq_dram_addr, 28);
IWX_SIZE(iwx_session_prot_cmd, 24);
IWX_SIZE(iwx_session_prot_notif, 16);
IWX_SIZE(iwx_sf_cfg_cmd, 92);
IWX_SIZE(iwx_mcast_filter_cmd, 12);
IWX_SIZE(iwx_mac_power_cmd, 40);
IWX_SIZE(iwx_tlc_config_cmd_v3, 28);
IWX_SIZE(iwx_tlc_config_cmd_v4, 28);
IWX_SIZE(iwx_sec_key_cmd, 80);
IWX_AT(iwx_sec_key_cmd, u.add.key, 16);
IWX_AT(iwx_sec_key_cmd, u.add.rx_seq, 64);
IWX_SIZE(iwx_add_sta_key_cmd, 76);
IWX_AT(iwx_add_sta_key_common, key, 4);
IWX_SIZE(iwx_mgmt_mcast_key_cmd, 52);
IWX_SIZE(iwx_mgmt_mcast_key_cmd_v1, 68);
IWX_SIZE(iwx_tx_path_flush_cmd, 8);
IWX_SIZE(iwx_dram_sec_info, 8);
IWX_SIZE(iwx_tx_cmd_gen2, 20);
IWX_AT(iwx_tx_cmd_gen2, rate_n_flags, 16);
IWX_SIZE(iwx_tx_cmd_gen3, 28);
IWX_AT(iwx_tx_cmd_gen3, offload_assist, 4);
IWX_AT(iwx_tx_cmd_gen3, rate_n_flags, 16);
IWX_SIZE(iwx_tx_resp, 44);
IWX_AT(iwx_tx_resp, status, 40);
IWX_SIZE(iwx_scan_probe_req, 532);
IWX_SIZE(iwx_scan_general_params_v10, 36);
IWX_SIZE(iwx_scan_general_params_v11, 36);
IWX_SIZE(iwx_scan_channel_params_v6, 540);
IWX_SIZE(iwx_scan_channel_params_v7, 540);
IWX_SIZE(iwx_scan_req_umac_v14, 1940);
IWX_SIZE(iwx_scan_req_umac_v17, 1940);
IWX_SIZE(iwx_umac_scan_abort, 8);
#endif
