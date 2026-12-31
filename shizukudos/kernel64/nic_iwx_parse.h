/* SPDX-License-Identifier: ISC
 * ShizukuOS Kernel64 Intel Wi-Fi (iwx): parsers for every variable-length input the driver does not produce itself
 * (firmware file, PNVM file, received-frame descriptors). Pure functions, no kernel state, so they build and are
 * tested on the host too. See nic_iwx.c for the licence notices of the OpenBSD driver this is derived from.
 *
 * These parsers run in the kernel because their results are consumed there: firmware sections are copied into DMA
 * memory during the boot handshake, and frame descriptors arrive on the receive ring the driver owns. 802.11
 * management elements are not parsed here (that stays in the user-space WLAN service).
 */
#ifndef K64_NIC_IWX_PARSE_H
#define K64_NIC_IWX_PARSE_H
#include "nic_iwx_reg.h"

#define IWX_FW_FILE_MAX   (8u << 20)    /* firmware file the driver will read */
#define IWX_PNVM_FILE_MAX (2u << 20)
/* Limits from if_iwxvar.h. */
#define IWX_UCODE_SECT_MAX      69
#define IWX_MAX_FW_CMD_VERSIONS 704
#define IWX_MAX_SCAN_CHANNELS   67

typedef struct {
    uint32_t devoff;                    /* device load offset, or a separator value */
    const uint8_t *data;                /* points into the file buffer */
    uint32_t len;
} iwx_sect_t;

typedef struct {
    iwx_sect_t sect[IWX_UCODE_SECT_MAX]; /* IWX_UCODE_TLV_SEC_RT, in file order */
    uint32_t n_sect;
    uint32_t lmac_cnt, umac_cnt, paging_cnt;
    const uint8_t *iml;                  /* image loader (AX210 and later) */
    uint32_t iml_len;
    const uint8_t *pnvm;                 /* PNVM embedded in the ucode file */
    uint32_t pnvm_len;
    uint8_t enabled_capa[(IWX_NUM_UCODE_TLV_CAPA + 7) / 8];
    uint8_t ucode_api[(IWX_NUM_UCODE_TLV_API + 7) / 8];
    struct iwx_fw_cmd_version cmd_ver[IWX_MAX_FW_CMD_VERSIONS];
    uint32_t n_cmd_ver;
    uint32_t capaflags, phy_config, n_scan_channels, max_probe_len;
    uint32_t calib_flow, calib_event;    /* runtime image calibration triggers, device byte order */
    uint32_t ver_major, ver_minor, ver_api;
} iwx_fw_t;

/* 0, or a negative code (IWX_PERR_*). */
enum { IWX_PERR_HEADER = -1, IWX_PERR_TRUNCATED = -2, IWX_PERR_VALUE = -3, IWX_PERR_LAYOUT = -4, IWX_PERR_NOMATCH = -5 };
int iwx_fw_parse(const uint8_t *raw, size_t size, iwx_fw_t *out);

static inline int iwx_fw_bit(const uint8_t *map, unsigned nbits, unsigned bit)
{
    return bit < nbits && (map[bit / 8] >> (bit % 8) & 1);
}
/* Command / notification version from IWX_UCODE_TLV_CMD_VERSIONS, IWX_FW_CMD_VER_UNKNOWN when not listed. */
uint8_t iwx_fw_cmd_ver(const iwx_fw_t *fw, uint8_t group, uint8_t cmd);
uint8_t iwx_fw_notif_ver(const iwx_fw_t *fw, uint8_t group, uint8_t cmd);

typedef struct {
    const uint8_t *data[IWX_MAX_DRAM_ENTRY];
    uint32_t len[IWX_MAX_DRAM_ENTRY];
    uint32_t n, total, version;
} iwx_pnvm_t;
/* Picks the section set for this SKU and MAC/RF type. */
int iwx_pnvm_parse(const uint8_t *data, size_t size, const uint32_t sku[3], uint16_t mac_type, uint16_t rf_type,
                   iwx_pnvm_t *out);

typedef struct {
    uint32_t len;                        /* bytes written to out */
    uint32_t gp2;                        /* device time the frame was on air */
    uint64_t pn;
    uint8_t decrypted, key_index, channel;
    uint8_t amsdu_follower;              /* second or later frame of one hardware A-MSDU: same packet number */
    int8_t rssi;                         /* dBm, -128 unknown */
} iwx_rx_meta_t;
/* desc: payload of an IWX_REPLY_RX_MPDU_CMD packet, `avail` bytes. Writes the frame (no pad, no FCS; for a frame the
 * hardware decrypted also no CCMP header and no MIC) to out. Non-zero: drop it. */
int iwx_rx_mpdu_parse(const uint8_t *desc, uint32_t avail, int ax210, uint8_t *out, uint32_t outcap, iwx_rx_meta_t *m);
#endif
