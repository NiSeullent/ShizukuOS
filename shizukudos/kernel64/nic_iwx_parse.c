/* SPDX-License-Identifier: ISC
 * See nic_iwx_parse.h. Derived from OpenBSD sys/dev/pci/if_iwx.c v1.230 (iwx_read_firmware, iwx_pnvm_parse,
 * iwx_rx_mpdu_mq, iwx_ccmp_decap), rewritten with a bounds check before every access. Licence: nic_iwx.c.
 */
#include "nic_iwx_parse.h"
#ifndef IWX_HOST_TEST
#include "k64.h"
#else
#include <string.h>
#endif

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }

/* One type/length/value record at *off; advances past the value and its padding to 4 bytes. */
static int tlv_next(const uint8_t *d, size_t size, size_t *off, uint32_t *type, const uint8_t **val, uint32_t *len)
{
    if (size - *off < sizeof(struct iwx_ucode_tlv))
        return 0;
    *type = rd32(d + *off);
    *len = rd32(d + *off + 4);
    *off += sizeof(struct iwx_ucode_tlv);
    if (*len > size - *off)
        return IWX_PERR_TRUNCATED;
    *val = d + *off;
    const size_t step = ((size_t)*len + 3) & ~(size_t)3;
    *off += step > size - *off ? size - *off : step;    /* padding may be missing after the last record */
    return 1;
}

static int bitmap_tlv(uint8_t *map, unsigned nbits, const uint8_t *val, uint32_t len)
{
    if (len != 8)
        return IWX_PERR_VALUE;
    const uint32_t index = rd32(val), flags = rd32(val + 4);
    if (index >= (nbits + 31) / 32)
        return 0;                                       /* capabilities newer than this driver knows */
    for (unsigned i = 0; i < 32; i++) {
        const unsigned bit = index * 32 + i;
        if ((flags >> i & 1) && bit < nbits)
            map[bit / 8] |= (uint8_t)(1u << (bit % 8));
    }
    return 0;
}

static uint32_t sections_until_separator(const iwx_fw_t *fw, uint32_t start)
{
    uint32_t n = 0;
    while (start + n < fw->n_sect && fw->sect[start + n].devoff != IWX_CPU1_CPU2_SEPARATOR_SECTION &&
           fw->sect[start + n].devoff != IWX_PAGING_SEPARATOR_SECTION)
        n++;
    return n;
}

int iwx_fw_parse(const uint8_t *raw, size_t size, iwx_fw_t *out)
{
    memset(out, 0, sizeof(*out));
    out->n_scan_channels = 40;
    out->max_probe_len = IWX_SCAN_OFFLOAD_PROBE_REQ_SIZE;
    if (size < sizeof(struct iwx_tlv_ucode_header) || size > IWX_FW_FILE_MAX || rd32(raw) != 0 ||
        rd32(raw + 4) != IWX_TLV_UCODE_MAGIC)
        return IWX_PERR_HEADER;
    const uint32_t ver = rd32(raw + offsetof(struct iwx_tlv_ucode_header, ver));
    out->ver_major = IWX_UCODE_MAJOR(ver);
    out->ver_minor = IWX_UCODE_MINOR(ver);
    out->ver_api = IWX_UCODE_API(ver);

    size_t off = sizeof(struct iwx_tlv_ucode_header);
    uint32_t type, len;
    const uint8_t *val;
    int r;
    while ((r = tlv_next(raw, size, &off, &type, &val, &len)) == 1) {
        switch (type) {
        case IWX_UCODE_TLV_SEC_RT: {
            if (len < 4 || out->n_sect >= IWX_UCODE_SECT_MAX)
                return IWX_PERR_VALUE;
            iwx_sect_t *s = &out->sect[out->n_sect++];
            s->devoff = rd32(val);
            s->data = val + 4;
            s->len = len - 4;
            break;
        }
        case IWX_UCODE_TLV_ENABLED_CAPABILITIES:
            if (bitmap_tlv(out->enabled_capa, IWX_NUM_UCODE_TLV_CAPA, val, len))
                return IWX_PERR_VALUE;
            break;
        case IWX_UCODE_TLV_API_CHANGES_SET:
            if (bitmap_tlv(out->ucode_api, IWX_NUM_UCODE_TLV_API, val, len))
                return IWX_PERR_VALUE;
            break;
        case IWX_UCODE_TLV_FLAGS:
            if (len < 4)
                return IWX_PERR_VALUE;
            out->capaflags = rd32(val);
            break;
        case IWX_UCODE_TLV_PROBE_MAX_LEN:
            if (len < 4 || rd32(val) > IWX_SCAN_OFFLOAD_PROBE_REQ_SIZE)
                return IWX_PERR_VALUE;
            out->max_probe_len = rd32(val);
            break;
        case IWX_UCODE_TLV_PHY_SKU:
            if (len != 4)
                return IWX_PERR_VALUE;
            out->phy_config = rd32(val);
            break;
        case IWX_UCODE_TLV_N_SCAN_CHANNELS:
            if (len != 4 || rd32(val) == 0 || rd32(val) > IWX_MAX_SCAN_CHANNELS)
                return IWX_PERR_VALUE;
            out->n_scan_channels = rd32(val);
            break;
        case IWX_UCODE_TLV_DEF_CALIB:
            if (len != 12)                              /* ucode type, flow trigger, event trigger */
                return IWX_PERR_VALUE;
            if (rd32(val) == 0 /* IWX_UCODE_TYPE_REGULAR */) {
                out->calib_flow = rd32(val + 4);
                out->calib_event = rd32(val + 8);
            }
            break;
        case IWX_UCODE_TLV_FW_VERSION:
            if (len != 12)
                return IWX_PERR_VALUE;
            out->ver_major = rd32(val);
            out->ver_minor = rd32(val + 4);
            out->ver_api = rd32(val + 8);
            break;
        case IWX_UCODE_TLV_CMD_VERSIONS: {
            const uint32_t n = len / sizeof(struct iwx_fw_cmd_version);
            if (out->n_cmd_ver || n > IWX_MAX_FW_CMD_VERSIONS)
                return IWX_PERR_VALUE;
            memcpy(out->cmd_ver, val, n * sizeof(struct iwx_fw_cmd_version));
            out->n_cmd_ver = n;
            break;
        }
        case IWX_UCODE_TLV_IML:
            if (!len)
                return IWX_PERR_VALUE;
            out->iml = val;
            out->iml_len = len;
            break;
        case IWX_UCODE_TLV_PNVM_DATA:
            if (!out->pnvm) {
                out->pnvm = val;
                out->pnvm_len = len;
            }
            break;
        default:
            break;                                      /* debug and other records the driver does not use */
        }
    }
    if (r < 0)
        return r;

    /* LMAC sections, separator, UMAC sections, separator, paging sections. */
    out->lmac_cnt = sections_until_separator(out, 0);
    if (!out->lmac_cnt || out->lmac_cnt >= out->n_sect)
        return IWX_PERR_LAYOUT;
    out->umac_cnt = sections_until_separator(out, out->lmac_cnt + 1);
    if (!out->umac_cnt)
        return IWX_PERR_LAYOUT;
    if (out->lmac_cnt + out->umac_cnt + 2 < out->n_sect)
        out->paging_cnt = sections_until_separator(out, out->lmac_cnt + out->umac_cnt + 2);
    if (out->lmac_cnt > IWX_MAX_DRAM_ENTRY || out->umac_cnt > IWX_MAX_DRAM_ENTRY || out->paging_cnt > IWX_MAX_DRAM_ENTRY)
        return IWX_PERR_LAYOUT;
    for (uint32_t i = 0; i < out->n_sect; i++)
        if (!out->sect[i].len && out->sect[i].devoff != IWX_CPU1_CPU2_SEPARATOR_SECTION &&
            out->sect[i].devoff != IWX_PAGING_SEPARATOR_SECTION)
            return IWX_PERR_LAYOUT;
    return 0;
}

uint8_t iwx_fw_cmd_ver(const iwx_fw_t *fw, uint8_t group, uint8_t cmd)
{
    for (uint32_t i = 0; i < fw->n_cmd_ver; i++)
        if (fw->cmd_ver[i].group == group && fw->cmd_ver[i].cmd == cmd)
            return fw->cmd_ver[i].cmd_ver;
    return IWX_FW_CMD_VER_UNKNOWN;
}

uint8_t iwx_fw_notif_ver(const iwx_fw_t *fw, uint8_t group, uint8_t cmd)
{
    for (uint32_t i = 0; i < fw->n_cmd_ver; i++)
        if (fw->cmd_ver[i].group == group && fw->cmd_ver[i].cmd == cmd)
            return fw->cmd_ver[i].notif_ver;
    return IWX_FW_CMD_VER_UNKNOWN;
}

/* The records after one matching SKU record, up to the next SKU record. */
static int pnvm_section_set(const uint8_t *data, size_t size, size_t off, uint16_t mac_type, uint16_t rf_type,
                            iwx_pnvm_t *out)
{
    uint32_t type, len;
    const uint8_t *val;
    int r, hw_match = 0;
    memset(out, 0, sizeof(*out));
    while ((r = tlv_next(data, size, &off, &type, &val, &len)) == 1) {
        if (type == IWX_UCODE_TLV_PNVM_SKU)
            break;
        if (type == IWX_UCODE_TLV_PNVM_VERSION && len >= 4) {
            out->version = rd32(val);
        } else if (type == IWX_UCODE_TLV_HW_TYPE && len >= 4 && !hw_match) {
            hw_match = rd16(val) == mac_type && rd16(val + 2) == rf_type;
        } else if (type == IWX_UCODE_TLV_SEC_RT) {
            if (len < 4)
                return IWX_PERR_VALUE;
            if (rd32(val) == 0xddddeeeeu)               /* obsolete separator */
                continue;
            if (len == 4)
                continue;
            if (out->n >= IWX_MAX_DRAM_ENTRY || len - 4 > IWX_PNVM_FILE_MAX - out->total)
                return IWX_PERR_VALUE;
            out->data[out->n] = val + 4;
            out->len[out->n++] = len - 4;
            out->total += len - 4;
        }
    }
    if (r < 0)
        return r;
    return hw_match && out->total ? 0 : IWX_PERR_NOMATCH;
}

int iwx_pnvm_parse(const uint8_t *data, size_t size, const uint32_t sku[3], uint16_t mac_type, uint16_t rf_type,
                   iwx_pnvm_t *out)
{
    size_t off = 0;
    uint32_t type, len;
    const uint8_t *val;
    int r;
    memset(out, 0, sizeof(*out));
    if (size > IWX_PNVM_FILE_MAX)
        return IWX_PERR_HEADER;
    while ((r = tlv_next(data, size, &off, &type, &val, &len)) == 1)
        if (type == IWX_UCODE_TLV_PNVM_SKU && len >= 12 && rd32(val) == sku[0] && rd32(val + 4) == sku[1] &&
            rd32(val + 8) == sku[2] && !pnvm_section_set(data, size, off, mac_type, rf_type, out))
            return 0;
    memset(out, 0, sizeof(*out));
    return r < 0 ? r : IWX_PERR_NOMATCH;
}

#define FC0_TYPE_MASK 0x0c
#define FC0_TYPE_MGMT 0x00
#define FC0_TYPE_DATA 0x08
#define FC1_PROTECTED 0x40
#define CCMP_HDR 8u

int iwx_rx_mpdu_parse(const uint8_t *desc, uint32_t avail, int ax210, uint8_t *out, uint32_t outcap, iwx_rx_meta_t *m)
{
    const struct iwx_rx_mpdu_desc *d = (const void *)desc;
    const uint32_t desc_size = ax210 ? (uint32_t)sizeof(*d) : (uint32_t)IWX_RX_DESC_SIZE_V1;
    memset(m, 0, sizeof(*m));
    m->rssi = -128;
    if (avail < desc_size)
        return -1;
    const uint32_t status = d->status;
    uint32_t len = d->mpdu_len;
    if (!(status & IWX_RX_MPDU_RES_STATUS_CRC_OK) || !(status & IWX_RX_MPDU_RES_STATUS_OVERRUN_OK))
        return -1;
    if (len < 24 || len > avail - desc_size)
        return -1;

    const uint8_t *f = desc + desc_size;
    const unsigned fc_type = f[0] & FC0_TYPE_MASK;
    if ((f[0] & 3) || (fc_type != FC0_TYPE_MGMT && fc_type != FC0_TYPE_DATA))
        return -1;                                      /* control and extension frames are not delivered */
    uint32_t hdr = 24;
    if (fc_type == FC0_TYPE_DATA) {
        if ((f[1] & 3) == 3)
            hdr += 6;
        if (f[0] & 0x80) {
            hdr += 2;
            if (f[1] & 0x80)
                hdr += 4;                               /* HT control */
        }
    } else if (f[1] & 0x80) {
        hdr += 4;
    }
    if (len < hdr)
        return -1;

    const uint32_t enc = status & IWX_RX_MPDU_RES_STATUS_SEC_ENC_MSK;
    const int ccm = enc == IWX_RX_MPDU_RES_STATUS_SEC_CCM_ENC;
    const int is_protected = (f[1] & FC1_PROTECTED) != 0;
    int decrypted = 0;
    if (is_protected && ccm) {
        if ((status & (IWX_RX_MPDU_RES_STATUS_DEC_DONE | IWX_RX_MPDU_RES_STATUS_MIC_OK)) !=
            (IWX_RX_MPDU_RES_STATUS_DEC_DONE | IWX_RX_MPDU_RES_STATUS_MIC_OK))
            return -1;                                  /* bad MIC or decryption failure */
        decrypted = 1;
    }
    if (is_protected && !decrypted && fc_type == FC0_TYPE_DATA)
        return -1;                                      /* protected data the hardware could not decrypt */

    /* The device aligns the payload: two bytes follow the header (and the CCMP header when there is one). */
    const uint32_t pad = (d->mac_flags2 & IWX_RX_MPDU_MFLG2_PAD) ? 2 : 0;
    const uint32_t before_pad = hdr + (ccm ? CCMP_HDR : 0);
    const uint32_t tail = (uint32_t)(d->mac_flags1 & IWX_RX_MPDU_MFLG1_MIC_CRC_LEN_MASK) >>
                          IWX_RX_MPDU_MFLG1_MIC_CRC_LEN_SHIFT;    /* MIC/CRC bytes the hardware left at the end */
    if (len < before_pad + pad + tail)
        return -1;
    const uint32_t body = len - before_pad - pad - tail;
    const uint32_t keep_hdr = decrypted ? hdr : before_pad;    /* drop the CCMP header of a decrypted frame */
    if (keep_hdr + body > outcap)
        return -1;
    memcpy(out, f, keep_hdr);
    memcpy(out + keep_hdr, f + before_pad + pad, body);
    m->len = keep_hdr + body;

    if (decrypted) {
        const uint8_t *iv = f + hdr;
        if (!(iv[3] & 0x20))                            /* ExtIV */
            return -1;
        m->pn = (uint64_t)iv[0] | (uint64_t)iv[1] << 8 | (uint64_t)iv[4] << 16 | (uint64_t)iv[5] << 24 |
                (uint64_t)iv[6] << 32 | (uint64_t)iv[7] << 40;
        m->key_index = iv[3] >> 6;
        m->decrypted = 1;
    }
    /* Each subframe of a de-aggregated A-MSDU keeps the outer header with its A-MSDU bit still set. */
    if ((d->mac_flags2 & IWX_RX_MPDU_MFLG2_AMSDU) && fc_type == FC0_TYPE_DATA && (f[0] & 0x80)) {
        const uint32_t qos = (f[1] & 3) == 3 ? 30 : 24;
        out[qos] &= (uint8_t)~0x80u;
    }
    m->amsdu_follower = (d->mac_flags2 & IWX_RX_MPDU_MFLG2_AMSDU) &&
                        (d->amsdu_info & IWX_RX_MPDU_AMSDU_SUBFRAME_IDX_MASK) != 0;

    uint8_t a, b;
    if (ax210) {
        m->channel = d->v3.channel;
        m->gp2 = d->v3.gp2_on_air_rise;
        a = d->v3.energy_a;
        b = d->v3.energy_b;
    } else {
        m->channel = d->v1.channel;
        m->gp2 = d->v1.gp2_on_air_rise;
        a = d->v1.energy_a;
        b = d->v1.energy_b;
    }
    /* Energies are magnitudes of a negative dBm value; 0 means no measurement. */
    const int sa = a ? -(int)a : -256, sb = b ? -(int)b : -256, best = sa > sb ? sa : sb;
    m->rssi = (int8_t)(best < -128 ? -128 : best);
    return 0;
}
