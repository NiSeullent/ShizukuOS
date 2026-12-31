/* SPDX-License-Identifier: GPL-2.0-only
 * IEEE 802.11 element, RSNE and beacon parsing (hostile input; see wlan_ie.h). */
#include "wlan_ie.h"

int wl_elem_next(const uint8_t **p, size_t *left, wl_elem *out)
{
    const uint8_t *q = *p;
    size_t n;
    if (!*left) return 0;
    if (*left < 2) return -1;
    n = q[1];
    if (n > *left - 2) return -1;
    out->id = q[0];
    out->len = (uint8_t)n;
    out->data = q + 2;
    *p = q + 2 + n;
    *left -= 2 + n;
    return 1;
}

int wl_elem_find(const uint8_t *ies, size_t len, unsigned id, wl_elem *out)
{
    wl_elem e;
    while (wl_elem_next(&ies, &len, &e) == 1)
        if (e.id == id) { *out = e; return 1; }
    return 0;
}

static uint8_t akm_bit(uint32_t suite)
{
    switch (suite) {
    case WL_SUITE(2): return WL_AKM_PSK;
    case WL_SUITE(6): return WL_AKM_PSK_SHA256;
    case WL_SUITE(8): return WL_AKM_SAE;
    case WL_SUITE(1): case WL_SUITE(3): case WL_SUITE(5): case WL_SUITE(11): case WL_SUITE(12): case WL_SUITE(13):
        return WL_AKM_1X;
    default: return WL_AKM_OTHER;
    }
}

int wl_rsn_parse(const uint8_t *body, size_t len, wl_rsn *out)
{
    size_t off = 0, n, i;
    memset(out, 0, sizeof *out);
    out->group = WL_CIPHER_CCMP;                        /* IEEE 802.11 9.4.2.24: defaults of the omitted fields */
    out->group_mgmt = WL_CIPHER_BIP_CMAC;
    out->pairwise_ccmp = 1;
    out->akm = WL_AKM_1X;
    if (len < 2 || wl_le16(body) != 1) return -1;
    off = 2;
    if (off == len) return 0;
    if (len - off < 4) return -1;
    out->group = wl_be32(body + off);
    off += 4;
    if (off == len) return 0;
    if (len - off < 2) return -1;
    n = wl_le16(body + off);
    off += 2;
    if (!n || n > (len - off) / 4) return -1;
    out->pairwise_ccmp = 0;
    for (i = 0; i < n; ++i, off += 4)
        if (wl_be32(body + off) == WL_CIPHER_CCMP) out->pairwise_ccmp = 1;
    if (off == len) return 0;
    if (len - off < 2) return -1;
    n = wl_le16(body + off);
    off += 2;
    if (!n || n > (len - off) / 4) return -1;
    out->akm = 0;
    for (i = 0; i < n; ++i, off += 4) out->akm |= akm_bit(wl_be32(body + off));
    if (off == len) return 0;
    if (len - off < 2) return -1;
    out->caps = wl_le16(body + off);
    off += 2;
    if (off == len) return 0;
    if (len - off < 2) return -1;
    n = wl_le16(body + off);                            /* PMKID list: skipped */
    off += 2;
    if (n > (len - off) / 16) return -1;
    off += n * 16;
    if (off == len) return 0;
    if (len - off < 4) return -1;
    out->group_mgmt = wl_be32(body + off);
    return 0;                                           /* later fields belong to future revisions */
}

int wl_rsnxe_h2e(const uint8_t *rsnxe, size_t len)
{
    return len >= 3 && rsnxe[0] == WL_EID_RSNX && rsnxe[1] >= 1 && (rsnxe[2] & 0x20) != 0;
}

/* Basic-rate entry 0x80 | 123: BSS membership selector "SAE H2E only". */
static void scan_rates(const wl_elem *e, wl_bss *b)
{
    unsigned i;
    for (i = 0; i < e->len; ++i)
        if (e->data[i] == (0x80 | 123)) b->h2e_only = 1;
}

int wl_bss_parse(const uint8_t *f, size_t len, uint16_t freq, int8_t rssi, wl_bss *b)
{
    const uint8_t *p;
    size_t left, hdr = WL_MGMT_HDR;
    wl_elem e;
    unsigned st, ssid_seen = 0, ds_seen = 0;
    int r;
    memset(b, 0, sizeof *b);
    if (len < WL_MGMT_HDR || (f[0] & 0x0f) != 0) return -1;      /* version 0, type management */
    st = f[0] >> 4;
    if (st != WL_ST_BEACON && st != WL_ST_PROBE_RESP) return -1;
    if (f[1] & 0x40) return -1;                                   /* protected beacon/probe response: not a thing */
    if (f[1] & 0x80) hdr += 4;                                    /* +HTC */
    if (len < hdr + 12) return -1;
    memcpy(b->bssid, f + 16, 6);
    if (b->bssid[0] & 1) return -1;                              /* group address as BSSID */
    b->freq = freq;
    b->rssi = rssi;
    b->beacon_interval = wl_le16(f + hdr + 8);
    b->capability = wl_le16(f + hdr + 10);
    p = f + hdr + 12;
    left = len - hdr - 12;
    while ((r = wl_elem_next(&p, &left, &e)) == 1) {
        switch (e.id) {
        case WL_EID_SSID:
            if (ssid_seen++) break;
            if (e.len > 32) return -1;
            {
                unsigned i, zero = 1;
                for (i = 0; i < e.len; ++i) if (e.data[i]) zero = 0;
                if (!zero) { memcpy(b->ssid, e.data, e.len); b->ssid_len = e.len; }     /* all zero: hidden */
            }
            break;
        case WL_EID_RATES: case WL_EID_EXT_RATES: scan_rates(&e, b); break;
        case WL_EID_DS:
            if (e.len == 1 && !ds_seen++ && e.data[0] >= 1 && e.data[0] <= 14 && freq < 3000)
                b->freq = e.data[0] == 14 ? 2484 : (uint16_t)(2407 + 5 * e.data[0]);
            break;
        case WL_EID_TIM: if (e.len >= 2) b->dtim_period = e.data[1]; break;
        case WL_EID_HT_CAP: b->ht = 1; break;
        case WL_EID_RSN:
            if (b->has_rsn) break;                                /* the first one counts */
            b->has_rsn = 1;
            b->rsne_len = (uint16_t)(2u + e.len);
            memcpy(b->rsne, e.data - 2, 2u + e.len);
            b->rsn_valid = wl_rsn_parse(e.data, e.len, &b->rsn) == 0;
            break;
        case WL_EID_RSNX:
            if (b->rsnxe_len) break;
            b->rsnxe_len = (uint16_t)(2u + e.len);
            memcpy(b->rsnxe, e.data - 2, 2u + e.len);
            break;
        case WL_EID_VENDOR:
            if (e.len >= 4 && e.data[0] == 0x00 && e.data[1] == 0x50 && e.data[2] == 0xf2) {
                if (e.data[3] == 1) b->has_wpa1 = 1;
                else if (e.data[3] == 2) b->wmm = 1;
            }
            break;
        default: break;
        }
    }
    if (r < 0) return -1;                                         /* a truncated element: the frame is damaged */
    return ssid_seen ? 0 : -1;
}
