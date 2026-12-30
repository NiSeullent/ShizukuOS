/* SPDX-License-Identifier: GPL-2.0-only
 * IEEE 802.11 management frame and information element parsing. Every input here comes from strangers over the air:
 * nothing is read past the length that was passed in. */
#ifndef SHZ_WLAN_IE_H
#define SHZ_WLAN_IE_H
#include "wlan_util.h"

#define WL_MGMT_HDR 24u
#define WL_ELEM_MAX 257u                /* id, length, 255 bytes */

/* management subtypes (frame control bits 4..7) */
enum { WL_ST_ASSOC_REQ = 0, WL_ST_ASSOC_RESP = 1, WL_ST_PROBE_REQ = 4, WL_ST_PROBE_RESP = 5, WL_ST_BEACON = 8,
       WL_ST_DISASSOC = 10, WL_ST_AUTH = 11, WL_ST_DEAUTH = 12, WL_ST_ACTION = 13 };

/* element identifiers */
enum { WL_EID_SSID = 0, WL_EID_RATES = 1, WL_EID_DS = 3, WL_EID_TIM = 5, WL_EID_RSN = 48, WL_EID_EXT_RATES = 50,
       WL_EID_TIMEOUT_INTERVAL = 56, WL_EID_HT_CAP = 45, WL_EID_MME = 76, WL_EID_VENDOR = 221, WL_EID_RSNX = 244,
       WL_EID_EXTENSION = 255 };
#define WL_EXT_AC_TOKEN 93u             /* Anti-Clogging Token Container */

/* AKM suites this station knows (bit mask) */
#define WL_AKM_PSK        0x01u         /* 00-0F-AC:2 */
#define WL_AKM_PSK_SHA256 0x02u         /* 00-0F-AC:6 */
#define WL_AKM_SAE        0x04u         /* 00-0F-AC:8 */
#define WL_AKM_1X         0x08u         /* any 802.1X suite: recognised, not supported */
#define WL_AKM_OTHER      0x10u

#define WL_SUITE(t) (0x000fac00u | (t))
#define WL_CIPHER_CCMP WL_SUITE(4)
#define WL_CIPHER_BIP_CMAC WL_SUITE(6)

#define WL_RSN_CAP_MFPR 0x0040u
#define WL_RSN_CAP_MFPC 0x0080u

#define WL_CAP_ESS 0x0001u
#define WL_CAP_IBSS 0x0002u
#define WL_CAP_PRIVACY 0x0010u

typedef struct {
    uint32_t group, group_mgmt;         /* suite selectors; group_mgmt defaults to BIP-CMAC-128 */
    uint8_t pairwise_ccmp;              /* CCMP-128 offered as pairwise cipher */
    uint8_t akm;                        /* WL_AKM_* */
    uint16_t caps;
} wl_rsn;

typedef struct {
    uint8_t bssid[6];
    uint8_t ssid_len;
    uint8_t ssid[32];
    uint16_t freq, capability, beacon_interval;
    int8_t rssi;
    uint8_t dtim_period;
    uint8_t has_rsn;                    /* an RSNE is present */
    uint8_t rsn_valid;                  /* ... and it parsed */
    uint8_t has_wpa1;                   /* the vendor WPA element (WPA1/TKIP): recorded, never used */
    uint8_t wmm, ht;
    uint8_t h2e_only;                   /* BSS membership selector "SAE hash-to-element only" */
    uint16_t rsne_len, rsnxe_len;       /* including the two header bytes */
    uint8_t rsne[WL_ELEM_MAX];
    uint8_t rsnxe[WL_ELEM_MAX];
    wl_rsn rsn;
    uint64_t seen_ms;
} wl_bss;

typedef struct { uint8_t id, len; const uint8_t *data; } wl_elem;

/* Walks an element list. Returns 1 and advances, 0 at the end, -1 when an element runs past the buffer. */
int wl_elem_next(const uint8_t **p, size_t *left, wl_elem *out);
/* First element with this id, or 0. */
int wl_elem_find(const uint8_t *ies, size_t len, unsigned id, wl_elem *out);

/* RSNE body (without id/length). 0 ok, -1 malformed. */
int wl_rsn_parse(const uint8_t *body, size_t len, wl_rsn *out);

/* A complete beacon or probe response frame (24-byte header first). 0 ok, -1 not usable. */
int wl_bss_parse(const uint8_t *frame, size_t len, uint16_t freq, int8_t rssi, wl_bss *out);

/* 1 when the RSNXE element says the sender supports SAE hash-to-element. */
int wl_rsnxe_h2e(const uint8_t *rsnxe, size_t len);
#endif
