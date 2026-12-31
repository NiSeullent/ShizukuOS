/* SPDX-License-Identifier: GPL-2.0-only
 * Station management entity (see wlan_sta.h). */
#include "wlan_sta.h"

#define AUTH_RETRY_MS 500u
#define SAE_RETRY_MS 1000u
#define SAE_RETRIES 4u
#define ASSOC_RETRY_MS 800u
#define HANDSHAKE_MS 8000u
#define SCAN_TIMEOUT_MS 15000u
#define SA_QUERY_MS 1000u
#define SA_QUERY_RETRY_MS 200u

#define ST_SAE_H2E 126u
#define ST_ANTI_CLOGGING 76u
#define ST_CHALLENGE_FAIL 15u
#define ST_ASSOC_COMEBACK 30u

static const uint8_t broadcast_addr[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };

void wl_sta_init(wl_sta *s, const wl_sta_ops *ops, const uint8_t mac[6])
{
    memset(s, 0, sizeof *s);
    s->ops = *ops;
    memcpy(s->mac, mac, 6);
    wl_sae_init(&s->sae, ops->rng, ops->ctx);
}

static int op(wl_sta *s, uint32_t code, const void *in, uint32_t len) { return s->ops.op(s->ops.ctx, code, in, len); }
static void event(wl_sta *s, int ev, uint32_t reason) { s->ops.event(s->ops.ctx, ev, reason); }

/* ------------------------------------------------------------------ security selection */
int wl_bss_security(const wl_bss *b)
{
    if (!b->has_rsn) return (b->capability & WL_CAP_PRIVACY) || b->has_wpa1 ? WL_SEC_UNSUPPORTED : WL_SEC_OPEN;
    if (!b->rsn_valid || b->rsn.group != WL_CIPHER_CCMP || !b->rsn.pairwise_ccmp) return WL_SEC_UNSUPPORTED;
    if ((b->rsn.akm & WL_AKM_SAE) && (b->rsn.caps & WL_RSN_CAP_MFPC) && b->rsn.group_mgmt == WL_CIPHER_BIP_CMAC)
        return WL_SEC_WPA3SAE;
    if (b->rsn.akm & (WL_AKM_PSK | WL_AKM_PSK_SHA256)) return WL_SEC_WPA2PSK;
    return WL_SEC_UNSUPPORTED;
}

int wl_bss_compatible(const wl_net *net, const wl_bss *b, uint8_t *akm, uint8_t *mfp, uint8_t *h2e)
{
    int capable, mgmt_ok;
    *akm = *mfp = *h2e = 0;
    if (b->capability & WL_CAP_IBSS) return 0;
    if (net->security == WL_SEC_OPEN) return !b->has_rsn && !b->has_wpa1 && !(b->capability & WL_CAP_PRIVACY);
    if (!b->has_rsn || !b->rsn_valid) return 0;               /* WEP and WPA1 are never used */
    if (b->rsn.group != WL_CIPHER_CCMP || !b->rsn.pairwise_ccmp) return 0;   /* no TKIP anywhere */
    capable = (b->rsn.caps & WL_RSN_CAP_MFPC) != 0;
    mgmt_ok = b->rsn.group_mgmt == WL_CIPHER_BIP_CMAC;
    if (net->security == WL_SEC_WPA3SAE) {
        if ((b->rsn.akm & WL_AKM_SAE) && capable && mgmt_ok) {
            *akm = WL_AKM_SAE;
            *mfp = 1;                                           /* WPA3 requires it */
            *h2e = (uint8_t)(b->h2e_only || wl_rsnxe_h2e(b->rsnxe, b->rsnxe_len));
            return 1;
        }
        /* transition mode: only a network that does not offer SAE at all may be joined with WPA2 */
        if (!net->transition || (b->rsn.akm & WL_AKM_SAE)) return 0;
    } else if (net->security != WL_SEC_WPA2PSK)
        return 0;
    *mfp = (uint8_t)(capable && mgmt_ok);
    if ((b->rsn.caps & WL_RSN_CAP_MFPR) && !*mfp) return 0;
    if ((b->rsn.akm & WL_AKM_PSK_SHA256) && (*mfp || !(b->rsn.akm & WL_AKM_PSK))) *akm = WL_AKM_PSK_SHA256;
    else if (b->rsn.akm & WL_AKM_PSK) *akm = WL_AKM_PSK;
    else return 0;
    return 1;
}

/* ------------------------------------------------------------------ BSS table */
const wl_bss *wl_sta_find_bss(const wl_sta *s, const uint8_t bssid[6])
{
    unsigned i;
    for (i = 0; i < s->bss_count; ++i) if (!memcmp(s->bss[i].bssid, bssid, 6)) return &s->bss[i];
    return 0;
}

static void bss_add(wl_sta *s, const uint8_t *frame, size_t len, uint16_t freq, int8_t rssi, uint64_t now)
{
    wl_bss b;
    unsigned i, slot;
    if (wl_bss_parse(frame, len, freq, rssi, &b)) return;
    b.seen_ms = now;
    for (i = 0; i < s->bss_count; ++i)
        if (!memcmp(s->bss[i].bssid, b.bssid, 6)) break;
    if (i < s->bss_count) {
        if (!b.ssid_len && s->bss[i].ssid_len) {               /* a hidden beacon does not erase a probed name */
            memcpy(b.ssid, s->bss[i].ssid, sizeof b.ssid);
            b.ssid_len = s->bss[i].ssid_len;
        }
        s->bss[i] = b;
        return;
    }
    if (s->bss_count < WL_BSS_MAX) { s->bss[s->bss_count++] = b; return; }
    for (slot = 0, i = 1; i < s->bss_count; ++i)                 /* full: replace the oldest, then weakest */
        if (s->bss[i].seen_ms < s->bss[slot].seen_ms ||
            (s->bss[i].seen_ms == s->bss[slot].seen_ms && s->bss[i].rssi < s->bss[slot].rssi)) slot = i;
    if (s->bss[slot].seen_ms < now || s->bss[slot].rssi < b.rssi) s->bss[slot] = b;
}

static void bss_prune(wl_sta *s, uint64_t now)
{
    unsigned i, n = 0;
    for (i = 0; i < s->bss_count; ++i)
        if (now - s->bss[i].seen_ms <= WL_BSS_FRESH_MS) { if (n != i) s->bss[n] = s->bss[i]; ++n; }
    s->bss_count = n;
}

int wl_sta_scan(wl_sta *s, const uint8_t *ssid, unsigned ssid_len, uint64_t now)
{
    shz_wlan_scan req;
    if (s->state != WL_STA_IDLE && s->state != WL_STA_CONNECTED && s->state != WL_STA_CONNECT_SCAN) return -1;
    if (s->scanning) return 0;
    if (ssid_len > 32) return -1;
    memset(&req, 0, sizeof req);
    if (ssid_len) { req.ssid_len = ssid_len; memcpy(req.ssid, ssid, ssid_len); }
    if (op(s, SHZ_WLAN_OP_SCAN, &req, sizeof req)) return -1;
    s->scanning = 1;
    s->scan_started = now;
    s->scan_deadline = now + SCAN_TIMEOUT_MS;
    return 0;
}

/* ------------------------------------------------------------------ frames out */
static size_t mgmt_header(wl_sta *s, uint8_t *f, unsigned subtype)
{
    memset(f, 0, WL_MGMT_HDR);
    f[0] = (uint8_t)(subtype << 4);
    memcpy(f + 4, s->target.bssid, 6);
    memcpy(f + 10, s->mac, 6);
    memcpy(f + 16, s->target.bssid, 6);
    wl_put_le16(f + 22, (unsigned)((s->seq++ & 0x0fff) << 4));
    return WL_MGMT_HDR;
}

static int tx(wl_sta *s, const uint8_t *f, size_t n) { return op(s, SHZ_WLAN_OP_TX_MGMT, f, (uint32_t)n); }

static void send_auth_open(wl_sta *s)
{
    uint8_t f[WL_MGMT_HDR + 6];
    const size_t n = mgmt_header(s, f, WL_ST_AUTH);
    wl_put_le16(f + n, 0);
    wl_put_le16(f + n + 2, 1);
    wl_put_le16(f + n + 4, 0);
    tx(s, f, n + 6);
}

static int send_sae_commit(wl_sta *s)
{
    uint8_t f[WL_MGMT_HDR + 6 + SAE_COMMIT_MAX];
    const size_t n = mgmt_header(s, f, WL_ST_AUTH);
    size_t body;
    wl_put_le16(f + n, 3);
    wl_put_le16(f + n + 2, 1);
    wl_put_le16(f + n + 4, s->h2e ? ST_SAE_H2E : 0);
    body = wl_sae_write_commit(&s->sae, s->token, s->token_len, f + n + 6, SAE_COMMIT_MAX);
    if (!body) return -1;
    return tx(s, f, n + 6 + body);
}

static int send_sae_confirm(wl_sta *s)
{
    uint8_t f[WL_MGMT_HDR + 6 + SAE_CONFIRM_LEN];
    const size_t n = mgmt_header(s, f, WL_ST_AUTH);
    size_t body;
    wl_put_le16(f + n, 3);
    wl_put_le16(f + n + 2, 2);
    wl_put_le16(f + n + 4, 0);
    body = wl_sae_write_confirm(&s->sae, f + n + 6, SAE_CONFIRM_LEN);
    if (!body) return -1;
    return tx(s, f, n + 6 + body);
}

static size_t put_ie(uint8_t *p, unsigned id, const void *data, size_t n)
{
    p[0] = (uint8_t)id;
    p[1] = (uint8_t)n;
    memcpy(p + 2, data, n);
    return 2 + n;
}

/* RSNE (and RSNXE) of the association request and of message 2. */
static void build_own_ie(wl_sta *s)
{
    uint8_t *p = s->own_ie, body[40];
    size_t n = 0;
    s->own_ie_len = 0;
    if (s->net.security == WL_SEC_OPEN) return;
    wl_put_le16(body, 1); n = 2;                                /* version */
    wl_put_be32(body + n, WL_CIPHER_CCMP); n += 4;              /* group */
    wl_put_le16(body + n, 1); n += 2;
    wl_put_be32(body + n, WL_CIPHER_CCMP); n += 4;              /* pairwise */
    wl_put_le16(body + n, 1); n += 2;
    wl_put_be32(body + n, WL_SUITE(s->akm == WL_AKM_SAE ? 8u : s->akm == WL_AKM_PSK_SHA256 ? 6u : 2u)); n += 4;
    wl_put_le16(body + n, s->mfp ? WL_RSN_CAP_MFPC | (s->akm == WL_AKM_SAE ? WL_RSN_CAP_MFPR : 0) : 0); n += 2;
    if (s->mfp) {
        wl_put_le16(body + n, 0); n += 2;                       /* no PMKID */
        wl_put_be32(body + n, WL_CIPHER_BIP_CMAC); n += 4;
    }
    p += put_ie(p, WL_EID_RSN, body, n);
    if (s->akm == WL_AKM_SAE && s->h2e) {
        const uint8_t x = 0x20;
        p += put_ie(p, WL_EID_RSNX, &x, 1);
    }
    s->own_ie_len = (size_t)(p - s->own_ie);
}

static void send_assoc_request(wl_sta *s)
{
    static const uint8_t rates_b[8] = { 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24 };
    static const uint8_t ext_b[4] = { 0x30, 0x48, 0x60, 0x6c };
    static const uint8_t rates_a[8] = { 0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c };
    static const uint8_t wmm[7] = { 0x00, 0x50, 0xf2, 0x02, 0x00, 0x01, 0x00 };
    uint8_t f[WL_MGMT_HDR + 4 + 34 + 10 + 6 + 2 * WL_ELEM_MAX + 9];
    size_t n = mgmt_header(s, f, WL_ST_ASSOC_REQ);
    const int low = s->target.freq < 3000;
    unsigned cap = WL_CAP_ESS;
    if (s->net.security != WL_SEC_OPEN) cap |= WL_CAP_PRIVACY;
    if (low) cap |= 0x0020u | (s->target.capability & 0x0400u);       /* short preamble, short slot */
    wl_put_le16(f + n, cap);
    wl_put_le16(f + n + 2, 10);                                        /* listen interval */
    n += 4;
    n += put_ie(f + n, WL_EID_SSID, s->net.ssid, s->net.ssid_len);
    n += put_ie(f + n, WL_EID_RATES, low ? rates_b : rates_a, 8);
    if (low) n += put_ie(f + n, WL_EID_EXT_RATES, ext_b, 4);
    if (s->own_ie_len) {
        const size_t rsne = 2u + s->own_ie[1];
        memcpy(f + n, s->own_ie, rsne);
        n += rsne;
    }
    if (s->target.wmm) n += put_ie(f + n, WL_EID_VENDOR, wmm, sizeof wmm);
    if (s->own_ie_len > 2u + s->own_ie[1]) {                           /* RSNXE */
        const size_t rsne = 2u + s->own_ie[1];
        memcpy(f + n, s->own_ie + rsne, s->own_ie_len - rsne);
        n += s->own_ie_len - rsne;
    }
    tx(s, f, n);
}

static void send_deauth(wl_sta *s, unsigned reason)
{
    uint8_t f[WL_MGMT_HDR + 2];
    const size_t n = mgmt_header(s, f, WL_ST_DEAUTH);
    wl_put_le16(f + n, reason);
    tx(s, f, n + 2);
}

static void send_sa_query(wl_sta *s, unsigned action, uint16_t id)
{
    uint8_t f[WL_MGMT_HDR + 4];
    const size_t n = mgmt_header(s, f, WL_ST_ACTION);
    f[n] = 8;
    f[n + 1] = (uint8_t)action;
    wl_put_le16(f + n + 2, id);
    tx(s, f, n + 4);
}

/* ------------------------------------------------------------------ connection */
static void wipe_attempt(wl_sta *s)
{
    if (s->sae_live) {
        wl_sae_free(&s->sae);
        wl_sae_init(&s->sae, s->ops.rng, s->ops.ctx);
        s->sae_live = 0;
    }
    wl_wpa_stop(&s->wpa);
    s->sa_active = 0;
    s->token_len = 0;
}

void wl_sta_reset(wl_sta *s)
{
    if (s->state != WL_STA_IDLE && s->state != WL_STA_CONNECT_SCAN) op(s, SHZ_WLAN_OP_LEAVE, 0, 0);
    wipe_attempt(s);
    wl_wipe(&s->net, sizeof s->net);
    s->state = WL_STA_IDLE;
    s->deadline = s->retry_at = 0;
}

void wl_sta_disconnect(wl_sta *s)
{
    const int was = s->state;
    if (was == WL_STA_IDLE) return;
    if (was >= WL_STA_ASSOC) send_deauth(s, 3);                /* "leaving" */
    wl_sta_reset(s);
    event(s, was == WL_STA_CONNECTED ? WL_EV_DISCONNECTED : WL_EV_CONNECT_FAILED, WL_REASON_SUCCESS);
}

static void attempt_failed(wl_sta *s, uint32_t reason, uint64_t now);
static int start_attempt(wl_sta *s, uint64_t now);

static void connect_failed(wl_sta *s, uint32_t reason)
{
    wl_sta_reset(s);
    event(s, WL_EV_CONNECT_FAILED, reason);
}

static int tried(const wl_sta *s, const uint8_t bssid[6])
{
    unsigned i;
    for (i = 0; i < s->tried_count; ++i) if (!memcmp(s->tried[i], bssid, 6)) return 1;
    return 0;
}

/* Strongest fresh, compatible, not yet tried BSS of the wanted network. *seen: the SSID is there at all. */
static const wl_bss *candidate(const wl_sta *s, uint64_t now, int *seen)
{
    const wl_bss *best = 0;
    unsigned i;
    *seen = 0;
    for (i = 0; i < s->bss_count; ++i) {
        const wl_bss *b = &s->bss[i];
        uint8_t a, m, h;
        if (b->ssid_len != s->net.ssid_len || memcmp(b->ssid, s->net.ssid, b->ssid_len)) continue;
        if (now - b->seen_ms > WL_BSS_FRESH_MS) continue;
        if (s->net.have_bssid && memcmp(b->bssid, s->net.bssid, 6)) continue;
        *seen = 1;
        if (tried(s, b->bssid) || !wl_bss_compatible(&s->net, b, &a, &m, &h)) continue;
        if (!best || b->rssi > best->rssi) best = b;
    }
    return best;
}

/* Starts with the best candidate; scans first when there is none. */
static void proceed(wl_sta *s, uint64_t now)
{
    int seen;
    const wl_bss *b = candidate(s, now, &seen);
    if (b) {
        s->target = *b;
        if (start_attempt(s, now)) attempt_failed(s, WL_REASON_DRIVER_OPERATION_FAILURE, now);
        return;
    }
    if (s->tried_count) { connect_failed(s, s->last_reason); return; }
    if (s->scans_left) {
        --s->scans_left;
        s->state = WL_STA_CONNECT_SCAN;
        s->deadline = now + SCAN_TIMEOUT_MS + 1000;
        if (!s->scanning && wl_sta_scan(s, s->net.ssid, s->net.ssid_len, now))
            connect_failed(s, WL_REASON_DRIVER_OPERATION_FAILURE);
        return;
    }
    connect_failed(s, seen ? WL_REASON_NETWORK_NOT_COMPATIBLE : WL_REASON_NETWORK_NOT_AVAILABLE);
}

static void attempt_failed(wl_sta *s, uint32_t reason, uint64_t now)
{
    s->last_reason = reason;
    op(s, SHZ_WLAN_OP_LEAVE, 0, 0);
    wipe_attempt(s);
    s->state = WL_STA_CONNECT_SCAN;
    /* a wrong passphrase is wrong on every access point */
    if (reason == WL_REASON_PSK_MISMATCH_SUSPECTED || s->tried_count >= 8) { connect_failed(s, reason); return; }
    memcpy(s->tried[s->tried_count++], s->target.bssid, 6);
    proceed(s, now);
}

static int start_attempt(wl_sta *s, uint64_t now)
{
    shz_wlan_join j;
    if (!wl_bss_compatible(&s->net, &s->target, &s->akm, &s->mfp, &s->h2e)) return -1;
    wipe_attempt(s);
    s->retries = 0;
    s->token_rounds = 0;
    s->bad_confirm = 0;
    memset(&j, 0, sizeof j);
    memcpy(j.bssid, s->target.bssid, 6);
    j.freq_mhz = s->target.freq;
    j.beacon_interval = s->target.beacon_interval;
    j.dtim_period = s->target.dtim_period;
    j.ssid_len = s->net.ssid_len;
    memcpy(j.ssid, s->net.ssid, s->net.ssid_len);
    if (op(s, SHZ_WLAN_OP_JOIN, &j, sizeof j)) return -1;
    build_own_ie(s);
    if (s->akm == WL_AKM_SAE) {
        s->sae_live = 1;
        if (wl_sae_start(&s->sae, s->h2e, s->net.ssid, s->net.ssid_len, s->net.passphrase, 0, s->mac, s->target.bssid))
            return -1;
        s->state = WL_STA_SAE_COMMIT;
        s->retry_at = now + SAE_RETRY_MS;
        s->deadline = now + SAE_RETRY_MS * (SAE_RETRIES + 1);
        return send_sae_commit(s) ? -1 : 0;
    }
    s->state = WL_STA_AUTH;
    s->retry_at = now + AUTH_RETRY_MS;
    s->deadline = now + AUTH_RETRY_MS * 4;
    send_auth_open(s);
    return 0;
}

int wl_sta_connect(wl_sta *s, const wl_net *net, uint64_t now)
{
    wl_net n = *net;
    int ok = n.ssid_len && n.ssid_len <= 32 && n.security <= WL_SEC_WPA3SAE;
    const size_t plen = strlen(n.passphrase);
    if (ok && n.security == WL_SEC_WPA3SAE && !plen) ok = 0;
    if (ok && n.security == WL_SEC_WPA2PSK && !n.have_psk) ok = plen >= 8 && plen <= 63;
    if (!ok) { wl_wipe(&n, sizeof n); return -1; }
    /* the PSK also serves the WPA2 fallback of a WPA3 transition profile */
    if (!n.have_psk && plen >= 8 && (n.security == WL_SEC_WPA2PSK || (n.security == WL_SEC_WPA3SAE && n.transition))) {
        if (wl_psk_from_passphrase(n.passphrase, n.ssid, n.ssid_len, n.psk)) { wl_wipe(&n, sizeof n); return -1; }
        n.have_psk = 1;
    }
    if (s->state != WL_STA_IDLE) wl_sta_disconnect(s);
    s->net = n;
    wl_wipe(&n, sizeof n);
    s->tried_count = 0;
    s->scans_left = 2;
    s->last_reason = WL_REASON_UNKNOWN;
    s->state = WL_STA_CONNECT_SCAN;
    proceed(s, now);
    return 0;
}

static void connected(wl_sta *s)
{
    const uint32_t up = 1;
    if (op(s, SHZ_WLAN_OP_SET_PORT, &up, sizeof up)) { send_deauth(s, 1); connect_failed(s, WL_REASON_DRIVER_OPERATION_FAILURE); return; }
    s->state = WL_STA_CONNECTED;
    s->deadline = s->retry_at = 0;
    event(s, WL_EV_CONNECTED, WL_REASON_SUCCESS);
}

/* The link of an established connection is gone. */
static void link_down(wl_sta *s, uint32_t reason)
{
    wl_sta_reset(s);
    event(s, WL_EV_DISCONNECTED, reason);
}

/* ------------------------------------------------------------------ frames in */
static int wpa_send(void *ctx, const uint8_t *pdu, size_t len)
{
    wl_sta *s = ctx;
    return op(s, SHZ_WLAN_OP_TX_EAPOL, pdu, (uint32_t)len);
}

static int wpa_set_key(void *ctx, const shz_wlan_key *key)
{
    wl_sta *s = ctx;
    return op(s, SHZ_WLAN_OP_SET_KEY, key, sizeof *key);
}

static void on_assoc_response(wl_sta *s, const uint8_t *body, size_t len, uint64_t now)
{
    unsigned status, aid;
    shz_wlan_assoc a;
    wl_elem e;
    const uint8_t *p;
    size_t left;
    int qos = 0;
    if (len < 6) return;
    status = wl_le16(body + 2);
    aid = wl_le16(body + 4) & 0x3fff;
    if (status == ST_ASSOC_COMEBACK && s->mfp) {
        uint64_t wait = 1000;
        if (wl_elem_find(body + 6, len - 6, WL_EID_TIMEOUT_INTERVAL, &e) && e.len == 5 && e.data[0] == 3) {
            const uint32_t tu = (uint32_t)e.data[1] | (uint32_t)e.data[2] << 8 | (uint32_t)e.data[3] << 16 |
                                (uint32_t)e.data[4] << 24;
            wait = (uint64_t)tu * 1024 / 1000 + 10;
        }
        if (wait > 5000 || s->token_rounds >= 3) { attempt_failed(s, WL_REASON_ASSOCIATION_FAILURE, now); return; }
        ++s->token_rounds;
        s->retries = 0;
        s->retry_at = now + wait;
        s->deadline = now + wait + 3 * ASSOC_RETRY_MS;
        return;
    }
    if (status) { attempt_failed(s, WL_REASON_ASSOCIATION_FAILURE, now); return; }
    if (!aid || aid > 2007) return;
    p = body + 6;
    left = len - 6;
    while (wl_elem_next(&p, &left, &e) == 1)
        if (e.id == WL_EID_VENDOR && e.len >= 5 && !memcmp(e.data, "\x00\x50\xf2\x02", 4)) qos = 1;
    s->aid = (uint16_t)aid;
    memset(&a, 0, sizeof a);
    a.aid = (uint16_t)aid;
    a.capability = wl_le16(body);
    a.qos = (uint8_t)qos;
    a.mfp = s->mfp;
    if (op(s, SHZ_WLAN_OP_ASSOC, &a, sizeof a)) { attempt_failed(s, WL_REASON_DRIVER_OPERATION_FAILURE, now); return; }
    if (s->net.security == WL_SEC_OPEN) { connected(s); return; }
    {
        const wl_wpa_ops w = { s, wpa_send, wpa_set_key, s->ops.rng, s->ops.ctx };
        const uint8_t *pmk = s->akm == WL_AKM_SAE ? s->sae.pmk : s->net.psk;
        wl_wpa_start(&s->wpa, &w, s->akm, s->mfp, s->target.bssid, s->mac, pmk, s->own_ie, s->own_ie_len,
                     s->target.rsne, s->target.rsne_len, s->target.rsnxe, s->target.rsnxe_len);
    }
    if (s->sae_live) {                                  /* the PMK now lives in the handshake: drop the SAE secrets */
        wl_sae_free(&s->sae);
        wl_sae_init(&s->sae, s->ops.rng, s->ops.ctx);
        s->sae_live = 0;
    }
    s->state = WL_STA_HANDSHAKE;
    s->retry_at = 0;
    s->deadline = now + HANDSHAKE_MS;
}

static void on_auth(wl_sta *s, const uint8_t *body, size_t len, uint64_t now)
{
    unsigned alg, seq, status;
    if (len < 6) return;
    alg = wl_le16(body);
    seq = wl_le16(body + 2);
    status = wl_le16(body + 4);
    body += 6;
    len -= 6;
    if (s->state == WL_STA_AUTH) {
        if (alg != 0 || seq != 2) return;
        if (status) { attempt_failed(s, WL_REASON_ASSOCIATION_FAILURE, now); return; }
        s->state = WL_STA_ASSOC;
        s->retries = 0;
        s->token_rounds = 0;
        s->retry_at = now + ASSOC_RETRY_MS;
        s->deadline = now + ASSOC_RETRY_MS * 4;
        send_assoc_request(s);
        return;
    }
    if (alg != 3 || (s->state != WL_STA_SAE_COMMIT && s->state != WL_STA_SAE_CONFIRM)) return;
    if (s->state == WL_STA_SAE_COMMIT) {
        if (seq != 1) return;
        if (status == ST_ANTI_CLOGGING) {
            uint8_t token[SAE_TOKEN_MAX];
            const size_t n = wl_sae_parse_token(body, len, s->h2e, token, sizeof token);
            if (!n || s->token_rounds >= 5) return;
            if (n == s->token_len && !memcmp(token, s->token, n)) return;     /* the same request again */
            memcpy(s->token, token, n);
            s->token_len = n;
            ++s->token_rounds;
            s->retries = 0;
            s->retry_at = now + SAE_RETRY_MS;
            s->deadline = now + SAE_RETRY_MS * (SAE_RETRIES + 1);
            send_sae_commit(s);
            return;
        }
        if (status != (s->h2e ? ST_SAE_H2E : 0u)) {
            if (status && status != ST_SAE_H2E) attempt_failed(s, WL_REASON_SECURITY_FAILURE, now);
            return;
        }
        if (wl_sae_process_commit(&s->sae, body, len)) return;               /* invalid: ignored */
        if (send_sae_confirm(s)) { attempt_failed(s, WL_REASON_DRIVER_OPERATION_FAILURE, now); return; }
        s->state = WL_STA_SAE_CONFIRM;
        s->retries = 0;
        s->retry_at = now + SAE_RETRY_MS;
        s->deadline = now + SAE_RETRY_MS * (SAE_RETRIES + 1);
        return;
    }
    /* waiting for the confirm */
    if (seq == 2 && status == ST_CHALLENGE_FAIL) { attempt_failed(s, WL_REASON_PSK_MISMATCH_SUSPECTED, now); return; }
    if (seq == 1) {
        if (status == (s->h2e ? ST_SAE_H2E : 0u)) send_sae_confirm(s);       /* the AP missed our confirm */
        return;
    }
    if (seq != 2 || status) return;
    if (wl_sae_check_confirm(&s->sae, body, len)) { s->bad_confirm = 1; return; }
    s->state = WL_STA_ASSOC;
    s->retries = 0;
    s->token_rounds = 0;
    s->retry_at = now + ASSOC_RETRY_MS;
    s->deadline = now + ASSOC_RETRY_MS * 4;
    send_assoc_request(s);
}

static void sa_query_start(wl_sta *s, uint64_t now)
{
    uint8_t r[2];
    if (s->sa_active) return;
    if (s->ops.rng(s->ops.ctx, r, sizeof r)) return;
    s->sa_active = 1;
    s->sa_id = wl_le16(r);
    s->sa_deadline = now + SA_QUERY_MS;
    s->sa_next = now + SA_QUERY_RETRY_MS;
    send_sa_query(s, 0, s->sa_id);
}

static void on_deauth(wl_sta *s, const uint8_t *f, size_t len, int decrypted, uint64_t now)
{
    const int group = f[4] & 1, keyed = s->wpa.done && s->mfp;
    unsigned reason;
    size_t body = len - WL_MGMT_HDR;
    if (body < 2) return;
    reason = wl_le16(f + WL_MGMT_HDR);
    if (keyed) {
        /* protected management frames: unicast must have been decrypted, group addressed must carry a good MIC */
        const int genuine = group ? wl_wpa_bip_check(&s->wpa, f, len) == 0 : decrypted;
        if (!genuine) {
            if (reason == 6 || reason == 7) sa_query_start(s, now);     /* the AP may have lost our state */
            return;
        }
    }
    if (s->state == WL_STA_CONNECTED) { link_down(s, WL_REASON_DRIVER_DISCONNECTED); return; }
    if (s->state == WL_STA_HANDSHAKE && s->wpa.msg1_count)
        attempt_failed(s, WL_REASON_PSK_MISMATCH_SUSPECTED, now);       /* the AP refused message 2 */
    else if (s->state == WL_STA_SAE_CONFIRM || s->state == WL_STA_SAE_COMMIT || s->state == WL_STA_HANDSHAKE)
        attempt_failed(s, WL_REASON_SECURITY_FAILURE, now);
    else
        attempt_failed(s, WL_REASON_ASSOCIATION_FAILURE, now);
}

static void on_action(wl_sta *s, const uint8_t *body, size_t len, int decrypted, uint64_t now)
{
    (void)now;
    if (s->state != WL_STA_CONNECTED || len < 4 || body[0] != 8) return;
    if (s->mfp && !decrypted) return;                                   /* SA Query is a robust management frame */
    if (body[1] == 0) send_sa_query(s, 1, wl_le16(body + 2));
    else if (body[1] == 1 && s->sa_active && wl_le16(body + 2) == s->sa_id) s->sa_active = 0;
}

static void on_mgmt(wl_sta *s, const shz_wlan_event *ev, uint64_t now)
{
    const uint8_t *f = ev->data;
    size_t len = ev->len, hdr = WL_MGMT_HDR;
    unsigned st;
    const int decrypted = (ev->flags & SHZ_WLAN_RX_DECRYPTED) != 0;
    if (len < WL_MGMT_HDR || (f[0] & 0x0f)) return;
    st = f[0] >> 4;
    if (st == WL_ST_BEACON || st == WL_ST_PROBE_RESP) {
        bss_add(s, f, len, ev->freq_mhz, ev->rssi_dbm, now);
        return;
    }
    if (s->state < WL_STA_AUTH) return;
    if ((f[1] & 0x40) && !decrypted) return;                            /* protected, and the driver could not open it */
    if (f[1] & 0x80) return;                                            /* +HTC: not used by these frames here */
    if (memcmp(f + 10, s->target.bssid, 6) || memcmp(f + 16, s->target.bssid, 6)) return;
    if (memcmp(f + 4, s->mac, 6) && memcmp(f + 4, broadcast_addr, 6)) return;
    if (st == WL_ST_DEAUTH || st == WL_ST_DISASSOC) { on_deauth(s, f, len, decrypted, now); return; }
    if (memcmp(f + 4, s->mac, 6)) return;
    if (st == WL_ST_AUTH) on_auth(s, f + hdr, len - hdr, now);
    else if (st == WL_ST_ASSOC_RESP && s->state == WL_STA_ASSOC) on_assoc_response(s, f + hdr, len - hdr, now);
    else if (st == WL_ST_ACTION) on_action(s, f + hdr, len - hdr, decrypted, now);
}

static void on_eapol(wl_sta *s, const shz_wlan_event *ev, uint64_t now)
{
    int r;
    if (s->state != WL_STA_HANDSHAKE && s->state != WL_STA_CONNECTED) return;
    if (s->net.security == WL_SEC_OPEN) return;
    r = wl_wpa_rx(&s->wpa, ev->data, ev->len, (ev->flags & SHZ_WLAN_RX_DECRYPTED) != 0);
    if (r == WL_WPA_FAILED) {
        send_deauth(s, 1);
        if (s->state == WL_STA_CONNECTED) link_down(s, WL_REASON_SECURITY_FAILURE);
        else attempt_failed(s, WL_REASON_SECURITY_FAILURE, now);
        return;
    }
    if (r == WL_WPA_COMPLETED && s->state == WL_STA_HANDSHAKE) {
        if (s->wpa.transition_disable) event(s, WL_EV_TRANSITION_DISABLE, s->wpa.transition_disable);
        connected(s);
    }
}

void wl_sta_event(wl_sta *s, const shz_wlan_event *ev, uint64_t now)
{
    if (ev->len > SHZ_WLAN_FRAME_MAX) return;
    switch (ev->type) {
    case SHZ_WLAN_EV_MGMT: on_mgmt(s, ev, now); break;
    case SHZ_WLAN_EV_EAPOL: on_eapol(s, ev, now); break;
    case SHZ_WLAN_EV_SCAN_DONE:
        if (!s->scanning) break;
        s->scanning = 0;
        bss_prune(s, now);
        event(s, ev->status ? WL_EV_SCAN_FAIL : WL_EV_SCAN_COMPLETE, ev->status ? WL_REASON_DRIVER_OPERATION_FAILURE : 0);
        if (s->state == WL_STA_CONNECT_SCAN) proceed(s, now);
        break;
    case SHZ_WLAN_EV_LINK_LOST:
        s->scanning = 0;
        if (s->state == WL_STA_CONNECTED) link_down(s, WL_REASON_DRIVER_DISCONNECTED);
        else if (s->state != WL_STA_IDLE) connect_failed(s, WL_REASON_DRIVER_DISCONNECTED);
        break;
    default: break;                                                     /* overrun: the timers recover */
    }
}

void wl_sta_tick(wl_sta *s, uint64_t now)
{
    if (s->scanning && now >= s->scan_deadline) {
        s->scanning = 0;
        event(s, WL_EV_SCAN_FAIL, WL_REASON_DRIVER_OPERATION_FAILURE);
        if (s->state == WL_STA_CONNECT_SCAN) proceed(s, now);
    }
    if (s->sa_active && s->state == WL_STA_CONNECTED) {
        if (now >= s->sa_deadline) {                                    /* no answer: the association is gone */
            link_down(s, WL_REASON_DRIVER_DISCONNECTED);
            return;
        }
        if (now >= s->sa_next) { s->sa_next += SA_QUERY_RETRY_MS; send_sa_query(s, 0, s->sa_id); }
    }
    if (s->state == WL_STA_IDLE || s->state == WL_STA_CONNECTED) return;
    if (s->deadline && now >= s->deadline) {
        switch (s->state) {
        case WL_STA_CONNECT_SCAN: s->scanning = 0; proceed(s, now); break;
        case WL_STA_AUTH: attempt_failed(s, WL_REASON_ASSOCIATION_TIMEOUT, now); break;
        case WL_STA_SAE_COMMIT: attempt_failed(s, WL_REASON_SECURITY_TIMEOUT, now); break;
        case WL_STA_SAE_CONFIRM:
            attempt_failed(s, s->bad_confirm ? WL_REASON_PSK_MISMATCH_SUSPECTED : WL_REASON_SECURITY_TIMEOUT, now);
            break;
        case WL_STA_ASSOC: attempt_failed(s, WL_REASON_ASSOCIATION_TIMEOUT, now); break;
        case WL_STA_HANDSHAKE:
            send_deauth(s, 15);
            attempt_failed(s, s->wpa.msg1_count >= 2 ? WL_REASON_PSK_MISMATCH_SUSPECTED : WL_REASON_SECURITY_TIMEOUT, now);
            break;
        default: break;
        }
        return;
    }
    if (!s->retry_at || now < s->retry_at) return;
    ++s->retries;
    switch (s->state) {
    case WL_STA_AUTH: s->retry_at = now + AUTH_RETRY_MS; if (s->retries < 3) send_auth_open(s); break;
    case WL_STA_SAE_COMMIT: s->retry_at = now + SAE_RETRY_MS; if (s->retries < SAE_RETRIES) send_sae_commit(s); break;
    case WL_STA_SAE_CONFIRM: s->retry_at = now + SAE_RETRY_MS; if (s->retries < SAE_RETRIES) send_sae_confirm(s); break;
    case WL_STA_ASSOC: s->retry_at = now + ASSOC_RETRY_MS; if (s->retries < 3) send_assoc_request(s); break;
    default: break;
    }
}
