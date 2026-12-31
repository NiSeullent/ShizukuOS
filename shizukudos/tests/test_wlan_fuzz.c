/* SPDX-License-Identifier: GPL-2.0-only
 * libFuzzer harness over every parser of outside input in shzwlan: management frames, EAPOL-Key PDUs (also behind a
 * correct MIC, as a hostile access point that knows the passphrase would send them), SAE commit and confirm bodies,
 * profile XML and wlanapi requests, all through the service state machine. Built by run_wlan_host.py (ASan, UBSan).
 *
 * The input is a list of records [kind u8][length u16][payload]. "Canned" records build a well formed frame for the
 * network being joined and apply the payload as (offset, xor) pairs, an odd last byte truncating, so the fuzzer can get
 * through authentication and the handshakes and break single fields. run_wlan_host.py writes seed inputs with the
 * same format. With WL_FUZZ_STATE set in the environment each run prints the furthest station state it reached. */
#include <stdio.h>
#include <stdlib.h>
#include "mbedtls/nist_kw.h"
#include "wlan_svc.h"

enum { K_EVENT, K_BEACON, K_AUTH, K_ASSOC, K_MSG1, K_MSG3, K_TICK, K_REQUEST, K_PROFILE, K_BSS, K_MGMT, K_CONNECT,
       K_SAE_COMMIT, K_SAE_CONFIRM, K_GROUP1, K_COUNT };

static const uint8_t sta_mac[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
static const char *const names[3] = { "open", "wpa2", "wpa3" };
static const char passphrase[] = "fuzz-passphrase";

static wl_svc svc;
static uint8_t store[WL_STORE_MAX];
static size_t store_len;
static uint64_t now_ms;
static uint32_t rng_state;
static uint8_t commit_seen[SAE_COMMIT_MAX];
static size_t commit_seen_len;
static wl_sae ap;
static int ap_live;
static uint8_t replay;
static int top_state;

static int rng(void *c, unsigned char *p, size_t n)
{
    (void)c;
    while (n--) { rng_state = rng_state * 1103515245u + 12345u; *p++ = (unsigned char)(rng_state >> 16); }
    return 0;
}

static int radio_op(void *c, uint32_t op, const void *in, uint32_t len)
{
    const uint8_t *f = in;
    uint8_t *copy = malloc(len ? len : 1);       /* read all of it: ASan checks the source */
    (void)c;
    if (len) memcpy(copy, in, len);
    free(copy);
    /* remember the station's SAE commit so the access point side can answer it (with the token skipped or not) */
    if (op == SHZ_WLAN_OP_TX_MGMT && len >= 24 + 8 && f[0] == 0xb0 && f[24] == 3 && f[26] == 1) {
        commit_seen_len = len - 30 < sizeof commit_seen ? len - 30 : sizeof commit_seen;
        memcpy(commit_seen, f + 30, commit_seen_len);
    }
    return 0;
}

static int load(void *c, uint8_t *buf, size_t cap, size_t *len)
{
    (void)c;
    if (store_len > cap) return -1;
    memcpy(buf, store, store_len);
    *len = store_len;
    return 0;
}
static int save(void *c, const uint8_t *buf, size_t len)
{
    (void)c;
    if (!store_len) { memcpy(store, buf, len); store_len = len; }
    return 0;
}
static void notify(void *c, const wlipc_notify *n) { (void)c; (void)n; }
static void unused_event(void *c, int e, uint32_t r) { (void)c; (void)e; (void)r; }

static const wl_svc_ops sops = { 0, load, save, notify, 0 };
static const wl_sta_ops radio = { 0, radio_op, rng, unused_event };

static void request(uint32_t op, uint32_t arg, const uint8_t *in, uint32_t len)
{
    static uint8_t out[WLIPC_MAX];
    uint32_t outlen = 0, reason = 0;
    uint8_t *exact = malloc(len ? len : 1);
    if (len) memcpy(exact, in, len);
    wl_svc_request(&svc, op, arg, exact, len, out, sizeof out, &outlen, &reason, "status", "fuzz", now_ms);
    if (outlen > sizeof out) abort();
    free(exact);
}

static void event(uint32_t type, const uint8_t *data, size_t len, uint32_t flags, unsigned freq)
{
    static shz_wlan_event ev;
    memset(&ev, 0, sizeof ev);
    ev.type = type;
    ev.len = (uint32_t)(len < sizeof ev.data ? len : sizeof ev.data);
    ev.flags = flags;
    ev.freq_mhz = (uint16_t)freq;
    ev.rssi_dbm = -50;
    if (ev.len) memcpy(ev.data, data, ev.len);
    wl_svc_event(&svc, &ev, now_ms);
}

/* ------------------------------------------------------------------ canned frames */
static size_t header(uint8_t *f, unsigned fc0, const uint8_t *da, const uint8_t *bssid)
{
    memset(f, 0, 24);
    f[0] = (uint8_t)fc0;
    memcpy(f + 4, da, 6);
    memcpy(f + 10, bssid, 6);
    memcpy(f + 16, bssid, 6);
    return 24;
}

static size_t patch(uint8_t *f, size_t n, const uint8_t *p, size_t len)
{
    size_t i;
    for (i = 0; i + 1 < len; i += 2) if (n) f[p[i] % n] ^= p[i + 1];
    if (len & 1) n -= n ? p[len - 1] % n : 0;
    return n;
}

static size_t put(uint8_t *f, unsigned id, const void *d, size_t n)
{
    f[0] = (uint8_t)id;
    f[1] = (uint8_t)n;
    memcpy(f + 2, d, n);
    return n + 2;
}

/* network 0 open, 1 WPA2-PSK, 2 WPA3-SAE with hash-to-element and required PMF */
static void beacon(unsigned net, const uint8_t *p, size_t len)
{
    static const uint8_t all[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
    static const uint8_t rsn2[] = { 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2, 0x80, 0, 0, 0,
                                    0, 0x0f, 0xac, 6 };
    static const uint8_t rsn3[] = { 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 8, 0xc0, 0, 0, 0,
                                    0, 0x0f, 0xac, 6 };
    static const uint8_t rsnx = 0x20;
    uint8_t bssid[6] = { 0x02, 0xaa, 0, 0, 0, 0 };
    uint8_t f[256];
    size_t n;
    bssid[5] = (uint8_t)net;
    n = header(f, 0x80, all, bssid);
    memset(f + n, 0, 12);
    f[n + 8] = 100;
    f[n + 10] = net ? 0x11 : 0x01;
    n += 12;
    n += put(f + n, 0, names[net], strlen(names[net]));
    if (net) n += put(f + n, 48, net == 1 ? rsn2 : rsn3, sizeof rsn2);
    if (net == 2) n += put(f + n, 244, &rsnx, 1);
    n = patch(f, n, p, len);
    event(SHZ_WLAN_EV_MGMT, f, n, 0, 2412);
}

static void auth_open(const uint8_t *p, size_t len)
{
    uint8_t f[64];
    size_t n = header(f, 0xb0, sta_mac, svc.sta.target.bssid);
    memcpy(f + n, "\0\0\2\0\0\0", 6);
    n = patch(f, n + 6, p, len);
    event(SHZ_WLAN_EV_MGMT, f, n, 0, 2412);
}

static void sae_commit(const uint8_t *p, size_t len)
{
    uint8_t f[512];
    size_t n = header(f, 0xb0, sta_mac, svc.sta.target.bssid), body;
    if (ap_live) wl_sae_free(&ap);
    wl_sae_init(&ap, rng, 0);
    ap_live = 1;
    if (wl_sae_start(&ap, 1, (const uint8_t *)"wpa3", 4, passphrase, 0, svc.sta.target.bssid, sta_mac)) return;
    f[n] = 3; f[n + 1] = 0; f[n + 2] = 1; f[n + 3] = 0; f[n + 4] = 126; f[n + 5] = 0;
    body = wl_sae_write_commit(&ap, 0, 0, f + n + 6, sizeof f - n - 6);
    n = patch(f, n + 6 + body, p, len);
    event(SHZ_WLAN_EV_MGMT, f, n, 0, 2412);
}

static void sae_confirm(const uint8_t *p, size_t len)
{
    uint8_t f[128];
    size_t n = header(f, 0xb0, sta_mac, svc.sta.target.bssid), body;
    if (!ap_live || !commit_seen_len) return;
    if (wl_sae_process_commit(&ap, commit_seen, commit_seen_len)) return;
    f[n] = 3; f[n + 1] = 0; f[n + 2] = 2; f[n + 3] = 0; f[n + 4] = 0; f[n + 5] = 0;
    body = wl_sae_write_confirm(&ap, f + n + 6, SAE_CONFIRM_LEN);
    n = patch(f, n + 6 + body, p, len);
    event(SHZ_WLAN_EV_MGMT, f, n, 0, 2412);
}

static void assoc_response(const uint8_t *p, size_t len)
{
    uint8_t f[64];
    size_t n = header(f, 0x10, sta_mac, svc.sta.target.bssid);
    memcpy(f + n, "\x11\0\0\0\1\xc0", 6);
    n = patch(f, n + 6, p, len);
    event(SHZ_WLAN_EV_MGMT, f, n, 0, 2412);
}

static void eapol_mic_of(uint8_t akm, const uint8_t kck[16], uint8_t *pdu, size_t n)
{
    uint8_t mic[32];
    const wl_vec v = { pdu, n };
    if (akm == WL_AKM_PSK) { wl_hmac_sha1(kck, 16, &v, 1, mic); }
    else wl_aes_cmac(kck, pdu, n, mic);
    memcpy(pdu + 81, mic, 16);
}

/* kind 0: message 1; 1: message 3; 2: group message 1. data is the plaintext key data of kinds 1 and 2. */
static void eapol(int kind, const uint8_t *p, size_t len)
{
    static uint8_t pdu[1400], plain[800], wrapped[808];
    wl_wpa *w = &svc.sta.wpa;
    const uint8_t akm = w->akm;
    const unsigned version = akm == WL_AKM_PSK ? 2 : akm == WL_AKM_PSK_SHA256 ? 3 : 0;
    unsigned info = version | 0x0080u;              /* ack */
    size_t n = 99, dlen = 0, klen = 0;
    const wl_ptk *ptk = kind == 2 ? &w->ptk : &w->tptk;
    memset(pdu, 0, sizeof pdu);
    pdu[0] = 2; pdu[1] = 3; pdu[4] = 2;
    pdu[9 + 7] = ++replay;                          /* replay counter */
    if (kind == 0) {
        info |= 0x0008u;                            /* pairwise */
        pdu[8] = 16;
        memset(pdu + 17, 0x5a, 32);                 /* ANonce */
    } else {
        mbedtls_nist_kw_context kw;
        size_t olen = 0;
        info |= 0x0100u | 0x0200u | 0x1000u;        /* mic, secure, encrypted */
        if (kind == 1) { info |= 0x0008u | 0x0040u; memcpy(pdu + 17, w->anonce, 32); pdu[8] = 16; }
        klen = len < sizeof plain - 16 ? len : sizeof plain - 16;
        memcpy(plain, p, klen);
        if (klen < 16 || klen % 8) { plain[klen++] = 0xdd; while (klen < 16 || klen % 8) plain[klen++] = 0; }
        mbedtls_nist_kw_init(&kw);
        if (!mbedtls_nist_kw_setkey(&kw, MBEDTLS_CIPHER_ID_AES, ptk->kek, 128, 1) &&
            !mbedtls_nist_kw_wrap(&kw, MBEDTLS_KW_MODE_KW, plain, klen, wrapped, &olen, sizeof wrapped))
            dlen = olen;
        mbedtls_nist_kw_free(&kw);
        if (dlen) memcpy(pdu + n, wrapped, dlen);
    }
    pdu[5] = (uint8_t)(info >> 8);
    pdu[6] = (uint8_t)info;
    pdu[97] = (uint8_t)(dlen >> 8);
    pdu[98] = (uint8_t)dlen;
    n += dlen;
    pdu[2] = (uint8_t)((n - 4) >> 8);
    pdu[3] = (uint8_t)(n - 4);
    if (kind == 0) n = patch(pdu, n, p, len);
    else eapol_mic_of(akm, ptk->kck, pdu, n);
    event(SHZ_WLAN_EV_EAPOL, pdu, n, kind == 2 ? SHZ_WLAN_RX_DECRYPTED : 0, 2412);
}

/* ------------------------------------------------------------------ */
static void connect_to(unsigned net)
{
    wlipc_connect c;
    memset(&c, 0, sizeof c);
    wl_copy_str(c.profile, sizeof c.profile, names[net]);
    request(WLIPC_CONNECT, 0, (const uint8_t *)&c, sizeof c);
}

static void setup_store(void)
{
    unsigned i;
    wl_svc_init(&svc, &sops, &radio, sta_mac, 1, 0);
    for (i = 0; i < 3; ++i) {
        char xml[1024];
        static uint8_t big[WL_STORE_MAX];
        wl_profile p;
        size_t n, before = store_len;
        memset(&p, 0, sizeof p);
        wl_copy_str(p.name, sizeof p.name, names[i]);
        p.net.ssid_len = (uint8_t)strlen(names[i]);
        memcpy(p.net.ssid, names[i], p.net.ssid_len);
        p.net.security = (uint8_t)i;
        if (i) wl_copy_str(p.net.passphrase, sizeof p.net.passphrase, passphrase);
        p.autoconnect = 1;
        n = wl_profile_write(&p, xml, sizeof xml, 1);
        store_len = 0;                                   /* keep the newest store */
        request(WLIPC_PROFILE_SET, 1, (const uint8_t *)xml, (uint32_t)n);
        if (!store_len) store_len = before;
        (void)big;
    }
    if (svc.count != 3 || !store_len) abort();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int ready;
    if (!ready) { setup_store(); ready = 1; }
    rng_state = 1;
    now_ms = 1000;
    replay = 0;
    commit_seen_len = 0;
    top_state = 0;
    wl_svc_init(&svc, &sops, &radio, sta_mac, 1, now_ms);
    while (size >= 3) {
        const unsigned kind = data[0] % K_COUNT;
        size_t len = data[1] | (size_t)data[2] << 8;
        uint8_t *p;
        data += 3;
        size -= 3;
        if (len > size) len = size;
        p = malloc(len ? len : 1);                        /* exactly sized */
        if (len) memcpy(p, data, len);
        data += len;
        size -= len;
        switch (kind) {
        case K_EVENT:
            if (len >= 4) event(p[0] % 6, p + 4, len - 4, p[1] & 1, 2412 + p[2]);
            break;
        case K_BEACON: beacon(len ? p[0] % 3 : 0, len ? p + 1 : p, len ? len - 1 : 0); break;
        case K_AUTH: auth_open(p, len); break;
        case K_ASSOC: assoc_response(p, len); break;
        case K_MSG1: eapol(0, p, len); break;
        case K_MSG3: if (svc.sta.wpa.have_tptk) eapol(1, p, len); break;
        case K_GROUP1: if (svc.sta.wpa.done) eapol(2, p, len); break;
        case K_TICK:
            now_ms += len >= 2 ? (uint64_t)(p[0] | p[1] << 8) : 100;
            wl_svc_tick(&svc, now_ms);
            break;
        case K_REQUEST: if (len >= 2) request(p[0] % 16, p[1], p + 2, (uint32_t)(len - 2)); break;
        case K_PROFILE: {
            wl_profile prof;
            char out[2048];
            if (!wl_profile_parse((const char *)p, len, &prof)) {
                wl_profile again;
                const size_t n = wl_profile_write(&prof, out, sizeof out, 1);
                /* what is stored must load again as the same network */
                if (n && !prof.key_omitted && !prof.net.hidden &&
                    (wl_profile_parse(out, n, &again) || again.net.ssid_len != prof.net.ssid_len ||
                     memcmp(again.net.ssid, prof.net.ssid, prof.net.ssid_len) || again.net.security != prof.net.security))
                    abort();
            }
            break;
        }
        case K_BSS: {
            static wl_bss b;
            wl_bss_parse(p, len, 2412, -40, &b);
            break;
        }
        case K_MGMT:
            /* any management subtype from the joined access point: deauth, disassoc, action (SA Query), MME */
            if (len >= 2) {
                uint8_t f[600];
                const size_t n = header(f, p[0] & 0xf0, p[1] & 2 ? sta_mac : (const uint8_t *)"\xff\xff\xff\xff\xff\xff",
                                        svc.sta.target.bssid);
                const size_t body = len - 2 < sizeof f - n ? len - 2 : sizeof f - n;
                memcpy(f + n, p + 2, body);
                event(SHZ_WLAN_EV_MGMT, f, n + body, p[1] & 1, 2412);
            }
            break;
        case K_CONNECT: connect_to(len ? p[0] % 3 : 0); break;
        case K_SAE_COMMIT: sae_commit(p, len); break;
        case K_SAE_CONFIRM: sae_confirm(p, len); break;
        default: break;
        }
        free(p);
        if (svc.sta.state > top_state) top_state = svc.sta.state;
    }
    if (getenv("WL_FUZZ_STATE")) fprintf(stderr, "furthest state %d, final %d\n", top_state, svc.sta.state);
    wl_sta_reset(&svc.sta);
    if (ap_live) { wl_sae_free(&ap); ap_live = 0; }
    return 0;
}
