/* SPDX-License-Identifier: GPL-2.0-only
 * Service logic (see wlan_svc.h). */
#include "wlan_svc.h"
#include "../../../abi/shz_port.h"

/* Win32 error values used in responses */
#define E_OK 0u
#define E_ACCESS 5u
#define E_NOT_ENOUGH_MEMORY 8u
#define E_NOT_SUPPORTED 50u
#define E_INVALID 87u
#define E_BUSY 170u
#define E_ALREADY_EXISTS 183u
#define E_NOT_FOUND 1168u
#define E_BAD_PROFILE 1206u
#define E_INVALID_STATE 5023u

/* WLAN_NOTIFICATION_SOURCE_* and codes (wlanapi.h) */
#define SRC_ACM 0x08u
#define SRC_MSM 0x10u
enum { ACM_SCAN_COMPLETE = 7, ACM_SCAN_FAIL = 8, ACM_CONNECTION_START = 9, ACM_CONNECTION_COMPLETE = 10,
       ACM_CONNECTION_ATTEMPT_FAIL = 11, ACM_PROFILE_CHANGE = 15, ACM_DISCONNECTING = 20, ACM_DISCONNECTED = 21 };
#define MSM_RADIO_STATE_CHANGE 7u

/* WLAN_CONNECTION_MODE */
#define MODE_PROFILE 0u
#define MODE_TEMPORARY 1u
#define MODE_AUTO 4u

#define IDLE_FIRST_MS 5000u
#define IDLE_MAX_MS 30000u
#define AGAIN_TRIES 8u

static void say(wl_svc *v, const char *text) { if (v->ops.log) v->ops.log(v->ops.ctx, text); }

static void notify(wl_svc *v, uint32_t source, uint32_t code, uint32_t reason)
{
    wlipc_notify n;
    memset(&n, 0, sizeof n);
    n.source = source;
    n.code = code;
    n.reason = reason;
    n.mode = v->cur_mode;
    n.secure = v->cur_security != WL_SEC_OPEN;
    n.ssid.len = v->cur_net_id.ssid_len;
    memcpy(n.ssid.ssid, v->cur_net_id.ssid, 32);
    wl_copy_str(n.profile, sizeof n.profile, v->cur_name);
    if (v->ops.notify) v->ops.notify(v->ops.ctx, &n);
}

static int find_profile(const wl_svc *v, const char *name)
{
    unsigned i;
    for (i = 0; i < v->count; ++i) if (!strcmp(v->profiles[i].p.name, name)) return (int)i;
    return -1;
}

/* ------------------------------------------------------------------ the store */
static const char store_magic[8] = { 'S', 'H', 'Z', 'W', 'L', 'A', 'N', '1' };

static int store_save(wl_svc *v)
{
    size_t n = 12;
    unsigned i;
    uint32_t count = 0;
    int r;
    for (i = 0; i < v->count; ++i) {
        size_t k;
        if (n + 4 + 1 >= sizeof v->store) break;
        k = wl_profile_write(&v->profiles[i].p, (char *)v->store + n + 4, sizeof v->store - n - 4, 1);
        if (!k) return -1;
        memcpy(v->store + n, &k, 4);
        n += 4 + k;
        ++count;
    }
    memcpy(v->store, store_magic, 8);
    memcpy(v->store + 8, &count, 4);
    r = v->ops.save ? v->ops.save(v->ops.ctx, v->store, n) : -1;
    wl_wipe(v->store, n);
    return r;
}

static void store_load(wl_svc *v)
{
    size_t len = 0, off = 12;
    uint32_t count, i, k;
    if (!v->ops.load || v->ops.load(v->ops.ctx, v->store, sizeof v->store, &len)) return;
    if (len >= 12 && len <= sizeof v->store && !memcmp(v->store, store_magic, 8)) {
        memcpy(&count, v->store + 8, 4);
        for (i = 0; i < count && v->count < WL_PROFILES_MAX && len - off >= 4; ++i) {
            wl_saved *s = &v->profiles[v->count];
            memcpy(&k, v->store + off, 4);
            off += 4;
            if (k > len - off) break;
            memset(s, 0, sizeof *s);
            if (!wl_profile_parse((const char *)v->store + off, k, &s->p) && !s->p.key_omitted &&
                find_profile(v, s->p.name) < 0)
                ++v->count;
            off += k;
        }
    }
    wl_wipe(v->store, sizeof v->store);
}

/* ------------------------------------------------------------------ connecting */
static void set_current(wl_svc *v, const wl_profile *p, uint32_t mode)
{
    wl_copy_str(v->cur_name, sizeof v->cur_name, p->name);
    v->cur_mode = mode;
    v->cur_security = p->net.security;
    v->cur_temporary = mode == MODE_TEMPORARY;
    memset(&v->cur_net_id, 0, sizeof v->cur_net_id);
    v->cur_net_id.ssid_len = p->net.ssid_len;
    memcpy(v->cur_net_id.ssid, p->net.ssid, 32);
    v->cur_net_id.security = p->net.security;
}

static int begin(wl_svc *v, const wl_profile *p, uint32_t mode, const uint8_t *bssid)
{
    wl_net net = p->net;
    int r;
    if (bssid) { net.have_bssid = 1; memcpy(net.bssid, bssid, 6); }
    if (v->sta.state != WL_STA_IDLE) wl_sta_disconnect(&v->sta);
    set_current(v, p, mode);
    v->connected_once = 0;
    notify(v, SRC_ACM, ACM_CONNECTION_START, 0);
    r = wl_sta_connect(&v->sta, &net, v->now);
    wl_wipe(&net, sizeof net);
    if (r) {
        v->last_reason = WL_REASON_PROFILE_NOT_COMPATIBLE;
        notify(v, SRC_ACM, ACM_CONNECTION_COMPLETE, v->last_reason);
    }
    return r;
}

/* Is there a fresh access point this profile could join? */
static int visible(const wl_svc *v, const wl_profile *p)
{
    unsigned i;
    for (i = 0; i < v->sta.bss_count; ++i) {
        const wl_bss *b = &v->sta.bss[i];
        uint8_t a, m, h;
        if (v->now - b->seen_ms <= WL_BSS_FRESH_MS && b->ssid_len == p->net.ssid_len &&
            !memcmp(b->ssid, p->net.ssid, b->ssid_len) && wl_bss_compatible(&p->net, b, &a, &m, &h))
            return 1;
    }
    return 0;
}

static void idle_scan(wl_svc *v)
{
    /* directed probes for hidden networks, one per round */
    unsigned i;
    for (i = 0; i < v->count; ++i) {
        const wl_saved *s = &v->profiles[(v->hidden_cursor + i) % v->count];
        if (s->p.net.hidden && s->p.autoconnect) {
            v->hidden_cursor = (v->hidden_cursor + i + 1) % v->count;
            wl_sta_scan(&v->sta, s->p.net.ssid, s->p.net.ssid_len, v->now);
            return;
        }
    }
    wl_sta_scan(&v->sta, 0, 0, v->now);
}

static int wants_auto(const wl_svc *v)
{
    unsigned i;
    if (v->again[0]) return 1;
    for (i = 0; i < v->count; ++i) if (v->profiles[i].p.autoconnect) return 1;
    return 0;
}

static void auto_connect(wl_svc *v)
{
    unsigned i;
    if (!v->radio_on || !v->autoconf || v->manual_hold || v->sta.state != WL_STA_IDLE || v->sta.scanning ||
        v->now < v->next_auto || !wants_auto(v))
        return;
    if (v->again[0]) {                                                   /* the network we just lost comes first */
        const int k = find_profile(v, v->again);
        if (k < 0 || v->again_tries >= AGAIN_TRIES) v->again[0] = 0;
        else if (v->now < v->again_at) return;
        else if (visible(v, &v->profiles[k].p)) {
            ++v->again_tries;
            begin(v, &v->profiles[k].p, MODE_AUTO, 0);
            return;
        }
    }
    for (i = 0; i < v->count; ++i) {                                     /* preference order; the SME picks the signal */
        const wl_saved *s = &v->profiles[i];
        if (s->p.autoconnect && v->now >= s->not_before && visible(v, &s->p)) {
            begin(v, &s->p, MODE_AUTO, 0);
            return;
        }
    }
    if (v->scanned) {                                                    /* looked, found nothing: back off */
        v->scanned = 0;
        v->next_auto = v->now + v->idle_ms;
        v->idle_ms = v->idle_ms * 2 < IDLE_MAX_MS ? v->idle_ms * 2 : IDLE_MAX_MS;
        if (v->again[0]) ++v->again_tries;
        return;
    }
    v->next_auto = v->now + 100;
    idle_scan(v);
}

static void reset_auto(wl_svc *v)
{
    unsigned i;
    v->idle_ms = IDLE_FIRST_MS;
    v->next_auto = v->now;
    v->scanned = 0;
    for (i = 0; i < v->count; ++i) { v->profiles[i].fails = 0; v->profiles[i].not_before = 0; }
}

static uint64_t backoff_ms(uint32_t fails) { return (uint64_t)(fails >= 7 ? 60 : 1u << (fails ? fails - 1 : 0)) * 1000; }

static void sta_event(wl_svc *v, int ev, uint32_t reason)
{
    const int k = find_profile(v, v->cur_name);
    switch (ev) {
    case WL_EV_SCAN_COMPLETE: v->scanned = 1; notify(v, SRC_ACM, ACM_SCAN_COMPLETE, 0); break;
    case WL_EV_SCAN_FAIL: v->scanned = 1; notify(v, SRC_ACM, ACM_SCAN_FAIL, reason); break;
    case WL_EV_CONNECTED:
        say(v, "shzwlan: connected");
        v->last_reason = 0;
        v->connected_once = 1;
        v->again[0] = 0;
        v->again_tries = 0;
        v->idle_ms = IDLE_FIRST_MS;
        if (k >= 0) { v->profiles[k].fails = 0; v->profiles[k].not_before = 0; }
        notify(v, SRC_ACM, ACM_CONNECTION_COMPLETE, 0);
        break;
    case WL_EV_CONNECT_FAILED:
        if (reason == WL_REASON_SUCCESS) { notify(v, SRC_ACM, ACM_DISCONNECTED, 0); break; }   /* given up by request */
        say(v, reason == WL_REASON_PSK_MISMATCH_SUSPECTED ? "shzwlan: connect failed: wrong passphrase suspected"
                                                          : "shzwlan: connect failed");
        v->last_reason = reason;
        if (k >= 0 && !v->cur_temporary) {
            wl_saved *s = &v->profiles[k];
            if (s->fails < 1000) ++s->fails;
            /* a wrong passphrase does not get better by hammering the access point */
            s->not_before = v->now + (reason == WL_REASON_PSK_MISMATCH_SUSPECTED ? 60000ull * (s->fails < 10 ? s->fails : 10)
                                                                                 : backoff_ms(s->fails));
        }
        if (v->again[0]) v->again_at = v->now + backoff_ms(v->again_tries + 1);
        v->next_auto = v->now + 1000;
        notify(v, SRC_ACM, ACM_CONNECTION_ATTEMPT_FAIL, reason);
        notify(v, SRC_ACM, ACM_CONNECTION_COMPLETE, reason);
        break;
    case WL_EV_DISCONNECTED:
        v->last_reason = reason;
        if (reason != WL_REASON_SUCCESS) {
            say(v, "shzwlan: link lost");
            if (!v->cur_temporary) {
                wl_copy_str(v->again, sizeof v->again, v->cur_name);
                v->again_tries = 0;
                v->again_at = v->now + 1000;
                v->next_auto = v->now + 1000;
            }
        }
        notify(v, SRC_ACM, ACM_DISCONNECTED, reason);
        break;
    case WL_EV_TRANSITION_DISABLE:
        /* the network says it is WPA3 only: stop allowing the WPA2 fallback for it */
        if ((reason & 1) && k >= 0 && v->profiles[k].p.net.security == WL_SEC_WPA3SAE && v->profiles[k].p.net.transition) {
            v->profiles[k].p.net.transition = 0;
            store_save(v);
        }
        break;
    default: break;
    }
}

/* wl_sta_ops.event goes through the service; the other operations to the caller's radio. */
typedef struct { wl_sta_ops radio; wl_svc *svc; } bridge_t;
static bridge_t bridge;                                                  /* one service per process */

static int br_op(void *ctx, uint32_t o, const void *in, uint32_t len) { (void)ctx; return bridge.radio.op(bridge.radio.ctx, o, in, len); }
static int br_rng(void *ctx, unsigned char *buf, size_t n) { (void)ctx; return bridge.radio.rng(bridge.radio.ctx, buf, n); }
static void br_event(void *ctx, int ev, uint32_t reason) { (void)ctx; sta_event(bridge.svc, ev, reason); }

void wl_svc_init(wl_svc *v, const wl_svc_ops *ops, const wl_sta_ops *radio, const uint8_t mac[6], int radio_on, uint64_t now)
{
    const wl_sta_ops mine = { 0, br_op, br_rng, br_event };
    memset(v, 0, sizeof *v);
    v->ops = *ops;
    v->now = now;
    v->radio_on = radio_on != 0;
    v->autoconf = 1;
    v->idle_ms = IDLE_FIRST_MS;
    v->next_auto = now;
    bridge.radio = *radio;
    bridge.svc = v;
    wl_sta_init(&v->sta, &mine, mac);
    store_load(v);
}

void wl_svc_event(wl_svc *v, const shz_wlan_event *ev, uint64_t now)
{
    v->now = now;
    wl_sta_event(&v->sta, ev, now);
}

void wl_svc_tick(wl_svc *v, uint64_t now)
{
    v->now = now;
    wl_sta_tick(&v->sta, now);
    auto_connect(v);
}

/* ------------------------------------------------------------------ requests */
static uint8_t iface_state(const wl_svc *v)
{
    switch (v->sta.state) {              /* WLAN_INTERFACE_STATE */
    case WL_STA_CONNECTED: return 1;
    case WL_STA_ASSOC: return 5;
    case WL_STA_CONNECT_SCAN: return 6;
    case WL_STA_AUTH: case WL_STA_SAE_COMMIT: case WL_STA_SAE_CONFIRM: case WL_STA_HANDSHAKE: return 7;
    default: return 4;
    }
}

static uint8_t quality(int rssi)
{
    const int q = 2 * (rssi + 100);
    return (uint8_t)(q < 0 ? 0 : q > 100 ? 100 : q);
}

/* A NUL terminated name inside the request, or 0. */
static const char *name_arg(const uint8_t *in, uint32_t len)
{
    uint32_t i;
    for (i = 0; i < len && i < WLIPC_NAME; ++i)
        if (!in[i]) return i ? (const char *)in : 0;
    return 0;
}

static uint32_t list_networks(wl_svc *v, uint8_t *out, uint32_t cap, uint32_t *outlen)
{
    wlipc_network *list = (wlipc_network *)out;
    unsigned n = 0, i, j, k;
    for (i = 0; i < v->sta.bss_count; ++i) {
        const wl_bss *b = &v->sta.bss[i];
        const int sec = wl_bss_security(b);
        wlipc_network *e;
        if (!b->ssid_len || v->now - b->seen_ms > WL_BSS_FRESH_MS) continue;
        for (j = 0; j < n; ++j)
            if (list[j].ssid_len == b->ssid_len && list[j].security == sec && !memcmp(list[j].ssid, b->ssid, b->ssid_len)) break;
        if (j == n) {
            if (n >= WLIPC_NETWORKS_MAX || (n + 1) * sizeof *list > cap) continue;
            e = &list[n++];
            memset(e, 0, sizeof *e);
            e->ssid_len = b->ssid_len;
            memcpy(e->ssid, b->ssid, b->ssid_len);
            e->security = (uint8_t)sec;
            e->rssi = b->rssi;
            e->quality = quality(b->rssi);
            e->freq_mhz = b->freq;
            e->reason = sec == WL_SEC_UNSUPPORTED ? WL_REASON_NETWORK_NOT_COMPATIBLE : 0;
        }
        e = &list[j];
        if (e->bss_count < 255) ++e->bss_count;
        if (b->rssi > e->rssi) { e->rssi = b->rssi; e->quality = quality(b->rssi); e->freq_mhz = b->freq; }
        if (sec == WL_SEC_WPA3SAE && (b->rsn.akm & (WL_AKM_PSK | WL_AKM_PSK_SHA256))) e->transition = 1;
    }
    for (j = 0; j < n; ++j) {
        wlipc_network *e = &list[j];
        for (k = 0; k < v->count; ++k) {
            const wl_net *net = &v->profiles[k].p.net;
            if (net->ssid_len != e->ssid_len || memcmp(net->ssid, e->ssid, e->ssid_len)) continue;
            if (net->security != e->security &&
                !(e->transition && net->security == WL_SEC_WPA2PSK) && !(net->security == WL_SEC_WPA3SAE && net->transition &&
                                                                        e->security == WL_SEC_WPA2PSK))
                continue;
            wl_copy_str(e->profile, sizeof e->profile, v->profiles[k].p.name);
            e->flags |= WLIPC_NET_HAS_PROFILE;
            break;
        }
        if (v->sta.state == WL_STA_CONNECTED && v->cur_net_id.ssid_len == e->ssid_len &&
            !memcmp(v->cur_net_id.ssid, e->ssid, e->ssid_len) &&
            wl_bss_security(&v->sta.target) == e->security)
            e->flags |= WLIPC_NET_CONNECTED;
    }
    *outlen = n * (uint32_t)sizeof *list;
    return E_OK;
}

static uint32_t profile_set(wl_svc *v, uint32_t overwrite, const uint8_t *in, uint32_t len, uint32_t *reason)
{
    wl_saved *s;
    wl_profile p, old;
    uint32_t rc = E_OK;
    int k, fresh = 0;
    while (len && !in[len - 1]) --len;
    *reason = wl_profile_parse((const char *)in, len, &p);
    if (*reason) return E_BAD_PROFILE;
    k = find_profile(v, p.name);
    if (k >= 0 && !overwrite) { rc = E_ALREADY_EXISTS; goto out; }
    if (p.key_omitted) {
        /* only the very same network keeps its key: a changed SSID or a weaker security needs the key again */
        const wl_net *o = k >= 0 ? &v->profiles[k].p.net : 0;
        if (!o || o->security != p.net.security || o->ssid_len != p.net.ssid_len || memcmp(o->ssid, p.net.ssid, o->ssid_len) ||
            (p.net.transition && !o->transition)) {
            *reason = WL_REASON_INVALID_PROFILE;
            rc = E_BAD_PROFILE;
            goto out;
        }
        memcpy(p.net.passphrase, o->passphrase, sizeof p.net.passphrase);
        memcpy(p.net.psk, o->psk, sizeof p.net.psk);
        p.net.have_psk = o->have_psk;
        p.key_omitted = 0;
    }
    /* WPA2 needs only the PSK: the passphrase itself is not kept */
    if (p.net.security == WL_SEC_WPA2PSK && !p.net.have_psk) {
        if (wl_psk_from_passphrase(p.net.passphrase, p.net.ssid, p.net.ssid_len, p.net.psk)) { rc = E_NOT_ENOUGH_MEMORY; goto out; }
        p.net.have_psk = 1;
    }
    if (p.net.security == WL_SEC_WPA2PSK) wl_wipe(p.net.passphrase, sizeof p.net.passphrase);
    if (k < 0) {
        if (v->count >= WL_PROFILES_MAX) { rc = E_NOT_ENOUGH_MEMORY; goto out; }
        k = (int)v->count++;
        fresh = 1;
    }
    s = &v->profiles[k];
    old = s->p;
    s->p = p;
    s->fails = 0;
    s->not_before = 0;
    if (store_save(v)) {
        if (fresh) { --v->count; wl_wipe(s, sizeof *s); } else s->p = old;
        rc = E_ACCESS;
    } else {
        v->next_auto = v->now;
        v->idle_ms = IDLE_FIRST_MS;
        notify(v, SRC_ACM, ACM_PROFILE_CHANGE, 0);
    }
    wl_wipe(&old, sizeof old);
out:
    wl_wipe(&p, sizeof p);
    return rc;
}

static uint32_t connect_request(wl_svc *v, const uint8_t *in, uint32_t len, uint32_t *reason)
{
    wlipc_connect c;
    wl_profile tmp;
    const wl_profile *p = 0;
    int k;
    unsigned i;
    if (len < sizeof c) return E_INVALID;
    memcpy(&c, in, sizeof c);
    c.profile[WLIPC_NAME - 1] = 0;
    if (c.ssid.len > 32) return E_INVALID;
    if (!v->radio_on) return E_INVALID_STATE;
    if (c.mode == MODE_PROFILE) {
        k = find_profile(v, c.profile);
        if (k < 0) return E_NOT_FOUND;
        p = &v->profiles[k].p;
    } else if (c.mode == MODE_TEMPORARY) {
        uint32_t xl = len - (uint32_t)sizeof c;
        while (xl && !in[sizeof c + xl - 1]) --xl;
        *reason = wl_profile_parse((const char *)in + sizeof c, xl, &tmp);
        if (!*reason && tmp.key_omitted) *reason = WL_REASON_INVALID_PROFILE;
        if (*reason) return E_BAD_PROFILE;
        p = &tmp;
    } else if (c.mode == 3u /* discovery_unsecure */) {
        memset(&tmp, 0, sizeof tmp);
        if (!c.ssid.len) return E_INVALID;
        tmp.net.ssid_len = c.ssid.len;
        memcpy(tmp.net.ssid, c.ssid.ssid, c.ssid.len);
        tmp.net.security = WL_SEC_OPEN;
        for (i = 0; i < c.ssid.len; ++i) tmp.name[i] = (char)(c.ssid.ssid[i] >= 0x20 && c.ssid.ssid[i] < 0x7f ? c.ssid.ssid[i] : '?');
        p = &tmp;
        c.mode = MODE_TEMPORARY;
    } else
        return E_NOT_SUPPORTED;
    v->manual_hold = 0;
    v->again[0] = 0;
    v->again_tries = 0;
    k = find_profile(v, p->name);
    if (k >= 0) { v->profiles[k].fails = 0; v->profiles[k].not_before = 0; }
    k = begin(v, p, c.mode, c.has_bssid ? c.bssid : 0);
    wl_wipe(&tmp, sizeof tmp);
    if (k) { *reason = WL_REASON_PROFILE_NOT_COMPATIBLE; return E_BAD_PROFILE; }
    return E_OK;
}

int wl_svc_allowed(uint32_t opcode, uint32_t sender_flags, uint32_t sender_integrity)
{
    if (sender_flags & (SHZ_PORT_SENDER_SANDBOXED | SHZ_PORT_SENDER_UNKNOWN)) return 0;
    switch (opcode) {
    case WLIPC_INFO: case WLIPC_NETWORKS: case WLIPC_PROFILE_LIST: case WLIPC_PROFILE_GET:
    case WLIPC_QUERY_CONNECTION: case WLIPC_SUBSCRIBE:
        return 1;
    default:
        return sender_integrity >= 0x2000u;
    }
}

uint32_t wl_svc_request(wl_svc *v, uint32_t opcode, uint32_t arg, const uint8_t *in, uint32_t inlen, uint8_t *out,
                        uint32_t cap, uint32_t *outlen, uint32_t *reason, const char *status_line, const char *driver,
                        uint64_t now)
{
    const char *name;
    unsigned i;
    int k;
    v->now = now;
    *outlen = 0;
    *reason = 0;
    switch (opcode) {
    case WLIPC_INFO: {
        wlipc_info r;
        if (cap < sizeof r) return E_INVALID;
        memset(&r, 0, sizeof r);
        memcpy(r.mac, v->sta.mac, 6);
        r.radio_on = v->radio_on;
        r.iface_state = iface_state(v);
        r.autoconf = v->autoconf;
        if (driver) wl_copy_str(r.driver, sizeof r.driver, driver);
        if (status_line) wl_copy_str(r.status, sizeof r.status, status_line);
        memcpy(out, &r, sizeof r);
        *outlen = sizeof r;
        return E_OK;
    }
    case WLIPC_SCAN: {
        wlipc_ssid s;
        if (inlen < sizeof s) return E_INVALID;
        memcpy(&s, in, sizeof s);
        if (s.len > 32) return E_INVALID;
        if (!v->radio_on) return E_INVALID_STATE;
        return wl_sta_scan(&v->sta, s.ssid, s.len, now) ? E_BUSY : E_OK;
    }
    case WLIPC_NETWORKS: return list_networks(v, out, cap, outlen);
    case WLIPC_PROFILE_LIST: {
        wlipc_profile_name *l = (wlipc_profile_name *)out;
        if (v->count * sizeof *l > cap) return E_INVALID;
        for (i = 0; i < v->count; ++i) { memset(&l[i], 0, sizeof *l); wl_copy_str(l[i].name, sizeof l[i].name, v->profiles[i].p.name); }
        *outlen = v->count * (uint32_t)sizeof *l;
        return E_OK;
    }
    case WLIPC_PROFILE_SET: return profile_set(v, arg, in, inlen, reason);
    case WLIPC_PROFILE_GET: {
        size_t n;
        if (!(name = name_arg(in, inlen))) return E_INVALID;
        if ((k = find_profile(v, name)) < 0) return E_NOT_FOUND;
        n = wl_profile_write(&v->profiles[k].p, (char *)out, cap, 0);       /* never with the key */
        if (!n) return E_NOT_ENOUGH_MEMORY;
        *outlen = (uint32_t)n + 1;
        return E_OK;
    }
    case WLIPC_PROFILE_DELETE:
        if (!(name = name_arg(in, inlen))) return E_INVALID;
        if ((k = find_profile(v, name)) < 0) return E_NOT_FOUND;
        if (v->sta.state != WL_STA_IDLE && !strcmp(v->cur_name, name) && !v->cur_temporary) wl_sta_disconnect(&v->sta);
        if (!strcmp(v->again, name)) v->again[0] = 0;
        for (i = (unsigned)k; i + 1 < v->count; ++i) v->profiles[i] = v->profiles[i + 1];
        wl_wipe(&v->profiles[--v->count], sizeof v->profiles[0]);
        if (store_save(v)) return E_ACCESS;
        notify(v, SRC_ACM, ACM_PROFILE_CHANGE, 0);
        return E_OK;
    case WLIPC_PROFILE_POSITION: {
        wl_saved moved;
        if (!(name = name_arg(in, inlen))) return E_INVALID;
        if ((k = find_profile(v, name)) < 0) return E_NOT_FOUND;
        if (arg >= v->count) return E_INVALID;
        moved = v->profiles[k];
        if ((uint32_t)k < arg) for (i = (unsigned)k; i < arg; ++i) v->profiles[i] = v->profiles[i + 1];
        else for (i = (unsigned)k; i > arg; --i) v->profiles[i] = v->profiles[i - 1];
        v->profiles[arg] = moved;
        wl_wipe(&moved, sizeof moved);
        return store_save(v) ? E_ACCESS : E_OK;
    }
    case WLIPC_CONNECT: return connect_request(v, in, inlen, reason);
    case WLIPC_DISCONNECT:
        v->manual_hold = 1;                                /* stay down until somebody connects again */
        v->again[0] = 0;
        if (v->sta.state != WL_STA_IDLE) {
            notify(v, SRC_ACM, ACM_DISCONNECTING, 0);
            wl_sta_disconnect(&v->sta);
        }
        return E_OK;
    case WLIPC_QUERY_CONNECTION: {
        wlipc_connection r;
        const wl_bss *b;
        if (cap < sizeof r) return E_INVALID;
        memset(&r, 0, sizeof r);
        r.iface_state = iface_state(v);
        r.radio_on = v->radio_on;
        r.mode = v->cur_mode;
        r.last_reason = v->last_reason;
        if (v->sta.state != WL_STA_IDLE) {
            r.security = v->cur_security == WL_SEC_OPEN ? WL_SEC_OPEN     /* a transition profile may have fallen back */
                         : v->sta.akm == WL_AKM_SAE ? WL_SEC_WPA3SAE : WL_SEC_WPA2PSK;
            r.mfp = v->sta.mfp;
            r.ssid.len = v->cur_net_id.ssid_len;
            memcpy(r.ssid.ssid, v->cur_net_id.ssid, 32);
            memcpy(r.bssid, v->sta.target.bssid, 6);
            r.freq_mhz = v->sta.target.freq;
            b = wl_sta_find_bss(&v->sta, v->sta.target.bssid);
            r.rssi = b ? b->rssi : v->sta.target.rssi;
            r.quality = quality(r.rssi);
            wl_copy_str(r.profile, sizeof r.profile, v->cur_name);
        }
        memcpy(out, &r, sizeof r);
        *outlen = sizeof r;
        return E_OK;
    }
    case WLIPC_RADIO_SET: {
        const uint32_t on = arg != 0;
        if (!on && v->sta.state != WL_STA_IDLE) wl_sta_disconnect(&v->sta);
        if (v->sta.ops.op(v->sta.ops.ctx, SHZ_WLAN_OP_RADIO, &on, sizeof on)) return E_INVALID_STATE;
        if (!on) { v->sta.scanning = 0; v->sta.bss_count = 0; }
        if ((uint8_t)on != v->radio_on) {
            v->radio_on = (uint8_t)on;
            if (on) reset_auto(v);
            v->again[0] = 0;
            notify(v, SRC_MSM, MSM_RADIO_STATE_CHANGE, 0);
        }
        return E_OK;
    }
    case WLIPC_AUTOCONF_SET:
        v->autoconf = arg != 0;
        if (v->autoconf) { v->manual_hold = 0; reset_auto(v); }
        return E_OK;
    default: return E_NOT_SUPPORTED;
    }
}
