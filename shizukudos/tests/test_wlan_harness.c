/* SPDX-License-Identifier: GPL-2.0-only
 * The WLAN service logic (wlan_svc.c and below) as a host process, so that the reference access point written in
 * Python (wlan_ref_ap.py) can talk to it. Built by run_wlan_host.py with ASan/UBSan.
 *
 * stdin, one command each:   u8 kind, u32 length, payload
 *   'E' u32 type, u32 flags, u16 freq, i8 rssi, frame          an event of the radio
 *   'T' u64 now_ms                                             time passes
 *   'R' u32 op, u32 arg, payload                               a request of wlanapi.dll
 *   'A' u32 op, u32 sender_flags, u32 sender_integrity         may this sender ask that? -> 'A' u8
 * stdout, same framing, any number per command, then one 'D':
 *   'O' u32 op, data      a radio operation      'N' wlipc_notify      'P' u32 error, u32 reason, payload
 *   'S' the profile store                        'D' u32 sta_state */
#include <stdio.h>
#include <stdlib.h>
#include "wlan_svc.h"

static uint64_t now_ms;

static void out(int kind, const void *a, size_t an, const void *b, size_t bn)
{
    uint8_t h[5];
    const uint32_t n = (uint32_t)(an + bn);
    h[0] = (uint8_t)kind;
    memcpy(h + 1, &n, 4);
    fwrite(h, 1, 5, stdout);
    if (an) fwrite(a, 1, an, stdout);
    if (bn) fwrite(b, 1, bn, stdout);
}

static int radio_op(void *c, uint32_t op, const void *in, uint32_t len) { (void)c; out('O', &op, 4, in, len); return 0; }
static void unused_event(void *c, int e, uint32_t r) { (void)c; (void)e; (void)r; }
static int rng(void *c, unsigned char *p, size_t n)
{
    static FILE *f;
    (void)c;
    if (!f) f = fopen("/dev/urandom", "rb");
    return f && fread(p, 1, n, f) == n ? 0 : -1;
}

static const char *store_path;
static int load(void *c, uint8_t *buf, size_t cap, size_t *len)
{
    FILE *f = store_path ? fopen(store_path, "rb") : 0;
    (void)c;
    if (!f) return -1;
    *len = fread(buf, 1, cap, f);
    fclose(f);
    return 0;
}
static int save(void *c, const uint8_t *buf, size_t len)
{
    FILE *f;
    (void)c;
    out('S', buf, len, 0, 0);
    if (!store_path) return 0;
    f = fopen(store_path, "wb");
    if (!f) return -1;
    fwrite(buf, 1, len, f);
    fclose(f);
    return 0;
}
static void notify(void *c, const wlipc_notify *n) { (void)c; out('N', n, sizeof *n, 0, 0); }
static void logline(void *c, const char *t) { (void)c; fprintf(stderr, "%s\n", t); }

static int get(void *p, size_t n) { return fread(p, 1, n, stdin) == n; }

int main(int argc, char **argv)
{
    static wl_svc svc;
    static const uint8_t mac[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
    const wl_svc_ops sops = { 0, load, save, notify, logline };
    const wl_sta_ops radio = { 0, radio_op, rng, unused_event };
    static uint8_t rsp[WLIPC_MAX];
    store_path = argc > 1 ? argv[1] : 0;
    wl_svc_init(&svc, &sops, &radio, mac, 1, now_ms);
    for (;;) {
        uint8_t kind, *buf;
        uint32_t len, state;
        if (!get(&kind, 1) || !get(&len, 4) || len > 70000) break;
        buf = malloc(len ? len : 1);                  /* exactly sized, so ASan sees any overread */
        if (len && !get(buf, len)) break;
        if (kind == 'E' && len >= 11) {
            shz_wlan_event *e = calloc(1, sizeof *e);
            memcpy(&e->type, buf, 4);
            memcpy(&e->flags, buf + 4, 4);
            memcpy(&e->freq_mhz, buf + 8, 2);
            e->rssi_dbm = (int8_t)buf[10];
            e->len = len - 11 <= SHZ_WLAN_FRAME_MAX ? len - 11 : 0;
            memcpy(e->data, buf + 11, e->len);
            wl_svc_event(&svc, e, now_ms);
            free(e);
        } else if (kind == 'T' && len == 8) {
            memcpy(&now_ms, buf, 8);
            wl_svc_tick(&svc, now_ms);
        } else if (kind == 'R' && len >= 8) {
            uint32_t op, arg, n = 0, reason = 0, err, h[2];
            memcpy(&op, buf, 4);
            memcpy(&arg, buf + 4, 4);
            err = wl_svc_request(&svc, op, arg, buf + 8, len - 8, rsp, sizeof rsp - sizeof(wlipc_hdr), &n, &reason,
                                 "test radio", "harness", now_ms);
            h[0] = err;
            h[1] = reason;
            out('P', h, 8, rsp, n);
        }
        else if (kind == 'A' && len == 12) {
            uint32_t a[3];
            uint8_t ok;
            memcpy(a, buf, 12);
            ok = (uint8_t)wl_svc_allowed(a[0], a[1], a[2]);
            out('A', &ok, 1, 0, 0);
        }
        free(buf);
        state = (uint32_t)svc.sta.state;
        out('D', &state, 4, 0, 0);
        fflush(stdout);
    }
    wl_sta_reset(&svc.sta);
    wl_wipe(&svc, sizeof svc);
    return 0;
}
