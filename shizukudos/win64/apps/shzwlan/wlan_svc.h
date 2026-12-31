/* SPDX-License-Identifier: GPL-2.0-only
 * What the service decides: saved profiles, automatic (re)connection, the requests of wlanapi.dll and notifications.
 * Portable (no OS calls); the caller serialises all entry points. */
#ifndef SHZ_WLAN_SVC_H
#define SHZ_WLAN_SVC_H
#include "wlan_ipc.h"
#include "wlan_profile.h"

#define WL_PROFILES_MAX 32u
#define WL_STORE_MAX 65536u                       /* SHZ_WLAN_STORE_MAX */

typedef struct {
    void *ctx;
    int (*load)(void *ctx, uint8_t *buf, size_t cap, size_t *len);    /* the profile store; 0 ok */
    int (*save)(void *ctx, const uint8_t *buf, size_t len);
    void (*notify)(void *ctx, const wlipc_notify *n);
    void (*log)(void *ctx, const char *text);                          /* never carries key material */
} wl_svc_ops;

typedef struct {
    wl_profile p;
    uint32_t fails;
    uint64_t not_before;
} wl_saved;

typedef struct {
    wl_svc_ops ops;
    wl_sta sta;
    wl_saved profiles[WL_PROFILES_MAX];                                 /* in preference order */
    unsigned count;
    uint8_t radio_on, autoconf, manual_hold;
    uint64_t now;

    /* the connection being made or held */
    char cur_name[WL_PROFILE_NAME_MAX];
    uint32_t cur_mode;
    uint8_t cur_security, cur_temporary;
    wl_net cur_net_id;                                                  /* SSID and security only, no secrets */
    uint32_t last_reason;
    uint8_t connected_once;                                             /* this profile was up: reconnect it first */

    char again[WL_PROFILE_NAME_MAX];                                    /* reconnect after a lost link */
    unsigned again_tries;
    uint64_t again_at;

    uint64_t next_auto;
    uint32_t idle_ms;                                                   /* growing pause between idle scans */
    unsigned hidden_cursor;
    uint8_t scanned;                                                    /* a scan finished since the last decision */
    uint8_t store[WL_STORE_MAX];
} wl_svc;

void wl_svc_init(wl_svc *v, const wl_svc_ops *ops, const wl_sta_ops *radio, const uint8_t mac[6], int radio_on, uint64_t now);
void wl_svc_event(wl_svc *v, const shz_wlan_event *ev, uint64_t now);
void wl_svc_tick(wl_svc *v, uint64_t now);
/* May the sender of a request (the kernel's shz_port_msg sender fields) make it? Never a sandboxed program or one the
 * account system does not vouch for. Looking is open to every other program; changing anything (connecting, profiles,
 * radio) needs at least medium integrity, which is what signed-in users and system programs have. No request returns a
 * saved key, whoever asks. */
int wl_svc_allowed(uint32_t opcode, uint32_t sender_flags, uint32_t sender_integrity);
/* One IPC request. Returns the Win32 error; *reason receives a WLAN_REASON_CODE; out/outlen the response payload. */
uint32_t wl_svc_request(wl_svc *v, uint32_t opcode, uint32_t arg, const uint8_t *in, uint32_t inlen, uint8_t *out,
                        uint32_t cap, uint32_t *outlen, uint32_t *reason, const char *status_line, const char *driver,
                        uint64_t now);
#endif
