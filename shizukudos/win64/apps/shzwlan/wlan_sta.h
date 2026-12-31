/* SPDX-License-Identifier: GPL-2.0-only
 * The station management entity: scanning, BSS table, open and SAE authentication, association, the RSNA handshakes,
 * protected management frames and SA Query. Portable: all I/O goes through wl_sta_ops (the service passes them to
 * NtShzWlan, the host tests to a simulated access point). Not reentrant: one caller at a time. */
#ifndef SHZ_WLAN_STA_H
#define SHZ_WLAN_STA_H
#include "wlan_reason.h"
#include "wlan_sae.h"
#include "wlan_wpa.h"

#define WL_BSS_MAX 96
#define WL_BSS_FRESH_MS 45000u

enum { WL_SEC_OPEN = 0, WL_SEC_WPA2PSK = 1, WL_SEC_WPA3SAE = 2, WL_SEC_UNSUPPORTED = 3 };

enum { WL_STA_IDLE = 0, WL_STA_CONNECT_SCAN, WL_STA_AUTH, WL_STA_SAE_COMMIT, WL_STA_SAE_CONFIRM, WL_STA_ASSOC,
       WL_STA_HANDSHAKE, WL_STA_CONNECTED };

enum { WL_EV_SCAN_COMPLETE = 1, WL_EV_SCAN_FAIL, WL_EV_CONNECTED, WL_EV_CONNECT_FAILED, WL_EV_DISCONNECTED,
       WL_EV_TRANSITION_DISABLE };

typedef struct {
    uint8_t ssid[32];
    uint8_t ssid_len;
    uint8_t security;                   /* WL_SEC_* */
    uint8_t transition;                 /* WPA3 profile may fall back to WPA2-PSK */
    uint8_t hidden;
    char passphrase[64];
    uint8_t psk[32];                    /* WPA2: may be given instead of the passphrase */
    uint8_t have_psk;
    uint8_t bssid[6];
    uint8_t have_bssid;
} wl_net;

typedef struct {
    void *ctx;
    int (*op)(void *ctx, uint32_t op, const void *in, uint32_t len);   /* SHZ_WLAN_OP_*; 0 ok */
    wl_rng_fn rng;
    void (*event)(void *ctx, int event, uint32_t reason);
} wl_sta_ops;

typedef struct {
    wl_sta_ops ops;
    uint8_t mac[6];
    int state;
    int scanning;
    uint64_t scan_started, scan_deadline;
    wl_bss bss[WL_BSS_MAX];
    unsigned bss_count;

    /* the connection (attempt) */
    wl_net net;
    wl_bss target;                      /* frozen copy of the chosen BSS */
    uint8_t akm, mfp, h2e;
    uint8_t tried[8][6];
    unsigned tried_count, scans_left;
    uint32_t last_reason;
    uint64_t deadline, retry_at;        /* state timeout / retransmission */
    unsigned retries, token_rounds;
    int bad_confirm;
    wl_sae sae;
    int sae_live;
    uint8_t token[SAE_TOKEN_MAX];
    size_t token_len;
    uint8_t own_ie[2 * WL_ELEM_MAX];
    size_t own_ie_len;
    wl_wpa wpa;
    uint16_t aid, seq;
    /* SA Query */
    int sa_active;
    uint16_t sa_id;
    uint64_t sa_deadline, sa_next;
} wl_sta;

void wl_sta_init(wl_sta *s, const wl_sta_ops *ops, const uint8_t mac[6]);
void wl_sta_event(wl_sta *s, const shz_wlan_event *ev, uint64_t now);
void wl_sta_tick(wl_sta *s, uint64_t now);
/* ssid may be 0 (broadcast scan). 0 started or already running, -1 busy or failed. */
int wl_sta_scan(wl_sta *s, const uint8_t *ssid, unsigned ssid_len, uint64_t now);
/* 0 the attempt started (the result arrives as an event), -1 refused (bad parameters). */
int wl_sta_connect(wl_sta *s, const wl_net *net, uint64_t now);
void wl_sta_disconnect(wl_sta *s);
/* Forget a connection without telling the AP (radio off, link lost). */
void wl_sta_reset(wl_sta *s);

/* Security of an advertised BSS as a profile would name it, and whether net could use it. */
int wl_bss_security(const wl_bss *b);
int wl_bss_compatible(const wl_net *net, const wl_bss *b, uint8_t *akm, uint8_t *mfp, uint8_t *h2e);
const wl_bss *wl_sta_find_bss(const wl_sta *s, const uint8_t bssid[6]);
#endif
