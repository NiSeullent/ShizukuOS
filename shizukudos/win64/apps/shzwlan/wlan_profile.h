/* SPDX-License-Identifier: GPL-2.0-only
 * The Windows WLAN profile XML (http://www.microsoft.com/networking/WLAN/profile/v1), the subset used by Personal
 * networks: open, WPA2PSK and WPA3SAE with AES. The text comes from any local program and is parsed defensively. */
#ifndef SHZ_WLAN_PROFILE_H
#define SHZ_WLAN_PROFILE_H
#include "wlan_sta.h"

#define WL_PROFILE_NAME_MAX 256u
#define WL_PROFILE_XML_MAX 8192u

typedef struct {
    char name[WL_PROFILE_NAME_MAX];
    wl_net net;
    uint8_t autoconnect;
    uint8_t key_omitted;                /* <protected>true</protected> with no key: keep the stored one */
} wl_profile;

/* 0 ok, otherwise a WL_REASON_* */
uint32_t wl_profile_parse(const char *xml, size_t len, wl_profile *out);
/* with_key: 1 for the service's own store, 0 for callers. Returns the length, 0 when it does not fit. */
size_t wl_profile_write(const wl_profile *p, char *out, size_t cap, int with_key);
int wl_utf8_valid(const uint8_t *s, size_t n);
#endif
