/* SPDX-License-Identifier: GPL-2.0-only
 * Protocol between wlanapi.dll (and nothing else) and the WLAN service, over the port WLIPC_PORT (docs/SERVICES.md).
 * A request is a port call whose type is the WLIPC_* number and whose data is wlipc_hdr plus payload; the reply has the
 * same shape. WLIPC_SUBSCRIBE carries the send right of a port of the client's own in handles[0]; the service then sends
 * it WLIPC_NOTIFY messages (data: wlipc_notify). Who is asking comes from the sender fields the kernel fills in
 * (wl_svc_allowed), never from the data. Strings are UTF-8 and NUL terminated. Local, same build: only the magic. */
#ifndef SHZ_WLAN_IPC_H
#define SHZ_WLAN_IPC_H
#include <stdint.h>

#define WLIPC_PORT "shz.wlan"
#define WLIPC_NOTIFY 100u                /* port message type of a notification */
#define WLIPC_TIMEOUT_MS 20000u          /* covers the service being started by the first request */
#define WLIPC_MAGIC 0x314c4c57u          /* "WLL1" */
#define WLIPC_MAX 65536u                 /* largest message, header included */
#define WLIPC_NAME 256u
#define WLIPC_NETWORKS_MAX 96u

typedef struct {
    uint32_t magic;
    uint32_t op;                         /* request: WLIPC_*; response: Win32 error */
    uint32_t length;                     /* bytes after this header */
    uint32_t arg;                        /* request: op specific; response: WLAN_REASON_CODE */
} wlipc_hdr;

enum {
    WLIPC_INFO = 1,                      /* -> wlipc_info */
    WLIPC_SCAN,                          /* wlipc_ssid (len 0: broadcast) */
    WLIPC_NETWORKS,                      /* -> wlipc_network[] */
    WLIPC_PROFILE_LIST,                  /* -> wlipc_profile_name[] */
    WLIPC_PROFILE_SET,                   /* arg: overwrite; XML text */
    WLIPC_PROFILE_GET,                   /* name -> XML text (no key material) */
    WLIPC_PROFILE_DELETE,                /* name */
    WLIPC_PROFILE_POSITION,              /* arg: position; name */
    WLIPC_CONNECT,                       /* wlipc_connect [XML text for a temporary profile] */
    WLIPC_DISCONNECT,
    WLIPC_QUERY_CONNECTION,              /* -> wlipc_connection */
    WLIPC_RADIO_SET,                     /* arg: on */
    WLIPC_AUTOCONF_SET,                  /* arg: enabled */
    WLIPC_SUBSCRIBE                      /* handles[0] = notification port -> ok */
};

typedef struct {
    uint8_t mac[6];
    uint8_t radio_on, iface_state;       /* WLAN_INTERFACE_STATE */
    uint8_t autoconf, pad[3];
    char driver[24];
    char status[64];                     /* the driver's status line */
} wlipc_info;

typedef struct { uint8_t len, ssid[32], pad[3]; } wlipc_ssid;

#define WLIPC_NET_CONNECTED 1u
#define WLIPC_NET_HAS_PROFILE 2u
typedef struct {
    uint8_t ssid_len, ssid[32];
    uint8_t security;                    /* 0 open, 1 WPA2-Personal, 2 WPA3-Personal, 3 unsupported */
    uint8_t bss_count, quality;
    int8_t rssi;
    uint8_t flags, transition;           /* transition: WPA3 network that also offers WPA2 */
    uint16_t freq_mhz;
    uint32_t reason;                     /* why not connectable (0: connectable) */
    char profile[WLIPC_NAME];            /* profile for this network, or "" */
} wlipc_network;

typedef struct { char name[WLIPC_NAME]; } wlipc_profile_name;

typedef struct {
    uint32_t mode;                       /* WLAN_CONNECTION_MODE */
    uint8_t has_bssid, bssid[6], pad;
    wlipc_ssid ssid;                     /* len 0: from the profile */
    char profile[WLIPC_NAME];
} wlipc_connect;

typedef struct {
    uint32_t iface_state;                /* WLAN_INTERFACE_STATE */
    uint32_t mode;
    uint8_t radio_on, security, quality, mfp;
    int32_t rssi;
    uint32_t freq_mhz;
    uint8_t bssid[6], pad[2];
    wlipc_ssid ssid;
    uint32_t last_reason;                /* reason of the last failed attempt or lost link */
    char profile[WLIPC_NAME];
} wlipc_connection;

typedef struct {
    uint32_t source;                     /* WLAN_NOTIFICATION_SOURCE_ACM or _MSM */
    uint32_t code;
    uint32_t reason;
    uint32_t mode;
    uint8_t secure, pad[3];
    wlipc_ssid ssid;
    char profile[WLIPC_NAME];
} wlipc_notify;

#endif
