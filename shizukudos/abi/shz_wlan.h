/* SPDX-License-Identifier: GPL-2.0-only
 * Wi-Fi control ABI between Kernel64 (kernel64/wlan_core.c) and the user-space WLAN service (shzwlan.exe).
 *
 * The kernel only moves frames and keys. Everything that parses over-the-air management data (beacons, probe responses,
 * authentication, association, EAPOL, SAE) runs in the service, so a malformed frame from a stranger reaches no kernel
 * parser beyond the fixed 802.11 data header.
 *
 *   NtShzWlan(op, void *buffer, ULONG length, PULONG returned)   (syscall 0x95)
 *
 * Every structure is little-endian, naturally aligned and starts with nothing but its own fields; `length` must be at
 * least the structure size. All ops except INFO require the caller to have opened the interface (one owner at a time,
 * released when the owner process exits) and to be the WLAN service (SHZWLAN.EXE of the system image, started by
 * shzlaunchd), an elevated or system token, or any unrestricted program on a development boot without accounts.
 */
#ifndef SHZ_WLAN_ABI_H
#define SHZ_WLAN_ABI_H
#include <stdint.h>

#define SHZ_WLAN_ABI_VERSION 1u
#define SHZ_WLAN_SYSCALL 0x95u

enum {
    SHZ_WLAN_OP_INFO = 1,      /* out: shz_wlan_info (STATUS_NO_SUCH_DEVICE when there is no radio) */
    SHZ_WLAN_OP_OPEN = 2,      /* claim the control interface */
    SHZ_WLAN_OP_SCAN = 3,      /* in: shz_wlan_scan. Results arrive as MGMT events, then SCAN_DONE */
    SHZ_WLAN_OP_EVENT = 4,     /* in: uint32_t timeout_ms at offset 0; out: shz_wlan_event. STATUS_TIMEOUT when none */
    SHZ_WLAN_OP_JOIN = 5,      /* in: shz_wlan_join: tune to the BSS before authentication */
    SHZ_WLAN_OP_TX_MGMT = 6,   /* in: a complete 802.11 management frame, without FCS */
    SHZ_WLAN_OP_TX_EAPOL = 7,  /* in: an EAPOL PDU; sent to the joined BSSID, encrypted once a pairwise key is set */
    SHZ_WLAN_OP_ASSOC = 8,     /* in: shz_wlan_assoc: association succeeded */
    SHZ_WLAN_OP_SET_KEY = 9,   /* in: shz_wlan_key */
    SHZ_WLAN_OP_SET_PORT = 10, /* in: uint32_t authorized: 1 opens the data port (link up, DHCP starts) */
    SHZ_WLAN_OP_LEAVE = 11,    /* drop keys and association; link down */
    SHZ_WLAN_OP_RADIO = 12,    /* in: uint32_t on */
    /* The service's saved profiles, one opaque record that the kernel keeps on the installed system volume in a directory
     * no program can open (programs on an installed system cannot write files there themselves). Both need the interface
     * to be open. STATUS_NOT_SUPPORTED: there is no installed volume, nothing persists. */
    SHZ_WLAN_OP_STORE_LOAD = 13, /* out: the record; STATUS_OBJECT_NAME_NOT_FOUND when none was saved */
    SHZ_WLAN_OP_STORE_SAVE = 14  /* in: the record (1 .. SHZ_WLAN_STORE_MAX bytes), replaced atomically */
};
#define SHZ_WLAN_STORE_MAX 65536u


enum { SHZ_WLAN_DOWN = 0, SHZ_WLAN_IDLE, SHZ_WLAN_SCANNING, SHZ_WLAN_JOINED, SHZ_WLAN_ASSOCIATED, SHZ_WLAN_CONNECTED };

typedef struct {
    uint32_t version;          /* SHZ_WLAN_ABI_VERSION */
    uint32_t size;             /* sizeof(shz_wlan_info) */
    uint32_t state;            /* SHZ_WLAN_* */
    uint32_t radio_on;
    uint8_t mac[6];
    uint8_t bssid[6];          /* zero unless joined */
    uint16_t freq_mhz;
    int8_t rssi_dbm;
    uint8_t owned;             /* some process has opened the interface */
    uint32_t tx_frames, rx_frames, tx_errors, rx_drops;
    char driver[24];           /* "iwx", "wlansim" */
    char status[64];           /* human-readable driver state, e.g. which firmware file is missing */
} shz_wlan_info;

#define SHZ_WLAN_SCAN_PASSIVE 1u
typedef struct {
    uint32_t flags;
    uint32_t ssid_len;         /* 0: broadcast scan; otherwise also probe for this (hidden) SSID */
    uint8_t ssid[32];
} shz_wlan_scan;

enum {
    SHZ_WLAN_EV_MGMT = 1,      /* data: 802.11 management frame (includes beacons and probe responses) */
    SHZ_WLAN_EV_SCAN_DONE = 2, /* status: 0 ok */
    SHZ_WLAN_EV_EAPOL = 3,     /* data: EAPOL PDU from the joined BSSID */
    SHZ_WLAN_EV_LINK_LOST = 4, /* the radio lost the BSS (beacon loss, firmware reset) */
    SHZ_WLAN_EV_OVERRUN = 5    /* events were dropped */
};
#define SHZ_WLAN_RX_DECRYPTED 1u /* the protected frame was already decrypted and its cipher header removed */
#define SHZ_WLAN_FRAME_MAX 2346u
typedef struct {
    uint32_t type;
    uint32_t len;              /* bytes of data[] */
    int32_t status;
    uint32_t flags;            /* SHZ_WLAN_RX_* */
    uint16_t freq_mhz;
    int8_t rssi_dbm;
    uint8_t pad;
    uint8_t data[SHZ_WLAN_FRAME_MAX];
} shz_wlan_event;

typedef struct {
    uint8_t bssid[6];
    uint16_t freq_mhz;
    uint16_t beacon_interval;  /* TU */
    uint8_t dtim_period;
    uint8_t ssid_len;
    uint8_t ssid[32];
} shz_wlan_join;

typedef struct {
    uint16_t aid;
    uint16_t capability;
    uint8_t qos;               /* the AP accepted WMM */
    uint8_t mfp;               /* management frame protection negotiated */
    uint8_t pad[2];
} shz_wlan_assoc;

enum { SHZ_WLAN_KEY_PAIRWISE = 1, SHZ_WLAN_KEY_GROUP = 2, SHZ_WLAN_KEY_IGTK = 3 };
enum { SHZ_WLAN_CIPHER_CCMP = 4, SHZ_WLAN_CIPHER_BIP_CMAC = 6 }; /* IEEE 802.11 cipher suite type numbers */
typedef struct {
    uint8_t type;              /* SHZ_WLAN_KEY_* */
    uint8_t index;             /* key id 0..5 */
    uint8_t cipher;            /* SHZ_WLAN_CIPHER_* */
    uint8_t key_len;           /* 16 */
    uint8_t key[32];
    uint8_t rsc[8];            /* receive sequence counter, little-endian packet number */
} shz_wlan_key;

#endif
