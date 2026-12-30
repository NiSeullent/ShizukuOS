/* SPDX-License-Identifier: GPL-2.0-only
 * Interface between the 802.11 core (wlan_core.c) and radio drivers (nic_iwx.c, nic_wlansim.c).
 * The user-space side is abi/shz_wlan.h.
 *
 * Driver contract:
 *  - match()/probe() as in nic.h. probe() leaves the device quiet when it returns non-zero; if it failed for a reason the
 *    user can fix (missing firmware file), it says so through wlan_set_status() first.
 *  - Every op, and poll(), is called with the net lock held, so a driver needs no lock of its own. An op may wait for the
 *    device by polling its own rings with nic_udelay(), bounded to 2 s in total; it must not sleep.
 *  - Frames are 802.11 frames starting at the frame control field, without FCS. The core builds data frames.
 *  - tx(frame, len, protect): with protect != 0 the frame has the Protected bit set and NO cipher header; the driver or
 *    the hardware adds the CCMP header and MIC using the key set_key() installed (pairwise for unicast receivers).
 *  - up->rx(): deliver every management frame and every data frame addressed to us or group-addressed. For a protected
 *    frame the driver/hardware has decrypted, remove the CCMP header and MIC, set WLAN_RX_DECRYPTED and give the 48-bit
 *    packet number in pn (the core does replay protection). Protected data frames that could not be decrypted are
 *    dropped by the driver. Protected management frames that the hardware did not decrypt are passed up unchanged.
 *  - scan() is asynchronous: beacons and probe responses arrive through up->rx(), then up->scan_done().
 *  - join() tunes to the BSS and keeps the radio there for authentication and association; assoc() follows a successful
 *    association; leave() removes the station and all keys and is safe in any state.
 */
#ifndef K64_WLAN_H
#define K64_WLAN_H
#include "nic.h"
#include "../abi/shz_wlan.h"

#define WLAN_RX_DECRYPTED SHZ_WLAN_RX_DECRYPTED

typedef struct {
    uint32_t flags;             /* WLAN_RX_* */
    uint16_t freq_mhz;
    int8_t rssi_dbm;
    uint64_t pn;                /* valid with WLAN_RX_DECRYPTED */
    uint8_t key_index;          /* key id of the decrypted frame */
} wlan_rx_info_t;

typedef struct {
    void (*rx)(const uint8_t *frame, uint32_t len, const wlan_rx_info_t *info);
    void (*scan_done)(int status);
    void (*link_lost)(void);
} wlan_up_t;

typedef struct {
    const char *name;                                    /* pci_claim() owner and shz_wlan_info.driver */
    int (*match)(const pci_dev_t *d);
    int (*probe)(const pci_dev_t *d, uint8_t mac[6]);
    int (*radio)(int on);
    int (*scan)(const shz_wlan_scan *req);
    int (*join)(const shz_wlan_join *bss);
    int (*assoc)(const shz_wlan_assoc *a);
    int (*set_key)(const shz_wlan_key *key);
    int (*leave)(void);
    int (*tx)(const uint8_t *frame, uint32_t len, int protect);
    unsigned (*poll)(const wlan_up_t *up);               /* drain the receive ring and notifications */
} wlan_ops_t;

extern const wlan_ops_t wlan_ops_iwx;                    /* nic_iwx.c */

/* One line about the radio for shz_wlan_info.status (wlan_core.c). */
void wlan_set_status(const char *text);
#endif
