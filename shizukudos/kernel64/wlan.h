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
 *  - A hardware de-aggregated A-MSDU delivered as several frames with one packet number: set WLAN_RX_AMSDU_SUBFRAME on
 *    every frame after the first, or the core takes them for replays.
 *  - The core checks packet numbers per key and TID and refuses older ones, so a driver that receives A-MPDUs must
 *    deliver them in order.
 *  - tx() may be called from inside poll(), through up->rx() (the IP stack answers ARP and ICMP at once).
 *    up->link_lost() is only recorded and acted upon after poll() returns, so it is safe to call from anywhere in it.
 *  - scan() is asynchronous: beacons and probe responses arrive through up->rx(), then up->scan_done().
 *  - join() tunes to the BSS and keeps the radio there for authentication and association; assoc() follows a successful
 *    association; leave() removes the station and all keys and is safe in any state.
 */
#ifndef K64_WLAN_H
#define K64_WLAN_H
#include "nic.h"
#include "../abi/shz_wlan.h"

#define WLAN_RX_DECRYPTED SHZ_WLAN_RX_DECRYPTED
#define WLAN_RX_AMSDU_SUBFRAME 0x100u   /* not the first frame made out of one hardware A-MSDU: repeats the packet number */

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
extern const wlan_ops_t wlan_ops_wlansim;                /* nic_wlansim.c: test radio, boot flag shz.wlansim */

/* One line about the radio for shz_wlan_info.status (wlan_core.c). */
void wlan_set_status(const char *text);

/* ---- between nic_core.c and wlan_core.c (not for drivers) ---- */
void wlan_attach(const wlan_ops_t *ops, const uint8_t mac[6]);   /* a radio probed successfully */
void wlan_probe_failed(const char *driver);              /* a radio matched but did not start */
int wlan_present(void);
void wlan_note_launchd(const process_t *launchd);        /* autorun.c: who may start the WLAN service */
int nic_radio_present(void);                             /* a radio is on the bus; does not initialise anything */
int wlan_link_up(void);                                  /* port authorized */
void wlan_get_mac(uint8_t mac[6]);
int wlan_send_eth(const uint8_t *frame, uint32_t len);   /* net lock held */
unsigned wlan_poll(void);                                /* net lock held; frames go to nic_wlan_deliver() */
void nic_wlan_deliver(const uint8_t *frame, uint32_t len);
void nic_wlan_port_closed(void);
#endif
