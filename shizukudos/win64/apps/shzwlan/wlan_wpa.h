/* SPDX-License-Identifier: GPL-2.0-only
 * RSNA supplicant: the EAPOL-Key 4-way handshake and group key handshake (IEEE 802.11-2020 12.7) for CCMP-128 with
 * AKM 2 (PSK), 6 (PSK-SHA256) and 8 (SAE), including IGTK for protected management frames.
 *
 * Reinstallation protection: a pairwise, group or integrity group key that is already installed is never installed
 * again (so no packet number is ever reset), message 3 and group message 1 need a replay counter higher than the last
 * one that carried a good MIC, and nothing from an unauthenticated message 1 replaces keys in use. */
#ifndef SHZ_WLAN_WPA_H
#define SHZ_WLAN_WPA_H
#include "wlan_crypto.h"
#include "wlan_ie.h"
#include "../../../abi/shz_wlan.h"

#define WL_EAPOL_MAX 1024u
#define WL_KEYDATA_MAX 768u

typedef struct {
    void *ctx;
    int (*send)(void *ctx, const uint8_t *pdu, size_t len);       /* 0 ok */
    int (*set_key)(void *ctx, const shz_wlan_key *key);           /* 0 ok */
    wl_rng_fn rng;
    void *rng_ctx;
} wl_wpa_ops;

typedef struct { uint8_t kck[16], kek[16], tk[16]; } wl_ptk;

typedef struct {
    wl_wpa_ops ops;
    uint8_t akm;                        /* WL_AKM_PSK, _PSK_SHA256 or _SAE */
    uint8_t mfp;
    uint8_t aa[6], spa[6];
    uint8_t pmk[32];
    uint8_t own_ie[2 * WL_ELEM_MAX];    /* RSNE [RSNXE] exactly as sent in the association request */
    size_t own_ie_len;
    uint8_t ap_rsne[WL_ELEM_MAX], ap_rsnxe[WL_ELEM_MAX];   /* exactly as in beacon / probe response */
    size_t ap_rsne_len, ap_rsnxe_len;

    uint8_t anonce[32], snonce[32];
    wl_ptk tptk, ptk;
    uint8_t have_tptk, have_ptk, have_snonce, done;
    uint8_t replay[8], replay_valid;

    /* what is installed in the driver now */
    uint8_t tk_in[16], tk_set;
    uint8_t gtk_in[4][16], gtk_set[4];
    uint8_t igtk_in[2][16], igtk_set[2];
    /* copy of the current IGTK for the BIP check of group addressed management frames */
    uint8_t igtk_index;                 /* 4 or 5; 0: none */
    uint64_t igtk_ipn;                  /* highest packet number accepted */

    uint8_t msg1_count;                 /* message 1 seen again and again: the passphrase is probably wrong */
    uint8_t transition_disable;         /* WPA3 Transition Disable KDE bitmap */
} wl_wpa;

enum {
    WL_WPA_DROPPED = 0,                 /* ignored: not ours, replayed, bad MIC */
    WL_WPA_SENT2,                       /* message 2 sent */
    WL_WPA_COMPLETED,                   /* first message 3 accepted: keys installed, open the port */
    WL_WPA_RESENT4,                     /* retransmitted message 3 answered; nothing reinstalled */
    WL_WPA_REKEYED,                     /* group key handshake done */
    WL_WPA_FAILED = -1                  /* the handshake must be abandoned (downgrade, malformed data, driver error) */
};

void wl_wpa_start(wl_wpa *w, const wl_wpa_ops *ops, uint8_t akm, int mfp, const uint8_t aa[6], const uint8_t spa[6],
                  const uint8_t pmk[32], const uint8_t *own_ie, size_t own_ie_len,
                  const uint8_t *ap_rsne, size_t ap_rsne_len, const uint8_t *ap_rsnxe, size_t ap_rsnxe_len);
void wl_wpa_stop(wl_wpa *w);            /* wipes all key material */
int wl_wpa_rx(wl_wpa *w, const uint8_t *pdu, size_t len, int was_protected);
/* BIP-CMAC-128 check of a group addressed robust management frame (complete frame, MME last): 0 accept. */
int wl_wpa_bip_check(wl_wpa *w, const uint8_t *frame, size_t len);
/* PTK = first 384 bits; exposed for the known-answer test. akm selects PRF-SHA1 (PSK) or KDF-SHA256. */
int wl_wpa_derive_ptk(uint8_t akm, const uint8_t pmk[32], const uint8_t aa[6], const uint8_t spa[6],
                      const uint8_t anonce[32], const uint8_t snonce[32], wl_ptk *out);
#endif
