/* SPDX-License-Identifier: GPL-2.0-only
 * WPA3-Personal SAE (IEEE 802.11-2020 12.4), group 19 (NIST P-256), station side: password element by hash-to-element
 * (12.4.4.2.3) or hunting-and-pecking (12.4.4.2.2), commit, confirm. */
#ifndef SHZ_WLAN_SAE_H
#define SHZ_WLAN_SAE_H
#include "wlan_crypto.h"
#include "mbedtls/bignum.h"
#include "mbedtls/ecp.h"

#define SAE_GROUP 19u
#define SAE_PRIME_LEN 32u
#define SAE_TOKEN_MAX 253u
/* commit body after the status code: group, [token], scalar, element, [token container] */
#define SAE_COMMIT_MAX (2u + SAE_TOKEN_MAX + 32u + 64u + 3u)
#define SAE_CONFIRM_LEN 34u

typedef struct {
    mbedtls_ecp_group grp;
    mbedtls_ecp_point pwe, own_elem, peer_elem;
    mbedtls_mpi rand, own_scalar, peer_scalar;
    wl_rng_fn rng;
    void *rng_ctx;
    uint8_t h2e, have_commit, have_keys;
    uint16_t send_confirm;
    uint8_t kck[32], pmk[32], pmkid[16];
} wl_sae;

void wl_sae_init(wl_sae *s, wl_rng_fn rng, void *rng_ctx);
void wl_sae_free(wl_sae *s);            /* wipes every secret */

/* Derives the password element and fresh commit values. 0 ok. */
int wl_sae_start(wl_sae *s, int h2e, const uint8_t *ssid, size_t ssid_len, const char *password, const char *identifier,
                 const uint8_t own_mac[6], const uint8_t peer_mac[6]);
/* Test hook (published vectors): replaces the random commit values by the given ones. */
int wl_sae_set_commit_values(wl_sae *s, const uint8_t rnd[32], const uint8_t mask[32]);
/* Commit body after the status code. token may be 0. Returns the length, or 0 on error. */
size_t wl_sae_write_commit(wl_sae *s, const uint8_t *token, size_t token_len, uint8_t *out, size_t cap);
/* The peer's commit body after the status code: 0 keys derived; -1 invalid (ignore the frame). */
int wl_sae_process_commit(wl_sae *s, const uint8_t *body, size_t len);
/* Extracts the anti-clogging token of a status-76 body. Returns its length, 0 when there is none. */
size_t wl_sae_parse_token(const uint8_t *body, size_t len, int h2e, uint8_t *token, size_t cap);
/* Confirm body after the status code (send-confirm, confirm). Returns SAE_CONFIRM_LEN, or 0 on error. */
size_t wl_sae_write_confirm(wl_sae *s, uint8_t *out, size_t cap);
/* 0 when the peer's confirm verifies (constant time). */
int wl_sae_check_confirm(wl_sae *s, const uint8_t *body, size_t len);

/* Exposed for the known-answer tests: affine password element as X || Y. */
int wl_sae_export_pwe(wl_sae *s, uint8_t xy[64]);
int wl_sae_pt(const uint8_t *ssid, size_t ssid_len, const char *password, const char *identifier, uint8_t xy[64],
              wl_rng_fn rng, void *rng_ctx);
#endif
