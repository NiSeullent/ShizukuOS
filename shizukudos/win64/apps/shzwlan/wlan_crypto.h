/* SPDX-License-Identifier: GPL-2.0-only
 * Primitives of WPA2/WPA3-Personal on Mbed TLS. All functions return 0 on success. */
#ifndef SHZ_WLAN_CRYPTO_H
#define SHZ_WLAN_CRYPTO_H
#include "wlan_util.h"

typedef struct { const void *p; size_t n; } wl_vec;

/* The system random number generator (NtShzRandom in the service). Signature of mbedtls f_rng: 0 on success. */
typedef int (*wl_rng_fn)(void *ctx, unsigned char *buf, size_t n);

int wl_hmac_sha1(const uint8_t *key, size_t klen, const wl_vec *v, unsigned nv, uint8_t out[20]);
int wl_hmac_sha256(const uint8_t *key, size_t klen, const wl_vec *v, unsigned nv, uint8_t out[32]);
/* PSK = PBKDF2-HMAC-SHA1(passphrase, ssid, 4096, 256 bits) */
int wl_psk_from_passphrase(const char *pass, const uint8_t *ssid, size_t ssid_len, uint8_t psk[32]);
/* IEEE 802.11 12.7.1.2 PRF (HMAC-SHA1) */
int wl_prf_sha1(const uint8_t *key, size_t klen, const char *label, const uint8_t *data, size_t dlen, uint8_t *out, size_t olen);
/* IEEE 802.11 12.7.1.6.2 KDF-SHA256; olen in bytes */
int wl_kdf_sha256(const uint8_t *key, size_t klen, const char *label, const uint8_t *ctx, size_t clen, uint8_t *out, size_t olen);
/* RFC 3394 unwrap with a 128-bit key; inlen is a multiple of 8, at least 24; writes inlen - 8 bytes. Fails on a bad
 * integrity value. */
int wl_aes_unwrap(const uint8_t kek[16], const uint8_t *in, size_t inlen, uint8_t *out);
int wl_aes_cmac(const uint8_t key[16], const uint8_t *data, size_t len, uint8_t out[16]);
#endif
