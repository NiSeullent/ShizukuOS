/* SPDX-License-Identifier: GPL-2.0-only
 * The cryptography SMB and NTLMv2 need. MD5, SHA-256/512, HMAC, AES, CMAC, CCM and GCM are Mbed TLS (pinned, built by
 * win64/tools/smbcrypto.py); MD4 and RC4, which Mbed TLS 3 no longer has and NTLM requires, are here.
 */
#ifndef SMB_CRYPTO_H
#define SMB_CRYPTO_H
#include "smb_port.h"

typedef struct { const void *p; size_t n; } smb_blob;

void smbc_md4(const void *data, size_t n, uint8_t out[16]);
int smbc_md5(const smb_blob *parts, unsigned count, uint8_t out[16]);
void smbc_rc4(const uint8_t key[16], const uint8_t *in, uint8_t *out, size_t n);
int smbc_hmac_md5(const uint8_t key[16], const smb_blob *parts, unsigned count, uint8_t out[16]);
int smbc_hmac_sha256(const uint8_t key[16], const void *data, size_t n, uint8_t out[32]);
int smbc_sha512(const smb_blob *parts, unsigned count, uint8_t out[64]);
int smbc_aes_cmac(const uint8_t key[16], const void *data, size_t n, uint8_t out[16]);
/* SP800-108 KDF in counter mode with HMAC-SHA256, 128-bit output (MS-SMB2 3.1.4.2) */
int smbc_kdf(const uint8_t key[16], const void *label, size_t label_len, const void *context, size_t context_len, uint8_t out[16]);
#define SMBC_AES128_CCM 1
#define SMBC_AES128_GCM 2
/* nonce: 11 bytes for CCM, 12 for GCM; in and out may be the same buffer */
int smbc_seal(int cipher, const uint8_t key[16], const uint8_t *nonce, const void *aad, size_t aad_len, const uint8_t *in,
              uint8_t *out, size_t n, uint8_t tag[16]);
int smbc_open(int cipher, const uint8_t key[16], const uint8_t *nonce, const void *aad, size_t aad_len, const uint8_t *in,
              uint8_t *out, size_t n, const uint8_t tag[16]);
#endif
