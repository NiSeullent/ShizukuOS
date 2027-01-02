/* SPDX-License-Identifier: GPL-2.0-only
 * See smb_crypto.h. MD4 follows RFC 1320.
 */
#include "smb_crypto.h"
#include <mbedtls/aes.h>
#include <mbedtls/ccm.h>
#include <mbedtls/cipher.h>
#include <mbedtls/cmac.h>
#include <mbedtls/gcm.h>
#include <mbedtls/md.h>
#include <mbedtls/md5.h>
#include <mbedtls/sha512.h>

#define ROL(x, s) ((x) << (s) | (x) >> (32 - (s)))

static void md4_block(uint32_t h[4], const uint8_t *p)
{
    static const uint8_t order2[16] = { 0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15 };
    static const uint8_t order3[16] = { 0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15 };
    static const uint8_t s1[4] = { 3, 7, 11, 19 }, s2[4] = { 3, 5, 9, 13 }, s3[4] = { 3, 9, 11, 15 };
    uint32_t x[16], a = h[0], b = h[1], c = h[2], d = h[3], t;
    unsigned i;
    for (i = 0; i < 16; ++i) x[i] = smb_le32(p + 4 * i);
    for (i = 0; i < 16; ++i) {
        t = a + ((b & c) | (~b & d)) + x[i];
        a = d; d = c; c = b; b = ROL(t, s1[i & 3]);
    }
    for (i = 0; i < 16; ++i) {
        t = a + ((b & c) | (b & d) | (c & d)) + x[order2[i]] + 0x5a827999u;
        a = d; d = c; c = b; b = ROL(t, s2[i & 3]);
    }
    for (i = 0; i < 16; ++i) {
        t = a + (b ^ c ^ d) + x[order3[i]] + 0x6ed9eba1u;
        a = d; d = c; c = b; b = ROL(t, s3[i & 3]);
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
}

void smbc_md4(const void *data, size_t n, uint8_t out[16])
{
    uint32_t h[4] = { 0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u };
    const uint8_t *p = (const uint8_t *)data;
    uint8_t tail[128];
    size_t rest, blocks, i;
    for (i = 0; i + 64 <= n; i += 64) md4_block(h, p + i);
    rest = n - i;
    memset(tail, 0, sizeof tail);
    if (rest) memcpy(tail, p + i, rest);
    tail[rest] = 0x80;
    blocks = rest + 9 > 64 ? 2 : 1;
    smb_p64(tail + blocks * 64 - 8, (uint64_t)n * 8);
    for (i = 0; i < blocks; ++i) md4_block(h, tail + 64 * i);
    for (i = 0; i < 4; ++i) smb_p32(out + 4 * i, h[i]);
    smb_wipe(tail, sizeof tail);
}

void smbc_rc4(const uint8_t key[16], const uint8_t *in, uint8_t *out, size_t n)
{
    uint8_t s[256], t;
    unsigned i, j = 0, a = 0, b = 0;
    size_t k;
    for (i = 0; i < 256; ++i) s[i] = (uint8_t)i;
    for (i = 0; i < 256; ++i) {
        j = (j + s[i] + key[i & 15]) & 255;
        t = s[i]; s[i] = s[j]; s[j] = t;
    }
    for (k = 0; k < n; ++k) {
        a = (a + 1) & 255;
        b = (b + s[a]) & 255;
        t = s[a]; s[a] = s[b]; s[b] = t;
        out[k] = in[k] ^ s[(s[a] + s[b]) & 255];
    }
    smb_wipe(s, sizeof s);
}

static int hmac(mbedtls_md_type_t type, const uint8_t key[16], const smb_blob *parts, unsigned count, uint8_t *out)
{
    mbedtls_md_context_t c;
    unsigned i;
    int rc;
    mbedtls_md_init(&c);
    rc = mbedtls_md_setup(&c, mbedtls_md_info_from_type(type), 1);
    if (!rc) rc = mbedtls_md_hmac_starts(&c, key, 16);
    for (i = 0; !rc && i < count; ++i)
        if (parts[i].n) rc = mbedtls_md_hmac_update(&c, (const unsigned char *)parts[i].p, parts[i].n);
    if (!rc) rc = mbedtls_md_hmac_finish(&c, out);
    mbedtls_md_free(&c);
    return rc ? -1 : 0;
}

int smbc_hmac_md5(const uint8_t key[16], const smb_blob *parts, unsigned count, uint8_t out[16])
{
    return hmac(MBEDTLS_MD_MD5, key, parts, count, out);
}

int smbc_md5(const smb_blob *parts, unsigned count, uint8_t out[16])
{
    mbedtls_md5_context c;
    unsigned i;
    int rc;
    mbedtls_md5_init(&c);
    rc = mbedtls_md5_starts(&c);
    for (i = 0; !rc && i < count; ++i)
        if (parts[i].n) rc = mbedtls_md5_update(&c, (const unsigned char *)parts[i].p, parts[i].n);
    if (!rc) rc = mbedtls_md5_finish(&c, out);
    mbedtls_md5_free(&c);
    return rc ? -1 : 0;
}

int smbc_hmac_sha256(const uint8_t key[16], const void *data, size_t n, uint8_t out[32])
{
    const smb_blob p = { data, n };
    return hmac(MBEDTLS_MD_SHA256, key, &p, 1, out);
}

int smbc_sha512(const smb_blob *parts, unsigned count, uint8_t out[64])
{
    mbedtls_sha512_context c;
    unsigned i;
    int rc;
    mbedtls_sha512_init(&c);
    rc = mbedtls_sha512_starts(&c, 0);
    for (i = 0; !rc && i < count; ++i)
        if (parts[i].n) rc = mbedtls_sha512_update(&c, (const unsigned char *)parts[i].p, parts[i].n);
    if (!rc) rc = mbedtls_sha512_finish(&c, out);
    mbedtls_sha512_free(&c);
    return rc ? -1 : 0;
}

int smbc_aes_cmac(const uint8_t key[16], const void *data, size_t n, uint8_t out[16])
{
    return mbedtls_cipher_cmac(mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_ECB), key, 128,
                               (const unsigned char *)data, n, out) ? -1 : 0;
}

int smbc_kdf(const uint8_t key[16], const void *label, size_t label_len, const void *context, size_t context_len, uint8_t out[16])
{
    uint8_t counter[4] = { 0, 0, 0, 1 }, zero = 0, bits[4] = { 0, 0, 0, 128 }, mac[32];
    const smb_blob parts[5] = { { counter, 4 }, { label, label_len }, { &zero, 1 }, { context, context_len }, { bits, 4 } };
    if (hmac(MBEDTLS_MD_SHA256, key, parts, 5, mac)) return -1;
    memcpy(out, mac, 16);
    smb_wipe(mac, sizeof mac);
    return 0;
}

int smbc_seal(int cipher, const uint8_t key[16], const uint8_t *nonce, const void *aad, size_t aad_len, const uint8_t *in,
              uint8_t *out, size_t n, uint8_t tag[16])
{
    int rc;
    if (cipher == SMBC_AES128_GCM) {
        mbedtls_gcm_context g;
        mbedtls_gcm_init(&g);
        rc = mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 128);
        if (!rc) rc = mbedtls_gcm_crypt_and_tag(&g, MBEDTLS_GCM_ENCRYPT, n, nonce, 12, (const unsigned char *)aad, aad_len, in, out, 16, tag);
        mbedtls_gcm_free(&g);
    } else if (cipher == SMBC_AES128_CCM) {
        mbedtls_ccm_context c;
        mbedtls_ccm_init(&c);
        rc = mbedtls_ccm_setkey(&c, MBEDTLS_CIPHER_ID_AES, key, 128);
        if (!rc) rc = mbedtls_ccm_encrypt_and_tag(&c, n, nonce, 11, (const unsigned char *)aad, aad_len, in, out, tag, 16);
        mbedtls_ccm_free(&c);
    } else rc = -1;
    return rc ? -1 : 0;
}

int smbc_open(int cipher, const uint8_t key[16], const uint8_t *nonce, const void *aad, size_t aad_len, const uint8_t *in,
              uint8_t *out, size_t n, const uint8_t tag[16])
{
    int rc;
    if (cipher == SMBC_AES128_GCM) {
        mbedtls_gcm_context g;
        mbedtls_gcm_init(&g);
        rc = mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 128);
        if (!rc) rc = mbedtls_gcm_auth_decrypt(&g, n, nonce, 12, (const unsigned char *)aad, aad_len, tag, 16, in, out);
        mbedtls_gcm_free(&g);
    } else if (cipher == SMBC_AES128_CCM) {
        mbedtls_ccm_context c;
        mbedtls_ccm_init(&c);
        rc = mbedtls_ccm_setkey(&c, MBEDTLS_CIPHER_ID_AES, key, 128);
        if (!rc) rc = mbedtls_ccm_auth_decrypt(&c, n, nonce, 11, (const unsigned char *)aad, aad_len, in, out, tag, 16);
        mbedtls_ccm_free(&c);
    } else rc = -1;
    return rc ? -1 : 0;
}
