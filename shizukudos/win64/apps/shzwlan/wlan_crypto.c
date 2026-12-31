/* SPDX-License-Identifier: GPL-2.0-only
 * HMAC, PBKDF2, the 802.11 PRF and KDF, AES key unwrap and AES-CMAC, on Mbed TLS. */
#include "wlan_crypto.h"
#include "mbedtls/md.h"
#include "mbedtls/pkcs5.h"
#include "mbedtls/nist_kw.h"
#include "mbedtls/cipher.h"
#include "mbedtls/cmac.h"

static int hmac(mbedtls_md_type_t t, const uint8_t *key, size_t klen, const wl_vec *v, unsigned nv, uint8_t *out)
{
    mbedtls_md_context_t c;
    unsigned i;
    int r;
    mbedtls_md_init(&c);
    r = mbedtls_md_setup(&c, mbedtls_md_info_from_type(t), 1);
    if (!r) r = mbedtls_md_hmac_starts(&c, key, klen);
    for (i = 0; !r && i < nv; ++i) if (v[i].n) r = mbedtls_md_hmac_update(&c, v[i].p, v[i].n);
    if (!r) r = mbedtls_md_hmac_finish(&c, out);
    mbedtls_md_free(&c);
    return r;
}

int wl_hmac_sha1(const uint8_t *key, size_t klen, const wl_vec *v, unsigned nv, uint8_t out[20])
{
    return hmac(MBEDTLS_MD_SHA1, key, klen, v, nv, out);
}

int wl_hmac_sha256(const uint8_t *key, size_t klen, const wl_vec *v, unsigned nv, uint8_t out[32])
{
    return hmac(MBEDTLS_MD_SHA256, key, klen, v, nv, out);
}

int wl_psk_from_passphrase(const char *pass, const uint8_t *ssid, size_t ssid_len, uint8_t psk[32])
{
    return mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA1, (const unsigned char *)pass, strlen(pass), ssid, ssid_len,
                                         4096, 32, psk);
}

int wl_prf_sha1(const uint8_t *key, size_t klen, const char *label, const uint8_t *data, size_t dlen, uint8_t *out, size_t olen)
{
    uint8_t h[20], i = 0;
    const uint8_t zero = 0;
    int r = 0;
    while (olen && !r) {
        const wl_vec v[4] = { { label, strlen(label) }, { &zero, 1 }, { data, dlen }, { &i, 1 } };
        const size_t n = olen < 20 ? olen : 20;
        r = wl_hmac_sha1(key, klen, v, 4, h);
        memcpy(out, h, n);
        out += n;
        olen -= n;
        ++i;
    }
    wl_wipe(h, sizeof h);
    return r;
}

int wl_kdf_sha256(const uint8_t *key, size_t klen, const char *label, const uint8_t *ctx, size_t clen, uint8_t *out, size_t olen)
{
    uint8_t h[32], counter[2], bits[2];
    unsigned i = 1;
    int r = 0;
    wl_put_le16(bits, (unsigned)(olen * 8));
    while (olen && !r) {
        const wl_vec v[4] = { { counter, 2 }, { label, strlen(label) }, { ctx, clen }, { bits, 2 } };
        const size_t n = olen < 32 ? olen : 32;
        wl_put_le16(counter, i++);
        r = wl_hmac_sha256(key, klen, v, 4, h);
        memcpy(out, h, n);
        out += n;
        olen -= n;
    }
    wl_wipe(h, sizeof h);
    return r;
}

int wl_aes_unwrap(const uint8_t kek[16], const uint8_t *in, size_t inlen, uint8_t *out)
{
    mbedtls_nist_kw_context c;
    size_t olen = 0;
    int r;
    if (inlen < 24 || inlen % 8) return -1;
    mbedtls_nist_kw_init(&c);
    r = mbedtls_nist_kw_setkey(&c, MBEDTLS_CIPHER_ID_AES, kek, 128, 0);
    if (!r) r = mbedtls_nist_kw_unwrap(&c, MBEDTLS_KW_MODE_KW, in, inlen, out, &olen, inlen - 8);
    mbedtls_nist_kw_free(&c);
    return !r && olen == inlen - 8 ? 0 : -1;
}

int wl_aes_cmac(const uint8_t key[16], const uint8_t *data, size_t len, uint8_t out[16])
{
    return mbedtls_cipher_cmac(mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_ECB), key, 128, data, len, out);
}
