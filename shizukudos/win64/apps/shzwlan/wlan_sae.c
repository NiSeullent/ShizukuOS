/* SPDX-License-Identifier: GPL-2.0-only
 * SAE group 19 (station side). See wlan_sae.h.
 *
 * Side channels, stated honestly: hunting-and-pecking always runs 40 iterations, blinds the quadratic-residue test and
 * selects results with Mbed TLS' conditional assignment; hash-to-element has no password-dependent branch. Mbed TLS
 * multi-precision arithmetic is NOT guaranteed constant time (operand lengths are trimmed), so fine timing and cache
 * measurements by a local attacker are not ruled out. */
#include "wlan_sae.h"

#define CHK(x) do { if ((r = (x)) != 0) goto done; } while (0)

void wl_sae_init(wl_sae *s, wl_rng_fn rng, void *rng_ctx)
{
    memset(s, 0, sizeof *s);
    mbedtls_ecp_group_init(&s->grp);
    mbedtls_ecp_point_init(&s->pwe);
    mbedtls_ecp_point_init(&s->own_elem);
    mbedtls_ecp_point_init(&s->peer_elem);
    mbedtls_mpi_init(&s->rand);
    mbedtls_mpi_init(&s->own_scalar);
    mbedtls_mpi_init(&s->peer_scalar);
    s->rng = rng;
    s->rng_ctx = rng_ctx;
}

void wl_sae_free(wl_sae *s)
{
    mbedtls_ecp_group_free(&s->grp);
    mbedtls_ecp_point_free(&s->pwe);
    mbedtls_ecp_point_free(&s->own_elem);
    mbedtls_ecp_point_free(&s->peer_elem);
    mbedtls_mpi_free(&s->rand);
    mbedtls_mpi_free(&s->own_scalar);
    mbedtls_mpi_free(&s->peer_scalar);
    wl_wipe(s, sizeof *s);
}

/* max(a, b) || min(a, b) */
static void mac_pair(const uint8_t a[6], const uint8_t b[6], uint8_t out[12])
{
    const int agt = memcmp(a, b, 6) > 0;
    memcpy(out, agt ? a : b, 6);
    memcpy(out + 6, agt ? b : a, 6);
}

/* y^2 = x^3 + ax + b mod p, a = -3 on P-256 */
static int curve_rhs(const mbedtls_ecp_group *g, const mbedtls_mpi *x, mbedtls_mpi *out)
{
    mbedtls_mpi t;
    int r;
    mbedtls_mpi_init(&t);
    CHK(mbedtls_mpi_mul_mpi(&t, x, x));
    CHK(mbedtls_mpi_mod_mpi(&t, &t, &g->P));
    CHK(mbedtls_mpi_sub_int(&t, &t, 3));
    CHK(mbedtls_mpi_mod_mpi(&t, &t, &g->P));
    CHK(mbedtls_mpi_mul_mpi(&t, &t, x));
    CHK(mbedtls_mpi_add_mpi(&t, &t, &g->B));
    CHK(mbedtls_mpi_mod_mpi(out, &t, &g->P));
done:
    mbedtls_mpi_free(&t);
    return r;
}

/* Legendre symbol: 1 residue, -1 (P-1) non-residue, 0 for zero */
static int legendre(const mbedtls_ecp_group *g, const mbedtls_mpi *v, int *out)
{
    mbedtls_mpi e, t;
    int r;
    mbedtls_mpi_init(&e);
    mbedtls_mpi_init(&t);
    CHK(mbedtls_mpi_sub_int(&e, &g->P, 1));
    CHK(mbedtls_mpi_shift_r(&e, 1));
    CHK(mbedtls_mpi_exp_mod(&t, v, &e, &g->P, 0));
    *out = mbedtls_mpi_cmp_int(&t, 1) == 0 ? 1 : mbedtls_mpi_cmp_int(&t, 0) == 0 ? 0 : -1;
done:
    mbedtls_mpi_free(&e);
    mbedtls_mpi_free(&t);
    return r;
}

static int sqrt_mod(const mbedtls_ecp_group *g, const mbedtls_mpi *v, mbedtls_mpi *out)
{
    mbedtls_mpi e;
    int r;
    mbedtls_mpi_init(&e);                        /* p = 3 mod 4: v^((p+1)/4) */
    CHK(mbedtls_mpi_add_int(&e, &g->P, 1));
    CHK(mbedtls_mpi_shift_r(&e, 2));
    CHK(mbedtls_mpi_exp_mod(out, v, &e, &g->P, 0));
done:
    mbedtls_mpi_free(&e);
    return r;
}

static int point_from_xy(mbedtls_ecp_group *g, mbedtls_ecp_point *pt, const mbedtls_mpi *x, const mbedtls_mpi *y)
{
    uint8_t buf[65];
    int r;
    buf[0] = 4;
    CHK(mbedtls_mpi_write_binary(x, buf + 1, 32));
    CHK(mbedtls_mpi_write_binary(y, buf + 33, 32));
    CHK(mbedtls_ecp_point_read_binary(g, pt, buf, sizeof buf));
    CHK(mbedtls_ecp_check_pubkey(g, pt));
done:
    wl_wipe(buf, sizeof buf);
    return r;
}

static int point_to_xy(const mbedtls_ecp_group *g, const mbedtls_ecp_point *pt, uint8_t xy[64])
{
    uint8_t buf[65];
    size_t n = 0;
    int r;
    CHK(mbedtls_ecp_point_write_binary(g, pt, MBEDTLS_ECP_PF_UNCOMPRESSED, &n, buf, sizeof buf));
    if (n != 65) { r = -1; goto done; }          /* the point at infinity */
    memcpy(xy, buf + 1, 64);
done:
    wl_wipe(buf, sizeof buf);
    return r;
}

/* Simplified SWU map (12.4.4.2.3, identical to RFC 9380 with z = -10). */
static int sswu(mbedtls_ecp_group *g, const mbedtls_mpi *u, mbedtls_ecp_point *out)
{
    mbedtls_mpi z, a, u2, zu2, m, t, x1, x1a, x2, gx1, gx2, v, x, y, y2, e, tmp;
    unsigned char m_is_zero, is_qr, flip;
    int l, r;
    mbedtls_mpi_init(&z); mbedtls_mpi_init(&a); mbedtls_mpi_init(&u2); mbedtls_mpi_init(&zu2); mbedtls_mpi_init(&m);
    mbedtls_mpi_init(&t); mbedtls_mpi_init(&x1); mbedtls_mpi_init(&x1a); mbedtls_mpi_init(&x2); mbedtls_mpi_init(&gx1);
    mbedtls_mpi_init(&gx2); mbedtls_mpi_init(&v); mbedtls_mpi_init(&x); mbedtls_mpi_init(&y); mbedtls_mpi_init(&y2);
    mbedtls_mpi_init(&e); mbedtls_mpi_init(&tmp);
    CHK(mbedtls_mpi_sub_int(&z, &g->P, 10));
    CHK(mbedtls_mpi_sub_int(&a, &g->P, 3));
    /* m = z^2 u^4 + z u^2 */
    CHK(mbedtls_mpi_mul_mpi(&u2, u, u));
    CHK(mbedtls_mpi_mod_mpi(&u2, &u2, &g->P));
    CHK(mbedtls_mpi_mul_mpi(&zu2, &z, &u2));
    CHK(mbedtls_mpi_mod_mpi(&zu2, &zu2, &g->P));
    CHK(mbedtls_mpi_mul_mpi(&m, &zu2, &zu2));
    CHK(mbedtls_mpi_add_mpi(&m, &m, &zu2));
    CHK(mbedtls_mpi_mod_mpi(&m, &m, &g->P));
    /* t = m^(p-2): 0 when m is 0 */
    CHK(mbedtls_mpi_sub_int(&e, &g->P, 2));
    CHK(mbedtls_mpi_exp_mod(&t, &m, &e, &g->P, 0));
    m_is_zero = (unsigned char)(mbedtls_mpi_cmp_int(&m, 0) == 0);
    /* x1 = (-b / a) (1 + t), or b / (z a) when m = 0 */
    CHK(mbedtls_mpi_inv_mod(&tmp, &a, &g->P));
    CHK(mbedtls_mpi_sub_mpi(&x1, &g->P, &g->B));
    CHK(mbedtls_mpi_mul_mpi(&x1, &x1, &tmp));
    CHK(mbedtls_mpi_mod_mpi(&x1, &x1, &g->P));
    CHK(mbedtls_mpi_add_int(&tmp, &t, 1));
    CHK(mbedtls_mpi_mul_mpi(&x1, &x1, &tmp));
    CHK(mbedtls_mpi_mod_mpi(&x1, &x1, &g->P));
    CHK(mbedtls_mpi_mul_mpi(&tmp, &z, &a));
    CHK(mbedtls_mpi_mod_mpi(&tmp, &tmp, &g->P));
    CHK(mbedtls_mpi_inv_mod(&x1a, &tmp, &g->P));
    CHK(mbedtls_mpi_mul_mpi(&x1a, &x1a, &g->B));
    CHK(mbedtls_mpi_mod_mpi(&x1a, &x1a, &g->P));
    CHK(mbedtls_mpi_safe_cond_assign(&x1, &x1a, m_is_zero));
    CHK(curve_rhs(g, &x1, &gx1));
    CHK(mbedtls_mpi_mul_mpi(&x2, &zu2, &x1));
    CHK(mbedtls_mpi_mod_mpi(&x2, &x2, &g->P));
    CHK(curve_rhs(g, &x2, &gx2));
    CHK(legendre(g, &gx1, &l));
    is_qr = (unsigned char)(l >= 0);
    CHK(mbedtls_mpi_copy(&v, &gx2));
    CHK(mbedtls_mpi_copy(&x, &x2));
    CHK(mbedtls_mpi_safe_cond_assign(&v, &gx1, is_qr));
    CHK(mbedtls_mpi_safe_cond_assign(&x, &x1, is_qr));
    CHK(sqrt_mod(g, &v, &y));
    CHK(mbedtls_mpi_sub_mpi(&y2, &g->P, &y));
    CHK(mbedtls_mpi_mod_mpi(&y2, &y2, &g->P));
    flip = (unsigned char)(mbedtls_mpi_get_bit(u, 0) ^ mbedtls_mpi_get_bit(&y, 0));
    CHK(mbedtls_mpi_safe_cond_assign(&y, &y2, flip));
    CHK(point_from_xy(g, out, &x, &y));
done:
    mbedtls_mpi_free(&z); mbedtls_mpi_free(&a); mbedtls_mpi_free(&u2); mbedtls_mpi_free(&zu2); mbedtls_mpi_free(&m);
    mbedtls_mpi_free(&t); mbedtls_mpi_free(&x1); mbedtls_mpi_free(&x1a); mbedtls_mpi_free(&x2); mbedtls_mpi_free(&gx1);
    mbedtls_mpi_free(&gx2); mbedtls_mpi_free(&v); mbedtls_mpi_free(&x); mbedtls_mpi_free(&y); mbedtls_mpi_free(&y2);
    mbedtls_mpi_free(&e); mbedtls_mpi_free(&tmp);
    return r;
}

/* P + Q = 1 P + 1 Q */
static int point_add(mbedtls_ecp_group *g, mbedtls_ecp_point *out, const mbedtls_ecp_point *p, const mbedtls_ecp_point *q)
{
    mbedtls_mpi one;
    int r;
    mbedtls_mpi_init(&one);
    CHK(mbedtls_mpi_lset(&one, 1));
    CHK(mbedtls_ecp_muladd(g, out, &one, p, &one, q));
done:
    mbedtls_mpi_free(&one);
    return r;
}

/* PT = SSWU(u1) + SSWU(u2) */
static int derive_pt(mbedtls_ecp_group *g, const uint8_t *ssid, size_t ssid_len, const char *password,
                     const char *identifier, mbedtls_ecp_point *pt)
{
    static const char *const info[2] = { "SAE Hash to Element u1 P1", "SAE Hash to Element u2 P2" };
    uint8_t seed[32], okm[64];
    mbedtls_mpi u;
    mbedtls_ecp_point p[2];
    const wl_vec ikm[2] = { { password, strlen(password) }, { identifier, identifier ? strlen(identifier) : 0 } };
    unsigned i;
    int r;
    mbedtls_mpi_init(&u);
    mbedtls_ecp_point_init(&p[0]);
    mbedtls_ecp_point_init(&p[1]);
    CHK(wl_hmac_sha256(ssid, ssid_len, ikm, 2, seed));                  /* HKDF-Extract */
    for (i = 0; i < 2; ++i) {
        const uint8_t one = 1, two = 2;
        const wl_vec t1[2] = { { info[i], strlen(info[i]) }, { &one, 1 } };
        const wl_vec t2[3] = { { okm, 32 }, { info[i], strlen(info[i]) }, { &two, 1 } };
        CHK(wl_hmac_sha256(seed, 32, t1, 2, okm));                      /* HKDF-Expand, L = 48 */
        CHK(wl_hmac_sha256(seed, 32, t2, 3, okm + 32));
        CHK(mbedtls_mpi_read_binary(&u, okm, 48));
        CHK(mbedtls_mpi_mod_mpi(&u, &u, &g->P));
        CHK(sswu(g, &u, &p[i]));
    }
    CHK(point_add(g, pt, &p[0], &p[1]));
done:
    wl_wipe(seed, sizeof seed);
    wl_wipe(okm, sizeof okm);
    mbedtls_mpi_free(&u);
    mbedtls_ecp_point_free(&p[0]);
    mbedtls_ecp_point_free(&p[1]);
    return r;
}

static int pwe_h2e(wl_sae *s, const uint8_t *ssid, size_t ssid_len, const char *password, const char *identifier,
                   const uint8_t pair[12])
{
    static const uint8_t zero[32];
    const wl_vec v = { pair, 12 };
    uint8_t h[32];
    mbedtls_ecp_point pt;
    mbedtls_mpi val, q1;
    int r;
    mbedtls_ecp_point_init(&pt);
    mbedtls_mpi_init(&val);
    mbedtls_mpi_init(&q1);
    CHK(derive_pt(&s->grp, ssid, ssid_len, password, identifier, &pt));
    CHK(wl_hmac_sha256(zero, 32, &v, 1, h));
    CHK(mbedtls_mpi_read_binary(&val, h, 32));
    CHK(mbedtls_mpi_sub_int(&q1, &s->grp.N, 1));
    CHK(mbedtls_mpi_mod_mpi(&val, &val, &q1));
    CHK(mbedtls_mpi_add_int(&val, &val, 1));
    CHK(mbedtls_ecp_mul(&s->grp, &s->pwe, &val, &pt, s->rng, s->rng_ctx));
done:
    mbedtls_ecp_point_free(&pt);
    mbedtls_mpi_free(&val);
    mbedtls_mpi_free(&q1);
    return r;
}

static void ct_copy_if(uint8_t *dst, const uint8_t *src, size_t n, unsigned cond)
{
    const uint8_t m = (uint8_t)(0u - cond);
    while (n--) { *dst = (uint8_t)((*dst & ~m) | (*src++ & m)); ++dst; }
}

static int pwe_hnp(wl_sae *s, const char *password, const char *identifier, const uint8_t pair[12])
{
    uint8_t base[64 + 64], found_x[32], cand[32], prime[32], seed[32], rnd[32], counter, lsb = 0;
    size_t base_len = strlen(password), idlen = identifier ? strlen(identifier) : 0;
    mbedtls_mpi x, y, y2, rb, qr, qnr, num;
    unsigned found = 0;
    int l, r;
    mbedtls_mpi_init(&x); mbedtls_mpi_init(&y); mbedtls_mpi_init(&y2); mbedtls_mpi_init(&rb);
    mbedtls_mpi_init(&qr); mbedtls_mpi_init(&qnr); mbedtls_mpi_init(&num);
    memset(found_x, 0, sizeof found_x);
    if (base_len > 64 || idlen > 64) { r = -1; goto done; }
    memcpy(base, password, base_len);
    if (idlen) memcpy(base + base_len, identifier, idlen);
    base_len += idlen;
    CHK(mbedtls_mpi_write_binary(&s->grp.P, prime, 32));
    /* one random quadratic residue and one non-residue for the blinded test */
    do {
        CHK(mbedtls_mpi_random(&qr, 2, &s->grp.P, s->rng, s->rng_ctx));
        CHK(legendre(&s->grp, &qr, &l));
    } while (l != 1);
    do {
        CHK(mbedtls_mpi_random(&qnr, 2, &s->grp.P, s->rng, s->rng_ctx));
        CHK(legendre(&s->grp, &qnr, &l));
    } while (l != -1);
    for (counter = 1; counter <= 40; ++counter) {
        const wl_vec v[2] = { { base, base_len }, { &counter, 1 } };
        unsigned in_range, is_qr, take;
        unsigned odd;
        CHK(wl_hmac_sha256(pair, 12, v, 2, seed));
        CHK(wl_kdf_sha256(seed, 32, "SAE Hunting and Pecking", prime, 32, cand, 32));
        CHK(mbedtls_mpi_read_binary(&x, cand, 32));
        in_range = (unsigned)(mbedtls_mpi_cmp_mpi(&x, &s->grp.P) < 0);
        CHK(curve_rhs(&s->grp, &x, &y2));
        /* blinded: v r^2 is a residue iff v is; multiplying by a (non-)residue hides which */
        CHK(mbedtls_mpi_random(&rb, 1, &s->grp.P, s->rng, s->rng_ctx));
        CHK(mbedtls_mpi_mul_mpi(&num, &y2, &rb));
        CHK(mbedtls_mpi_mod_mpi(&num, &num, &s->grp.P));
        CHK(mbedtls_mpi_mul_mpi(&num, &num, &rb));
        CHK(mbedtls_mpi_mod_mpi(&num, &num, &s->grp.P));
        odd = (unsigned)mbedtls_mpi_get_bit(&rb, 0);
        CHK(mbedtls_mpi_mul_mpi(&num, &num, odd ? &qr : &qnr));
        CHK(mbedtls_mpi_mod_mpi(&num, &num, &s->grp.P));
        CHK(legendre(&s->grp, &num, &l));
        is_qr = (unsigned)(l == (odd ? 1 : -1));
        take = in_range & is_qr & (found ^ 1u);
        ct_copy_if(found_x, cand, 32, take);
        ct_copy_if(&lsb, &seed[31], 1, take);
        found |= take;
        CHK(s->rng(s->rng_ctx, rnd, sizeof rnd));
        ct_copy_if(base, rnd, base_len < 32 ? base_len : 32, found);    /* later rounds use a random password */
    }
    if (!found) { r = -1; goto done; }
    CHK(mbedtls_mpi_read_binary(&x, found_x, 32));
    CHK(curve_rhs(&s->grp, &x, &y2));
    CHK(sqrt_mod(&s->grp, &y2, &y));
    CHK(mbedtls_mpi_sub_mpi(&y2, &s->grp.P, &y));
    CHK(mbedtls_mpi_safe_cond_assign(&y, &y2, (unsigned char)((lsb & 1u) ^ (unsigned)mbedtls_mpi_get_bit(&y, 0))));
    CHK(point_from_xy(&s->grp, &s->pwe, &x, &y));
done:
    wl_wipe(base, sizeof base); wl_wipe(found_x, sizeof found_x); wl_wipe(cand, sizeof cand);
    wl_wipe(seed, sizeof seed); wl_wipe(&lsb, 1);
    mbedtls_mpi_free(&x); mbedtls_mpi_free(&y); mbedtls_mpi_free(&y2); mbedtls_mpi_free(&rb);
    mbedtls_mpi_free(&qr); mbedtls_mpi_free(&qnr); mbedtls_mpi_free(&num);
    return r;
}

/* commit-scalar = (rand + mask) mod r, element = inverse(mask * PWE) */
static int commit_values(wl_sae *s, const mbedtls_mpi *mask)
{
    mbedtls_ecp_point tmp;
    int r;
    mbedtls_ecp_point_init(&tmp);
    CHK(mbedtls_mpi_add_mpi(&s->own_scalar, &s->rand, mask));
    CHK(mbedtls_mpi_mod_mpi(&s->own_scalar, &s->own_scalar, &s->grp.N));
    if (mbedtls_mpi_cmp_int(&s->own_scalar, 2) < 0) { r = 1; goto done; }
    CHK(mbedtls_ecp_mul(&s->grp, &tmp, mask, &s->pwe, s->rng, s->rng_ctx));
    CHK(mbedtls_ecp_copy(&s->own_elem, &tmp));
    CHK(mbedtls_mpi_sub_mpi(&s->own_elem.MBEDTLS_PRIVATE(Y), &s->grp.P, &tmp.MBEDTLS_PRIVATE(Y)));
    s->have_commit = 1;
done:
    mbedtls_ecp_point_free(&tmp);
    return r;
}

int wl_sae_start(wl_sae *s, int h2e, const uint8_t *ssid, size_t ssid_len, const char *password, const char *identifier,
                 const uint8_t own_mac[6], const uint8_t peer_mac[6])
{
    uint8_t pair[12];
    mbedtls_mpi mask;
    int r, tries = 0;
    mbedtls_mpi_init(&mask);
    mac_pair(own_mac, peer_mac, pair);
    s->h2e = h2e != 0;
    s->have_commit = s->have_keys = 0;
    s->send_confirm = 0;
    CHK(mbedtls_ecp_group_load(&s->grp, MBEDTLS_ECP_DP_SECP256R1));
    if (h2e) CHK(pwe_h2e(s, ssid, ssid_len, password, identifier, pair));
    else CHK(pwe_hnp(s, password, identifier, pair));
    do {
        CHK(mbedtls_mpi_random(&s->rand, 2, &s->grp.N, s->rng, s->rng_ctx));
        CHK(mbedtls_mpi_random(&mask, 2, &s->grp.N, s->rng, s->rng_ctx));
        r = commit_values(s, &mask);
    } while (r == 1 && ++tries < 4);
done:
    mbedtls_mpi_free(&mask);
    return r ? -1 : 0;
}

int wl_sae_set_commit_values(wl_sae *s, const uint8_t rnd[32], const uint8_t mask_bytes[32])
{
    mbedtls_mpi mask;
    int r;
    mbedtls_mpi_init(&mask);
    CHK(mbedtls_mpi_read_binary(&s->rand, rnd, 32));
    CHK(mbedtls_mpi_read_binary(&mask, mask_bytes, 32));
    CHK(commit_values(s, &mask));
done:
    mbedtls_mpi_free(&mask);
    return r ? -1 : 0;
}

size_t wl_sae_write_commit(wl_sae *s, const uint8_t *token, size_t token_len, uint8_t *out, size_t cap)
{
    size_t n = 0;
    if (!s->have_commit || token_len > SAE_TOKEN_MAX || cap < 2 + token_len + 96 + 3) return 0;
    wl_put_le16(out, SAE_GROUP);
    n = 2;
    if (token_len && !s->h2e) { memcpy(out + n, token, token_len); n += token_len; }
    if (mbedtls_mpi_write_binary(&s->own_scalar, out + n, 32)) return 0;
    n += 32;
    if (point_to_xy(&s->grp, &s->own_elem, out + n)) return 0;
    n += 64;
    if (token_len && s->h2e) {                  /* H2E: the token travels in the Anti-Clogging Token Container element */
        out[n++] = 255;
        out[n++] = (uint8_t)(token_len + 1);
        out[n++] = 93;
        memcpy(out + n, token, token_len);
        n += token_len;
    }
    return n;
}

size_t wl_sae_parse_token(const uint8_t *body, size_t len, int h2e, uint8_t *token, size_t cap)
{
    size_t n;
    if (len < 2 || wl_le16(body) != SAE_GROUP) return 0;
    body += 2;
    len -= 2;
    if (h2e) {
        if (len < 3 || body[0] != 255 || body[1] < 2 || (size_t)body[1] + 2 > len || body[2] != 93) return 0;
        n = (size_t)body[1] - 1;
        body += 3;
    } else
        n = len;
    if (!n || n > cap || n > SAE_TOKEN_MAX) return 0;
    memcpy(token, body, n);
    return n;
}

int wl_sae_process_commit(wl_sae *s, const uint8_t *body, size_t len)
{
    static const uint8_t zero[32];
    mbedtls_mpi x, y, sum;
    mbedtls_ecp_point t, k;
    uint8_t own_xy[64], k_xy[64], keyseed[32], keys[64], ctx[32];
    wl_vec v;
    int r;
    mbedtls_mpi_init(&x); mbedtls_mpi_init(&y); mbedtls_mpi_init(&sum);
    mbedtls_ecp_point_init(&t); mbedtls_ecp_point_init(&k);
    if (!s->have_commit || len < 2 + 96 || wl_le16(body) != SAE_GROUP) { r = -1; goto done; }
    CHK(mbedtls_mpi_read_binary(&s->peer_scalar, body + 2, 32));
    if (mbedtls_mpi_cmp_int(&s->peer_scalar, 1) <= 0 || mbedtls_mpi_cmp_mpi(&s->peer_scalar, &s->grp.N) >= 0) { r = -1; goto done; }
    CHK(mbedtls_mpi_read_binary(&x, body + 34, 32));
    CHK(mbedtls_mpi_read_binary(&y, body + 66, 32));
    if (mbedtls_mpi_cmp_mpi(&x, &s->grp.P) >= 0 || mbedtls_mpi_cmp_mpi(&y, &s->grp.P) >= 0) { r = -1; goto done; }
    CHK(point_from_xy(&s->grp, &s->peer_elem, &x, &y));                  /* on the curve, not the identity */
    CHK(point_to_xy(&s->grp, &s->own_elem, own_xy));
    /* reflection: the peer must not send our own commit back */
    if (mbedtls_mpi_cmp_mpi(&s->peer_scalar, &s->own_scalar) == 0 && !memcmp(own_xy, body + 34, 64)) { r = -1; goto done; }
    /* K = rand * (peer-scalar * PWE + PEER-ELEMENT) */
    CHK(mbedtls_ecp_mul(&s->grp, &t, &s->peer_scalar, &s->pwe, s->rng, s->rng_ctx));
    CHK(point_add(&s->grp, &k, &t, &s->peer_elem));
    if (mbedtls_ecp_is_zero(&k)) { r = -1; goto done; }
    CHK(mbedtls_ecp_mul(&s->grp, &t, &s->rand, &k, s->rng, s->rng_ctx));
    CHK(point_to_xy(&s->grp, &t, k_xy));                                 /* fails for the identity */
    /* keyseed = HMAC(0..0, k); KCK || PMK = KDF(keyseed, "SAE KCK and PMK", sum of the scalars mod r) */
    v.p = k_xy;
    v.n = 32;
    CHK(wl_hmac_sha256(zero, 32, &v, 1, keyseed));
    CHK(mbedtls_mpi_add_mpi(&sum, &s->own_scalar, &s->peer_scalar));
    CHK(mbedtls_mpi_mod_mpi(&sum, &sum, &s->grp.N));
    CHK(mbedtls_mpi_write_binary(&sum, ctx, 32));
    CHK(wl_kdf_sha256(keyseed, 32, "SAE KCK and PMK", ctx, 32, keys, 64));
    memcpy(s->kck, keys, 32);
    memcpy(s->pmk, keys + 32, 32);
    memcpy(s->pmkid, ctx, 16);
    s->have_keys = 1;
done:
    wl_wipe(k_xy, sizeof k_xy); wl_wipe(keyseed, sizeof keyseed); wl_wipe(keys, sizeof keys);
    mbedtls_mpi_free(&x); mbedtls_mpi_free(&y); mbedtls_mpi_free(&sum);
    mbedtls_ecp_point_free(&t); mbedtls_ecp_point_free(&k);
    return r ? -1 : 0;
}

/* CN(KCK, send-confirm, scalar1, element1, scalar2, element2) */
static int confirm_value(wl_sae *s, const uint8_t sc[2], const mbedtls_mpi *s1, const mbedtls_ecp_point *e1,
                         const mbedtls_mpi *s2, const mbedtls_ecp_point *e2, uint8_t out[32])
{
    uint8_t a[32], b[32], x[64], y[64];
    int r;
    CHK(mbedtls_mpi_write_binary(s1, a, 32));
    CHK(point_to_xy(&s->grp, e1, x));
    CHK(mbedtls_mpi_write_binary(s2, b, 32));
    CHK(point_to_xy(&s->grp, e2, y));
    {
        const wl_vec v[5] = { { sc, 2 }, { a, 32 }, { x, 64 }, { b, 32 }, { y, 64 } };
        CHK(wl_hmac_sha256(s->kck, 32, v, 5, out));
    }
done:
    return r;
}

size_t wl_sae_write_confirm(wl_sae *s, uint8_t *out, size_t cap)
{
    if (!s->have_keys || cap < SAE_CONFIRM_LEN) return 0;
    if (s->send_confirm < 0xfffe) ++s->send_confirm;
    wl_put_le16(out, s->send_confirm);
    if (confirm_value(s, out, &s->own_scalar, &s->own_elem, &s->peer_scalar, &s->peer_elem, out + 2)) return 0;
    return SAE_CONFIRM_LEN;
}

int wl_sae_check_confirm(wl_sae *s, const uint8_t *body, size_t len)
{
    uint8_t expect[32];
    int ok;
    if (!s->have_keys || len < SAE_CONFIRM_LEN) return -1;
    if (confirm_value(s, body, &s->peer_scalar, &s->peer_elem, &s->own_scalar, &s->own_elem, expect)) return -1;
    ok = wl_ct_equal(expect, body + 2, 32);
    wl_wipe(expect, sizeof expect);
    return ok ? 0 : -1;
}

int wl_sae_export_pwe(wl_sae *s, uint8_t xy[64])
{
    return point_to_xy(&s->grp, &s->pwe, xy) ? -1 : 0;
}

int wl_sae_pt(const uint8_t *ssid, size_t ssid_len, const char *password, const char *identifier, uint8_t xy[64],
              wl_rng_fn rng, void *rng_ctx)
{
    mbedtls_ecp_group g;
    mbedtls_ecp_point pt;
    int r;
    (void)rng;
    (void)rng_ctx;
    mbedtls_ecp_group_init(&g);
    mbedtls_ecp_point_init(&pt);
    CHK(mbedtls_ecp_group_load(&g, MBEDTLS_ECP_DP_SECP256R1));
    CHK(derive_pt(&g, ssid, ssid_len, password, identifier, &pt));
    CHK(point_to_xy(&g, &pt, xy));
done:
    mbedtls_ecp_group_free(&g);
    mbedtls_ecp_point_free(&pt);
    return r ? -1 : 0;
}
