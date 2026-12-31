/* SPDX-License-Identifier: GPL-2.0-only
 * NTLMv2 messages as in MS-NLMP 2.2.1 and 3.1.5.1.2; the key computations of 3.3.2; checked against the values of
 * MS-NLMP 4.2.4 by host_tests/ and ShzSmbSelfTest.
 */
#include "ntlm.h"
#include "smb_crypto.h"

#define NEG_UNICODE      0x00000001u
#define NEG_SIGN         0x00000010u
#define NEG_SEAL         0x00000020u
#define NEG_ANONYMOUS    0x00000800u
#define NEG_EXT_SESSION  0x00080000u
#define NEG_128          0x20000000u
#define NEG_KEY_EXCH     0x40000000u

/* flags offered: UNICODE | REQUEST_TARGET | SIGN | NTLM | ALWAYS_SIGN | EXTENDED_SESSIONSECURITY | TARGET_INFO | VERSION |
 * 128 | KEY_EXCH | 56 = 0xe2888215 */
const uint8_t ntlm_negotiate_message[40] = {
    'N', 'T', 'L', 'M', 'S', 'S', 'P', 0, 1, 0, 0, 0, 0x15, 0x82, 0x88, 0xe2,
    0, 0, 0, 0, 40, 0, 0, 0,                       /* domain: empty */
    0, 0, 0, 0, 40, 0, 0, 0,                       /* workstation: empty */
    10, 0, 0x67, 0x58, 0, 0, 0, 15                 /* version */
};

int ntlm_ntowfv2(const uint16_t *password, const uint16_t *user_upper, const uint16_t *domain, uint8_t out[16])
{
    uint8_t nt_hash[16];
    smb_blob parts[2];
    int rc;
    smbc_md4(password, smb_wlen(password) * 2, nt_hash);
    parts[0].p = user_upper; parts[0].n = smb_wlen(user_upper) * 2;
    parts[1].p = domain; parts[1].n = smb_wlen(domain) * 2;
    rc = smbc_hmac_md5(nt_hash, parts, 2, out);
    smb_wipe(nt_hash, sizeof nt_hash);
    return rc;
}

/* one AV_PAIR appended at `at`; returns the new end */
static size_t av_put(uint8_t *buf, size_t at, uint16_t id, const void *v, size_t n)
{
    smb_p16(buf + at, id);
    smb_p16(buf + at + 2, (uint16_t)n);
    if (n) memcpy(buf + at + 4, v, n);
    return at + 4 + n;
}

static void field(uint8_t *msg, size_t at, size_t len, size_t off)
{
    smb_p16(msg + at, (uint16_t)len);
    smb_p16(msg + at + 2, (uint16_t)len);
    smb_p32(msg + at + 4, (uint32_t)off);
}

int ntlm_authenticate(const uint8_t *ch, size_t ch_len, const ntlm_auth_in *in, uint8_t **out, size_t *out_len,
                      uint8_t session_key[16], int *key_exchange)
{
    uint32_t flags;
    const uint8_t *server_challenge, *info;
    size_t info_len, at, av_len, temp_len, nt_len, lm_len, user_len, domain_len, ws_len, total, off, target_len;
    uint8_t *temp = 0, *msg = 0, *av, proof[16], base_key[16], lm[24], enc_key[16], mic[16];
    uint64_t time;
    uint32_t av_flags = 0;
    int have_time = 0, have_flags = 0;
    smb_blob parts[3];

    *out = 0;
    if (ch_len < 48 || memcmp(ch, "NTLMSSP\0", 8) || smb_le32(ch + 8) != 2) return -1;
    flags = smb_le32(ch + 20);
    if (!(flags & NEG_UNICODE) || !(flags & NEG_EXT_SESSION)) return -1;         /* would be LM or NTLMv1 */
    if (!(flags & NEG_128) && in->ntowf) return -1;                              /* 40/56-bit session keys */
    server_challenge = ch + 24;
    info_len = smb_le16(ch + 40);
    off = smb_le32(ch + 44);
    if (!smb_in(ch_len, off, info_len) || info_len > 0x2000) return -1;
    info = ch + off;

    time = in->filetime;
    /* the server's AV pairs must be a well formed list */
    for (at = 0;;) {
        uint16_t id, n;
        if (!smb_in(info_len, at, 4)) { if (info_len == 0) break; return -1; }
        id = smb_le16(info + at);
        n = smb_le16(info + at + 2);
        if (!smb_in(info_len, at + 4, n)) return -1;
        if (id == 0) break;
        if (id == 7 && n == 8) { time = smb_le64(info + at + 4); have_time = 1; }
        if (id == 6 && n == 4) { av_flags = smb_le32(info + at + 4); have_flags = 1; }
        at += 4 + n;
    }
    av_len = at;                                                      /* bytes before MsvAvEOL */

    user_len = in->ntowf ? smb_wlen(in->user) * 2 : 0;
    domain_len = in->ntowf ? smb_wlen(in->domain) * 2 : 0;
    ws_len = smb_wlen(in->workstation) * 2;
    target_len = in->target_name ? smb_wlen(in->target_name) * 2 : 0;
    if (user_len > 1024 || domain_len > 1024 || ws_len > 512 || target_len > 1024) return -1;

    /* temp = RespType, HiRespType, Z6, time, client challenge, Z4, AvPairs, Z4 */
    temp = (uint8_t *)smb_alloc(28 + av_len + 8 + 20 + 4 + target_len + 4 + 4);
    if (!temp) return -1;
    temp[0] = temp[1] = 1;
    smb_p64(temp + 8, time);
    memcpy(temp + 16, in->client_challenge, 8);
    av = temp + 28;
    at = 0;
    {                                                                  /* copy the server's pairs, replacing MsvAvFlags */
        size_t s = 0;
        while (s < av_len) {
            const uint16_t id = smb_le16(info + s), n = smb_le16(info + s + 2);
            if (id != 6 && id != 9 && id != 10) { memcpy(av + at, info + s, 4u + n); at += 4u + n; }
            s += 4u + n;
        }
    }
    if (have_time && in->ntowf) av_flags |= 2;                         /* a MIC follows */
    if (have_time || have_flags) { uint8_t f[4]; smb_p32(f, av_flags); at = av_put(av, at, 6, f, 4); }
    if (target_len) at = av_put(av, at, 9, in->target_name, target_len);
    at = av_put(av, at, 0, 0, 0);
    temp_len = 28 + at + 4;

    nt_len = in->ntowf ? 16 + temp_len : 0;
    lm_len = in->ntowf ? 24 : 1;
    memset(lm, 0, sizeof lm);
    memset(base_key, 0, sizeof base_key);
    if (!(flags & NEG_KEY_EXCH) || !in->ntowf) flags &= ~NEG_KEY_EXCH;

    total = 88 + lm_len + nt_len + domain_len + user_len + ws_len + 16;
    msg = (uint8_t *)smb_alloc(total);
    if (!msg) goto fail;

    if (in->ntowf) {
        parts[0].p = server_challenge; parts[0].n = 8;
        parts[1].p = temp; parts[1].n = temp_len;
        if (smbc_hmac_md5(in->ntowf, parts, 2, proof)) goto fail;
        parts[0].p = proof; parts[0].n = 16;
        if (smbc_hmac_md5(in->ntowf, parts, 1, base_key)) goto fail;   /* SessionBaseKey == KeyExchangeKey for v2 */
        if (!have_time) {                                              /* LMv2; with a timestamp it must be zeros */
            parts[0].p = server_challenge; parts[0].n = 8;
            parts[1].p = in->client_challenge; parts[1].n = 8;
            if (smbc_hmac_md5(in->ntowf, parts, 2, lm)) goto fail;
            memcpy(lm + 16, in->client_challenge, 8);
        }
    }

    memset(enc_key, 0, sizeof enc_key);
    if (flags & NEG_KEY_EXCH) {
        memcpy(session_key, in->random_session_key, 16);
        smbc_rc4(base_key, session_key, enc_key, 16);
    } else memcpy(session_key, base_key, 16);

    memcpy(msg, "NTLMSSP", 8);
    smb_p32(msg + 8, 3);
    off = 88;
    field(msg, 12, lm_len, off); if (in->ntowf) memcpy(msg + off, lm, 24); off += lm_len;
    field(msg, 20, nt_len, off);
    if (nt_len) { memcpy(msg + off, proof, 16); memcpy(msg + off + 16, temp, temp_len); }
    off += nt_len;
    field(msg, 28, domain_len, off); if (domain_len) memcpy(msg + off, in->domain, domain_len); off += domain_len;
    field(msg, 36, user_len, off); if (user_len) memcpy(msg + off, in->user, user_len); off += user_len;
    field(msg, 44, ws_len, off); if (ws_len) memcpy(msg + off, in->workstation, ws_len); off += ws_len;
    field(msg, 52, (flags & NEG_KEY_EXCH) ? 16 : 0, off);
    if (flags & NEG_KEY_EXCH) { memcpy(msg + off, enc_key, 16); off += 16; }
    smb_p32(msg + 60, (flags & 0xe2888235u) | NEG_UNICODE | NEG_EXT_SESSION | (in->ntowf ? 0 : NEG_ANONYMOUS));
    memcpy(msg + 64, ntlm_negotiate_message + 32, 8);                  /* version */

    if (have_time && in->ntowf) {                                      /* MIC over the three messages, MIC field zero */
        parts[0].p = ntlm_negotiate_message; parts[0].n = sizeof ntlm_negotiate_message;
        parts[1].p = ch; parts[1].n = ch_len;
        parts[2].p = msg; parts[2].n = off;
        if (smbc_hmac_md5(session_key, parts, 3, mic)) goto fail;
        memcpy(msg + 72, mic, 16);
    }
    *out = msg;
    *out_len = off;
    *key_exchange = (flags & NEG_KEY_EXCH) != 0;
    smb_wipe(base_key, sizeof base_key);
    smb_free(temp);
    return 0;
fail:
    smb_wipe(base_key, sizeof base_key);
    smb_free(temp);
    smb_free(msg);
    return -1;
}

int ntlm_client_keys(const uint8_t session_key[16], uint8_t sign_key[16], uint8_t seal_key[16])
{
    static const char sign_magic[] = "session key to client-to-server signing key magic constant";
    static const char seal_magic[] = "session key to client-to-server sealing key magic constant";
    smb_blob parts[2];
    parts[0].p = session_key; parts[0].n = 16;
    parts[1].p = sign_magic; parts[1].n = sizeof sign_magic;                     /* the NUL is part of the constant */
    if (smbc_md5(parts, 2, sign_key)) return -1;
    parts[1].p = seal_magic; parts[1].n = sizeof seal_magic;
    return smbc_md5(parts, 2, seal_key);
}

/* DER MechTypeList { NTLMSSP } as sent in NegTokenInit */
static const uint8_t mech_list[14] = { 0x30, 0x0c, 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a };

int ntlm_mech_list_mic(const uint8_t session_key[16], int key_exchange, uint8_t mic[16])
{
    uint8_t sign_key[16], seal_key[16], seq[4] = { 0, 0, 0, 0 }, mac[16];
    smb_blob parts[2];
    int rc = -1;
    if (ntlm_client_keys(session_key, sign_key, seal_key)) return -1;
    parts[0].p = seq; parts[0].n = 4;
    parts[1].p = mech_list; parts[1].n = sizeof mech_list;
    if (!smbc_hmac_md5(sign_key, parts, 2, mac)) {
        smb_p32(mic, 1);
        if (key_exchange) smbc_rc4(seal_key, mac, mic + 4, 8);
        else memcpy(mic + 4, mac, 8);
        smb_p32(mic + 12, 0);
        rc = 0;
    }
    smb_wipe(sign_key, 16);
    smb_wipe(seal_key, 16);
    return rc;
}

/* ---------------------------------------------------------------- SPNEGO (DER) */
static size_t der_hdr(uint8_t *p, uint8_t tag, size_t len)
{
    p[0] = tag;
    if (len < 128) { p[1] = (uint8_t)len; return 2; }
    if (len < 256) { p[1] = 0x81; p[2] = (uint8_t)len; return 3; }
    p[1] = 0x82; p[2] = (uint8_t)(len >> 8); p[3] = (uint8_t)len;
    return 4;
}

static size_t der_len(size_t len) { return len < 128 ? 2 : len < 256 ? 3 : 4; }

int spnego_wrap(int first, const uint8_t *token, size_t len, const uint8_t *mic, uint8_t **out, size_t *out_len)
{
    static const uint8_t oid_spnego[] = { 0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02 };
    static const uint8_t mechs[] = { 0xa0, 0x0e, 0x30, 0x0c, 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a };
    const size_t octet = der_len(len) + len, a2 = der_len(octet) + octet;
    const size_t body = (first ? sizeof mechs : 0) + a2 + (mic ? 20 : 0), seq = der_len(body) + body, ctx = der_len(seq) + seq;
    uint8_t *p, *o;
    if (len > 0x8000) return -1;
    o = p = (uint8_t *)smb_alloc(ctx + sizeof oid_spnego + 8);
    if (!p) return -1;
    if (first) {
        p += der_hdr(p, 0x60, sizeof oid_spnego + ctx);
        memcpy(p, oid_spnego, sizeof oid_spnego);
        p += sizeof oid_spnego;
    }
    p += der_hdr(p, first ? 0xa0 : 0xa1, seq);
    p += der_hdr(p, 0x30, body);
    if (first) { memcpy(p, mechs, sizeof mechs); p += sizeof mechs; }
    p += der_hdr(p, 0xa2, octet);
    p += der_hdr(p, 0x04, len);
    memcpy(p, token, len);
    p += len;
    if (mic) {                                                      /* mechListMIC [3] OCTET STRING */
        p += der_hdr(p, 0xa3, 18);
        p += der_hdr(p, 0x04, 16);
        memcpy(p, mic, 16);
        p += 16;
    }
    *out = o;
    *out_len = (size_t)(p - o);
    return 0;
}

/* reads one TLV at b[*at]; 0 on success, value in v/vn, *at moved past it */
static int der_next(const uint8_t *b, size_t n, size_t *at, uint8_t *tag, const uint8_t **v, size_t *vn)
{
    size_t p = *at, len, k;
    if (!smb_in(n, p, 2)) return -1;
    *tag = b[p++];
    len = b[p++];
    if (len & 0x80) {
        k = len & 0x7f;
        if (!k || k > 3 || !smb_in(n, p, k)) return -1;
        for (len = 0; k; --k) len = len << 8 | b[p++];
    }
    if (!smb_in(n, p, len)) return -1;
    *v = b + p;
    *vn = len;
    *at = p + len;
    return 0;
}

int spnego_unwrap(const uint8_t *blob, size_t len, const uint8_t **token, size_t *token_len)
{
    uint8_t tag;
    const uint8_t *v, *s, *e, *o;
    size_t at = 0, vn, sn, en, on, i;
    if (len >= 12 && !memcmp(blob, "NTLMSSP\0", 8)) { *token = blob; *token_len = len; return 0; }
    if (der_next(blob, len, &at, &tag, &v, &vn) || tag != 0xa1) return -1;
    at = 0;
    if (der_next(v, vn, &at, &tag, &s, &sn) || tag != 0x30) return -1;
    for (i = 0; i < sn;) {
        if (der_next(s, sn, &i, &tag, &e, &en)) return -1;
        if (tag == 0xa2) {
            size_t j = 0;
            if (der_next(e, en, &j, &tag, &o, &on) || tag != 0x04) return -1;
            *token = o;
            *token_len = on;
            return 0;
        }
    }
    return -1;
}
