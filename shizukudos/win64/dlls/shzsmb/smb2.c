/* SPDX-License-Identifier: GPL-2.0-only
 * See smb2.h. Section numbers refer to MS-SMB2.
 */
#include "smb2.h"
#include "smb_crypto.h"
#include "ntlm.h"

enum { C_NEGOTIATE, C_SESSION_SETUP, C_LOGOFF, C_TREE_CONNECT, C_TREE_DISCONNECT, C_CREATE, C_CLOSE, C_FLUSH, C_READ, C_WRITE,
       C_LOCK, C_IOCTL, C_CANCEL, C_ECHO, C_QUERY_DIRECTORY, C_CHANGE_NOTIFY, C_QUERY_INFO, C_SET_INFO };

#define HDR 64
#define F_RESPONSE 1u
#define F_ASYNC 2u
#define F_SIGNED 8u
#define MAX_IO (1u << 20)                       /* bytes per READ/WRITE, whatever the server offers */
#define RX_MAX (MAX_IO + 0x10000u)
#define CAP_LARGE_MTU 4u
#define CAP_ENCRYPTION 0x40u

typedef struct {
    const uint8_t *msg;                          /* header + body of the response, valid until the next call */
    size_t len;
} reply;

void smb2_init(smb_conn *c, const smb_transport *io, uint32_t options, uint16_t min_dialect, uint16_t max_dialect)
{
    memset(c, 0, sizeof *c);
    c->io = *io;
    c->options = options;
    c->min_dialect = min_dialect ? min_dialect : 0x0210;
    c->max_dialect = max_dialect ? max_dialect : 0x0311;
    c->credits = 1;
    c->max_read = c->max_write = c->max_transact = 65536;
}

void smb2_destroy(smb_conn *c)
{
    smb_free(c->rx);
    smb_wipe(c, sizeof *c);
    c->dead = 1;
}

static uint32_t fail(smb_conn *c, uint32_t e)
{
    c->dead = 1;
    return e;
}

static int sign_mac(const smb_conn *c, const uint8_t *msg, size_t n, uint8_t mac[16])
{
    if (c->dialect >= 0x0300) return smbc_aes_cmac(c->signing_key, msg, n, mac);
    {
        uint8_t full[32];
        if (smbc_hmac_sha256(c->signing_key, msg, n, full)) return -1;
        memcpy(mac, full, 16);
    }
    return 0;
}

/* 1 when the message carries a valid signature; the signature field is zeroed for the computation and restored. */
static int signature_ok(const smb_conn *c, uint8_t *msg, size_t n)
{
    uint8_t got[16], mac[16];
    int ok;
    if (n < HDR || !(smb_le32(msg + 16) & F_SIGNED)) return 0;
    memcpy(got, msg + 48, 16);
    memset(msg + 48, 0, 16);
    ok = !sign_mac(c, msg, n, mac) && !smb_diff(mac, got, 16);
    memcpy(msg + 48, got, 16);
    return ok;
}

static int hash_chain(uint8_t hash[64], const void *msg, size_t n)
{
    smb_blob parts[2];
    uint8_t out[64];
    parts[0].p = hash; parts[0].n = 64;
    parts[1].p = msg; parts[1].n = n;
    if (smbc_sha512(parts, 2, out)) return -1;
    memcpy(hash, out, 64);
    return 0;
}

static int send_all(smb_conn *c, const void *p, size_t n) { return c->io.send(c->io.ctx, p, n); }

static uint32_t need_rx(smb_conn *c, size_t n)
{
    if (n <= c->rx_cap) return SMB_OK;
    smb_free(c->rx);
    c->rx_cap = 0;
    c->rx = (uint8_t *)smb_alloc(n);
    if (!c->rx) return SMB_E_NOMEM;
    c->rx_cap = n;
    return SMB_OK;
}

/* Sends one request and returns the matching response. `hash` accumulates the pre-authentication hash (3.1.1).
 * body_len may be followed by `data` (WRITE payload). The return value is the server status or SMB_E_*. */
static uint32_t call(smb_conn *c, uint16_t command, const smb_tree *t, const uint8_t *body, size_t body_len,
                     const void *data, size_t data_len, uint32_t charge, uint8_t *hash, reply *r)
{
    const size_t n = HDR + body_len + data_len;
    const int seal = c->encrypt || (t && t->encrypt);
    uint8_t *tx, *msg;
    uint64_t mid = c->message_id;
    unsigned tries;
    size_t total;

    memset(r, 0, sizeof *r);
    if (c->dead) return SMB_E_IO;
    if (!charge) charge = 1;
    if (c->credits < charge) return fail(c, SMB_E_PROTOCOL);      /* the server stopped granting credits */
    total = 4 + (seal ? 52 : 0) + n;
    if (n > 0xffffff - 52) return SMB_E_ARGUMENT;
    tx = (uint8_t *)smb_alloc(total);
    if (!tx) return SMB_E_NOMEM;
    msg = tx + 4 + (seal ? 52 : 0);
    memcpy(msg, "\xfeSMB", 4);
    smb_p16(msg + 4, HDR);
    smb_p16(msg + 6, c->dialect >= 0x0210 ? (uint16_t)charge : 0);
    smb_p16(msg + 12, command);
    smb_p16(msg + 14, c->credits < 64 ? 64 : 1);
    smb_p64(msg + 24, mid);
    smb_p32(msg + 36, t ? t->id : 0);
    smb_p64(msg + 40, c->session_id);
    if (body_len) memcpy(msg + HDR, body, body_len);
    if (data_len) memcpy(msg + HDR + body_len, data, data_len);
    c->message_id += charge;
    c->credits -= charge;

    if (c->signing && !seal && command != C_SESSION_SETUP) {
        uint8_t mac[16];
        smb_p32(msg + 16, F_SIGNED);
        if (sign_mac(c, msg, n, mac)) goto crypto;
        memcpy(msg + 48, mac, 16);
    }
    if (hash && hash_chain(hash, msg, n)) goto crypto;
    if (seal) {                                                  /* 2.2.41 TRANSFORM_HEADER */
        uint8_t *th = tx + 4;
        memcpy(th, "\xfdSMB", 4);
        smb_p64(th + 20, ++c->nonce);                            /* never repeats for this key */
        smb_p32(th + 36, (uint32_t)n);
        smb_p16(th + 42, 1);
        smb_p64(th + 44, c->session_id);
        if (smbc_seal(c->cipher, c->seal_key, th + 20, th + 20, 32, msg, msg, n, th + 4)) goto crypto;
    }
    {
        const size_t wire = total - 4;
        tx[1] = (uint8_t)(wire >> 16); tx[2] = (uint8_t)(wire >> 8); tx[3] = (uint8_t)wire;
    }
    if (send_all(c, tx, total)) { smb_free(tx); return fail(c, SMB_E_IO); }
    smb_free(tx);

    for (tries = 0; tries < 16; ++tries) {
        uint8_t h[4];
        uint32_t len, flags, status;
        uint8_t *m;
        size_t mn;
        int sealed = 0;
        if (c->io.recv(c->io.ctx, h, 4)) return fail(c, SMB_E_IO);
        len = (uint32_t)h[1] << 16 | (uint32_t)h[2] << 8 | h[3];
        if (h[0] != 0 || len < HDR || len > RX_MAX) return fail(c, SMB_E_PROTOCOL);
        if (need_rx(c, len)) return fail(c, SMB_E_NOMEM);
        if (c->io.recv(c->io.ctx, c->rx, len)) return fail(c, SMB_E_IO);
        m = c->rx;
        mn = len;
        if (!memcmp(m, "\xfdSMB", 4)) {
            if (!c->cipher || !c->signing || mn < 52 + HDR || smb_le32(m + 36) != mn - 52 || smb_le16(m + 42) != 1 ||
                smb_le64(m + 44) != c->session_id)
                return fail(c, SMB_E_PROTOCOL);
            if (smbc_open(c->cipher, c->open_key, m + 20, m + 20, 32, m + 52, m + 52, mn - 52, m + 4))
                return fail(c, SMB_E_SIGNATURE);
            m += 52;
            mn -= 52;
            sealed = 1;
        }
        if (memcmp(m, "\xfeSMB", 4) || smb_le16(m + 4) != HDR) return fail(c, SMB_E_PROTOCOL);
        flags = smb_le32(m + 16);
        if (!(flags & F_RESPONSE) || smb_le32(m + 20) != 0) return fail(c, SMB_E_PROTOCOL);   /* no compounds were sent */
        if (smb_le64(m + 24) == ~0ull) continue;                  /* unsolicited oplock/lease break: none were asked for */
        if (smb_le64(m + 24) != mid || smb_le16(m + 12) != command) return fail(c, SMB_E_PROTOCOL);
        status = smb_le32(m + 8);
        if (smb_le16(m + 14) <= 8192 && c->credits < 65536) c->credits += smb_le16(m + 14);
        if (status == SMB_STATUS_PENDING && (flags & F_ASYNC)) continue;                       /* 3.2.5.1.5 */
        if (seal && !sealed) return fail(c, SMB_E_SIGNATURE);
        if (!sealed && c->signing && command != C_SESSION_SETUP && !signature_ok(c, m, mn)) return fail(c, SMB_E_SIGNATURE);
        if (c->session_id && command != C_SESSION_SETUP && command != C_NEGOTIATE && smb_le64(m + 40) != c->session_id)
            return fail(c, SMB_E_PROTOCOL);
        if (status >= SMB_E_IO && status <= SMB_E_LAST) return fail(c, SMB_E_PROTOCOL);
        if (hash && (status == SMB_STATUS_MORE_PROCESSING || command == C_NEGOTIATE) && hash_chain(hash, m, mn))
            return fail(c, SMB_E_PROTOCOL);
        r->msg = m;
        r->len = mn;
        return status;
    }
    return fail(c, SMB_E_PROTOCOL);
crypto:
    smb_free(tx);
    return fail(c, SMB_E_PROTOCOL);
}

/* The body of a successful response must have the StructureSize the command defines and at least `fixed` bytes. */
static const uint8_t *body_of(smb_conn *c, const reply *r, uint16_t structure, size_t fixed)
{
    if (!r->msg || r->len < HDR + fixed || r->len < HDR + 2 || smb_le16(r->msg + HDR) != structure) {
        c->dead = 1;
        return 0;
    }
    return r->msg + HDR;
}

/* ---------------------------------------------------------------- NEGOTIATE (2.2.3, 2.2.4) */
uint32_t smb2_negotiate(smb_conn *c)
{
    static const uint16_t all[4] = { 0x0210, 0x0300, 0x0302, 0x0311 };
    uint8_t q[36 + 8 + 4 + (8 + 38) + 2 + (8 + 6)];
    unsigned i, count = 0;
    size_t n, ctx_at;
    reply r;
    const uint8_t *b;
    uint32_t st;

    if (smb_random(c->client_guid, 16)) return fail(c, SMB_E_PROTOCOL);
    memset(q, 0, sizeof q);
    smb_p16(q, 36);
    smb_p16(q + 4, 1 | 2);                                        /* signing enabled and required */
    smb_p32(q + 8, CAP_LARGE_MTU | CAP_ENCRYPTION);
    memcpy(q + 12, c->client_guid, 16);
    for (i = 0; i < 4; ++i)
        if (all[i] >= c->min_dialect && all[i] <= c->max_dialect) smb_p16(q + 36 + 2 * count++, all[i]);
    if (!count) return SMB_E_DIALECT;
    smb_p16(q + 2, (uint16_t)count);
    n = 36 + 2 * count;
    if (c->max_dialect >= 0x0311) {
        ctx_at = ((HDR + n + 7) & ~(size_t)7) - HDR;
        smb_p32(q + 28, (uint32_t)(HDR + ctx_at));
        smb_p16(q + 32, 2);
        n = ctx_at;
        smb_p16(q + n, 1);                                        /* PREAUTH_INTEGRITY_CAPABILITIES */
        smb_p16(q + n + 2, 38);
        smb_p16(q + n + 8, 1);                                    /* one hash algorithm */
        smb_p16(q + n + 10, 32);                                  /* salt length */
        smb_p16(q + n + 12, 1);                                   /* SHA-512 */
        if (smb_random(q + n + 14, 32)) return fail(c, SMB_E_PROTOCOL);
        n += 8 + 38;
        n = ((HDR + n + 7) & ~(size_t)7) - HDR;
        smb_p16(q + n, 2);                                        /* ENCRYPTION_CAPABILITIES */
        smb_p16(q + n + 2, 6);
        smb_p16(q + n + 8, 2);
        smb_p16(q + n + 10, 2);                                   /* AES-128-GCM */
        smb_p16(q + n + 12, 1);                                   /* AES-128-CCM */
        n += 8 + 6;
    }
    memset(c->preauth, 0, 64);
    st = call(c, C_NEGOTIATE, 0, q, n, 0, 0, 1, c->preauth, &r);
    if (st) return st >= 0xE0000000u && st <= SMB_E_LAST ? st : fail(c, st);
    b = body_of(c, &r, 65, 64);
    if (!b) return SMB_E_PROTOCOL;
    c->server_security_mode = smb_le16(b + 2);
    c->dialect = smb_le16(b + 4);
    for (i = 0; i < count; ++i)
        if (c->dialect == smb_le16(q + 36 + 2 * i)) break;
    if (i == count) return fail(c, SMB_E_DIALECT);
    memcpy(c->server_guid, b + 8, 16);
    c->server_caps = smb_le32(b + 24);
    c->max_transact = smb_le32(b + 28);
    c->max_read = smb_le32(b + 32);
    c->max_write = smb_le32(b + 36);
    if (c->max_transact < 4096 || c->max_read < 4096 || c->max_write < 4096) return fail(c, SMB_E_PROTOCOL);
    if (c->dialect >= 0x0300 && c->dialect < 0x0311 && (c->server_caps & CAP_ENCRYPTION)) c->cipher = SMBC_AES128_CCM;
    if (c->dialect == 0x0311) {
        unsigned contexts = smb_le16(b + 6), k;
        size_t at = smb_le32(b + 60);
        int preauth = 0;
        if (contexts > 16) return fail(c, SMB_E_PROTOCOL);
        for (k = 0; k < contexts; ++k) {
            uint16_t type, len;
            const uint8_t *d;
            at = (at + 7) & ~(size_t)7;
            if (at < HDR || !smb_in(r.len, at, 8)) return fail(c, SMB_E_PROTOCOL);
            type = smb_le16(r.msg + at);
            len = smb_le16(r.msg + at + 2);
            if (!smb_in(r.len, at + 8, len)) return fail(c, SMB_E_PROTOCOL);
            d = r.msg + at + 8;
            if (type == 1) {
                if (preauth || len < 6 || smb_le16(d) != 1 || smb_le16(d + 4) != 1) return fail(c, SMB_E_PROTOCOL);
                preauth = 1;
            } else if (type == 2) {
                uint16_t id;
                if (len < 4 || smb_le16(d) != 1) return fail(c, SMB_E_PROTOCOL);
                id = smb_le16(d + 2);
                if (id > 2) return fail(c, SMB_E_PROTOCOL);
                c->cipher = id == 2 ? SMBC_AES128_GCM : id == 1 ? SMBC_AES128_CCM : 0;
            }
            at += 8u + len;
        }
        if (!preauth) return fail(c, SMB_E_PROTOCOL);
    }
    return SMB_OK;
}

/* ---------------------------------------------------------------- SESSION_SETUP (3.2.4.2.3, 3.2.5.3) */
static uint32_t session_leg(smb_conn *c, const uint8_t *token, size_t token_len, uint8_t *hash, reply *r)
{
    uint8_t *q;
    uint32_t st;
    if (token_len > 0xF000) return SMB_E_ARGUMENT;
    q = (uint8_t *)smb_alloc(24 + token_len);
    if (!q) return SMB_E_NOMEM;
    smb_p16(q, 25);
    q[3] = 1 | 2;                                                 /* SecurityMode: signing enabled and required */
    smb_p16(q + 12, HDR + 24);
    smb_p16(q + 14, (uint16_t)token_len);
    memcpy(q + 24, token, token_len);
    st = call(c, C_SESSION_SETUP, 0, q, 24 + token_len, 0, 0, 1, hash, r);
    smb_free(q);
    return st;
}

static int derive_keys(smb_conn *c, const uint8_t session_key[16])
{
    if (c->dialect == 0x0311) {
        return smbc_kdf(session_key, "SMBSigningKey", 14, c->session_preauth, 64, c->signing_key) ||
               smbc_kdf(session_key, "SMBC2SCipherKey", 16, c->session_preauth, 64, c->seal_key) ||
               smbc_kdf(session_key, "SMBS2CCipherKey", 16, c->session_preauth, 64, c->open_key);
    }
    if (c->dialect >= 0x0300) {
        return smbc_kdf(session_key, "SMB2AESCMAC", 12, "SmbSign", 8, c->signing_key) ||
               smbc_kdf(session_key, "SMB2AESCCM", 11, "ServerIn ", 10, c->seal_key) ||
               smbc_kdf(session_key, "SMB2AESCCM", 11, "ServerOut", 10, c->open_key);
    }
    memcpy(c->signing_key, session_key, 16);
    return 0;
}

uint32_t smb2_session_setup(smb_conn *c, const smb_credentials *cred)
{
    uint8_t *wrapped = 0, *auth = 0, session_key[16], mic[16];
    int key_exchange = 0;
    size_t wrapped_len = 0, auth_len = 0, token_len, off, len;
    const uint8_t *token, *b;
    ntlm_auth_in in;
    reply r;
    uint32_t st;
    int anonymous = !cred->ntowf;

    memcpy(c->session_preauth, c->preauth, 64);
    if (spnego_wrap(1, ntlm_negotiate_message, sizeof ntlm_negotiate_message, 0, &wrapped, &wrapped_len)) return SMB_E_NOMEM;
    st = session_leg(c, wrapped, wrapped_len, c->session_preauth, &r);
    smb_free(wrapped);
    wrapped = 0;
    if (st != SMB_STATUS_MORE_PROCESSING) return st ? st : fail(c, SMB_E_PROTOCOL);
    b = body_of(c, &r, 9, 8);
    if (!b) return SMB_E_PROTOCOL;
    off = smb_le16(b + 4);
    len = smb_le16(b + 6);
    if (!smb_in(r.len, off, len) || off < HDR) return fail(c, SMB_E_PROTOCOL);
    c->session_id = smb_le64(r.msg + 40);
    if (!c->session_id || spnego_unwrap(r.msg + off, len, &token, &token_len)) return fail(c, SMB_E_PROTOCOL);

    memset(&in, 0, sizeof in);
    in.user = cred->user;
    in.domain = cred->domain;
    in.workstation = cred->workstation;
    in.target_name = cred->target_name;
    in.ntowf = cred->ntowf;
    if (smb_random(in.client_challenge, 8) || smb_random(in.random_session_key, 16)) return fail(c, SMB_E_PROTOCOL);
    if (ntlm_authenticate(token, token_len, &in, &auth, &auth_len, session_key, &key_exchange)) return fail(c, SMB_E_PROTOCOL);
    smb_wipe(&in, sizeof in);
    if (!anonymous && ntlm_mech_list_mic(session_key, key_exchange, mic)) { smb_free(auth); return fail(c, SMB_E_PROTOCOL); }
    if (spnego_wrap(0, auth, auth_len, anonymous ? 0 : mic, &wrapped, &wrapped_len)) { smb_free(auth); return SMB_E_NOMEM; }
    smb_free(auth);
    st = session_leg(c, wrapped, wrapped_len, c->session_preauth, &r);
    smb_free(wrapped);
    if (st) { smb_wipe(session_key, 16); return st; }
    b = body_of(c, &r, 9, 8);
    if (!b) return SMB_E_PROTOCOL;
    c->session_flags = smb_le16(b + 2);
    if (smb_le64(r.msg + 40) != c->session_id) return fail(c, SMB_E_PROTOCOL);
    if (derive_keys(c, session_key)) return fail(c, SMB_E_PROTOCOL);
    smb_wipe(session_key, 16);

    if (!anonymous && !(c->session_flags & 3)) {
        /* the final response proves that the server knows the session key */
        if (!signature_ok(c, (uint8_t *)r.msg, r.len)) return fail(c, SMB_E_SIGNATURE);
        c->signing = 1;
    } else if (!anonymous && !(c->options & SMB_OPT_ALLOW_GUEST)) {
        return fail(c, SMB_E_GUEST);
    }
    if ((c->options & SMB_OPT_ENCRYPT) && (!c->signing || !c->cipher)) return fail(c, SMB_E_NOENCRYPT);
    if ((c->session_flags & 4) && (!c->signing || !c->cipher)) return fail(c, SMB_E_NOENCRYPT);
    c->encrypt = c->signing && c->cipher && ((c->session_flags & 4) || (c->options & SMB_OPT_ENCRYPT));
    return SMB_OK;
}

uint32_t smb2_logoff(smb_conn *c)
{
    uint8_t q[4] = { 4, 0, 0, 0 };
    reply r;
    return call(c, C_LOGOFF, 0, q, 4, 0, 0, 1, 0, &r);
}

/* ---------------------------------------------------------------- TREE_CONNECT (2.2.9) and VALIDATE_NEGOTIATE_INFO */
static uint32_t validate_negotiate(smb_conn *c, const smb_tree *t)
{
    static const uint16_t all[3] = { 0x0210, 0x0300, 0x0302 };
    uint8_t q[24 + 8], out[24], any[16];
    uint32_t got = 0, st;
    unsigned i, count = 0;
    memset(q, 0, sizeof q);
    memset(any, 0xff, sizeof any);
    smb_p32(q, CAP_LARGE_MTU | CAP_ENCRYPTION);
    memcpy(q + 4, c->client_guid, 16);
    smb_p16(q + 20, 1 | 2);
    for (i = 0; i < 3; ++i)
        if (all[i] >= c->min_dialect && all[i] <= c->max_dialect) smb_p16(q + 24 + 2 * count++, all[i]);
    smb_p16(q + 22, (uint16_t)count);
    /* a client that also offered 3.1.1 and ended up lower must send the same list */
    if (c->max_dialect >= 0x0311) {
        smb_p16(q + 24 + 2 * count++, 0x0311);
        smb_p16(q + 22, (uint16_t)count);
    }
    st = smb2_ioctl(c, t, any, 0x00140204u, q, 24 + 2 * count, out, sizeof out, &got);
    if (st) return st;
    if (got < 24 || smb_le32(out) != c->server_caps || memcmp(out + 4, c->server_guid, 16) ||
        smb_le16(out + 20) != c->server_security_mode || smb_le16(out + 22) != c->dialect)
        return fail(c, SMB_E_DOWNGRADE);
    return SMB_OK;
}

uint32_t smb2_tree_connect(smb_conn *c, const uint16_t *unc, smb_tree *t)
{
    const size_t n = smb_wlen(unc) * 2;
    uint8_t *q;
    reply r;
    const uint8_t *b;
    uint32_t st;
    memset(t, 0, sizeof *t);
    if (!n || n > 2048) return SMB_E_ARGUMENT;
    q = (uint8_t *)smb_alloc(8 + n);
    if (!q) return SMB_E_NOMEM;
    smb_p16(q, 9);
    smb_p16(q + 4, HDR + 8);
    smb_p16(q + 6, (uint16_t)n);
    memcpy(q + 8, unc, n);
    st = call(c, C_TREE_CONNECT, 0, q, 8 + n, 0, 0, 1, 0, &r);
    smb_free(q);
    if (st) return st;
    b = body_of(c, &r, 16, 16);
    if (!b) return SMB_E_PROTOCOL;
    t->id = smb_le32(r.msg + 36);
    t->type = b[2];
    t->share_flags = smb_le32(b + 4);
    if (t->share_flags & 0x8000u) {                               /* SMB2_SHAREFLAG_ENCRYPT_DATA */
        if (!c->signing || !c->cipher) return SMB_E_NOENCRYPT;
        t->encrypt = 1;
    }
    if (c->signing && !c->validated && c->dialect >= 0x0300 && c->dialect < 0x0311) {
        st = validate_negotiate(c, t);
        if (st) return fail(c, st >= 0xE0000000u && st <= SMB_E_LAST ? st : SMB_E_DOWNGRADE);
        c->validated = 1;
    }
    return SMB_OK;
}

uint32_t smb2_tree_disconnect(smb_conn *c, smb_tree *t)
{
    uint8_t q[4] = { 4, 0, 0, 0 };
    reply r;
    return call(c, C_TREE_DISCONNECT, t, q, 4, 0, 0, 1, 0, &r);
}

/* ---------------------------------------------------------------- files */
uint32_t smb2_create(smb_conn *c, const smb_tree *t, const uint16_t *path, uint32_t access, uint32_t attributes, uint32_t share,
                     uint32_t disposition, uint32_t options, smb_file *f)
{
    const size_t n = smb_wlen(path) * 2;
    uint8_t *q;
    reply r;
    const uint8_t *b;
    uint32_t st;
    memset(f, 0, sizeof *f);
    if (n > 8192) return SMB_E_ARGUMENT;
    q = (uint8_t *)smb_alloc(56 + n + 2);
    if (!q) return SMB_E_NOMEM;
    smb_p16(q, 57);
    smb_p32(q + 4, 2);                                            /* Impersonation */
    smb_p32(q + 24, access);
    smb_p32(q + 28, attributes);
    smb_p32(q + 32, share);
    smb_p32(q + 36, disposition);
    smb_p32(q + 40, options);
    smb_p16(q + 44, HDR + 56);
    smb_p16(q + 46, (uint16_t)n);
    if (n) memcpy(q + 56, path, n);
    st = call(c, C_CREATE, t, q, 56 + (n ? n : 1), 0, 0, 1, 0, &r);
    smb_free(q);
    if (st) return st;
    b = body_of(c, &r, 89, 88);
    if (!b) return SMB_E_PROTOCOL;
    f->create_action = smb_le32(b + 4);
    f->create_time = smb_le64(b + 8);
    f->access_time = smb_le64(b + 16);
    f->write_time = smb_le64(b + 24);
    f->size = smb_le64(b + 48);
    f->attributes = smb_le32(b + 56);
    memcpy(f->id, b + 64, 16);
    return SMB_OK;
}

uint32_t smb2_close(smb_conn *c, const smb_tree *t, const smb_file *f)
{
    uint8_t q[24];
    reply r;
    memset(q, 0, sizeof q);
    smb_p16(q, 24);
    memcpy(q + 8, f->id, 16);
    return call(c, C_CLOSE, t, q, 24, 0, 0, 1, 0, &r);
}

/* Largest transfer the server and the current credits allow. */
static uint32_t io_size(const smb_conn *c, uint32_t server_max, uint32_t want)
{
    uint32_t n = want > MAX_IO ? MAX_IO : want;
    if (n > server_max) n = server_max;
    if (!(c->server_caps & CAP_LARGE_MTU) && n > 65536) n = 65536;
    if (c->credits && (uint64_t)c->credits * 65536 < n) n = c->credits * 65536;
    return n;
}

uint32_t smb2_read(smb_conn *c, const smb_tree *t, const smb_file *f, uint64_t offset, void *buf, uint32_t len, uint32_t *done)
{
    uint8_t q[49];
    reply r;
    const uint8_t *b;
    uint32_t st, n, off;
    *done = 0;
    if (!len) return SMB_OK;
    len = io_size(c, c->max_read, len);
    memset(q, 0, sizeof q);
    smb_p16(q, 49);
    q[2] = 0x50;
    smb_p32(q + 4, len);
    smb_p64(q + 8, offset);
    memcpy(q + 16, f->id, 16);
    st = call(c, C_READ, t, q, 49, 0, 0, 1 + (len - 1) / 65536, 0, &r);
    if (st && st != SMB_STATUS_BUFFER_OVERFLOW) return st;       /* a pipe message longer than asked: data and the status */
    b = body_of(c, &r, 17, 16);
    if (!b) return SMB_E_PROTOCOL;
    off = b[2];
    n = smb_le32(b + 4);
    if (n > len || off < HDR + 16 || !smb_in(r.len, off, n)) return fail(c, SMB_E_PROTOCOL);
    memcpy(buf, r.msg + off, n);
    *done = n;
    return st;
}

uint32_t smb2_write(smb_conn *c, const smb_tree *t, const smb_file *f, uint64_t offset, const void *buf, uint32_t len,
                    uint32_t *done)
{
    uint8_t q[48];
    reply r;
    const uint8_t *b;
    uint32_t st, n;
    *done = 0;
    if (!len) return SMB_OK;
    len = io_size(c, c->max_write, len);
    memset(q, 0, sizeof q);
    smb_p16(q, 49);
    smb_p16(q + 2, HDR + 48);
    smb_p32(q + 4, len);
    smb_p64(q + 8, offset);
    memcpy(q + 16, f->id, 16);
    st = call(c, C_WRITE, t, q, 48, buf, len, 1 + (len - 1) / 65536, 0, &r);
    if (st) return st;
    b = body_of(c, &r, 17, 16);
    if (!b) return SMB_E_PROTOCOL;
    n = smb_le32(b + 4);
    if (!n || n > len) return fail(c, SMB_E_PROTOCOL);
    *done = n;
    return SMB_OK;
}

uint32_t smb2_parse_directory(const uint8_t *buf, size_t n, int (*entry)(void *ctx, const smb_dirent *e), void *ctx)
{
    size_t at = 0;
    uint16_t name[260];
    for (;;) {
        const uint8_t *e;
        uint32_t next, name_bytes, i;
        smb_dirent d;
        if (!smb_in(n, at, 64)) return SMB_E_PROTOCOL;
        e = buf + at;
        next = smb_le32(e);
        name_bytes = smb_le32(e + 60);
        if (name_bytes < 2 || (name_bytes & 1) || name_bytes > 255 * 2 || !smb_in(n, at + 64, name_bytes))
            return SMB_E_PROTOCOL;
        for (i = 0; i < name_bytes / 2; ++i) {
            name[i] = smb_le16(e + 64 + 2 * i);
            /* a name with a separator could make a recursive copy write outside its destination */
            if (!name[i] || name[i] == '\\' || name[i] == '/') return SMB_E_PROTOCOL;
        }
        d.name = name;
        d.name_len = name_bytes / 2;
        d.create_time = smb_le64(e + 8);
        d.access_time = smb_le64(e + 16);
        d.write_time = smb_le64(e + 24);
        d.size = smb_le64(e + 40);
        d.attributes = smb_le32(e + 56);
        if (entry(ctx, &d)) return SMB_OK;
        if (!next) return SMB_OK;
        if (next < 64 + name_bytes || next > n - at) return SMB_E_PROTOCOL;
        at += next;
    }
}

uint32_t smb2_query_directory(smb_conn *c, const smb_tree *t, const smb_file *dir, const uint16_t *pattern, int restart,
                              int (*entry)(void *ctx, const smb_dirent *e), void *ctx)
{
    const size_t n = smb_wlen(pattern) * 2;
    uint8_t q[32 + 512];
    reply r;
    const uint8_t *b;
    uint32_t st, off, len, size;
    if (!n || n > 512) return SMB_E_ARGUMENT;
    size = io_size(c, c->max_transact, 65536);
    memset(q, 0, sizeof q);
    smb_p16(q, 33);
    q[2] = 1;                                                     /* FileDirectoryInformation */
    q[3] = restart ? 1 : 0;
    memcpy(q + 8, dir->id, 16);
    smb_p16(q + 24, HDR + 32);
    smb_p16(q + 26, (uint16_t)n);
    smb_p32(q + 28, size);
    memcpy(q + 32, pattern, n);
    st = call(c, C_QUERY_DIRECTORY, t, q, 32 + n, 0, 0, 1, 0, &r);
    if (st) return st;
    b = body_of(c, &r, 9, 8);
    if (!b) return SMB_E_PROTOCOL;
    off = smb_le16(b + 2);
    len = smb_le32(b + 4);
    if (off < HDR + 8 || !len || len > size || !smb_in(r.len, off, len)) return fail(c, SMB_E_PROTOCOL);
    st = smb2_parse_directory(r.msg + off, len, entry, ctx);
    return st ? fail(c, st) : SMB_OK;
}

uint32_t smb2_set_info(smb_conn *c, const smb_tree *t, const smb_file *f, uint8_t info_class, const void *data, uint32_t len)
{
    uint8_t q[32];
    reply r;
    if (len > 8192) return SMB_E_ARGUMENT;
    memset(q, 0, sizeof q);
    smb_p16(q, 33);
    q[2] = 1;                                                     /* SMB2_0_INFO_FILE */
    q[3] = info_class;
    smb_p32(q + 4, len);
    smb_p16(q + 8, HDR + 32);
    memcpy(q + 16, f->id, 16);
    return call(c, C_SET_INFO, t, q, 32, data, len, 1, 0, &r);
}

uint32_t smb2_ioctl(smb_conn *c, const smb_tree *t, const uint8_t id[16], uint32_t code, const void *in, uint32_t in_len,
                    void *out, uint32_t out_cap, uint32_t *out_len)
{
    uint8_t q[56];
    reply r;
    const uint8_t *b;
    uint32_t st, off, len;
    *out_len = 0;
    if (in_len > 65536 || out_cap > 65536) return SMB_E_ARGUMENT;
    memset(q, 0, sizeof q);
    smb_p16(q, 57);
    smb_p32(q + 4, code);
    memcpy(q + 8, id, 16);
    smb_p32(q + 24, HDR + 56);
    smb_p32(q + 28, in_len);
    smb_p32(q + 36, HDR + 56);
    smb_p32(q + 44, out_cap);
    smb_p32(q + 48, 1);                                           /* IS_FSCTL */
    st = call(c, C_IOCTL, t, q, 56, in, in_len, 1, 0, &r);
    if (st && st != SMB_STATUS_BUFFER_OVERFLOW) return st;
    b = body_of(c, &r, 49, 48);
    if (!b) return SMB_E_PROTOCOL;
    off = smb_le32(b + 32);
    len = smb_le32(b + 36);
    if (len > out_cap || (len && (off < HDR + 48 || !smb_in(r.len, off, len)))) return fail(c, SMB_E_PROTOCOL);
    if (len) memcpy(out, r.msg + off, len);
    *out_len = len;
    return st;
}
