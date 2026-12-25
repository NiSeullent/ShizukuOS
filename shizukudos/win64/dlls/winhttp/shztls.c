/* SPDX-License-Identifier: GPL-2.0-only
 * The TLS client half of the HTTP engine: the documented Windows SSPI Schannel contract of secur32.dll
 * (AcquireCredentialsHandleW(UNISP_NAME_W), InitializeSecurityContextW, QueryContextAttributesW(STREAM_SIZES),
 * EncryptMessage, DecryptMessage). secur32 is loaded on the first https request, so plain http never depends on it; a
 * system without a Schannel provider makes https requests fail with ERROR_WINHTTP_SECURE_CHANNEL_ERROR. There is no
 * fallback to an unprotected connection. */
#include "shzhttp.h"
#define SECURITY_WIN32
#include <sspi.h>
#include <schannel.h>

#define TLS_RECORD_CAP (16384 + 2048)
#define TLS_IN_CAP (4 * TLS_RECORD_CAP)

#ifndef SP_PROT_TLS1_3_CLIENT
#define SP_PROT_TLS1_3_CLIENT 0x00002000
#endif
/* values of the documented status codes used below */
#define SEC_E_OK_ ((SECURITY_STATUS)0)
#define SEC_I_CONTINUE_NEEDED_ ((SECURITY_STATUS)0x00090312)
#define SEC_I_CONTEXT_EXPIRED_ ((SECURITY_STATUS)0x00090317)
#define SEC_I_INCOMPLETE_CREDENTIALS_ ((SECURITY_STATUS)0x00090320)
#define SEC_I_RENEGOTIATE_ ((SECURITY_STATUS)0x00090321)
#define SEC_E_INCOMPLETE_MESSAGE_ ((SECURITY_STATUS)0x80090318)
#define SEC_E_WRONG_PRINCIPAL_ ((SECURITY_STATUS)0x80090322)
#define SEC_E_UNTRUSTED_ROOT_ ((SECURITY_STATUS)0x80090325)
#define SEC_E_CERT_UNKNOWN_ ((SECURITY_STATUS)0x80090327)
#define SEC_E_CERT_EXPIRED_ ((SECURITY_STATUS)0x80090328)
#define SEC_E_CERT_WRONG_USAGE_ ((SECURITY_STATUS)0x80090349)
#define CERT_E_CN_NO_MATCH_ ((SECURITY_STATUS)0x800B010F)
#define CERT_E_EXPIRED_ ((SECURITY_STATUS)0x800B0101)
#define CERT_E_UNTRUSTEDROOT_ ((SECURITY_STATUS)0x800B0109)
#define CERT_E_CHAINING_ ((SECURITY_STATUS)0x800B010A)
#define CERT_E_REVOKED_ ((SECURITY_STATUS)0x800B010C)
#define CRYPT_E_REVOKED_ ((SECURITY_STATUS)0x80092010)

typedef SECURITY_STATUS (WINAPI *acquire_fn)(SEC_WCHAR *, SEC_WCHAR *, unsigned long, void *, void *, SEC_GET_KEY_FN, void *,
                                             PCredHandle, PTimeStamp);
typedef SECURITY_STATUS (WINAPI *init_fn)(PCredHandle, PCtxtHandle, SEC_WCHAR *, unsigned long, unsigned long, unsigned long,
                                          PSecBufferDesc, unsigned long, PCtxtHandle, PSecBufferDesc, unsigned long *, PTimeStamp);
typedef SECURITY_STATUS (WINAPI *query_fn)(PCtxtHandle, unsigned long, void *);
typedef SECURITY_STATUS (WINAPI *encrypt_fn)(PCtxtHandle, unsigned long, PSecBufferDesc, unsigned long);
typedef SECURITY_STATUS (WINAPI *decrypt_fn)(PCtxtHandle, PSecBufferDesc, unsigned long, unsigned long *);
typedef SECURITY_STATUS (WINAPI *delete_fn)(PCtxtHandle);
typedef SECURITY_STATUS (WINAPI *freecred_fn)(PCredHandle);
typedef SECURITY_STATUS (WINAPI *freebuf_fn)(void *);

static struct {
    acquire_fn acquire;
    init_fn init;
    query_fn query;
    encrypt_fn encrypt;
    decrypt_fn decrypt;
    delete_fn delete_context;
    freecred_fn free_cred;
    freebuf_fn free_buffer;
    int ok;
} S;
static INIT_ONCE g_sspi_once = INIT_ONCE_STATIC_INIT;

static BOOL CALLBACK sspi_cb(PINIT_ONCE o, PVOID p, PVOID *c)
{
    HMODULE m = LoadLibraryW(L"secur32.dll");
    (void)o; (void)p; (void)c;
    if (!m) return TRUE;
    S.acquire = (acquire_fn)(void *)GetProcAddress(m, "AcquireCredentialsHandleW");
    S.init = (init_fn)(void *)GetProcAddress(m, "InitializeSecurityContextW");
    S.query = (query_fn)(void *)GetProcAddress(m, "QueryContextAttributesW");
    S.encrypt = (encrypt_fn)(void *)GetProcAddress(m, "EncryptMessage");
    S.decrypt = (decrypt_fn)(void *)GetProcAddress(m, "DecryptMessage");
    S.delete_context = (delete_fn)(void *)GetProcAddress(m, "DeleteSecurityContext");
    S.free_cred = (freecred_fn)(void *)GetProcAddress(m, "FreeCredentialsHandle");
    S.free_buffer = (freebuf_fn)(void *)GetProcAddress(m, "FreeContextBuffer");
    S.ok = S.acquire && S.init && S.query && S.encrypt && S.decrypt && S.delete_context && S.free_cred && S.free_buffer;
    return TRUE;
}

struct hx_tls {
    CredHandle cred;
    CtxtHandle ctx;
    int have_cred, have_ctx, eof;
    unsigned long flags;
    SecPkgContext_StreamSizes sizes;
    WCHAR host[256];
    unsigned char *out;                       /* header + data + trailer */
    DWORD in_len, plain_off, plain_len;
    unsigned char in[TLS_IN_CAP];             /* received, not yet decrypted */
    unsigned char plain[TLS_IN_CAP];          /* decrypted, not yet consumed */
};

static DWORD map_error(SECURITY_STATUS st, DWORD *flags)
{
    switch (st) {
    case SEC_E_UNTRUSTED_ROOT_: case CERT_E_UNTRUSTEDROOT_: case CERT_E_CHAINING_: *flags = HX_SEC_INVALID_CA; break;
    case SEC_E_WRONG_PRINCIPAL_: case CERT_E_CN_NO_MATCH_: *flags = HX_SEC_CN_INVALID; break;
    case SEC_E_CERT_EXPIRED_: case CERT_E_EXPIRED_: *flags = HX_SEC_DATE_INVALID; break;
    case CERT_E_REVOKED_: case CRYPT_E_REVOKED_: *flags = HX_SEC_CERT_REVOKED; break;
    case SEC_E_CERT_UNKNOWN_: case SEC_E_CERT_WRONG_USAGE_: *flags = HX_SEC_INVALID_CERT; break;
    default: *flags = HX_SEC_CHANNEL_ERROR; return HX_ERR_SECURE_CHANNEL;
    }
    return HX_ERR_SECURE_FAILURE;
}

static DWORD fill(hx_tls *t, const hx_io *io)
{
    DWORD got = 0, e;
    if (t->in_len >= TLS_IN_CAP) return HX_ERR_SECURE_CHANNEL;
    e = io->recv(io->ctx, t->in + t->in_len, TLS_IN_CAP - t->in_len, &got);
    if (e) return e;
    if (!got) return HX_ERR_CONNECTION;
    t->in_len += got;
    return HX_OK;
}

/* The InitializeSecurityContext loop: the first call creates the context, later ones consume what the server sent (also the
 * post-handshake messages DecryptMessage reports with SEC_I_RENEGOTIATE). */
static DWORD handshake(hx_tls *t, const hx_io *io, int first, DWORD *secure_flags)
{
    int need = !first && !t->in_len, rounds;
    for (rounds = 0; rounds < 64; ++rounds) {
        SecBuffer in[2], out[2];
        SecBufferDesc indesc = { SECBUFFER_VERSION, 2, in }, outdesc = { SECBUFFER_VERSION, 2, out };
        unsigned long attrs = 0;
        TimeStamp ts;
        SECURITY_STATUS st;
        DWORD e = HX_OK;
        if (need) {
            e = fill(t, io);
            if (e) return e;
            need = 0;
        }
        in[0].BufferType = SECBUFFER_TOKEN; in[0].pvBuffer = t->in; in[0].cbBuffer = t->in_len;
        in[1].BufferType = SECBUFFER_EMPTY; in[1].pvBuffer = 0; in[1].cbBuffer = 0;
        out[0].BufferType = SECBUFFER_TOKEN; out[0].pvBuffer = 0; out[0].cbBuffer = 0;
        out[1].BufferType = SECBUFFER_ALERT; out[1].pvBuffer = 0; out[1].cbBuffer = 0;
        st = S.init(&t->cred, t->have_ctx ? &t->ctx : 0, t->host, t->flags, 0, 0, t->have_ctx ? &indesc : 0, 0,
                    t->have_ctx ? 0 : &t->ctx, &outdesc, &attrs, &ts);
        if (!t->have_ctx && (st == SEC_I_CONTINUE_NEEDED_ || st == SEC_E_OK_)) {
            t->have_ctx = 1;
            in[1].BufferType = SECBUFFER_EMPTY;
        }
        if (st == SEC_E_INCOMPLETE_MESSAGE_) { need = 1; continue; }
        if (out[0].pvBuffer) {
            if (out[0].cbBuffer && (st == SEC_E_OK_ || st == SEC_I_CONTINUE_NEEDED_ || (attrs & ISC_RET_EXTENDED_ERROR)))
                e = io->send(io->ctx, out[0].pvBuffer, out[0].cbBuffer);
            S.free_buffer(out[0].pvBuffer);
        }
        if (out[1].pvBuffer) S.free_buffer(out[1].pvBuffer);
        if (st != SEC_E_OK_ && st != SEC_I_CONTINUE_NEEDED_ && st != SEC_I_INCOMPLETE_CREDENTIALS_) return map_error(st, secure_flags);
        if (e) return e;
        if (st == SEC_I_INCOMPLETE_CREDENTIALS_) continue;       /* client certificate requested: none, call again */
        if (in[1].BufferType == SECBUFFER_EXTRA && in[1].cbBuffer && in[1].cbBuffer <= t->in_len) {
            memmove(t->in, t->in + t->in_len - in[1].cbBuffer, in[1].cbBuffer);
            t->in_len = in[1].cbBuffer;
        } else {
            t->in_len = 0;
        }
        if (st == SEC_E_OK_) return HX_OK;
        need = !t->in_len;
    }
    return HX_ERR_SECURE_CHANNEL;
}

DWORD hx_tls_connect(const hx_io *io, const char *host, int manual, hx_tls **out, DWORD *secure_flags)
{
    hx_tls *t;
    SCHANNEL_CRED sc;
    SECURITY_STATUS st;
    TimeStamp ts;
    DWORD e;
    size_t i;
    *out = 0;
    *secure_flags = HX_SEC_CHANNEL_ERROR;
    InitOnceExecuteOnce(&g_sspi_once, sspi_cb, 0, 0);
    if (!S.ok) return HX_ERR_SECURE_CHANNEL;
    t = hx_alloc(sizeof *t);
    if (!t) return ERROR_NOT_ENOUGH_MEMORY;
    for (i = 0; host[i] && i < 255; ++i) t->host[i] = (unsigned char)host[i];
    memset(&sc, 0, sizeof sc);
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.dwFlags = SCH_CRED_NO_DEFAULT_CREDS | (manual ? SCH_CRED_MANUAL_CRED_VALIDATION : SCH_CRED_AUTO_CRED_VALIDATION);
    st = S.acquire(0, (SEC_WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, 0, &sc, 0, 0, &t->cred, &ts);
    if (st != SEC_E_OK_) { hx_free(t); return HX_ERR_SECURE_CHANNEL; }
    t->have_cred = 1;
    t->flags = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY | ISC_REQ_ALLOCATE_MEMORY |
               ISC_REQ_STREAM | ISC_REQ_EXTENDED_ERROR | (manual ? ISC_REQ_MANUAL_CRED_VALIDATION : 0);
    e = handshake(t, io, 1, secure_flags);
    if (!e && (S.query(&t->ctx, SECPKG_ATTR_STREAM_SIZES, &t->sizes) != SEC_E_OK_ || !t->sizes.cbMaximumMessage ||
               t->sizes.cbMaximumMessage > TLS_RECORD_CAP || t->sizes.cbHeader > 512 || t->sizes.cbTrailer > 1024))
        e = HX_ERR_SECURE_CHANNEL;
    if (!e) {
        t->out = hx_alloc((size_t)t->sizes.cbHeader + t->sizes.cbMaximumMessage + t->sizes.cbTrailer);
        if (!t->out) e = ERROR_NOT_ENOUGH_MEMORY;
    }
    if (e) { hx_tls_free(t); return e; }
    *secure_flags = 0;
    *out = t;
    return HX_OK;
}

DWORD hx_tls_write(hx_tls *t, const hx_io *io, const void *d, DWORD n)
{
    const unsigned char *p = d;
    while (n) {
        const DWORD k = n < t->sizes.cbMaximumMessage ? n : t->sizes.cbMaximumMessage;
        SecBuffer b[4];
        SecBufferDesc desc = { SECBUFFER_VERSION, 4, b };
        DWORD e;
        memcpy(t->out + t->sizes.cbHeader, p, k);
        b[0].BufferType = SECBUFFER_STREAM_HEADER; b[0].pvBuffer = t->out; b[0].cbBuffer = t->sizes.cbHeader;
        b[1].BufferType = SECBUFFER_DATA; b[1].pvBuffer = t->out + t->sizes.cbHeader; b[1].cbBuffer = k;
        b[2].BufferType = SECBUFFER_STREAM_TRAILER; b[2].pvBuffer = t->out + t->sizes.cbHeader + k; b[2].cbBuffer = t->sizes.cbTrailer;
        b[3].BufferType = SECBUFFER_EMPTY; b[3].pvBuffer = 0; b[3].cbBuffer = 0;
        if (S.encrypt(&t->ctx, 0, &desc, 0) != SEC_E_OK_) return HX_ERR_SECURE_CHANNEL;
        e = io->send(io->ctx, t->out, b[0].cbBuffer + b[1].cbBuffer + b[2].cbBuffer);
        if (e) return e;
        p += k;
        n -= k;
    }
    return HX_OK;
}

DWORD hx_tls_read(hx_tls *t, const hx_io *io, void *d, DWORD cap, DWORD *got)
{
    *got = 0;
    for (;;) {
        SecBuffer b[4];
        SecBufferDesc desc = { SECBUFFER_VERSION, 4, b };
        SECURITY_STATUS st;
        DWORD e, i, extra = 0, unused = 0;
        const unsigned char *extra_at = 0;
        if (t->plain_off < t->plain_len) {
            const DWORD k = t->plain_len - t->plain_off < cap ? t->plain_len - t->plain_off : cap;
            memcpy(d, t->plain + t->plain_off, k);
            t->plain_off += k;
            *got = k;
            return HX_OK;
        }
        if (t->eof) return HX_OK;
        if (!t->in_len) {
            DWORD n = 0;
            e = io->recv(io->ctx, t->in, TLS_IN_CAP, &n);
            if (e) return e;
            if (!n) { t->eof = 1; return HX_OK; }  /* closed without close_notify: HTTP framing detects truncation */
            t->in_len = n;
        }
        b[0].BufferType = SECBUFFER_DATA; b[0].pvBuffer = t->in; b[0].cbBuffer = t->in_len;
        for (i = 1; i < 4; ++i) { b[i].BufferType = SECBUFFER_EMPTY; b[i].pvBuffer = 0; b[i].cbBuffer = 0; }
        st = S.decrypt(&t->ctx, &desc, 0, &unused);
        if (st == SEC_E_INCOMPLETE_MESSAGE_) {
            e = fill(t, io);
            if (e) return e;
            continue;
        }
        if (st != SEC_E_OK_ && st != SEC_I_RENEGOTIATE_ && st != SEC_I_CONTEXT_EXPIRED_) return HX_ERR_SECURE_CHANNEL;
        t->plain_off = t->plain_len = 0;
        /* A close_notify may leave the buffers as they were passed in: that DATA buffer is still ciphertext. */
        if (st == SEC_I_CONTEXT_EXPIRED_ && b[0].BufferType == SECBUFFER_DATA) b[0].BufferType = SECBUFFER_EMPTY;
        for (i = 0; i < 4; ++i) {
            if (b[i].BufferType == SECBUFFER_DATA && b[i].cbBuffer && t->plain_len + b[i].cbBuffer <= TLS_IN_CAP) {
                memcpy(t->plain + t->plain_len, b[i].pvBuffer, b[i].cbBuffer);
                t->plain_len += b[i].cbBuffer;
            } else if (b[i].BufferType == SECBUFFER_EXTRA && b[i].cbBuffer && b[i].cbBuffer <= t->in_len) {
                extra = b[i].cbBuffer;
                extra_at = t->in + t->in_len - extra;
            }
        }
        if (extra) memmove(t->in, extra_at, extra);
        t->in_len = extra;
        if (st == SEC_I_CONTEXT_EXPIRED_) t->eof = 1;
        if (st == SEC_I_RENEGOTIATE_) {
            DWORD flags = 0;
            e = handshake(t, io, 0, &flags);
            if (e) return e;
        }
    }
}

/* Data that can be read without touching the socket. */
DWORD hx_tls_pending(const hx_tls *t) { return t->plain_len - t->plain_off + t->in_len; }

void hx_tls_free(hx_tls *t)
{
    if (!t) return;
    if (t->have_ctx) S.delete_context(&t->ctx);
    if (t->have_cred) S.free_cred(&t->cred);
    hx_free(t->out);
    hx_free(t);
}
