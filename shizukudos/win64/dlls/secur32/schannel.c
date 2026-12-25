/* SPDX-License-Identifier: GPL-2.0-only
 * The Schannel SSPI package of secur32.dll: "Microsoft Unified Security Protocol Provider" (alias "Schannel"), TLS 1.2
 * and 1.3 CLIENT connections on Mbed TLS (tls_config.h), following the documented SSPI contract:
 *
 *   AcquireCredentialsHandle   outbound only; SCHANNEL_CRED (version 4) or SCH_CREDENTIALS (version 5)
 *   InitializeSecurityContext  SEC_I_CONTINUE_NEEDED, SEC_E_INCOMPLETE_MESSAGE (with SECBUFFER_MISSING), unprocessed
 *                              input reported as SECBUFFER_EXTRA, ALPN from SECBUFFER_APPLICATION_PROTOCOLS
 *   EncryptMessage             SECBUFFER_STREAM_HEADER / DATA / STREAM_TRAILER, sizes from SECPKG_ATTR_STREAM_SIZES
 *   DecryptMessage             one record per call, decrypted in place; SEC_I_CONTEXT_EXPIRED on close_notify
 *   ApplyControlToken          SCHANNEL_SHUTDOWN, then InitializeSecurityContext returns the close_notify
 *
 * The TLS library never touches a socket: it reads the records the caller handed in and writes into a buffer that goes
 * out as the output token.
 *
 * Certificates are verified unless the caller says otherwise (SCH_CRED_MANUAL_CRED_VALIDATION or
 * ISC_REQ_MANUAL_CRED_VALIDATION): signature chain to a trust anchor (trust.c), validity period, key usage, and the
 * host name given as pszTargetName (DNS or IP subject alternative names; SCH_CRED_NO_SERVERNAME_CHECK drops the name
 * check, and, as on Windows, so does a call without a target name).
 *
 * Not provided, and reported as such: server side (AcceptSecurityContext), client certificates, TLS 1.0/1.1, DTLS,
 * revocation checking (a credential that asks for it must also say it tolerates that no revocation information is
 * available, otherwise the handshake fails with CRYPT_E_NO_REVOCATION_CHECK), renegotiation, session resumption.
 */
#define SECURITY_WIN32
#define SCHANNEL_USE_BLACKLISTS                  /* declares SCH_CREDENTIALS and TLS_PARAMETERS */
#define _NO_KSECDD_IMPORT_                       /* the SSPI prototypes are defined here, not imported */
#include "nt.h"
#include <subauth.h>
#include <wincrypt.h>
#include <sspi.h>
#include <schannel.h>
#include <string.h>
#include "tls_internal.h"
#include <mbedtls/x509.h>

#define PACKAGE_NAME_UNISP "Microsoft Unified Security Protocol Provider"
#define PACKAGE_NAME_SCHANNEL "Schannel"
#define PACKAGE_COMMENT "Schannel Security Package"
#define PACKAGE_CAPABILITIES 0x000107B3u         /* what Windows reports for Schannel */
#define PACKAGE_RPCID 14                         /* RPC_C_AUTHN_GSS_SCHANNEL */
#define PACKAGE_MAX_TOKEN 0x6000
#define TLS_MAX_PLAINTEXT 16384u
#define TLS_MAX_RECORD (16384u + 2048u)
#define MAX_ALPN 16
#define MAX_HOST 255

#define PROTO_TLS12 1u
#define PROTO_TLS13 2u

#ifndef SEC_E_CERT_WRONG_USAGE
#define SEC_E_CERT_WRONG_USAGE ((SECURITY_STATUS)0x80090349)
#endif

/* ================================================================ cipher suites */
typedef struct {
    uint16_t id;
    const char *name, *cipher, *hash;
    ALG_ID cipher_alg, hash_alg;
    uint16_t strength, hash_bits;
    uint8_t cbc, mac_len;                        /* CBC suites of TLS 1.2: HMAC length in the trailer */
} suite_t;

static const suite_t suites[] = {
    { 0x1302, "TLS_AES_256_GCM_SHA384", "AES", "SHA384", CALG_AES_256, CALG_SHA_384, 256, 384, 0, 0 },
    { 0x1301, "TLS_AES_128_GCM_SHA256", "AES", "SHA256", CALG_AES_128, CALG_SHA_256, 128, 256, 0, 0 },
    { 0x1303, "TLS_CHACHA20_POLY1305_SHA256", "CHACHA20_POLY1305", "SHA256", 0, CALG_SHA_256, 256, 256, 0, 0 },
    { 0xC02C, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "AES", "SHA384", CALG_AES_256, CALG_SHA_384, 256, 384, 0, 0 },
    { 0xC02B, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "AES", "SHA256", CALG_AES_128, CALG_SHA_256, 128, 256, 0, 0 },
    { 0xC030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "AES", "SHA384", CALG_AES_256, CALG_SHA_384, 256, 384, 0, 0 },
    { 0xC02F, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "AES", "SHA256", CALG_AES_128, CALG_SHA_256, 128, 256, 0, 0 },
    { 0xCCA9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "CHACHA20_POLY1305", "SHA256", 0, CALG_SHA_256, 256, 256, 0, 0 },
    { 0xCCA8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "CHACHA20_POLY1305", "SHA256", 0, CALG_SHA_256, 256, 256, 0, 0 },
    { 0xC024, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", "AES", "SHA384", CALG_AES_256, CALG_SHA_384, 256, 384, 1, 48 },
    { 0xC023, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", "AES", "SHA256", CALG_AES_128, CALG_SHA_256, 128, 256, 1, 32 },
    { 0xC028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", "AES", "SHA384", CALG_AES_256, CALG_SHA_384, 256, 384, 1, 48 },
    { 0xC027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", "AES", "SHA256", CALG_AES_128, CALG_SHA_256, 128, 256, 1, 32 },
    { 0xC00A, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", "AES", "SHA1", CALG_AES_256, CALG_SHA1, 256, 160, 1, 20 },
    { 0xC009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", "AES", "SHA1", CALG_AES_128, CALG_SHA1, 128, 160, 1, 20 },
    { 0xC014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "AES", "SHA1", CALG_AES_256, CALG_SHA1, 256, 160, 1, 20 },
    { 0xC013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "AES", "SHA1", CALG_AES_128, CALG_SHA1, 128, 160, 1, 20 },
};
#define SUITE_COUNT (sizeof suites / sizeof suites[0])

static const uint16_t tls_groups[] = { MBEDTLS_SSL_IANA_TLS_GROUP_X25519, MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1,
                                       MBEDTLS_SSL_IANA_TLS_GROUP_SECP384R1, MBEDTLS_SSL_IANA_TLS_GROUP_SECP521R1,
                                       MBEDTLS_SSL_IANA_TLS_GROUP_NONE };

/* ================================================================ objects and handles */
enum { OBJ_CRED = 1, OBJ_CTX = 2 };

typedef struct {
    LONG refs;
    int type;                                    /* OBJ_CRED */
    DWORD flags;                                 /* SCH_CRED_* / SCH_USE_STRONG_CRYPTO */
    unsigned protocols;                          /* PROTO_* */
    unsigned min_strength, max_strength;
    int no_cbc, no_sha1;
    SRWLOCK lock;                                /* the trust anchors are loaded once, on first use */
    int trust_loaded;
    mbedtls_x509_crt trust;
} cred_t;

enum { STATE_HANDSHAKE, STATE_CONNECTED, STATE_SHUTDOWN, STATE_CLOSED, STATE_FAILED };

typedef struct {
    LONG refs;
    int type;                                    /* OBJ_CTX */
    SRWLOCK lock;                                /* one thread may read while another writes */
    cred_t *cred;
    mbedtls_ssl_config conf;
    mbedtls_ssl_context ssl;
    int state;
    SECURITY_STATUS failure;
    int manual, check_name, peer_closed;
    char host[MAX_HOST + 1];                     /* "" when no target name was given */
    unsigned char ip[16];
    size_t ip_len;                               /* 4 or 16 when the target is an address literal */
    char *alpn_data;                             /* NUL-terminated protocol names, back to back */
    const char *alpn[MAX_ALPN + 1];
    int suite_ids[SUITE_COUNT + 1];
    const unsigned char *in;                     /* the records the caller handed in (BIO input) */
    size_t in_len, in_pos;
    unsigned char *out;                          /* records produced and not yet delivered (BIO output) */
    size_t out_len, out_cap;
    unsigned char *plain;                        /* one decrypted record */
} ctx_t;

typedef struct { void *object; ULONG_PTR generation; } slot_t;
static SRWLOCK table_lock = SRWLOCK_INIT;
static slot_t *table;
static size_t table_size;
static ULONG_PTR table_generation;

static void cred_release(cred_t *c)
{
    if (InterlockedDecrement(&c->refs)) return;
    mbedtls_x509_crt_free(&c->trust);
    shz_tls_free(c);
}

static void ctx_release(ctx_t *c)
{
    if (InterlockedDecrement(&c->refs)) return;
    mbedtls_ssl_free(&c->ssl);
    mbedtls_ssl_config_free(&c->conf);
    cred_release(c->cred);
    shz_tls_free(c->alpn_data);
    if (c->out) { SecureZeroMemory(c->out, c->out_cap); shz_tls_free(c->out); }
    if (c->plain) { SecureZeroMemory(c->plain, TLS_MAX_PLAINTEXT); shz_tls_free(c->plain); }
    shz_tls_free(c);
}

/* A handle is (slot index + 1, generation): a stale or invented handle is refused, never dereferenced. */
static int handle_add(void *object, SecHandle *handle)
{
    size_t i;
    AcquireSRWLockExclusive(&table_lock);
    for (i = 0; i < table_size && table[i].object; ++i) ;
    if (i == table_size) {
        const size_t grown = table_size ? table_size * 2 : 32;
        slot_t *t = shz_tls_calloc(grown, sizeof *t);
        if (!t) { ReleaseSRWLockExclusive(&table_lock); return 0; }
        if (table) memcpy(t, table, table_size * sizeof *t);
        shz_tls_free(table);
        table = t;
        table_size = grown;
    }
    table[i].object = object;
    table[i].generation = ++table_generation;
    handle->dwLower = i + 1;
    handle->dwUpper = table[i].generation;
    ReleaseSRWLockExclusive(&table_lock);
    return 1;
}

/* The object of a handle with a reference for the caller, or NULL. */
static void *handle_get(const SecHandle *handle, int type)
{
    void *object = 0;
    size_t i;
    if (!handle) return 0;
    AcquireSRWLockShared(&table_lock);
    i = (size_t)handle->dwLower - 1;
    if (i < table_size && table[i].object && table[i].generation == handle->dwUpper &&
        ((cred_t *)table[i].object)->type == type) {
        object = table[i].object;
        InterlockedIncrement(&((cred_t *)object)->refs);       /* refs is the first member of both kinds */
    }
    ReleaseSRWLockShared(&table_lock);
    return object;
}

/* Removes the handle and hands the table's reference to the caller. */
static void *handle_remove(const SecHandle *handle, int type)
{
    void *object = 0;
    size_t i;
    if (!handle) return 0;
    AcquireSRWLockExclusive(&table_lock);
    i = (size_t)handle->dwLower - 1;
    if (i < table_size && table[i].object && table[i].generation == handle->dwUpper &&
        ((cred_t *)table[i].object)->type == type) {
        object = table[i].object;
        table[i].object = 0;
    }
    ReleaseSRWLockExclusive(&table_lock);
    return object;
}

static void set_expiry(PTimeStamp expiry)
{
    if (expiry) { expiry->LowPart = 0xFFFFFFFFu; expiry->HighPart = 0x7FFFFFFF; }
}

static int ascii_equal_w(const WCHAR *w, const char *a)
{
    for (;; ++w, ++a) {
        WCHAR c = *w;
        char d = *a;
        if (c >= 'A' && c <= 'Z') c += 32;
        if (d >= 'A' && d <= 'Z') d += 32;
        if (c != (unsigned char)d) return 0;
        if (!c) return 1;
    }
}

static int is_package_w(const WCHAR *name)
{
    return name && (ascii_equal_w(name, PACKAGE_NAME_UNISP) || ascii_equal_w(name, PACKAGE_NAME_SCHANNEL));
}

/* ================================================================ package information */
static size_t widen(WCHAR *out, const char *s)
{
    size_t i = 0;
    do out[i] = (unsigned char)s[i]; while (s[i++]);
    return i;
}

/* One allocation holding `count` package records followed by their strings, freed with FreeContextBuffer. */
static void *package_info(unsigned first, unsigned count, int wide)
{
    static const char *names[2] = { PACKAGE_NAME_UNISP, PACKAGE_NAME_SCHANNEL };
    const size_t unit = wide ? sizeof(WCHAR) : 1;
    size_t bytes = count * sizeof(SecPkgInfoA), used;
    unsigned i;
    unsigned char *block;
    SecPkgInfoA *info;                           /* the A and W records have the same layout */
    for (i = 0; i < count; ++i) bytes += (strlen(names[first + i]) + 1 + sizeof PACKAGE_COMMENT) * unit;
    block = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, bytes);
    if (!block) return 0;
    info = (SecPkgInfoA *)block;
    used = count * sizeof(SecPkgInfoA);
    for (i = 0; i < count; ++i) {
        const char *text[2] = { names[first + i], PACKAGE_COMMENT };
        char **field[2] = { &info[i].Name, &info[i].Comment };
        unsigned k;
        info[i].fCapabilities = PACKAGE_CAPABILITIES;
        info[i].wVersion = 1;
        info[i].wRPCID = PACKAGE_RPCID;
        info[i].cbMaxToken = PACKAGE_MAX_TOKEN;
        for (k = 0; k < 2; ++k) {
            *field[k] = (char *)block + used;
            if (wide) widen((WCHAR *)(block + used), text[k]);
            else memcpy(block + used, text[k], strlen(text[k]) + 1);
            used += (strlen(text[k]) + 1) * unit;
        }
    }
    return block;
}

DLLAPI SECURITY_STATUS WINAPI EnumerateSecurityPackagesW(ULONG *count, PSecPkgInfoW *info)
{
    if (!count || !info) return SEC_E_INVALID_TOKEN;
    *info = package_info(0, 2, 1);
    *count = *info ? 2 : 0;
    return *info ? SEC_E_OK : SEC_E_INSUFFICIENT_MEMORY;
}

DLLAPI SECURITY_STATUS WINAPI EnumerateSecurityPackagesA(ULONG *count, PSecPkgInfoA *info)
{
    if (!count || !info) return SEC_E_INVALID_TOKEN;
    *info = package_info(0, 2, 0);
    *count = *info ? 2 : 0;
    return *info ? SEC_E_OK : SEC_E_INSUFFICIENT_MEMORY;
}

static int package_index(const WCHAR *name)
{
    if (!name) return -1;
    if (ascii_equal_w(name, PACKAGE_NAME_UNISP)) return 0;
    if (ascii_equal_w(name, PACKAGE_NAME_SCHANNEL)) return 1;
    return -1;
}

static const WCHAR *widen_short(WCHAR *out, size_t cap, const char *s)
{
    size_t i;
    if (!s) return 0;
    for (i = 0; i + 1 < cap && s[i]; ++i) out[i] = (unsigned char)s[i];
    out[i] = 0;
    return s[i] ? 0 : out;                       /* a name that does not fit matches nothing */
}

DLLAPI SECURITY_STATUS WINAPI QuerySecurityPackageInfoW(SEC_WCHAR *name, PSecPkgInfoW *info)
{
    const int i = package_index(name);
    if (!info) return SEC_E_INVALID_TOKEN;
    *info = 0;
    if (i < 0) return SEC_E_SECPKG_NOT_FOUND;
    *info = package_info((unsigned)i, 1, 1);
    return *info ? SEC_E_OK : SEC_E_INSUFFICIENT_MEMORY;
}

DLLAPI SECURITY_STATUS WINAPI QuerySecurityPackageInfoA(SEC_CHAR *name, PSecPkgInfoA *info)
{
    WCHAR wide[64];
    const int i = package_index(widen_short(wide, 64, name));
    if (!info) return SEC_E_INVALID_TOKEN;
    *info = 0;
    if (i < 0) return SEC_E_SECPKG_NOT_FOUND;
    *info = package_info((unsigned)i, 1, 0);
    return *info ? SEC_E_OK : SEC_E_INSUFFICIENT_MEMORY;
}

DLLAPI SECURITY_STATUS WINAPI FreeContextBuffer(PVOID buffer)
{
    if (buffer && !HeapFree(GetProcessHeap(), 0, buffer)) return SEC_E_INVALID_HANDLE;
    return SEC_E_OK;
}

/* ================================================================ credentials */
static SECURITY_STATUS protocols_from_mask(DWORD enabled, unsigned *out)
{
    unsigned p = 0;
    if (!enabled) p = PROTO_TLS12 | PROTO_TLS13;
    if (enabled & SP_PROT_TLS1_2_CLIENT) p |= PROTO_TLS12;
    if (enabled & SP_PROT_TLS1_3_CLIENT) p |= PROTO_TLS13;
    *out = p;
    return p ? SEC_E_OK : SEC_E_ALGORITHM_MISMATCH;
}

static int ustr_equal(const UNICODE_STRING *u, const char *a)
{
    size_t i, n = strlen(a);
    if (!u->Buffer || u->Length != n * sizeof(WCHAR)) return 0;
    for (i = 0; i < n; ++i) if (u->Buffer[i] != (unsigned char)a[i]) return 0;
    return 1;
}

/* SCH_CREDENTIALS restrictions. What cannot be honoured is refused rather than ignored. */
static SECURITY_STATUS tls_parameters(const SCH_CREDENTIALS *s, cred_t *cred)
{
    DWORD i, k, m;
    if (s->cTlsParameters > SCH_CRED_MAX_SUPPORTED_PARAMETERS || (s->cTlsParameters && !s->pTlsParameters))
        return SEC_E_UNKNOWN_CREDENTIALS;
    for (i = 0; i < s->cTlsParameters; ++i) {
        const TLS_PARAMETERS *p = &s->pTlsParameters[i];
        if (p->grbitDisabledProtocols & SP_PROT_TLS1_2_CLIENT) cred->protocols &= ~PROTO_TLS12;
        if (p->grbitDisabledProtocols & SP_PROT_TLS1_3_CLIENT) cred->protocols &= ~PROTO_TLS13;
        if (p->cDisabledCrypto > SCH_CRED_MAX_SUPPORTED_CRYPTO_SETTINGS || (p->cDisabledCrypto && !p->pDisabledCrypto))
            return SEC_E_UNKNOWN_CREDENTIALS;
        for (k = 0; k < p->cDisabledCrypto; ++k) {
            const CRYPTO_SETTINGS *c = &p->pDisabledCrypto[k];
            int handled = 0;
            if (ustr_equal(&c->strCngAlgId, "SHA1")) { cred->no_sha1 = 1; handled = 1; }
            else if (ustr_equal(&c->strCngAlgId, "AES"))
                for (m = 0; m < c->cChainingModes && c->rgstrChainingModes; ++m)
                    if (ustr_equal(&c->rgstrChainingModes[m], "ChainingModeCBC")) { cred->no_cbc = 1; handled = 1; }
            if (!handled && !(p->dwFlags & TLS_PARAMS_OPTIONAL)) return SEC_E_ALGORITHM_MISMATCH;
        }
    }
    return cred->protocols ? SEC_E_OK : SEC_E_ALGORITHM_MISMATCH;
}

static SECURITY_STATUS cred_configure(cred_t *cred, const void *auth)
{
    SECURITY_STATUS st;
    cred->protocols = PROTO_TLS12 | PROTO_TLS13;
    cred->max_strength = 256;
    if (!auth) return SEC_E_OK;
    if (*(const DWORD *)auth == SCHANNEL_CRED_VERSION) {
        const SCHANNEL_CRED *s = auth;
        DWORD i;
        if (s->cCreds) return SEC_E_UNKNOWN_CREDENTIALS;        /* client certificates are not supported */
        st = protocols_from_mask(s->grbitEnabledProtocols, &cred->protocols);
        if (st != SEC_E_OK) return st;
        cred->flags = s->dwFlags;
        if (s->dwMinimumCipherStrength != (DWORD)-1) cred->min_strength = s->dwMinimumCipherStrength;
        if (s->dwMaximumCipherStrength && s->dwMaximumCipherStrength != (DWORD)-1)
            cred->max_strength = s->dwMaximumCipherStrength;
        if (s->cSupportedAlgs && s->palgSupportedAlgs) {        /* bulk ciphers the caller listed restrict the choice */
            int aes128 = 0, aes256 = 0, bulk = 0;
            for (i = 0; i < s->cSupportedAlgs; ++i) {
                if (GET_ALG_CLASS(s->palgSupportedAlgs[i]) != ALG_CLASS_DATA_ENCRYPT) continue;
                bulk = 1;
                if (s->palgSupportedAlgs[i] == CALG_AES_128) aes128 = 1;
                if (s->palgSupportedAlgs[i] == CALG_AES_256) aes256 = 1;
                if (s->palgSupportedAlgs[i] == CALG_AES) aes128 = aes256 = 1;
            }
            if (bulk && !aes128 && !aes256) return SEC_E_ALGORITHM_MISMATCH;
            if (bulk && !aes128 && cred->min_strength < 256) cred->min_strength = 256;
            if (bulk && !aes256 && cred->max_strength > 128) cred->max_strength = 128;
        }
        return SEC_E_OK;
    }
    if (*(const DWORD *)auth == SCH_CREDENTIALS_VERSION) {
        const SCH_CREDENTIALS *s = auth;
        if (s->cCreds) return SEC_E_UNKNOWN_CREDENTIALS;
        cred->flags = s->dwFlags;
        return tls_parameters(s, cred);
    }
    return SEC_E_UNKNOWN_CREDENTIALS;
}

DLLAPI SECURITY_STATUS WINAPI AcquireCredentialsHandleW(SEC_WCHAR *principal, SEC_WCHAR *package, ULONG use, void *logon_id,
                                                        void *auth, SEC_GET_KEY_FN get_key, void *key_arg,
                                                        PCredHandle handle, PTimeStamp expiry)
{
    cred_t *cred;
    SECURITY_STATUS st;
    (void)principal; (void)logon_id; (void)get_key; (void)key_arg;
    if (!is_package_w(package)) return SEC_E_SECPKG_NOT_FOUND;
    if (!handle) return SEC_E_INVALID_HANDLE;
    if (!(use & SECPKG_CRED_OUTBOUND)) return SEC_E_UNSUPPORTED_FUNCTION;     /* no server side */
    if (!shz_tls_engine_start()) return SEC_E_INTERNAL_ERROR;
    cred = shz_tls_calloc(1, sizeof *cred);
    if (!cred) return SEC_E_INSUFFICIENT_MEMORY;
    cred->refs = 1;
    cred->type = OBJ_CRED;
    InitializeSRWLock(&cred->lock);
    mbedtls_x509_crt_init(&cred->trust);
    st = cred_configure(cred, auth);
    if (st == SEC_E_OK && !handle_add(cred, handle)) st = SEC_E_INSUFFICIENT_MEMORY;
    if (st != SEC_E_OK) { cred_release(cred); return st; }
    set_expiry(expiry);
    return SEC_E_OK;
}

DLLAPI SECURITY_STATUS WINAPI AcquireCredentialsHandleA(SEC_CHAR *principal, SEC_CHAR *package, ULONG use, void *logon_id,
                                                        void *auth, SEC_GET_KEY_FN get_key, void *key_arg,
                                                        PCredHandle handle, PTimeStamp expiry)
{
    WCHAR wide[64];
    (void)principal;
    return AcquireCredentialsHandleW(0, (SEC_WCHAR *)widen_short(wide, 64, package), use, logon_id, auth, get_key, key_arg,
                                     handle, expiry);
}

DLLAPI SECURITY_STATUS WINAPI FreeCredentialsHandle(PCredHandle handle)
{
    cred_t *cred = handle_remove(handle, OBJ_CRED);
    if (!cred) return SEC_E_INVALID_HANDLE;
    cred_release(cred);                          /* contexts made from it keep their own reference */
    return SEC_E_OK;
}

DLLAPI SECURITY_STATUS WINAPI QueryCredentialsAttributesW(PCredHandle handle, ULONG attribute, void *buffer)
{
    cred_t *cred = handle_get(handle, OBJ_CRED);
    SECURITY_STATUS st = SEC_E_UNSUPPORTED_FUNCTION;
    if (!cred) return SEC_E_INVALID_HANDLE;
    if (attribute == SECPKG_ATTR_SUPPORTED_PROTOCOLS && buffer) {
        ((SecPkgCred_SupportedProtocols *)buffer)->grbitProtocol =
            (cred->protocols & PROTO_TLS12 ? SP_PROT_TLS1_2_CLIENT : 0) |
            (cred->protocols & PROTO_TLS13 ? SP_PROT_TLS1_3_CLIENT : 0);
        st = SEC_E_OK;
    }
    cred_release(cred);
    return st;
}

DLLAPI SECURITY_STATUS WINAPI QueryCredentialsAttributesA(PCredHandle handle, ULONG attribute, void *buffer)
{
    return QueryCredentialsAttributesW(handle, attribute, buffer);
}

DLLAPI SECURITY_STATUS WINAPI SetCredentialsAttributesW(PCredHandle handle, ULONG attribute, void *buffer, ULONG size)
{
    cred_t *cred = handle_get(handle, OBJ_CRED);
    (void)attribute; (void)buffer; (void)size;
    if (!cred) return SEC_E_INVALID_HANDLE;
    cred_release(cred);
    return SEC_E_UNSUPPORTED_FUNCTION;
}

DLLAPI SECURITY_STATUS WINAPI SetCredentialsAttributesA(PCredHandle handle, ULONG attribute, void *buffer, ULONG size)
{
    return SetCredentialsAttributesW(handle, attribute, buffer, size);
}

/* ================================================================ the in-memory transport */
static int bio_send(void *arg, const unsigned char *data, size_t len)
{
    ctx_t *c = arg;
    if (len > 0x100000 || c->out_len > 0x100000) return MBEDTLS_ERR_SSL_ALLOC_FAILED;
    if (c->out_len + len > c->out_cap) {
        size_t cap = c->out_cap ? c->out_cap : 4096;
        unsigned char *p;
        while (cap < c->out_len + len) cap *= 2;
        p = shz_tls_calloc(1, cap);
        if (!p) return MBEDTLS_ERR_SSL_ALLOC_FAILED;
        if (c->out_len) memcpy(p, c->out, c->out_len);
        shz_tls_free(c->out);
        c->out = p;
        c->out_cap = cap;
    }
    memcpy(c->out + c->out_len, data, len);
    c->out_len += len;
    return (int)len;
}

static int bio_recv(void *arg, unsigned char *data, size_t len)
{
    ctx_t *c = arg;
    const size_t left = c->in_len - c->in_pos;
    if (!left) return MBEDTLS_ERR_SSL_WANT_READ;
    if (len > left) len = left;
    memcpy(data, c->in + c->in_pos, len);
    c->in_pos += len;
    return (int)len;
}

/* Bytes of whole TLS records at the start of p. 0: not even one is complete (*missing = bytes still needed). Data that
 * is not TLS at all is passed on whole, so that the library rejects it instead of the caller waiting for more. */
static size_t whole_records(const unsigned char *p, size_t n, size_t *missing)
{
    size_t off = 0, need = 5;
    while (n - off >= 1) {
        size_t len;
        if (p[off] < 20 || p[off] > 23 || (n - off >= 2 && p[off + 1] != 3)) return n;
        if (n - off < 5) { need = 5 - (n - off); break; }
        len = (size_t)p[off + 3] << 8 | p[off + 4];
        if (len > TLS_MAX_RECORD) return n;
        if (n - off - 5 < len) { need = 5 + len - (n - off); break; }
        off += 5 + len;
    }
    if (missing) *missing = off ? 0 : need;
    return off;
}

/* ================================================================ verification */
/* "a.b.c.d" or an IPv6 literal ("::" allowed) -> address bytes. */
static int parse_ip_literal(const char *host, unsigned char out[16], size_t *len)
{
    const char *s = host, *p;
    uint16_t group[8];
    int n = 0, gap = -1, i;
    for (p = host; *p; ++p) if (*p == ':') break;
    if (!*p) {
        const char *q = host;
        for (i = 0; i < 4; ++i) {
            unsigned v = 0, digits = 0;
            while (*q >= '0' && *q <= '9' && digits < 3) { v = v * 10 + (unsigned)(*q++ - '0'); ++digits; }
            if (!digits || v > 255 || *q != (i == 3 ? '\0' : '.')) return 0;
            out[i] = (unsigned char)v;
            ++q;
        }
        *len = 4;
        return 1;
    }
    if (s[0] == ':') { if (s[1] != ':') return 0; s += 2; gap = 0; }
    while (*s && n < 8) {
        unsigned v = 0, digits = 0;
        for (;; ++s, ++digits) {
            const char ch = *s;
            if (ch >= '0' && ch <= '9') v = v * 16 + (unsigned)(ch - '0');
            else if (ch >= 'a' && ch <= 'f') v = v * 16 + (unsigned)(ch - 'a' + 10);
            else if (ch >= 'A' && ch <= 'F') v = v * 16 + (unsigned)(ch - 'A' + 10);
            else break;
            if (digits >= 4) return 0;
        }
        if (!digits) return 0;
        group[n++] = (uint16_t)v;
        if (!*s) break;
        if (*s != ':') return 0;
        ++s;
        if (*s == ':') { if (gap >= 0) return 0; gap = n; ++s; }
        else if (!*s) return 0;
    }
    if (*s && n == 8) return 0;
    if (gap < 0 ? n != 8 : n >= 8) return 0;
    memset(out, 0, 16);
    for (i = 0; i < n; ++i) {
        const int at = (gap >= 0 && i >= gap) ? 8 - n + i : i;
        out[2 * at] = (unsigned char)(group[i] >> 8);
        out[2 * at + 1] = (unsigned char)group[i];
    }
    *len = 16;
    return 1;
}

/* An address literal is compared with the certificate's iPAddress names (and SNI, which may not carry an address, is
 * not sent). */
static int certificate_has_ip(const mbedtls_x509_crt *crt, const unsigned char *ip, size_t len)
{
    const mbedtls_x509_sequence *san;
    for (san = &crt->subject_alt_names; san && san->buf.p; san = san->next)
        if (san->buf.tag == (MBEDTLS_ASN1_CONTEXT_SPECIFIC | MBEDTLS_X509_SAN_IP_ADDRESS) && san->buf.len == len &&
            !memcmp(san->buf.p, ip, len))
            return 1;
    return 0;
}

static int verify_callback(void *arg, mbedtls_x509_crt *crt, int depth, uint32_t *flags)
{
    ctx_t *c = arg;
    if (depth == 0) {
        if (!c->check_name) *flags &= ~(uint32_t)MBEDTLS_X509_BADCERT_CN_MISMATCH;
        else if (c->ip_len && !certificate_has_ip(crt, c->ip, c->ip_len)) *flags |= MBEDTLS_X509_BADCERT_CN_MISMATCH;
    }
    return 0;
}

static SECURITY_STATUS verify_status(uint32_t flags)
{
    if (flags & MBEDTLS_X509_BADCERT_NOT_TRUSTED) return SEC_E_UNTRUSTED_ROOT;
    if (flags & (MBEDTLS_X509_BADCERT_EXPIRED | MBEDTLS_X509_BADCERT_FUTURE)) return SEC_E_CERT_EXPIRED;
    if (flags & MBEDTLS_X509_BADCERT_CN_MISMATCH) return SEC_E_WRONG_PRINCIPAL;
    if (flags & (MBEDTLS_X509_BADCERT_KEY_USAGE | MBEDTLS_X509_BADCERT_EXT_KEY_USAGE | MBEDTLS_X509_BADCERT_NS_CERT_TYPE))
        return SEC_E_CERT_WRONG_USAGE;
    return SEC_E_CERT_UNKNOWN;                   /* weak digest or key, or anything else the profile refuses */
}

static SECURITY_STATUS handshake_status(ctx_t *c, int ret)
{
    switch (ret) {
    case MBEDTLS_ERR_X509_CERT_VERIFY_FAILED:
    case MBEDTLS_ERR_SSL_BAD_CERTIFICATE: {
        const uint32_t flags = mbedtls_ssl_get_verify_result(&c->ssl);
        return flags && flags != 0xFFFFFFFFu ? verify_status(flags) : SEC_E_CERT_UNKNOWN;
    }
    case MBEDTLS_ERR_SSL_ALLOC_FAILED: return SEC_E_INSUFFICIENT_MEMORY;
    case MBEDTLS_ERR_SSL_BAD_PROTOCOL_VERSION: return SEC_E_ALGORITHM_MISMATCH;
    case MBEDTLS_ERR_SSL_HW_ACCEL_FAILED_: return SEC_E_INTERNAL_ERROR;
    default: return SEC_E_ILLEGAL_MESSAGE;       /* alerts from the server and malformed or unexpected records */
    }
}

/* ================================================================ context setup */
static const suite_t *find_suite(int id)
{
    size_t i;
    for (i = 0; i < SUITE_COUNT; ++i) if (suites[i].id == id) return &suites[i];
    return 0;
}

static int load_trust(cred_t *cred)
{
    AcquireSRWLockExclusive(&cred->lock);
    if (!cred->trust_loaded) cred->trust_loaded = shz_tls_load_trust(&cred->trust) > 0;
    ReleaseSRWLockExclusive(&cred->lock);
    return cred->trust_loaded;
}

/* SECBUFFER_APPLICATION_PROTOCOLS -> the NULL-terminated list the library wants. */
static SECURITY_STATUS parse_alpn(ctx_t *c, const unsigned char *p, size_t n)
{
    size_t off = 4, end;
    ULONG lists;
    if (n < 4) return SEC_E_INVALID_TOKEN;
    memcpy(&lists, p, 4);
    if (lists > n - 4) return SEC_E_INVALID_TOKEN;
    end = 4 + (size_t)lists;
    while (end - off >= 6) {
        ULONG ext;
        USHORT size;
        const unsigned char *list;
        size_t i, count = 0, used = 0;
        memcpy(&ext, p + off, 4);
        memcpy(&size, p + off + 4, 2);
        if (size > end - off - 6) return SEC_E_INVALID_TOKEN;
        list = p + off + 6;
        off += 6 + (size_t)size;
        if (ext != SecApplicationProtocolNegotiationExt_ALPN || c->alpn_data) continue;
        c->alpn_data = shz_tls_calloc(1, (size_t)size + 1);
        if (!c->alpn_data) return SEC_E_INSUFFICIENT_MEMORY;
        for (i = 0; i < size; ) {
            const size_t len = list[i++];
            if (!len || len > size - i || count >= MAX_ALPN || memchr(list + i, 0, len)) return SEC_E_INVALID_TOKEN;
            c->alpn[count++] = c->alpn_data + used;
            memcpy(c->alpn_data + used, list + i, len);
            used += len + 1;                     /* the zeroed byte terminates the name */
            i += len;
        }
        c->alpn[count] = 0;
    }
    return SEC_E_OK;
}

static SECURITY_STATUS set_target(ctx_t *c, const WCHAR *target)
{
    size_t i = 0;
    if (!target) return SEC_E_OK;
    for (; target[i]; ++i) {
        if (i >= MAX_HOST || target[i] < 0x21 || target[i] > 0x7E) return SEC_E_WRONG_PRINCIPAL;
        c->host[i] = (char)target[i];            /* international names are given in their ASCII (punycode) form */
    }
    while (i && c->host[i - 1] == '.') --i;      /* the fully qualified form names the same host */
    c->host[i] = 0;
    return SEC_E_OK;
}

static SECURITY_STATUS ctx_create(cred_t *cred, const WCHAR *target, ULONG request, PSecBufferDesc input, ctx_t **out)
{
    ctx_t *c = shz_tls_calloc(1, sizeof *c);
    SECURITY_STATUS st;
    size_t i, n = 0;
    unsigned protocols = cred->protocols;
    ULONG k;
    int ret;
    if (!c) return SEC_E_INSUFFICIENT_MEMORY;
    c->refs = 1;
    c->type = OBJ_CTX;
    InitializeSRWLock(&c->lock);
    c->cred = cred;
    InterlockedIncrement(&cred->refs);
    mbedtls_ssl_init(&c->ssl);
    mbedtls_ssl_config_init(&c->conf);
    c->manual = (cred->flags & SCH_CRED_MANUAL_CRED_VALIDATION) || (request & ISC_REQ_MANUAL_CRED_VALIDATION);
    st = set_target(c, target);
    if (st != SEC_E_OK) goto fail;
    c->check_name = c->host[0] && !(cred->flags & SCH_CRED_NO_SERVERNAME_CHECK);
    if (c->host[0] && !parse_ip_literal(c->host, c->ip, &c->ip_len)) c->ip_len = 0;

    if (input && input->pBuffers)
        for (k = 0; k < input->cBuffers; ++k)
            if ((input->pBuffers[k].BufferType & ~SECBUFFER_ATTRMASK) == SECBUFFER_APPLICATION_PROTOCOLS &&
                input->pBuffers[k].pvBuffer) {
                st = parse_alpn(c, input->pBuffers[k].pvBuffer, input->pBuffers[k].cbBuffer);
                if (st != SEC_E_OK) goto fail;
            }

    st = SEC_E_ALGORITHM_MISMATCH;
    for (i = 0; i < SUITE_COUNT; ++i) {
        const suite_t *s = &suites[i];
        if (s->strength < cred->min_strength || s->strength > cred->max_strength) continue;
        if (s->cbc && (cred->no_cbc || (s->hash_bits == 160 && (cred->flags & SCH_USE_STRONG_CRYPTO)))) continue;
        if (cred->no_sha1 && s->hash_bits == 160) continue;
        c->suite_ids[n++] = s->id;
    }
    if (!n) goto fail;

    st = SEC_E_INTERNAL_ERROR;
    ret = mbedtls_ssl_config_defaults(&c->conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
                                      MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret) goto fail;
    mbedtls_ssl_conf_min_tls_version(&c->conf, protocols & PROTO_TLS12 ? MBEDTLS_SSL_VERSION_TLS1_2 : MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_max_tls_version(&c->conf, protocols & PROTO_TLS13 ? MBEDTLS_SSL_VERSION_TLS1_3 : MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_rng(&c->conf, shz_tls_random, 0);
    mbedtls_ssl_conf_ciphersuites(&c->conf, c->suite_ids);
    mbedtls_ssl_conf_groups(&c->conf, tls_groups);
    if (c->alpn[0] && mbedtls_ssl_conf_alpn_protocols(&c->conf, c->alpn)) goto fail;
    if (c->manual) {
        mbedtls_ssl_conf_authmode(&c->conf, MBEDTLS_SSL_VERIFY_NONE);
    } else {
        if (!load_trust(cred)) goto fail;
        mbedtls_ssl_conf_authmode(&c->conf, MBEDTLS_SSL_VERIFY_REQUIRED);
        mbedtls_ssl_conf_ca_chain(&c->conf, &cred->trust, 0);
        mbedtls_ssl_conf_verify(&c->conf, verify_callback, c);
    }
    st = SEC_E_INSUFFICIENT_MEMORY;
    if (mbedtls_ssl_setup(&c->ssl, &c->conf)) goto fail;
    /* SNI and the name the library checks. NULL says deliberately that there is none to send. */
    if (mbedtls_ssl_set_hostname(&c->ssl, c->host[0] && !c->ip_len ? c->host : 0)) goto fail;
    mbedtls_ssl_set_bio(&c->ssl, c, bio_send, bio_recv, 0);
    *out = c;
    return SEC_E_OK;
fail:
    ctx_release(c);
    return st;
}

/* ================================================================ InitializeSecurityContext */
static PSecBuffer find_buffer(PSecBufferDesc desc, ULONG type, PSecBuffer skip)
{
    ULONG i;
    if (!desc || !desc->pBuffers) return 0;
    for (i = 0; i < desc->cBuffers; ++i)
        if (&desc->pBuffers[i] != skip && (desc->pBuffers[i].BufferType & ~SECBUFFER_ATTRMASK) == type)
            return &desc->pBuffers[i];
    return 0;
}

/* Moves the pending records into the caller's output token. */
static SECURITY_STATUS deliver(ctx_t *c, ULONG request, PSecBufferDesc output, ULONG *attributes)
{
    PSecBuffer token = find_buffer(output, SECBUFFER_TOKEN, 0);
    if (!token) return c->out_len ? SEC_E_INVALID_TOKEN : SEC_E_OK;
    if (request & ISC_REQ_ALLOCATE_MEMORY) {
        token->pvBuffer = 0;
        token->cbBuffer = 0;
        if (c->out_len) {
            token->pvBuffer = HeapAlloc(GetProcessHeap(), 0, c->out_len);
            if (!token->pvBuffer) return SEC_E_INSUFFICIENT_MEMORY;
            memcpy(token->pvBuffer, c->out, c->out_len);
            token->cbBuffer = (ULONG)c->out_len;
            *attributes |= ISC_RET_ALLOCATED_MEMORY;
        }
    } else {
        if (c->out_len && (!token->pvBuffer || token->cbBuffer < c->out_len)) return SEC_E_BUFFER_TOO_SMALL;
        if (c->out_len) memcpy(token->pvBuffer, c->out, c->out_len);
        token->cbBuffer = (ULONG)c->out_len;
    }
    c->out_len = 0;
    return SEC_E_OK;
}

static ULONG granted_attributes(const ctx_t *c, ULONG request)
{
    ULONG a = ISC_RET_REPLAY_DETECT | ISC_RET_SEQUENCE_DETECT | ISC_RET_CONFIDENTIALITY | ISC_RET_STREAM;
    if (request & ISC_REQ_EXTENDED_ERROR) a |= ISC_RET_EXTENDED_ERROR;
    if (request & ISC_REQ_INTEGRITY) a |= ISC_RET_INTEGRITY;
    if (request & ISC_REQ_USE_SUPPLIED_CREDS) a |= ISC_RET_USED_SUPPLIED_CREDS;
    if (c->manual) a |= ISC_RET_MANUAL_CRED_VALIDATION;
    return a;
}

/* Runs the handshake over the records now in c->in. 1 = finished, 0 = needs more, negative = library error. */
static int handshake_run(ctx_t *c)
{
    for (;;) {
        const size_t before = c->in_pos;
        const int ret = mbedtls_ssl_handshake(&c->ssl);
        if (!ret) return 1;
        if (ret == MBEDTLS_ERR_SSL_WANT_READ) {
            if (c->in_pos < c->in_len && c->in_pos != before) continue;   /* records that carried no handshake data */
            return 0;
        }
        return ret;
    }
}

/* What may still refuse a completed handshake. */
static SECURITY_STATUS handshake_done(ctx_t *c)
{
    const DWORD revocation = SCH_CRED_REVOCATION_CHECK_CHAIN | SCH_CRED_REVOCATION_CHECK_END_CERT |
                             SCH_CRED_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT;
    const DWORD tolerated = SCH_CRED_IGNORE_NO_REVOCATION_CHECK | SCH_CRED_IGNORE_REVOCATION_OFFLINE;
    if (!c->manual) {
        if (mbedtls_ssl_get_verify_result(&c->ssl)) return verify_status(mbedtls_ssl_get_verify_result(&c->ssl));
        if ((c->cred->flags & revocation) && !(c->cred->flags & tolerated))
            return CRYPT_E_NO_REVOCATION_CHECK;  /* no revocation information is obtained: say so */
    }
    if (!find_suite(mbedtls_ssl_get_ciphersuite_id_from_ssl(&c->ssl))) return SEC_E_ALGORITHM_MISMATCH;
    c->plain = shz_tls_calloc(1, TLS_MAX_PLAINTEXT);
    return c->plain ? SEC_E_OK : SEC_E_INSUFFICIENT_MEMORY;
}

static SECURITY_STATUS ctx_fail(ctx_t *c, SECURITY_STATUS st)
{
    c->state = STATE_FAILED;
    c->failure = st;
    return st;
}

/* One InitializeSecurityContext step on an existing context (locked). */
static SECURITY_STATUS ctx_step(ctx_t *c, ULONG request, PSecBufferDesc input, PSecBufferDesc output, ULONG *attributes,
                                int first)
{
    PSecBuffer token = 0, spare = 0;
    SECURITY_STATUS st, delivered;
    int ret;

    if (c->state == STATE_FAILED) return c->failure;
    if (c->state == STATE_SHUTDOWN) {            /* after ApplyControlToken: produce the close_notify */
        c->out_len = 0;
        ret = mbedtls_ssl_close_notify(&c->ssl);
        if (ret) return ctx_fail(c, SEC_E_INTERNAL_ERROR);
        st = deliver(c, request, output, attributes);
        if (st == SEC_E_OK) c->state = STATE_CLOSED;
        return st;
    }
    if (c->state != STATE_HANDSHAKE) return SEC_E_UNSUPPORTED_FUNCTION;      /* no renegotiation */

    c->in = 0;
    c->in_len = c->in_pos = 0;
    if (!first) {
        size_t missing = 0, have = 0;
        token = find_buffer(input, SECBUFFER_TOKEN, 0);
        spare = find_buffer(input, SECBUFFER_EMPTY, token);
        if (!token) return SEC_E_INVALID_TOKEN;
        if (token->pvBuffer) have = whole_records(token->pvBuffer, token->cbBuffer, &missing);
        if (!have) {
            if (spare) { spare->BufferType = SECBUFFER_MISSING; spare->cbBuffer = (ULONG)(missing ? missing : 5); }
            return SEC_E_INCOMPLETE_MESSAGE;
        }
        c->in = token->pvBuffer;
        c->in_len = have;
    }

    ret = handshake_run(c);
    if (ret < 0) {
        st = handshake_status(c, ret);
        if (request & ISC_REQ_EXTENDED_ERROR) deliver(c, request, output, attributes);    /* the alert to send */
        c->out_len = 0;
        c->in = 0;
        return ctx_fail(c, st);
    }
    st = SEC_I_CONTINUE_NEEDED;
    if (ret == 1) {
        st = handshake_done(c);
        if (st != SEC_E_OK) {
            c->out_len = 0;
            c->in = 0;
            return ctx_fail(c, st);
        }
        c->state = STATE_CONNECTED;
    }
    if (token && spare && c->in_pos < token->cbBuffer) {                      /* what the caller must keep */
        spare->BufferType = SECBUFFER_EXTRA;
        spare->cbBuffer = token->cbBuffer - (ULONG)c->in_pos;
        spare->pvBuffer = (unsigned char *)token->pvBuffer + c->in_pos;
    }
    c->in = 0;
    c->in_len = c->in_pos = 0;
    delivered = deliver(c, request, output, attributes);
    if (delivered != SEC_E_OK) return ctx_fail(c, delivered);
    return st;
}

DLLAPI SECURITY_STATUS WINAPI InitializeSecurityContextW(PCredHandle credential, PCtxtHandle context, SEC_WCHAR *target,
                                                         ULONG request, ULONG reserved1, ULONG representation,
                                                         PSecBufferDesc input, ULONG reserved2, PCtxtHandle new_context,
                                                         PSecBufferDesc output, ULONG *attributes, PTimeStamp expiry)
{
    ULONG ignored;
    ctx_t *c;
    SECURITY_STATUS st;
    (void)reserved1; (void)representation; (void)reserved2;
    if (!attributes) attributes = &ignored;
    *attributes = 0;
    if (!context) {
        cred_t *cred = handle_get(credential, OBJ_CRED);
        if (!cred) return SEC_E_INVALID_HANDLE;
        if (!new_context || !output) { cred_release(cred); return SEC_E_INVALID_TOKEN; }
        st = ctx_create(cred, target, request, input, &c);
        cred_release(cred);
        if (st != SEC_E_OK) return st;
        *attributes = granted_attributes(c, request);
        st = ctx_step(c, request, input, output, attributes, 1);
        if (st != SEC_I_CONTINUE_NEEDED) { ctx_release(c); return FAILED(st) ? st : SEC_E_INTERNAL_ERROR; }
        InterlockedIncrement(&c->refs);          /* one reference for the table, one for this call */
        if (!handle_add(c, new_context)) { ctx_release(c); ctx_release(c); return SEC_E_INSUFFICIENT_MEMORY; }
    } else {
        c = handle_get(context, OBJ_CTX);
        if (!c) return SEC_E_INVALID_HANDLE;
        AcquireSRWLockExclusive(&c->lock);
        *attributes = granted_attributes(c, request);
        st = ctx_step(c, request, input, output, attributes, 0);
        ReleaseSRWLockExclusive(&c->lock);
        if (new_context) *new_context = *context;
    }
    ctx_release(c);
    set_expiry(expiry);
    return st;
}

DLLAPI SECURITY_STATUS WINAPI InitializeSecurityContextA(PCredHandle credential, PCtxtHandle context, SEC_CHAR *target,
                                                         ULONG request, ULONG reserved1, ULONG representation,
                                                         PSecBufferDesc input, ULONG reserved2, PCtxtHandle new_context,
                                                         PSecBufferDesc output, ULONG *attributes, PTimeStamp expiry)
{
    WCHAR wide[MAX_HOST + 2];
    const WCHAR *name = 0;
    if (target && !(name = widen_short(wide, MAX_HOST + 2, target))) return SEC_E_WRONG_PRINCIPAL;
    return InitializeSecurityContextW(credential, context, (SEC_WCHAR *)name, request, reserved1, representation, input,
                                      reserved2, new_context, output, attributes, expiry);
}

DLLAPI SECURITY_STATUS WINAPI DeleteSecurityContext(PCtxtHandle context)
{
    ctx_t *c = handle_remove(context, OBJ_CTX);
    if (!c) return SEC_E_INVALID_HANDLE;
    ctx_release(c);
    return SEC_E_OK;
}

DLLAPI SECURITY_STATUS WINAPI ApplyControlToken(PCtxtHandle context, PSecBufferDesc input)
{
    ctx_t *c = handle_get(context, OBJ_CTX);
    PSecBuffer token;
    DWORD type = 0;
    SECURITY_STATUS st = SEC_E_INVALID_TOKEN;
    if (!c) return SEC_E_INVALID_HANDLE;
    token = find_buffer(input, SECBUFFER_TOKEN, 0);
    if (token && token->pvBuffer && token->cbBuffer >= sizeof type) {
        memcpy(&type, token->pvBuffer, sizeof type);
        st = SEC_E_UNSUPPORTED_FUNCTION;
        if (type == SCHANNEL_SHUTDOWN) {
            AcquireSRWLockExclusive(&c->lock);
            if (c->state != STATE_FAILED) c->state = STATE_SHUTDOWN;
            st = SEC_E_OK;
            ReleaseSRWLockExclusive(&c->lock);
        }
    }
    ctx_release(c);
    return st;
}

/* ================================================================ records */
static int is_tls13(const ctx_t *c) { return mbedtls_ssl_get_version_number(&c->ssl) == MBEDTLS_SSL_VERSION_TLS1_3; }

static void stream_sizes(ctx_t *c, SecPkgContext_StreamSizes *sizes)
{
    const suite_t *s = find_suite(mbedtls_ssl_get_ciphersuite_id_from_ssl(&c->ssl));
    const int max = mbedtls_ssl_get_max_out_record_payload(&c->ssl);
    if (is_tls13(c)) {                           /* header; content type byte + tag */
        sizes->cbHeader = 5; sizes->cbTrailer = 17; sizes->cbBlockSize = 1;
    } else if (s->cbc) {                         /* header + IV; MAC + padding */
        sizes->cbHeader = 5 + 16; sizes->cbTrailer = s->mac_len + 16u; sizes->cbBlockSize = 16;
    } else {                                     /* AES-GCM carries an 8-byte explicit nonce, ChaCha20 none */
        sizes->cbHeader = s->cipher_alg ? 5 + 8 : 5; sizes->cbTrailer = 16; sizes->cbBlockSize = 1;
    }
    sizes->cbMaximumMessage = max > 0 && max < (int)TLS_MAX_PLAINTEXT ? (ULONG)max : TLS_MAX_PLAINTEXT;
    sizes->cBuffers = 4;
}

DLLAPI SECURITY_STATUS WINAPI EncryptMessage(PCtxtHandle context, ULONG qop, PSecBufferDesc message, ULONG sequence)
{
    ctx_t *c = handle_get(context, OBJ_CTX);
    PSecBuffer header, data, trailer;
    SecPkgContext_StreamSizes sizes;
    SECURITY_STATUS st;
    size_t len, tail;
    int ret;
    (void)qop; (void)sequence;
    if (!c) return SEC_E_INVALID_HANDLE;
    AcquireSRWLockExclusive(&c->lock);
    header = find_buffer(message, SECBUFFER_STREAM_HEADER, 0);
    data = find_buffer(message, SECBUFFER_DATA, 0);
    trailer = find_buffer(message, SECBUFFER_STREAM_TRAILER, 0);
    if (c->state == STATE_FAILED) st = c->failure;
    else if (c->state == STATE_HANDSHAKE) st = SEC_E_INVALID_HANDLE;
    else if (c->state != STATE_CONNECTED) st = SEC_E_CONTEXT_EXPIRED;
    else if (!header || !data || !trailer || !header->pvBuffer || !trailer->pvBuffer || (data->cbBuffer && !data->pvBuffer))
        st = SEC_E_INVALID_TOKEN;
    else {
        stream_sizes(c, &sizes);
        len = data->cbBuffer;
        if (len > sizes.cbMaximumMessage) st = SEC_E_INVALID_TOKEN;
        else if (header->cbBuffer < sizes.cbHeader || trailer->cbBuffer < sizes.cbTrailer) st = SEC_E_BUFFER_TOO_SMALL;
        else {
            c->out_len = 0;
            ret = mbedtls_ssl_write(&c->ssl, len ? data->pvBuffer : (const unsigned char *)"", len);
            if (ret != (int)len || c->out_len < sizes.cbHeader + len ||
                (tail = c->out_len - sizes.cbHeader - len) > trailer->cbBuffer) {
                st = ctx_fail(c, SEC_E_ENCRYPT_FAILURE);
            } else {
                memcpy(header->pvBuffer, c->out, sizes.cbHeader);
                if (len) memcpy(data->pvBuffer, c->out + sizes.cbHeader, len);
                memcpy(trailer->pvBuffer, c->out + sizes.cbHeader + len, tail);
                header->cbBuffer = sizes.cbHeader;
                trailer->cbBuffer = (ULONG)tail;
                st = SEC_E_OK;
            }
            c->out_len = 0;
        }
    }
    ReleaseSRWLockExclusive(&c->lock);
    ctx_release(c);
    return st;
}

static void set_buffer(PSecBuffer b, ULONG type, void *data, size_t size)
{
    b->BufferType = type;
    b->pvBuffer = data;
    b->cbBuffer = (ULONG)size;
}

/* Decrypts the records at the start of `buf` until one carries application data or ends the connection. */
static SECURITY_STATUS decrypt_locked(ctx_t *c, PSecBufferDesc message, PSecBuffer input)
{
    unsigned char *buf = input->pvBuffer;
    const size_t total = input->cbBuffer;
    SecPkgContext_StreamSizes sizes;
    size_t pos = 0, record = 0, start = 0, got = 0;
    SECURITY_STATUS st = SEC_E_OK;
    ULONG i;

    stream_sizes(c, &sizes);
    while (!got && st == SEC_E_OK) {
        size_t missing = 0;
        int ret;
        if (total - pos < 5 || !whole_records(buf + pos, total - pos, &missing)) {
            if (pos) break;                      /* records without data were consumed: report what follows as extra */
            for (i = 1; i < message->cBuffers; ++i)
                if (message->pBuffers[i].BufferType == SECBUFFER_EMPTY) {
                    message->pBuffers[i].BufferType = SECBUFFER_MISSING;
                    message->pBuffers[i].cbBuffer = (ULONG)(total < 5 ? 5 - total : missing);
                    break;
                }
            return SEC_E_INCOMPLETE_MESSAGE;
        }
        record = 5 + ((size_t)buf[pos + 3] << 8 | buf[pos + 4]);
        if (record > total - pos) return ctx_fail(c, SEC_E_DECRYPT_FAILURE);     /* not a TLS record */
        start = pos;
        c->in = buf + pos;
        c->in_len = record;
        c->in_pos = 0;
        c->out_len = 0;
        for (;;) {
            ret = mbedtls_ssl_read(&c->ssl, c->plain + got, TLS_MAX_PLAINTEXT - got);
            if (ret > 0) {
                got += (size_t)ret;
                if (mbedtls_ssl_get_bytes_avail(&c->ssl) && got < TLS_MAX_PLAINTEXT) continue;
                break;
            }
            if (ret == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) continue;    /* tickets are not kept */
            if (ret == 0 || ret == MBEDTLS_ERR_SSL_WANT_READ) break;             /* the record carried no data */
            if (ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) { c->peer_closed = 1; st = SEC_I_CONTEXT_EXPIRED; break; }
            st = ctx_fail(c, ret == MBEDTLS_ERR_SSL_ALLOC_FAILED ? SEC_E_INSUFFICIENT_MEMORY : SEC_E_DECRYPT_FAILURE);
            break;
        }
        c->in = 0;
        c->in_len = c->in_pos = 0;
        if (FAILED(st)) return st;
        /* The library answers a renegotiation request with an alert that this interface cannot carry. */
        if (c->out_len) { c->out_len = 0; return ctx_fail(c, SEC_E_UNSUPPORTED_FUNCTION); }
        pos += record;
    }

    {
        const size_t header = sizes.cbHeader < record ? sizes.cbHeader : record;
        const size_t end = start + record;
        if (header + got > record) return ctx_fail(c, SEC_E_DECRYPT_FAILURE);
        if (got) memcpy(buf + start + header, c->plain, got);                    /* in place, as Schannel does */
        set_buffer(&message->pBuffers[0], SECBUFFER_STREAM_HEADER, buf + start, header);
        set_buffer(&message->pBuffers[1], SECBUFFER_DATA, buf + start + header, got);
        set_buffer(&message->pBuffers[2], SECBUFFER_STREAM_TRAILER, buf + start + header + got, record - header - got);
        if (total > end) set_buffer(&message->pBuffers[3], SECBUFFER_EXTRA, buf + end, total - end);
        else set_buffer(&message->pBuffers[3], SECBUFFER_EMPTY, 0, 0);
    }
    SecureZeroMemory(c->plain, got);
    return st;
}

DLLAPI SECURITY_STATUS WINAPI DecryptMessage(PCtxtHandle context, PSecBufferDesc message, ULONG sequence, ULONG *qop)
{
    ctx_t *c = handle_get(context, OBJ_CTX);
    PSecBuffer input;
    SECURITY_STATUS st;
    (void)sequence;
    if (!c) return SEC_E_INVALID_HANDLE;
    if (qop) *qop = 0;
    AcquireSRWLockExclusive(&c->lock);
    input = message && message->cBuffers >= 4 ? find_buffer(message, SECBUFFER_DATA, 0) : 0;
    if (c->state == STATE_FAILED) st = c->failure;
    else if (c->state == STATE_HANDSHAKE) st = SEC_E_INVALID_HANDLE;
    else if (!input || input != &message->pBuffers[0] || !input->pvBuffer) st = SEC_E_INVALID_TOKEN;
    else if (c->peer_closed) st = SEC_I_CONTEXT_EXPIRED;
    else st = decrypt_locked(c, message, input);
    ReleaseSRWLockExclusive(&c->lock);
    ctx_release(c);
    return st;
}

/* ================================================================ context attributes */
static SECURITY_STATUS remote_certificate(ctx_t *c, PCCERT_CONTEXT *out)
{
    typedef HCERTSTORE (WINAPI *open_fn)(LPCSTR, DWORD, HCRYPTPROV_LEGACY, DWORD, const void *);
    typedef BOOL (WINAPI *add_fn)(HCERTSTORE, DWORD, const BYTE *, DWORD, DWORD, PCCERT_CONTEXT *);
    typedef BOOL (WINAPI *close_fn)(HCERTSTORE, DWORD);
    const mbedtls_x509_crt *crt = mbedtls_ssl_get_peer_cert(&c->ssl);
    HMODULE crypt32 = LoadLibraryW(L"crypt32.dll");
    open_fn open_store;
    add_fn add;
    close_fn close_store;
    HCERTSTORE store;
    PCCERT_CONTEXT leaf = 0;
    int first = 1;
    *out = 0;
    if (!crt) return SEC_E_NO_CREDENTIALS;
    if (!crypt32) return SEC_E_UNSUPPORTED_FUNCTION;       /* certificate contexts are CryptoAPI objects */
    open_store = (open_fn)(void *)GetProcAddress(crypt32, "CertOpenStore");
    add = (add_fn)(void *)GetProcAddress(crypt32, "CertAddEncodedCertificateToStore");
    close_store = (close_fn)(void *)GetProcAddress(crypt32, "CertCloseStore");
    if (!open_store || !add || !close_store) return SEC_E_UNSUPPORTED_FUNCTION;
    store = open_store(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_CREATE_NEW_FLAG, 0);
    if (!store) return SEC_E_INSUFFICIENT_MEMORY;
    /* the leaf, with the certificates the server sent along in its hCertStore for chain building */
    for (; crt && crt->raw.p; crt = crt->next, first = 0)
        if (!add(store, X509_ASN_ENCODING, crt->raw.p, (DWORD)crt->raw.len, CERT_STORE_ADD_ALWAYS, first ? &leaf : 0) && first)
            break;
    close_store(store, 0);                       /* the returned context keeps the store alive */
    *out = leaf;
    return leaf ? SEC_E_OK : SEC_E_CERT_UNKNOWN;
}

static void connection_info(ctx_t *c, SecPkgContext_ConnectionInfo *info)
{
    const suite_t *s = find_suite(mbedtls_ssl_get_ciphersuite_id_from_ssl(&c->ssl));
    info->dwProtocol = is_tls13(c) ? SP_PROT_TLS1_3_CLIENT : SP_PROT_TLS1_2_CLIENT;
    info->aiCipher = s->cipher_alg;
    info->dwCipherStrength = s->strength;
    info->aiHash = s->hash_alg;
    info->dwHashStrength = s->hash_bits;
    info->aiExch = CALG_ECDH_EPHEM;
    info->dwExchStrength = 256;                  /* the group is not exposed by the library; all offered are >= 255 bits */
}

static void widen_field(WCHAR *out, size_t cap, const char *s)
{
    size_t i;
    for (i = 0; i + 1 < cap && s[i]; ++i) out[i] = (unsigned char)s[i];
    out[i] = 0;
}

static void cipher_info(ctx_t *c, SecPkgContext_CipherInfo *info)
{
    const suite_t *s = find_suite(mbedtls_ssl_get_ciphersuite_id_from_ssl(&c->ssl));
    memset(info, 0, sizeof *info);
    info->dwVersion = SECPKGCONTEXT_CIPHERINFO_V1;
    info->dwProtocol = is_tls13(c) ? 0x0304 : 0x0303;
    info->dwCipherSuite = info->dwBaseCipherSuite = s->id;
    widen_field(info->szCipherSuite, SZ_ALG_MAX_SIZE, s->name);
    widen_field(info->szCipher, SZ_ALG_MAX_SIZE, s->cipher);
    info->dwCipherLen = s->strength;
    info->dwCipherBlockLen = s->cipher_alg ? 16 : 1;
    widen_field(info->szHash, SZ_ALG_MAX_SIZE, s->hash);
    info->dwHashLen = s->hash_bits;
    widen_field(info->szExchange, SZ_ALG_MAX_SIZE, "ECDH");
}

static SECURITY_STATUS query_context(PCtxtHandle context, ULONG attribute, void *buffer, int wide)
{
    ctx_t *c = handle_get(context, OBJ_CTX);
    SECURITY_STATUS st = SEC_E_OK;
    if (!c) return SEC_E_INVALID_HANDLE;
    if (!buffer) { ctx_release(c); return SEC_E_INVALID_TOKEN; }
    AcquireSRWLockExclusive(&c->lock);
    if (attribute == SECPKG_ATTR_PACKAGE_INFO) {
        void *info = package_info(0, 1, wide);
        *(void **)buffer = info;
        if (!info) st = SEC_E_INSUFFICIENT_MEMORY;
    } else if (c->state == STATE_HANDSHAKE || c->state == STATE_FAILED) {
        st = SEC_E_INVALID_HANDLE;               /* nothing is negotiated yet */
    } else {
        switch (attribute) {
        case SECPKG_ATTR_STREAM_SIZES:
            stream_sizes(c, buffer);
            break;
        case SECPKG_ATTR_REMOTE_CERT_CONTEXT:
            st = remote_certificate(c, buffer);
            break;
        case SECPKG_ATTR_CONNECTION_INFO:
            connection_info(c, buffer);
            break;
        case SECPKG_ATTR_CIPHER_INFO:
            cipher_info(c, buffer);
            break;
        case SECPKG_ATTR_APPLICATION_PROTOCOL: {
            SecPkgContext_ApplicationProtocol *p = buffer;
            const char *name = mbedtls_ssl_get_alpn_protocol(&c->ssl);
            const size_t len = name ? strlen(name) : 0;
            memset(p, 0, sizeof *p);
            if (len && len <= sizeof p->ProtocolId) {
                p->ProtoNegoStatus = SecApplicationProtocolNegotiationStatus_Success;
                p->ProtoNegoExt = SecApplicationProtocolNegotiationExt_ALPN;
                p->ProtocolIdSize = (unsigned char)len;
                memcpy(p->ProtocolId, name, len);
            }
            break;
        }
        default:
            st = SEC_E_UNSUPPORTED_FUNCTION;
        }
    }
    ReleaseSRWLockExclusive(&c->lock);
    ctx_release(c);
    return st;
}

DLLAPI SECURITY_STATUS WINAPI QueryContextAttributesW(PCtxtHandle context, ULONG attribute, void *buffer)
{
    return query_context(context, attribute, buffer, 1);
}

DLLAPI SECURITY_STATUS WINAPI QueryContextAttributesA(PCtxtHandle context, ULONG attribute, void *buffer)
{
    return query_context(context, attribute, buffer, 0);
}

/* ================================================================ functions a TLS client context does not have */
static SECURITY_STATUS unsupported(PCtxtHandle context)
{
    ctx_t *c = handle_get(context, OBJ_CTX);
    if (!c) return SEC_E_INVALID_HANDLE;
    ctx_release(c);
    return SEC_E_UNSUPPORTED_FUNCTION;
}

DLLAPI SECURITY_STATUS WINAPI AcceptSecurityContext(PCredHandle credential, PCtxtHandle context, PSecBufferDesc input,
                                                    ULONG request, ULONG representation, PCtxtHandle new_context,
                                                    PSecBufferDesc output, ULONG *attributes, PTimeStamp expiry)
{
    cred_t *cred = handle_get(credential, OBJ_CRED);
    (void)context; (void)input; (void)request; (void)representation; (void)new_context; (void)output; (void)attributes;
    (void)expiry;
    if (!cred) return SEC_E_INVALID_HANDLE;
    cred_release(cred);
    return SEC_E_UNSUPPORTED_FUNCTION;           /* no server side */
}

DLLAPI SECURITY_STATUS WINAPI CompleteAuthToken(PCtxtHandle context, PSecBufferDesc token)
{
    (void)token;
    return unsupported(context);
}

DLLAPI SECURITY_STATUS WINAPI ImpersonateSecurityContext(PCtxtHandle context) { return unsupported(context); }
DLLAPI SECURITY_STATUS WINAPI RevertSecurityContext(PCtxtHandle context) { return unsupported(context); }

DLLAPI SECURITY_STATUS WINAPI QuerySecurityContextToken(PCtxtHandle context, HANDLE *token)
{
    if (token) *token = 0;
    return unsupported(context);
}

DLLAPI SECURITY_STATUS WINAPI SetContextAttributesW(PCtxtHandle context, ULONG attribute, void *buffer, ULONG size)
{
    (void)attribute; (void)buffer; (void)size;
    return unsupported(context);
}

DLLAPI SECURITY_STATUS WINAPI SetContextAttributesA(PCtxtHandle context, ULONG attribute, void *buffer, ULONG size)
{
    return SetContextAttributesW(context, attribute, buffer, size);
}

DLLAPI SECURITY_STATUS WINAPI MakeSignature(PCtxtHandle context, ULONG qop, PSecBufferDesc message, ULONG sequence)
{
    (void)qop; (void)message; (void)sequence;
    return unsupported(context);
}

DLLAPI SECURITY_STATUS WINAPI VerifySignature(PCtxtHandle context, PSecBufferDesc message, ULONG sequence, ULONG *qop)
{
    (void)message; (void)sequence; (void)qop;
    return unsupported(context);
}

DLLAPI SECURITY_STATUS WINAPI ExportSecurityContext(PCtxtHandle context, ULONG flags, PSecBuffer packed, void **token)
{
    (void)flags; (void)packed; (void)token;
    return unsupported(context);
}

DLLAPI SECURITY_STATUS WINAPI ImportSecurityContextW(SEC_WCHAR *package, PSecBuffer packed, void *token, PCtxtHandle context)
{
    (void)package; (void)packed; (void)token; (void)context;
    return SEC_E_UNSUPPORTED_FUNCTION;
}

DLLAPI SECURITY_STATUS WINAPI ImportSecurityContextA(SEC_CHAR *package, PSecBuffer packed, void *token, PCtxtHandle context)
{
    (void)package; (void)packed; (void)token; (void)context;
    return SEC_E_UNSUPPORTED_FUNCTION;
}

DLLAPI SECURITY_STATUS WINAPI AddCredentialsW(PCredHandle credential, SEC_WCHAR *principal, SEC_WCHAR *package, ULONG use,
                                              void *auth, SEC_GET_KEY_FN get_key, void *key_arg, PTimeStamp expiry)
{
    (void)credential; (void)principal; (void)package; (void)use; (void)auth; (void)get_key; (void)key_arg; (void)expiry;
    return SEC_E_UNSUPPORTED_FUNCTION;
}

DLLAPI SECURITY_STATUS WINAPI AddCredentialsA(PCredHandle credential, SEC_CHAR *principal, SEC_CHAR *package, ULONG use,
                                              void *auth, SEC_GET_KEY_FN get_key, void *key_arg, PTimeStamp expiry)
{
    (void)credential; (void)principal; (void)package; (void)use; (void)auth; (void)get_key; (void)key_arg; (void)expiry;
    return SEC_E_UNSUPPORTED_FUNCTION;
}

/* ================================================================ the dispatch tables */
#define TABLE_ENTRIES(S)                                                        \
    .dwVersion = SECURITY_SUPPORT_PROVIDER_INTERFACE_VERSION_3,                 \
    .EnumerateSecurityPackages##S = EnumerateSecurityPackages##S,               \
    .QueryCredentialsAttributes##S = QueryCredentialsAttributes##S,             \
    .AcquireCredentialsHandle##S = AcquireCredentialsHandle##S,                 \
    .FreeCredentialsHandle = FreeCredentialsHandle,                             \
    .InitializeSecurityContext##S = InitializeSecurityContext##S,               \
    .AcceptSecurityContext = AcceptSecurityContext,                             \
    .CompleteAuthToken = CompleteAuthToken,                                     \
    .DeleteSecurityContext = DeleteSecurityContext,                             \
    .ApplyControlToken = ApplyControlToken,                                     \
    .QueryContextAttributes##S = QueryContextAttributes##S,                     \
    .ImpersonateSecurityContext = ImpersonateSecurityContext,                   \
    .RevertSecurityContext = RevertSecurityContext,                             \
    .MakeSignature = MakeSignature,                                             \
    .VerifySignature = VerifySignature,                                         \
    .FreeContextBuffer = FreeContextBuffer,                                     \
    .QuerySecurityPackageInfo##S = QuerySecurityPackageInfo##S,                 \
    .ExportSecurityContext = ExportSecurityContext,                             \
    .ImportSecurityContext##S = ImportSecurityContext##S,                       \
    .AddCredentials##S = AddCredentials##S,                                     \
    .QuerySecurityContextToken = QuerySecurityContextToken,                     \
    .EncryptMessage = EncryptMessage,                                           \
    .DecryptMessage = DecryptMessage,                                           \
    .SetContextAttributes##S = SetContextAttributes##S,                         \
    .SetCredentialsAttributes##S = SetCredentialsAttributes##S

static SecurityFunctionTableW table_w = { TABLE_ENTRIES(W) };
static SecurityFunctionTableA table_a = { TABLE_ENTRIES(A) };

DLLAPI PSecurityFunctionTableW WINAPI InitSecurityInterfaceW(void) { return &table_w; }
DLLAPI PSecurityFunctionTableA WINAPI InitSecurityInterfaceA(void) { return &table_a; }
