/* SPDX-License-Identifier: GPL-2.0-only
 * T_TLS.EXE: the Schannel SSPI package of secur32.dll, checked against the documented SSPI contract.
 *
 * Offline checks (packages, credentials, handles, the first flight, incomplete and non-TLS input) always run. The
 * network checks run only when tests/run_k64_tls.py packed \SHZ\TESTS\TLSHOST.TXT: they connect to that script's TLS
 * servers on the host (10.0.2.2), which are Python/OpenSSL and therefore independent of the implementation under test.
 * The test CA is installed into the guest's ROOT store half way through, after the default rejection of it was seen.
 */
#define SECURITY_WIN32
#define SCHANNEL_USE_BLACKLISTS
#include <winsock2.h>
#include <ws2tcpip.h>
#include "k32test.h"
#include <subauth.h>
#include <wincrypt.h>
#include <security.h>
#include <schannel.h>

#define HOST_ADDR "10.0.2.2"
#define GOOD_NAME L"tls.shizuku.test"
enum { P_TLS13 = 17441, P_TLS12, P_EXPIRED, P_FUTURE, P_UNTRUSTED, P_ECDSA, P_CBC, P_CLIENTCERT };

#define BASE_REQ (ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY | ISC_REQ_EXTENDED_ERROR | \
                  ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM)

#define INPUT_CAP 40000

typedef struct {
    SOCKET s;
    CtxtHandle ctx;
    int has_ctx;
    BYTE *in;                                   /* received, not yet consumed */
    DWORD have, visible;                        /* visible: how much of it the SSPI calls are shown */
    DWORD drip;                                 /* 0: everything received; else grow the view by this many bytes */
    DWORD incomplete;                           /* SEC_E_INCOMPLETE_MESSAGE answers seen */
    DWORD alert_bytes;                          /* output produced by a failing handshake */
    SecPkgContext_StreamSizes sizes;
} conn_t;

static int send_all(SOCKET s, const void *data, int len)
{
    const char *p = data;
    while (len > 0) {
        const int n = send(s, p, len, 0);
        if (n <= 0) return 0;
        p += n;
        len -= n;
    }
    return 1;
}

static int receive_more(conn_t *c)
{
    int n;
    if (c->have >= INPUT_CAP) return 0;
    n = recv(c->s, (char *)c->in + c->have, (int)(INPUT_CAP - c->have), 0);
    if (n <= 0) return 0;
    c->have += (DWORD)n;
    return 1;
}

/* Shows the next piece of the input; fetches from the network when everything has been shown. */
static int reveal(conn_t *c)
{
    if (c->visible == c->have && !receive_more(c)) return 0;
    if (!c->drip || c->have - c->visible <= c->drip) c->visible = c->have;
    else c->visible += c->drip;
    return 1;
}

static void consume(conn_t *c, DWORD extra)
{
    const DWORD used = c->visible - extra;
    memmove(c->in, c->in + used, c->have - used);
    c->have -= used;
    c->visible = extra;
}

static SOCKET open_socket(int port)
{
    struct sockaddr_in a;
    DWORD timeout = 20000;
    SOCKET s;
    int tries;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((u_short)port);
    a.sin_addr.s_addr = inet_addr(HOST_ADDR);
    for (tries = 0; tries < 40; ++tries) {      /* the interface may still be acquiring its DHCP lease */
        s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET) return s;
        if (!connect(s, (struct sockaddr *)&a, sizeof a)) {
            setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout, sizeof timeout);
            return s;
        }
        closesocket(s);
        Sleep(250);
    }
    return INVALID_SOCKET;
}

static void close_conn(conn_t *c)
{
    if (c->has_ctx) DeleteSecurityContext(&c->ctx);
    if (c->s != INVALID_SOCKET) closesocket(c->s);
    if (c->in) HeapFree(GetProcessHeap(), 0, c->in);
    c->has_ctx = 0;
    c->s = INVALID_SOCKET;
    c->in = NULL;
}

static DWORD build_alpn(BYTE *out)
{
    static const BYTE list[] = { 2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1' };
    const DWORD size = 4 + 2 + sizeof list;
    const DWORD ext = SecApplicationProtocolNegotiationExt_ALPN;
    const WORD n = sizeof list;
    memcpy(out, &size, 4);
    memcpy(out + 4, &ext, 4);
    memcpy(out + 8, &n, 2);
    memcpy(out + 10, list, sizeof list);
    return 4 + size;
}

/* The documented client handshake loop. Returns SEC_E_OK or the failure of InitializeSecurityContext. */
static SECURITY_STATUS tls_connect(conn_t *c, CredHandle *cred, const WCHAR *target, int port, int alpn, DWORD drip)
{
    BYTE protocols[64];
    SecBuffer out[1], in[2];
    SecBufferDesc outd = { SECBUFFER_VERSION, 1, out }, ind = { SECBUFFER_VERSION, 2, in };
    ULONG attrs = 0;
    TimeStamp expiry;
    SECURITY_STATUS st;
    int rounds;

    memset(c, 0, sizeof *c);
    c->drip = drip;
    c->in = HeapAlloc(GetProcessHeap(), 0, INPUT_CAP);
    c->s = open_socket(port);
    if (c->s == INVALID_SOCKET || !c->in) return (SECURITY_STATUS)0x1;       /* not an SSPI status: no connection */

    memset(out, 0, sizeof out);
    out[0].BufferType = SECBUFFER_TOKEN;
    in[0].BufferType = SECBUFFER_APPLICATION_PROTOCOLS;
    in[0].pvBuffer = protocols;
    in[0].cbBuffer = build_alpn(protocols);
    ind.cBuffers = 1;
    st = InitializeSecurityContextW(cred, NULL, (SEC_WCHAR *)target, BASE_REQ, 0, 0, alpn ? &ind : NULL, 0, &c->ctx, &outd,
                                    &attrs, &expiry);
    if (st != SEC_I_CONTINUE_NEEDED) return st;
    c->has_ctx = 1;
    if (!out[0].cbBuffer || !send_all(c->s, out[0].pvBuffer, (int)out[0].cbBuffer)) return (SECURITY_STATUS)0x2;
    FreeContextBuffer(out[0].pvBuffer);
    ind.cBuffers = 2;

    if (!reveal(c)) return (SECURITY_STATUS)0x3;
    for (rounds = 0; rounds < 100000; ++rounds) {
        memset(out, 0, sizeof out);
        out[0].BufferType = SECBUFFER_TOKEN;
        in[0].BufferType = SECBUFFER_TOKEN;
        in[0].pvBuffer = c->in;
        in[0].cbBuffer = c->visible;
        in[1].BufferType = SECBUFFER_EMPTY;
        in[1].pvBuffer = NULL;
        in[1].cbBuffer = 0;
        st = InitializeSecurityContextW(cred, &c->ctx, (SEC_WCHAR *)target, BASE_REQ, 0, 0, &ind, 0, &c->ctx, &outd, &attrs,
                                        &expiry);
        if (st == SEC_E_INCOMPLETE_MESSAGE) {
            ++c->incomplete;
            if (!reveal(c)) return (SECURITY_STATUS)0x4;
            continue;
        }
        if (out[0].cbBuffer && out[0].pvBuffer) {
            if (FAILED(st)) c->alert_bytes = out[0].cbBuffer;
            send_all(c->s, out[0].pvBuffer, (int)out[0].cbBuffer);
        }
        if (out[0].pvBuffer) FreeContextBuffer(out[0].pvBuffer);
        if (st != SEC_E_OK && st != SEC_I_CONTINUE_NEEDED) return st;
        consume(c, in[1].BufferType == SECBUFFER_EXTRA ? in[1].cbBuffer : 0);
        if (st == SEC_E_OK) return QueryContextAttributesW(&c->ctx, SECPKG_ATTR_STREAM_SIZES, &c->sizes);
        if (!c->visible && !reveal(c)) return (SECURITY_STATUS)0x5;
    }
    return (SECURITY_STATUS)0x6;
}

static int tls_send(conn_t *c, const BYTE *data, DWORD len)
{
    BYTE *buf = HeapAlloc(GetProcessHeap(), 0, c->sizes.cbHeader + c->sizes.cbMaximumMessage + c->sizes.cbTrailer);
    int ok = buf != NULL;
    while (ok && len) {
        const DWORD n = len < c->sizes.cbMaximumMessage ? len : c->sizes.cbMaximumMessage;
        SecBuffer b[4];
        SecBufferDesc d = { SECBUFFER_VERSION, 4, b };
        memcpy(buf + c->sizes.cbHeader, data, n);
        b[0].BufferType = SECBUFFER_STREAM_HEADER; b[0].pvBuffer = buf; b[0].cbBuffer = c->sizes.cbHeader;
        b[1].BufferType = SECBUFFER_DATA; b[1].pvBuffer = buf + c->sizes.cbHeader; b[1].cbBuffer = n;
        b[2].BufferType = SECBUFFER_STREAM_TRAILER; b[2].pvBuffer = buf + c->sizes.cbHeader + n; b[2].cbBuffer = c->sizes.cbTrailer;
        b[3].BufferType = SECBUFFER_EMPTY; b[3].pvBuffer = NULL; b[3].cbBuffer = 0;
        ok = EncryptMessage(&c->ctx, 0, &d, 0) == SEC_E_OK && b[2].cbBuffer <= c->sizes.cbTrailer &&
             send_all(c->s, buf, (int)(b[0].cbBuffer + b[1].cbBuffer + b[2].cbBuffer));
        data += n;
        len -= n;
    }
    if (buf) HeapFree(GetProcessHeap(), 0, buf);
    return ok;
}

/* Reads until `want` plaintext bytes arrived or the server closed. */
static SECURITY_STATUS tls_read(conn_t *c, BYTE *out, DWORD want, DWORD *got)
{
    *got = 0;
    if (!c->visible && c->have) reveal(c);
    for (;;) {
        SecBuffer b[4];
        SecBufferDesc d = { SECBUFFER_VERSION, 4, b };
        SECURITY_STATUS st;
        DWORD extra = 0, i;
        if (*got >= want) return SEC_E_OK;
        if (!c->visible && !reveal(c)) return (SECURITY_STATUS)0x7;
        memset(b, 0, sizeof b);
        b[0].BufferType = SECBUFFER_DATA;
        b[0].pvBuffer = c->in;
        b[0].cbBuffer = c->visible;
        st = DecryptMessage(&c->ctx, &d, 0, NULL);
        if (st == SEC_E_INCOMPLETE_MESSAGE) {
            ++c->incomplete;
            if (!reveal(c)) return (SECURITY_STATUS)0x8;
            continue;
        }
        if (st != SEC_E_OK && st != SEC_I_CONTEXT_EXPIRED) return st;
        for (i = 1; i < 4; ++i) {
            if (b[i].BufferType == SECBUFFER_DATA) {
                if (b[i].cbBuffer > want - *got) return (SECURITY_STATUS)0x9;
                memcpy(out + *got, b[i].pvBuffer, b[i].cbBuffer);
                *got += b[i].cbBuffer;
            }
            if (b[i].BufferType == SECBUFFER_EXTRA) extra = b[i].cbBuffer;
        }
        consume(c, extra);
        if (st == SEC_I_CONTEXT_EXPIRED) return st;
    }
}

static int echo_round_trip(conn_t *c, DWORD len)
{
    BYTE *tx = HeapAlloc(GetProcessHeap(), 0, len), *rx = HeapAlloc(GetProcessHeap(), 0, len);
    DWORD i, got = 0, sent = 0;
    int ok = tx && rx;
    for (i = 0; ok && i < len; ++i) tx[i] = (BYTE)(i * 131u ^ i >> 8 ^ 0x5A);
    while (ok && sent < len) {                  /* in turns, so that neither direction has to buffer everything */
        const DWORD n = len - sent < 20000 ? len - sent : 20000;
        DWORD part = 0;
        ok = tls_send(c, tx + sent, n) && tls_read(c, rx + sent, n, &part) == SEC_E_OK && part == n;
        sent += n;
        got += part;
    }
    ok = ok && got == len && !memcmp(tx, rx, len);
    if (tx) HeapFree(GetProcessHeap(), 0, tx);
    if (rx) HeapFree(GetProcessHeap(), 0, rx);
    return ok;
}

/* "BYE" -> the server answers, sends close_notify and waits for ours. */
static void shutdown_both_ways(conn_t *c, CredHandle *cred, const char *label)
{
    BYTE reply[16];
    DWORD got = 0, type = SCHANNEL_SHUTDOWN;
    SecBuffer control = { sizeof type, SECBUFFER_TOKEN, &type }, out[1];
    SecBufferDesc controld = { SECBUFFER_VERSION, 1, &control }, outd = { SECBUFFER_VERSION, 1, out };
    ULONG attrs = 0;
    TimeStamp expiry;
    SECURITY_STATUS st;
    char what[160];

    tls_send(c, (const BYTE *)"BYE\n", 4);
    st = tls_read(c, reply, sizeof reply, &got);
    snprintf(what, sizeof what, "%s: the server's close_notify is reported as SEC_I_CONTEXT_EXPIRED after its last data", label);
    CHECKV(st == SEC_I_CONTEXT_EXPIRED && got == 4 && !memcmp(reply, "BYE\n", 4), what, "status %08lx, %lu bytes",
           (unsigned long)st, (unsigned long)got);
    memset(out, 0, sizeof out);
    out[0].BufferType = SECBUFFER_TOKEN;
    st = ApplyControlToken(&c->ctx, &controld);
    if (st == SEC_E_OK)
        st = InitializeSecurityContextW(cred, &c->ctx, NULL, BASE_REQ, 0, 0, NULL, 0, &c->ctx, &outd, &attrs, &expiry);
    snprintf(what, sizeof what, "%s: ApplyControlToken(SCHANNEL_SHUTDOWN) + InitializeSecurityContext give a close_notify", label);
    CHECKV(st == SEC_E_OK && out[0].cbBuffer >= 7 && out[0].pvBuffer, what, "status %08lx", (unsigned long)st);
    if (out[0].pvBuffer) {
        send_all(c->s, out[0].pvBuffer, (int)out[0].cbBuffer);
        FreeContextBuffer(out[0].pvBuffer);
    }
}

/* ---------------------------------------------------------------- credentials */
static SECURITY_STATUS acquire(CredHandle *cred, DWORD flags, DWORD protocols)
{
    SCHANNEL_CRED sc;
    TimeStamp expiry;
    memset(&sc, 0, sizeof sc);
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.dwFlags = flags;
    sc.grbitEnabledProtocols = protocols;
    return AcquireCredentialsHandleW(NULL, (SEC_WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &sc, NULL, NULL, cred, &expiry);
}

/* ---------------------------------------------------------------- offline */
static void test_packages(void)
{
    PSecPkgInfoW w = NULL, list = NULL;
    PSecPkgInfoA a = NULL;
    ULONG count = 0, i, unisp = 0;
    PSecurityFunctionTableW table;
    CHECK(QuerySecurityPackageInfoW((SEC_WCHAR *)UNISP_NAME_W, &w) == SEC_E_OK && w && w->cbMaxToken >= 0x4000 &&
          (w->fCapabilities & SECPKG_FLAG_STREAM) && k32t_weq(w->Name, UNISP_NAME_W), "QuerySecurityPackageInfoW describes the unified provider");
    CHECK(FreeContextBuffer(w) == SEC_E_OK, "FreeContextBuffer releases package information");
    CHECK(QuerySecurityPackageInfoA((SEC_CHAR *)"schannel", &a) == SEC_E_OK && a && !strcmp(a->Name, "Schannel"),
          "QuerySecurityPackageInfoA finds the Schannel alias, case-insensitively");
    if (a) FreeContextBuffer(a);
    w = NULL;
    CHECK(QuerySecurityPackageInfoW((SEC_WCHAR *)L"Kerberos", &w) == SEC_E_SECPKG_NOT_FOUND && !w,
          "a package that does not exist is SEC_E_SECPKG_NOT_FOUND");
    CHECK(EnumerateSecurityPackagesW(&count, &list) == SEC_E_OK && count == 2, "EnumerateSecurityPackagesW lists two packages");
    for (i = 0; i < count; ++i) if (k32t_weq(list[i].Name, UNISP_NAME_W)) ++unisp;
    CHECK(unisp == 1, "the unified provider is one of them");
    if (list) FreeContextBuffer(list);
    table = InitSecurityInterfaceW();
    CHECK(table && table->dwVersion >= 1 && table->AcquireCredentialsHandleW && table->InitializeSecurityContextW &&
          table->EncryptMessage && table->DecryptMessage && table->DeleteSecurityContext && table->ApplyControlToken &&
          table->FreeContextBuffer && table->QueryContextAttributesW && table->FreeCredentialsHandle,
          "InitSecurityInterfaceW returns a filled function table");
    CHECK(table && table->QuerySecurityPackageInfoW((SEC_WCHAR *)UNISP_NAME_W, &w) == SEC_E_OK, "calls work through the table");
    if (w) FreeContextBuffer(w);
}

static void test_credentials_and_first_flight(void)
{
    CredHandle cred, bad;
    CtxtHandle ctx, none = { 0, 0 };
    TimeStamp expiry;
    SCHANNEL_CRED sc;
    SCH_CREDENTIALS sch;
    TLS_PARAMETERS params;
    BYTE small[16], garbage[64];
    SecBuffer out[1], in[2];
    SecBufferDesc outd = { SECBUFFER_VERSION, 1, out }, ind = { SECBUFFER_VERSION, 2, in };
    SecPkgContext_StreamSizes sizes;
    ULONG attrs = 0;
    SECURITY_STATUS st;
    PCCERT_CONTEXT dummy = NULL;
    static const BYTE partial[3] = { 0x16, 0x03, 0x03 };

    CHECK(AcquireCredentialsHandleW(NULL, (SEC_WCHAR *)L"NTLM", SECPKG_CRED_OUTBOUND, NULL, NULL, NULL, NULL, &bad, &expiry) ==
          SEC_E_SECPKG_NOT_FOUND, "AcquireCredentialsHandle for another package is SEC_E_SECPKG_NOT_FOUND");
    CHECK(AcquireCredentialsHandleW(NULL, (SEC_WCHAR *)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, NULL, NULL, NULL, &bad, &expiry) ==
          SEC_E_UNSUPPORTED_FUNCTION, "a server (inbound) credential is refused, not faked");
    CHECK(acquire(&bad, 0, SP_PROT_TLS1_0_CLIENT) == SEC_E_ALGORITHM_MISMATCH, "a TLS 1.0 only credential is SEC_E_ALGORITHM_MISMATCH");
    memset(&sc, 0, sizeof sc);
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.cCreds = 1;
    sc.paCred = &dummy;
    CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &sc, NULL, NULL, &bad, &expiry) ==
          SEC_E_UNKNOWN_CREDENTIALS, "a client certificate credential is refused (not supported)");
    memset(&sch, 0, sizeof sch);
    memset(&params, 0, sizeof params);
    sch.dwVersion = SCH_CREDENTIALS_VERSION;
    sch.cTlsParameters = 1;
    sch.pTlsParameters = &params;
    params.grbitDisabledProtocols = SP_PROT_TLS1_2_CLIENT | SP_PROT_TLS1_3_CLIENT;
    CHECK(AcquireCredentialsHandleW(NULL, (SEC_WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &sch, NULL, NULL, &bad, &expiry) ==
          SEC_E_ALGORITHM_MISMATCH, "SCH_CREDENTIALS disabling every supported protocol is SEC_E_ALGORITHM_MISMATCH");
    params.grbitDisabledProtocols = SP_PROT_TLS1_0_CLIENT;
    CHECK(AcquireCredentialsHandleW(NULL, (SEC_WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &sch, NULL, NULL, &bad, &expiry) ==
          SEC_E_OK && FreeCredentialsHandle(&bad) == SEC_E_OK, "SCH_CREDENTIALS is accepted");

    CHECK(acquire(&cred, 0, 0) == SEC_E_OK, "AcquireCredentialsHandleW with default protocols");
    memset(out, 0, sizeof out);
    out[0].BufferType = SECBUFFER_TOKEN;
    out[0].pvBuffer = small;
    out[0].cbBuffer = sizeof small;
    st = InitializeSecurityContextW(&cred, NULL, (SEC_WCHAR *)GOOD_NAME, ISC_REQ_STREAM, 0, 0, NULL, 0, &ctx, &outd, &attrs, &expiry);
    CHECK(st == SEC_E_BUFFER_TOO_SMALL, "an output buffer too small for the ClientHello is SEC_E_BUFFER_TOO_SMALL");

    memset(out, 0, sizeof out);
    out[0].BufferType = SECBUFFER_TOKEN;
    st = InitializeSecurityContextW(&cred, NULL, (SEC_WCHAR *)GOOD_NAME, BASE_REQ, 0, 0, NULL, 0, &ctx, &outd, &attrs, &expiry);
    CHECK(st == SEC_I_CONTINUE_NEEDED && out[0].cbBuffer > 100 && out[0].pvBuffer && ((BYTE *)out[0].pvBuffer)[0] == 0x16 &&
          ((BYTE *)out[0].pvBuffer)[1] == 0x03 && ((BYTE *)out[0].pvBuffer)[5] == 0x01,
          "the first call returns SEC_I_CONTINUE_NEEDED and a ClientHello record");
    CHECK((attrs & (ISC_RET_ALLOCATED_MEMORY | ISC_RET_STREAM | ISC_RET_CONFIDENTIALITY)) ==
          (ISC_RET_ALLOCATED_MEMORY | ISC_RET_STREAM | ISC_RET_CONFIDENTIALITY), "the granted context attributes are reported");
    if (out[0].pvBuffer) FreeContextBuffer(out[0].pvBuffer);
    CHECK(QueryContextAttributesW(&ctx, SECPKG_ATTR_STREAM_SIZES, &sizes) != SEC_E_OK, "no stream sizes before the handshake ends");

    memset(out, 0, sizeof out);
    out[0].BufferType = SECBUFFER_TOKEN;
    in[0].BufferType = SECBUFFER_TOKEN; in[0].pvBuffer = (void *)partial; in[0].cbBuffer = sizeof partial;
    in[1].BufferType = SECBUFFER_EMPTY; in[1].pvBuffer = NULL; in[1].cbBuffer = 0;
    st = InitializeSecurityContextW(&cred, &ctx, (SEC_WCHAR *)GOOD_NAME, BASE_REQ, 0, 0, &ind, 0, &ctx, &outd, &attrs, &expiry);
    CHECK(st == SEC_E_INCOMPLETE_MESSAGE && in[1].BufferType == SECBUFFER_MISSING && in[1].cbBuffer == 2,
          "a partial record header is SEC_E_INCOMPLETE_MESSAGE with SECBUFFER_MISSING");

    memcpy(garbage, "HTTP/1.1 400 Bad Request\r\n\r\n", 28);
    in[0].BufferType = SECBUFFER_TOKEN; in[0].pvBuffer = garbage; in[0].cbBuffer = 28;
    in[1].BufferType = SECBUFFER_EMPTY; in[1].pvBuffer = NULL; in[1].cbBuffer = 0;
    st = InitializeSecurityContextW(&cred, &ctx, (SEC_WCHAR *)GOOD_NAME, BASE_REQ, 0, 0, &ind, 0, &ctx, &outd, &attrs, &expiry);
    CHECK(st == SEC_E_ILLEGAL_MESSAGE, "a peer that does not speak TLS is SEC_E_ILLEGAL_MESSAGE");
    if (out[0].pvBuffer) FreeContextBuffer(out[0].pvBuffer);
    CHECK(DeleteSecurityContext(&ctx) == SEC_E_OK, "DeleteSecurityContext");
    CHECK(DeleteSecurityContext(&ctx) == SEC_E_INVALID_HANDLE, "deleting it again is SEC_E_INVALID_HANDLE");
    CHECK(DeleteSecurityContext(&none) == SEC_E_INVALID_HANDLE, "a null context handle is SEC_E_INVALID_HANDLE");
    CHECK(QueryContextAttributesW(&ctx, SECPKG_ATTR_STREAM_SIZES, &sizes) == SEC_E_INVALID_HANDLE, "a deleted context cannot be queried");
    memset(out, 0, sizeof out);
    out[0].BufferType = SECBUFFER_TOKEN;
    st = InitializeSecurityContextA(&cred, NULL, (SEC_CHAR *)"tls.shizuku.test", BASE_REQ, 0, 0, NULL, 0, &ctx, &outd, &attrs,
                                    &expiry);
    CHECK(st == SEC_I_CONTINUE_NEEDED && out[0].pvBuffer && DeleteSecurityContext(&ctx) == SEC_E_OK,
          "InitializeSecurityContextA starts a handshake");
    if (out[0].pvBuffer) FreeContextBuffer(out[0].pvBuffer);
    CHECK(FreeCredentialsHandle(&cred) == SEC_E_OK, "FreeCredentialsHandle");
    CHECK(FreeCredentialsHandle(&cred) == SEC_E_INVALID_HANDLE, "freeing it again is SEC_E_INVALID_HANDLE");
}

/* ---------------------------------------------------------------- network */
static DWORD read_test_file(const char *path, BYTE *data, DWORD cap)
{
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    DWORD got = 0;
    if (f == INVALID_HANDLE_VALUE) return 0;
    if (!ReadFile(f, data, cap, &got, NULL)) got = 0;
    CloseHandle(f);
    return got;
}

static int install_root(const BYTE *der, DWORD len)
{
    HMODULE crypt32 = LoadLibraryW(L"crypt32.dll");
    HCERTSTORE (WINAPI *open_store)(LPCSTR, DWORD, HCRYPTPROV_LEGACY, DWORD, const void *);
    BOOL (WINAPI *add)(HCERTSTORE, DWORD, const BYTE *, DWORD, DWORD, PCCERT_CONTEXT *);
    BOOL (WINAPI *close_store)(HCERTSTORE, DWORD);
    HCERTSTORE store;
    BOOL ok;
    if (!crypt32) return 0;
    open_store = (void *)GetProcAddress(crypt32, "CertOpenStore");
    add = (void *)GetProcAddress(crypt32, "CertAddEncodedCertificateToStore");
    close_store = (void *)GetProcAddress(crypt32, "CertCloseStore");
    if (!open_store || !add || !close_store) return 0;
    store = open_store(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER, L"ROOT");
    if (!store) return 0;
    ok = add(store, X509_ASN_ENCODING, der, len, CERT_STORE_ADD_REPLACE_EXISTING, NULL);
    close_store(store, 0);
    return ok;
}

static void expect_status(CredHandle *cred, const WCHAR *target, int port, SECURITY_STATUS expected, const char *what)
{
    conn_t c;
    const SECURITY_STATUS st = tls_connect(&c, cred, target, port, 0, 0);
    CHECKV(st == expected, what, "status %08lx, expected %08lx", (unsigned long)st, (unsigned long)expected);
    close_conn(&c);
}

struct parallel { CredHandle *cred; int port; int ok; };

static DWORD WINAPI parallel_thread(void *arg)
{
    struct parallel *p = arg;
    conn_t c;
    p->ok = tls_connect(&c, p->cred, GOOD_NAME, p->port, 0, 0) == SEC_E_OK && echo_round_trip(&c, 30000);
    close_conn(&c);
    return 0;
}

static void test_network(void)
{
    static BYTE ca[4096], leaf[4096];
    const DWORD ca_len = read_test_file("C:\\SHZ\\TESTS\\TLSCA.CER", ca, sizeof ca);
    const DWORD leaf_len = read_test_file("C:\\SHZ\\TESTS\\TLSLEAF.CER", leaf, sizeof leaf);
    CredHandle cred, manual, noname, only12;
    conn_t c;
    SECURITY_STATUS st;
    SecPkgContext_ConnectionInfo info;
    SecPkgContext_ApplicationProtocol alpn;
    SecPkgContext_CipherInfo cipher;
    PCCERT_CONTEXT cert = NULL;
    SCH_CREDENTIALS sch;
    TLS_PARAMETERS params;
    TimeStamp expiry;
    WSADATA wsa;
    DWORD i;

    CHECK(ca_len > 100 && leaf_len > 100, "the host's test CA and server certificate are in the image");
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");

    /* before the test CA is trusted */
    CHECK(acquire(&cred, 0, 0) == SEC_E_OK, "default credential");
    expect_status(&cred, GOOD_NAME, P_TLS13, SEC_E_UNTRUSTED_ROOT, "an unknown CA is rejected by default (TLS 1.3)");
    expect_status(&cred, GOOD_NAME, P_TLS12, SEC_E_UNTRUSTED_ROOT, "an unknown CA is rejected by default (TLS 1.2)");
    FreeCredentialsHandle(&cred);

    CHECK(acquire(&manual, SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS, 0) == SEC_E_OK, "manual-validation credential");
    st = tls_connect(&c, &manual, GOOD_NAME, P_TLS13, 0, 0);
    CHECKV(st == SEC_E_OK, "SCH_CRED_MANUAL_CRED_VALIDATION completes the handshake without verifying", "status %08lx", (unsigned long)st);
    if (st == SEC_E_OK) {
        st = QueryContextAttributesW(&c.ctx, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &cert);
        CHECKV(st == SEC_E_OK && cert && cert->cbCertEncoded == leaf_len && !memcmp(cert->pbCertEncoded, leaf, leaf_len) &&
               cert->hCertStore, "SECPKG_ATTR_REMOTE_CERT_CONTEXT is exactly the server's certificate, with its store",
               "status %08lx", (unsigned long)st);
        if (cert) {
            BOOL (WINAPI *release)(PCCERT_CONTEXT) =
                (void *)GetProcAddress(GetModuleHandleW(L"crypt32.dll"), "CertFreeCertificateContext");
            CHECK(release && release(cert), "CertFreeCertificateContext releases it");
        }
        CHECK(echo_round_trip(&c, 100), "data flows on the manually validated connection");
    }
    close_conn(&c);
    FreeCredentialsHandle(&manual);

    CHECK(install_root(ca, ca_len), "the test CA is added to the current user's ROOT store (crypt32)");
    CHECK(acquire(&cred, 0, 0) == SEC_E_OK, "default credential after installing the root");

    /* TLS 1.3 with ALPN, bulk data, both directions of shutdown; FreeCredentialsHandle while the context lives */
    st = tls_connect(&c, &cred, GOOD_NAME, P_TLS13, 1, 0);
    CHECKV(st == SEC_E_OK, "TLS 1.3 handshake with full verification", "status %08lx", (unsigned long)st);
    if (st == SEC_E_OK) {
        CHECK(QueryContextAttributesW(&c.ctx, SECPKG_ATTR_CONNECTION_INFO, &info) == SEC_E_OK &&
              info.dwProtocol == SP_PROT_TLS1_3_CLIENT && info.dwCipherStrength >= 128, "CONNECTION_INFO reports TLS 1.3");
        CHECK(QueryContextAttributesW(&c.ctx, SECPKG_ATTR_CIPHER_INFO, &cipher) == SEC_E_OK && cipher.dwProtocol == 0x0304 &&
              (cipher.dwCipherSuite >> 8) == 0x13, "CIPHER_INFO names a TLS 1.3 suite");
        CHECK(QueryContextAttributesA(&c.ctx, SECPKG_ATTR_APPLICATION_PROTOCOL, &alpn) == SEC_E_OK &&
              alpn.ProtoNegoStatus == SecApplicationProtocolNegotiationStatus_Success && alpn.ProtocolIdSize == 2 &&
              !memcmp(alpn.ProtocolId, "h2", 2), "ALPN negotiated h2");
        CHECKV(c.sizes.cbHeader == 5 && c.sizes.cbTrailer == 17 && c.sizes.cbMaximumMessage >= 16383 && c.sizes.cbMaximumMessage <= 16384 &&
               c.sizes.cBuffers == 4,
               "TLS 1.3 stream sizes", "header %lu trailer %lu max %lu", (unsigned long)c.sizes.cbHeader,
               (unsigned long)c.sizes.cbTrailer, (unsigned long)c.sizes.cbMaximumMessage);
        CHECK(echo_round_trip(&c, 60000), "60000 bytes go out and come back unchanged over TLS 1.3");
        shutdown_both_ways(&c, &cred, "TLS 1.3");
        {
            BYTE scratch[64];
            SecBuffer b[4] = { { c.sizes.cbHeader, SECBUFFER_STREAM_HEADER, scratch }, { 1, SECBUFFER_DATA, scratch + 8 },
                               { c.sizes.cbTrailer, SECBUFFER_STREAM_TRAILER, scratch + 16 }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBufferDesc d = { SECBUFFER_VERSION, 4, b };
            CHECK(EncryptMessage(&c.ctx, 0, &d, 0) == SEC_E_CONTEXT_EXPIRED, "nothing can be sent after our close_notify");
        }
    }
    close_conn(&c);

    /* TLS 1.2, with the input handed over 7 bytes at a time */
    st = tls_connect(&c, &cred, GOOD_NAME, P_TLS12, 1, 7);
    CHECKV(st == SEC_E_OK && c.incomplete > 20, "TLS 1.2 handshake fed in 7-byte pieces (SEC_E_INCOMPLETE_MESSAGE, SECBUFFER_EXTRA)",
           "status %08lx, %lu incomplete", (unsigned long)st, (unsigned long)c.incomplete);
    if (st == SEC_E_OK) {
        CHECK(QueryContextAttributesW(&c.ctx, SECPKG_ATTR_CONNECTION_INFO, &info) == SEC_E_OK &&
              info.dwProtocol == SP_PROT_TLS1_2_CLIENT && info.aiExch == CALG_ECDH_EPHEM, "CONNECTION_INFO reports TLS 1.2 with ECDHE");
        CHECK(c.sizes.cbHeader == 13 && c.sizes.cbTrailer == 16, "TLS 1.2 AES-GCM stream sizes");
        c.drip = 4093;
        CHECK(echo_round_trip(&c, 50000), "50000 bytes survive records split across DecryptMessage calls");
        shutdown_both_ways(&c, &cred, "TLS 1.2");
    }
    close_conn(&c);

    /* protocol selection */
    CHECK(acquire(&only12, 0, SP_PROT_TLS1_2_CLIENT) == SEC_E_OK, "TLS 1.2 only credential");
    st = tls_connect(&c, &only12, GOOD_NAME, P_TLS13, 0, 0);
    CHECKV(st == SEC_E_ILLEGAL_MESSAGE || st == SEC_E_ALGORITHM_MISMATCH, "a TLS 1.2 client fails against a TLS 1.3 only server",
           "status %08lx", (unsigned long)st);
    close_conn(&c);
    FreeCredentialsHandle(&only12);
    memset(&sch, 0, sizeof sch);
    memset(&params, 0, sizeof params);
    sch.dwVersion = SCH_CREDENTIALS_VERSION;
    sch.cTlsParameters = 1;
    sch.pTlsParameters = &params;
    params.grbitDisabledProtocols = SP_PROT_TLS1_2_CLIENT;
    CHECK(AcquireCredentialsHandleW(NULL, (SEC_WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &sch, NULL, NULL, &only12, &expiry)
          == SEC_E_OK, "SCH_CREDENTIALS with TLS 1.2 disabled");
    st = tls_connect(&c, &only12, GOOD_NAME, P_TLS12, 0, 0);
    CHECKV(st == SEC_E_ILLEGAL_MESSAGE || st == SEC_E_ALGORITHM_MISMATCH, "a TLS 1.3 only client fails against a TLS 1.2 only server",
           "status %08lx", (unsigned long)st);
    close_conn(&c);
    FreeCredentialsHandle(&only12);

    /* certificate failures */
    expect_status(&cred, L"wrong.shizuku.test", P_TLS13, SEC_E_WRONG_PRINCIPAL, "a wrong host name is SEC_E_WRONG_PRINCIPAL (TLS 1.3)");
    expect_status(&cred, L"wrong.shizuku.test", P_TLS12, SEC_E_WRONG_PRINCIPAL, "a wrong host name is SEC_E_WRONG_PRINCIPAL (TLS 1.2)");
    expect_status(&cred, GOOD_NAME, P_EXPIRED, SEC_E_CERT_EXPIRED, "an expired certificate is SEC_E_CERT_EXPIRED");
    expect_status(&cred, GOOD_NAME, P_FUTURE, SEC_E_CERT_EXPIRED, "a certificate that is not yet valid is SEC_E_CERT_EXPIRED");
    st = tls_connect(&c, &cred, GOOD_NAME, P_UNTRUSTED, 0, 0);
    CHECKV(st == SEC_E_UNTRUSTED_ROOT && c.alert_bytes >= 7, "another CA is SEC_E_UNTRUSTED_ROOT, with the alert to send",
           "status %08lx, %lu alert bytes", (unsigned long)st, (unsigned long)c.alert_bytes);
    close_conn(&c);

    CHECK(acquire(&noname, SCH_CRED_NO_SERVERNAME_CHECK, 0) == SEC_E_OK, "SCH_CRED_NO_SERVERNAME_CHECK credential");
    expect_status(&noname, L"wrong.shizuku.test", P_TLS13, SEC_E_OK, "SCH_CRED_NO_SERVERNAME_CHECK accepts another name");
    expect_status(&noname, L"wrong.shizuku.test", P_EXPIRED, SEC_E_CERT_EXPIRED, "but still rejects an expired certificate");
    expect_status(&noname, L"wrong.shizuku.test", P_UNTRUSTED, SEC_E_UNTRUSTED_ROOT, "and an untrusted one");
    FreeCredentialsHandle(&noname);

    /* address literals, other key and cipher types */
    expect_status(&cred, L"10.0.2.2", P_TLS13, SEC_E_OK, "an IPv4 target matches the certificate's iPAddress name");
    expect_status(&cred, L"10.0.2.2", P_ECDSA, SEC_E_WRONG_PRINCIPAL, "an IPv4 target without iPAddress name is rejected");
    st = tls_connect(&c, &cred, GOOD_NAME, P_ECDSA, 0, 0);
    CHECKV(st == SEC_E_OK && c.sizes.cbHeader == 5 && c.sizes.cbTrailer == 16 && echo_round_trip(&c, 20000),
           "TLS 1.2 ECDSA with ChaCha20-Poly1305", "status %08lx", (unsigned long)st);
    close_conn(&c);
    st = tls_connect(&c, &cred, GOOD_NAME, P_CBC, 0, 0);
    CHECKV(st == SEC_E_OK && c.sizes.cbHeader == 21 && c.sizes.cbBlockSize == 16 && echo_round_trip(&c, 20000),
           "TLS 1.2 AES-CBC server", "status %08lx", (unsigned long)st);
    close_conn(&c);
    st = tls_connect(&c, &cred, GOOD_NAME, P_CLIENTCERT, 0, 0);
    CHECKV(st == SEC_E_OK && echo_round_trip(&c, 1000), "a server that asks for an optional client certificate is served",
           "status %08lx", (unsigned long)st);
    close_conn(&c);

    /* revocation: asked for and not available must not pass silently */
    CHECK(acquire(&noname, SCH_CRED_REVOCATION_CHECK_CHAIN, 0) == SEC_E_OK, "credential that demands revocation checking");
    expect_status(&noname, GOOD_NAME, P_TLS13, CRYPT_E_NO_REVOCATION_CHECK, "without revocation information it is CRYPT_E_NO_REVOCATION_CHECK");
    FreeCredentialsHandle(&noname);
    CHECK(acquire(&noname, SCH_CRED_REVOCATION_CHECK_CHAIN | SCH_CRED_IGNORE_NO_REVOCATION_CHECK | SCH_CRED_IGNORE_REVOCATION_OFFLINE, 0)
          == SEC_E_OK, "credential that tolerates missing revocation information");
    expect_status(&noname, GOOD_NAME, P_TLS13, SEC_E_OK, "and then connects");
    FreeCredentialsHandle(&noname);

    /* several threads at once on one credential */
    {
        struct parallel p[3];
        HANDLE t[3];
        int all = 1;
        for (i = 0; i < 3; ++i) {
            p[i].cred = &cred;
            p[i].port = i == 1 ? P_TLS12 : P_TLS13;
            p[i].ok = 0;
            t[i] = CreateThread(NULL, 0, parallel_thread, &p[i], 0, NULL);
        }
        for (i = 0; i < 3; ++i) {
            if (!t[i] || WaitForSingleObject(t[i], 30000) != WAIT_OBJECT_0 || !p[i].ok) all = 0;
            if (t[i]) CloseHandle(t[i]);
        }
        CHECK(all, "three threads handshake and exchange data at the same time on one credential");
    }

    /* the credential may be freed while a context made from it lives */
    st = tls_connect(&c, &cred, GOOD_NAME, P_TLS13, 0, 0);
    CHECK(st == SEC_E_OK && FreeCredentialsHandle(&cred) == SEC_E_OK && echo_round_trip(&c, 5000),
          "a context outlives FreeCredentialsHandle");
    close_conn(&c);
    WSACleanup();
}

/* A program that verifies a chain itself (CertGetCertificateChain) must see the bundled public roots in the ROOT store. */
static void test_bundled_roots(void)
{
    HMODULE crypt32 = LoadLibraryW(L"crypt32.dll");
    HCERTSTORE (WINAPI *open_store)(LPCSTR, DWORD, HCRYPTPROV_LEGACY, DWORD, const void *);
    PCCERT_CONTEXT (WINAPI *find)(HCERTSTORE, DWORD, DWORD, DWORD, const void *, PCCERT_CONTEXT);
    BOOL (WINAPI *get_chain)(HCERTCHAINENGINE, PCCERT_CONTEXT, LPFILETIME, HCERTSTORE, PCERT_CHAIN_PARA, DWORD, LPVOID,
                             PCCERT_CHAIN_CONTEXT *);
    VOID (WINAPI *free_chain)(PCCERT_CHAIN_CONTEXT);
    BOOL (WINAPI *free_cert)(PCCERT_CONTEXT);
    BOOL (WINAPI *close_store)(HCERTSTORE, DWORD);
    CERT_CHAIN_PARA para;
    PCCERT_CHAIN_CONTEXT chain = NULL;
    PCCERT_CONTEXT cert = NULL;
    HCERTSTORE store;
    memset(&para, 0, sizeof para);
    para.cbSize = sizeof para;
    if (!crypt32) { printf("SKIP: bundled roots in the ROOT store (no crypt32.dll in this image)\n"); return; }
    open_store = (void *)GetProcAddress(crypt32, "CertOpenStore");
    find = (void *)GetProcAddress(crypt32, "CertFindCertificateInStore");
    get_chain = (void *)GetProcAddress(crypt32, "CertGetCertificateChain");
    free_chain = (void *)GetProcAddress(crypt32, "CertFreeCertificateChain");
    free_cert = (void *)GetProcAddress(crypt32, "CertFreeCertificateContext");
    close_store = (void *)GetProcAddress(crypt32, "CertCloseStore");
    CHECK(open_store && find && get_chain && free_chain && free_cert && close_store, "crypt32 store and chain functions");
    if (!(open_store && find && get_chain && free_chain && free_cert && close_store)) return;
    store = open_store(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                       CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG, L"ROOT");
    if (store) cert = find(store, X509_ASN_ENCODING, 0, CERT_FIND_SUBJECT_STR_W, L"ISRG Root X1", NULL);
    CHECK(cert != NULL, "the machine ROOT store holds the bundled Mozilla root ISRG Root X1");
    if (cert) {
        CHECK(get_chain(NULL, cert, NULL, NULL, &para, CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL, NULL, &chain) && chain &&
              !(chain->TrustStatus.dwErrorStatus & CERT_TRUST_IS_UNTRUSTED_ROOT),
              "CertGetCertificateChain trusts a bundled public root");
        if (chain) free_chain(chain);
        free_cert(cert);
    }
    if (store) close_store(store, 0);
}

int main(void)
{
    test_packages();
    test_credentials_and_first_flight();
    test_bundled_roots();
    if (GetFileAttributesA("C:\\SHZ\\TESTS\\TLSHOST.TXT") != INVALID_FILE_ATTRIBUTES)
        test_network();
    else
        printf("SKIP: network checks (no \\SHZ\\TESTS\\TLSHOST.TXT: run tests/run_k64_tls.py)\n");
    return k32t_finish("T_TLS");
}
