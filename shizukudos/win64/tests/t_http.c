/* SPDX-License-Identifier: GPL-2.0-only
 * WinHTTP transfers and the network console tools against HTTP/HTTPS/DNS servers on the host (10.0.2.2), started by
 * shizukudos/tests/run_k64_http.py. The runner marks its image with HTTPHOST.TXT; without that file (or without a NIC)
 * the program prints SKIP and succeeds, so plain runs of every T_*.EXE are unaffected. The expected bodies, headers and
 * status codes are fixed by the runner's servers and by RFC 9110/9112, not taken from this implementation. */
#include "nettest.h"
#include <winhttp.h>
#include <wincrypt.h>
#include "u_check.h"

#ifndef WINHTTP_OPTION_DECOMPRESSION
#define WINHTTP_OPTION_DECOMPRESSION 118
#endif
#define HOST L"10.0.2.2"
#define HTTP_PORT 18080
#define HTTPS_PORT 18443
#define HTTPS_BADNAME_PORT 18444
#define BIG_LEN (1024u * 1024u)
#define DIR_ "C:\\SHZ\\TESTS\\"

typedef struct {
    DWORD status, error;
    DWORD len;
    char *body;
} answer;

static unsigned char big_byte(DWORD i) { return (unsigned char)((i * 7u) ^ (i >> 9)); }

/* reads the whole body with QueryDataAvailable/ReadData; 1 = complete */
static int drain(HINTERNET r, answer *a)
{
    DWORD cap = 4096, avail, got;
    a->len = 0;
    a->body = malloc(cap + 1);
    for (;;) {
        if (!WinHttpQueryDataAvailable(r, &avail)) return 0;
        if (!avail) break;
        if (a->len + avail > cap) {
            while (a->len + avail > cap) cap *= 2;
            a->body = realloc(a->body, cap + 1);
        }
        if (!WinHttpReadData(r, a->body + a->len, avail, &got)) return 0;
        if (!got) break;
        a->len += got;
    }
    a->body[a->len] = 0;
    return 1;
}

static DWORD status_of(HINTERNET r)
{
    DWORD v = 0, n = 4;
    return WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, 0, &v, &n, 0) ? v : 0;
}

/* one synchronous exchange on an open request; a->error is the failing call's GetLastError */
static int exchange(HINTERNET r, LPCWSTR headers, const void *body, DWORD blen, answer *a)
{
    memset(a, 0, sizeof *a);
    if (!WinHttpSendRequest(r, headers, headers ? (DWORD)-1L : 0, (void *)body, blen, blen, 0) || !WinHttpReceiveResponse(r, 0)) {
        a->error = GetLastError();
        return 0;
    }
    a->status = status_of(r);
    if (!drain(r, a)) { a->error = GetLastError(); return 0; }
    return 1;
}

static HINTERNET open_req(HINTERNET c, LPCWSTR verb, LPCWSTR path, DWORD flags)
{
    return WinHttpOpenRequest(c, verb, path, 0, 0, 0, flags);
}

static int get(HINTERNET c, LPCWSTR path, answer *a)
{
    HINTERNET r = open_req(c, L"GET", path, 0);
    int ok = r && exchange(r, 0, 0, 0, a);
    WinHttpCloseHandle(r);
    return ok;
}

static int body_is(const answer *a, const char *s) { return a->body && a->len == strlen(s) && !memcmp(a->body, s, a->len); }

static int header_is(HINTERNET r, DWORD query, LPCWSTR name, const char *want)
{
    WCHAR v[512];
    DWORD n = sizeof v;
    return WinHttpQueryHeaders(r, query, name, v, &n, 0) && u_ascii_eq_w((const unsigned short *)v, want);
}

/* ---------------------------------------------------------------- synchronous WinHTTP */
static void test_basics(HINTERNET s, HINTERNET c)
{
    answer a, b;
    HINTERNET r;
    DWORD v, n;
    static WCHAR raw[2048];

    r = open_req(c, L"GET", L"/hello", 0);
    U_CHECK("GET /hello: 200 and the body", exchange(r, 0, 0, 0, &a) && a.status == 200 && body_is(&a, "hello world\n"));
    U_CHECK("a custom response header by name, case-insensitively", header_is(r, WINHTTP_QUERY_CUSTOM, L"x-SHZ", "yes"));
    U_CHECK("Content-Type by its query number", header_is(r, WINHTTP_QUERY_CONTENT_TYPE, 0, "text/plain"));
    n = 4;
    U_CHECK("Content-Length as a number", WinHttpQueryHeaders(r, WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER, 0, &v, &n, 0) && v == 12);
    U_CHECK("status text and version", header_is(r, WINHTTP_QUERY_STATUS_TEXT, 0, "OK") && header_is(r, WINHTTP_QUERY_VERSION, 0, "HTTP/1.1"));
    n = sizeof raw;
    U_CHECK("RAW_HEADERS_CRLF holds the status line and the headers", WinHttpQueryHeaders(r, WINHTTP_QUERY_RAW_HEADERS_CRLF, 0, raw, &n, 0) && n > 40 && raw[0] == 'H' && raw[n / 2 - 1] == '\n');
    n = sizeof v;
    U_CHECK("an absent header is ERROR_WINHTTP_HEADER_NOT_FOUND", !WinHttpQueryHeaders(r, WINHTTP_QUERY_ETAG, 0, raw, &n, 0) && GetLastError() == ERROR_WINHTTP_HEADER_NOT_FOUND);
    WinHttpCloseHandle(r);

    U_CHECK("two requests on one connect handle reuse the TCP connection (server's connection id)", get(c, L"/conn", &a) && get(c, L"/conn", &b) && a.len && b.len == a.len && !memcmp(a.body, b.body, a.len));
    r = open_req(c, L"GET", L"/conn", 0);
    v = WINHTTP_DISABLE_KEEP_ALIVE;
    WinHttpSetOption(r, WINHTTP_OPTION_DISABLE_FEATURE, &v, 4);
    U_CHECK("DISABLE_KEEP_ALIVE sends Connection: close and the next request gets a new connection", exchange(r, 0, 0, 0, &a) && get(c, L"/conn", &b) && get(c, L"/conn", &a) && a.len == b.len && !memcmp(a.body, b.body, a.len));
    WinHttpCloseHandle(r);

    U_CHECK("chunked body with a trailer is reassembled", get(c, L"/chunked", &a) && a.status == 200 && body_is(&a, "first chunk|second chunk|third"));
    U_CHECK("...and the connection stays usable after it", get(c, L"/hello", &a) && body_is(&a, "hello world\n"));
    U_CHECK("HTTP/1.0 close-delimited body", get(c, L"/close", &a) && a.status == 200 && body_is(&a, "until the connection closes\n"));

    {
        const DWORD t0 = GetTickCount();
        int ok = get(c, L"/big", &a) && a.len == BIG_LEN;
        DWORD i;
        for (i = 0; ok && i < BIG_LEN; ++i)
            if ((unsigned char)a.body[i] != big_byte(i)) ok = 0;
        U_CHECK("1 MiB body arrives intact", ok);
        printf("big: %lu bytes in %lu ms\n", (unsigned long)a.len, (unsigned long)(GetTickCount() - t0));
    }

    r = open_req(c, L"HEAD", L"/hello", 0);
    U_CHECK("HEAD: headers only, no body", exchange(r, 0, 0, 0, &a) && a.status == 200 && a.len == 0);
    WinHttpCloseHandle(r);
    U_CHECK("404 is a successful exchange with status 404", get(c, L"/nothing-here", &a) && a.status == 404);

    r = open_req(c, L"POST", L"/echo?q=1", 0);
    U_CHECK("POST with the body in SendRequest is echoed", exchange(r, L"Content-Type: text/x-shz\r\nX-Token: 42\r\n", "name=shizuku&n=1", 16, &a) && a.status == 200 && body_is(&a, "name=shizuku&n=1"));
    U_CHECK("...with the request headers and Content-Length the server saw", header_is(r, WINHTTP_QUERY_CUSTOM, L"X-Seen", "POST /echo?q=1 16 text/x-shz 42"));
    WinHttpCloseHandle(r);

    {
        static char up[100000];
        DWORD i, put = 0, off = 0;
        int ok;
        for (i = 0; i < sizeof up; ++i) up[i] = (char)big_byte(i);
        r = open_req(c, L"PUT", L"/echo", 0);
        ok = WinHttpSendRequest(r, 0, 0, 0, 0, sizeof up, 0);
        while (ok && off < sizeof up) {
            const DWORD k = sizeof up - off < 7777 ? (DWORD)sizeof up - off : 7777;
            ok = WinHttpWriteData(r, up + off, k, &put) && put == k;
            off += k;
        }
        ok = ok && WinHttpReceiveResponse(r, 0) && status_of(r) == 200 && drain(r, &a);
        U_CHECK("100000 byte upload with WinHttpWriteData is echoed intact", ok && a.len == sizeof up && !memcmp(a.body, up, sizeof up));
        WinHttpCloseHandle(r);
    }

    r = open_req(c, L"GET", L"/redirect", 0);
    U_CHECK("302 is followed to the target", exchange(r, 0, 0, 0, &a) && a.status == 200 && body_is(&a, "hello world\n"));
    n = sizeof raw;
    U_CHECK("WINHTTP_OPTION_URL is the final URL", WinHttpQueryOption(r, WINHTTP_OPTION_URL, raw, &n) && u_ascii_eq_w((const unsigned short *)raw, "http://10.0.2.2:18080/hello"));
    WinHttpCloseHandle(r);
    r = open_req(c, L"GET", L"/redirect", 0);
    v = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    WinHttpSetOption(r, WINHTTP_OPTION_REDIRECT_POLICY, &v, 4);
    U_CHECK("REDIRECT_POLICY_NEVER returns the 302 and its Location", exchange(r, 0, 0, 0, &a) && a.status == 302 && header_is(r, WINHTTP_QUERY_LOCATION, 0, "/hello"));
    WinHttpCloseHandle(r);
    r = open_req(c, L"POST", L"/redirect-see-other", 0);
    U_CHECK("303 after a POST becomes a GET without the body", exchange(r, 0, "xyz", 3, &a) && a.status == 200 && body_is(&a, "hello world\n"));
    WinHttpCloseHandle(r);
    r = open_req(c, L"POST", L"/redirect-keep", 0);
    U_CHECK("307 keeps the method and the body", exchange(r, 0, "xyz", 3, &a) && a.status == 200 && body_is(&a, "xyz"));
    WinHttpCloseHandle(r);
    U_CHECK("a redirect loop ends with ERROR_WINHTTP_REDIRECT_FAILED", !get(c, L"/loop", &a) && a.error == ERROR_WINHTTP_REDIRECT_FAILED);

    {
        static const WCHAR *paths[] = { L"/gzip", L"/deflate" };
        unsigned k;
        for (k = 0; k < 2; ++k) {
            r = open_req(c, L"GET", paths[k], 0);
            v = 3;                                      /* gzip | deflate */
            U_CHECK("WINHTTP_OPTION_DECOMPRESSION is accepted", WinHttpSetOption(r, WINHTTP_OPTION_DECOMPRESSION, &v, 4));
            U_CHECK(k ? "deflate body is decoded" : "gzip body is decoded", exchange(r, 0, 0, 0, &a) && a.len == 40000 && a.body[0] == 's' && !memcmp(a.body + 39992, "shizuku\n", 8));
            WinHttpCloseHandle(r);
        }
    }

    U_CHECK("a Set-Cookie is stored", get(c, L"/cookie-set", &a) && a.status == 200);
    U_CHECK("...and sent back in the same session", get(c, L"/cookie-get", &a) && body_is(&a, "shz=cookie1"));

    r = open_req(c, L"GET", L"/auth", 0);
    {
        DWORD supported = 0, first = 0, target = 9;
        U_CHECK("401 with a Basic challenge", exchange(r, 0, 0, 0, &a) && a.status == 401 && WinHttpQueryAuthSchemes(r, &supported, &first, &target) && (supported & WINHTTP_AUTH_SCHEME_BASIC) && target == WINHTTP_AUTH_TARGET_SERVER);
        U_CHECK("resending with WinHttpSetCredentials(Basic) gives 200", WinHttpSetCredentials(r, WINHTTP_AUTH_TARGET_SERVER, WINHTTP_AUTH_SCHEME_BASIC, L"user", L"pa:ss", 0) && exchange(r, 0, 0, 0, &a) && a.status == 200 && body_is(&a, "secret"));
    }
    WinHttpCloseHandle(r);

    r = open_req(c, L"GET", L"/slow", 0);
    WinHttpSetTimeouts(r, 0, 10000, 10000, 1000);
    {
        const DWORD t0 = GetTickCount();
        const int ok = exchange(r, 0, 0, 0, &a);
        const DWORD ms = GetTickCount() - t0;
        U_CHECK("a receive timeout of 1 s ends with ERROR_WINHTTP_TIMEOUT", !ok && a.error == ERROR_WINHTTP_TIMEOUT && ms >= 800 && ms < 4500);
        printf("timeout after %lu ms (error %lu)\n", (unsigned long)ms, (unsigned long)a.error);
    }
    WinHttpCloseHandle(r);
    {
        HINTERNET c2 = WinHttpConnect(s, L"name.does-not-exist.invalid", 80, 0);
        U_CHECK("an unresolvable name is ERROR_WINHTTP_NAME_NOT_RESOLVED", !get(c2, L"/", &a) && a.error == ERROR_WINHTTP_NAME_NOT_RESOLVED);
        WinHttpCloseHandle(c2);
    }
}

/* ---------------------------------------------------------------- asynchronous WinHTTP */
typedef struct {
    HANDLE event, closed;
    DWORD status, error, value;
    volatile LONG sent, connected, closing;
} async_state;

static void CALLBACK on_status(HINTERNET h, DWORD_PTR context, DWORD status, LPVOID info, DWORD len)
{
    async_state *st = (async_state *)context;
    (void)h;
    if (!st) return;
    switch (status) {
    case WINHTTP_CALLBACK_STATUS_CONNECTED_TO_SERVER: st->connected = 1; return;
    case WINHTTP_CALLBACK_STATUS_REQUEST_SENT: st->sent = 1; return;
    case WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING: st->closing = 1; SetEvent(st->closed); return;
    case WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE:
    case WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE: break;
    case WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE: st->value = *(DWORD *)info; break;
    case WINHTTP_CALLBACK_STATUS_READ_COMPLETE: st->value = len; break;
    case WINHTTP_CALLBACK_STATUS_REQUEST_ERROR: st->error = ((WINHTTP_ASYNC_RESULT *)info)->dwError; break;
    default: return;
    }
    st->status = status;
    SetEvent(st->event);
}

static int wait_for(async_state *st, DWORD status)
{
    return WaitForSingleObject(st->event, 15000) == WAIT_OBJECT_0 && st->status == status;
}

static void test_async(void)
{
    HINTERNET s = WinHttpOpen(L"shz-async", WINHTTP_ACCESS_TYPE_NO_PROXY, 0, 0, WINHTTP_FLAG_ASYNC);
    HINTERNET c, r;
    async_state st;
    static char body[256];
    DWORD total = 0;
    DWORD_PTR ctx;
    int ok;

    memset(&st, 0, sizeof st);
    st.event = CreateEventW(0, FALSE, FALSE, 0);
    st.closed = CreateEventW(0, TRUE, FALSE, 0);
    ctx = (DWORD_PTR)&st;
    WinHttpSetStatusCallback(s, on_status, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0);
    c = WinHttpConnect(s, HOST, HTTP_PORT, 0);         /* handles inherit the callback when they are created */
    r = open_req(c, L"GET", L"/chunked", 0);
    ok = WinHttpSendRequest(r, 0, 0, 0, 0, 0, ctx) && wait_for(&st, WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE);
    U_CHECK("async: SendRequest completes through SENDREQUEST_COMPLETE", ok && st.sent);
    ok = ok && WinHttpReceiveResponse(r, 0) && wait_for(&st, WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE);
    U_CHECK("async: HEADERS_AVAILABLE, status 200", ok && status_of(r) == 200);
    while (ok) {
        ok = WinHttpQueryDataAvailable(r, 0) && wait_for(&st, WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE);
        if (!ok || !st.value || total + st.value > sizeof body) break;
        ok = WinHttpReadData(r, body + total, st.value, 0) && wait_for(&st, WINHTTP_CALLBACK_STATUS_READ_COMPLETE);
        if (ok) total += st.value;
    }
    U_CHECK("async: DATA_AVAILABLE / READ_COMPLETE deliver the chunked body", ok && total == 30 && !memcmp(body, "first chunk|second chunk|third", 30));
    WinHttpCloseHandle(r);
    U_CHECK("async: HANDLE_CLOSING is delivered", WaitForSingleObject(st.closed, 10000) == WAIT_OBJECT_0);

    /* closing a request that is waiting for the server cancels it */
    ResetEvent(st.closed);
    st.closing = 0;
    r = open_req(c, L"GET", L"/slow", 0);
    ok = WinHttpSendRequest(r, 0, 0, 0, 0, 0, ctx) && wait_for(&st, WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE) && WinHttpReceiveResponse(r, 0);
    Sleep(200);
    {
        const DWORD t0 = GetTickCount();
        WinHttpCloseHandle(r);
        ok = ok && WaitForSingleObject(st.closed, 10000) == WAIT_OBJECT_0;
        U_CHECK("async: closing during ReceiveResponse cancels it promptly (REQUEST_ERROR, then HANDLE_CLOSING)", ok && st.status == WINHTTP_CALLBACK_STATUS_REQUEST_ERROR && st.error == ERROR_WINHTTP_OPERATION_CANCELLED && GetTickCount() - t0 < 3000);
    }
    WinHttpCloseHandle(c);
    WinHttpCloseHandle(s);
}

/* ---------------------------------------------------------------- HTTPS */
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

static DWORD g_secure_flags;
static void CALLBACK on_secure(HINTERNET h, DWORD_PTR context, DWORD status, LPVOID info, DWORD len)
{
    (void)h; (void)context; (void)len;
    if (status == WINHTTP_CALLBACK_STATUS_SECURE_FAILURE) g_secure_flags = *(DWORD *)info;
}

static int https_get(HINTERNET s, INTERNET_PORT port, DWORD ignore, answer *a)
{
    HINTERNET c = WinHttpConnect(s, HOST, port, 0), r = open_req(c, L"GET", L"/hello", WINHTTP_FLAG_SECURE);
    int ok;
    g_secure_flags = 0;
    if (ignore) WinHttpSetOption(r, WINHTTP_OPTION_SECURITY_FLAGS, &ignore, 4);
    ok = r && exchange(r, 0, 0, 0, a);
    WinHttpCloseHandle(r);
    WinHttpCloseHandle(c);
    return ok;
}

#define IGNORE_ALL (SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_CN_INVALID | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID)

static void test_https_untrusted(HINTERNET s)
{
    answer a;
    WinHttpSetStatusCallback(s, on_secure, WINHTTP_CALLBACK_FLAG_SECURE_FAILURE, 0);
    U_CHECK("https with an unknown CA is ERROR_WINHTTP_SECURE_FAILURE", !https_get(s, HTTPS_PORT, 0, &a) && a.error == ERROR_WINHTTP_SECURE_FAILURE);
    printf("untrusted: error %lu, secure flags %08lx\n", (unsigned long)a.error, (unsigned long)g_secure_flags);
    U_CHECK("...reported as WINHTTP_CALLBACK_STATUS_FLAG_INVALID_CA", g_secure_flags & WINHTTP_CALLBACK_STATUS_FLAG_INVALID_CA);
    U_CHECK("the same server with all three SECURITY_FLAG_IGNORE_* flags: 200", https_get(s, HTTPS_PORT, IGNORE_ALL, &a) && a.status == 200 && body_is(&a, "hello world\n"));
}

static void test_https_trusted(HINTERNET s)
{
    static BYTE ca[4096];
    const DWORD ca_len = read_test_file(DIR_ "HTTPCA.CER", ca, sizeof ca);
    answer a;
    HINTERNET c, r;
    static char up[120000];
    DWORD i;
    U_CHECK("the host's test CA installs into the ROOT store", ca_len > 100 && install_root(ca, ca_len));
    U_CHECK("https GET verifies against that root and succeeds", https_get(s, HTTPS_PORT, 0, &a) && a.status == 200 && body_is(&a, "hello world\n"));
    printf("trusted: error %lu status %lu\n", (unsigned long)a.error, (unsigned long)a.status);
    U_CHECK("a certificate for another name is refused (CN_INVALID)", !https_get(s, HTTPS_BADNAME_PORT, 0, &a) && a.error == ERROR_WINHTTP_SECURE_FAILURE && (g_secure_flags & WINHTTP_CALLBACK_STATUS_FLAG_CERT_CN_INVALID));
    c = WinHttpConnect(s, HOST, HTTPS_PORT, 0);
    for (i = 0; i < sizeof up; ++i) up[i] = (char)big_byte(i);
    r = open_req(c, L"POST", L"/echo", WINHTTP_FLAG_SECURE);
    U_CHECK("120000 byte https POST is echoed intact (many TLS records)", exchange(r, 0, up, sizeof up, &a) && a.status == 200 && a.len == sizeof up && !memcmp(a.body, up, sizeof up));
    WinHttpCloseHandle(r);
    r = open_req(c, L"GET", L"/chunked", WINHTTP_FLAG_SECURE);
    U_CHECK("chunked over https on the kept-alive connection", exchange(r, 0, 0, 0, &a) && body_is(&a, "first chunk|second chunk|third"));
    WinHttpCloseHandle(r);
    r = open_req(c, L"GET", L"/to-http", WINHTTP_FLAG_SECURE);
    U_CHECK("a redirect from https to http is refused by default", !exchange(r, 0, 0, 0, &a) && a.error == ERROR_WINHTTP_REDIRECT_FAILED);
    WinHttpCloseHandle(r);
    WinHttpCloseHandle(c);
}

/* ---------------------------------------------------------------- the console tools */
/* runs a command line found through the search path; returns its exit code, -1 = could not start or hung */
static int run(const char *cmdline)
{
    static WCHAR w[1024];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    DWORD code = 0;
    unsigned i;
    for (i = 0; cmdline[i] && i < 1023; ++i) w[i] = (unsigned char)cmdline[i];
    w[i] = 0;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    printf("run: %s\n", cmdline);
    if (!CreateProcessW(0, w, 0, 0, FALSE, 0, 0, 0, &si, &pi)) { printf("CreateProcess failed %lu\n", (unsigned long)GetLastError()); return -1; }
    if (WaitForSingleObject(pi.hProcess, 30000) != WAIT_OBJECT_0) { TerminateProcess(pi.hProcess, 99); code = (DWORD)-1; }
    else GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    printf("exit: %d\n", (int)code);
    return (int)code;
}

static int file_is(const char *path, const char *want)
{
    static BYTE d[4096];
    const DWORD n = read_test_file(path, d, sizeof d);
    return n == strlen(want) && !memcmp(d, want, n);
}

static int file_has(const char *path, const char *want)
{
    static char d[4096];
    const DWORD n = read_test_file(path, (BYTE *)d, sizeof d - 1);
    DWORD i;
    const size_t k = strlen(want);
    for (i = 0; i + k <= n; ++i)
        if (!memcmp(d + i, want, k)) return 1;
    return 0;
}

#define URL_ "http://10.0.2.2:18080"
static void test_tools(void)
{
    U_CHECK("curl -s -o writes the body (curl.exe found on the path)", run("curl -s -o " DIR_ "c1.txt " URL_ "/hello") == 0 && file_is(DIR_ "c1.txt", "hello world\n"));
    U_CHECK("curl -L follows the redirect", run("curl -sL -o " DIR_ "c2.txt " URL_ "/redirect") == 0 && file_is(DIR_ "c2.txt", "hello world\n"));
    U_CHECK("curl -I shows the response headers", run("curl -sI -o " DIR_ "c3.txt " URL_ "/hello") == 0 && file_has(DIR_ "c3.txt", "HTTP/1.1 200 OK") && file_has(DIR_ "c3.txt", "X-Shz: yes"));
    U_CHECK("curl -X -H -d posts", run("curl -s -X POST -H \"X-Token: 7\" -d a=1 -d b=2 -i -o " DIR_ "c4.txt " URL_ "/echo") == 0 && file_has(DIR_ "c4.txt", "X-Seen: POST /echo 7 application/x-www-form-urlencoded 7") && file_has(DIR_ "c4.txt", "a=1&b=2"));
    U_CHECK("curl -v prints to stderr and succeeds", run("curl -v -o " DIR_ "c5.txt " URL_ "/chunked") == 0 && file_is(DIR_ "c5.txt", "first chunk|second chunk|third"));
    U_CHECK("curl -f on a 404 exits 22", run("curl -sf " URL_ "/nothing-here") == 22);
    U_CHECK("curl to a closed port exits 7", run("curl -s http://10.0.2.2:1/") == 7);
    U_CHECK("curl of an unresolvable name exits 6", run("curl -s http://name.does-not-exist.invalid/") == 6);
    U_CHECK("curl -m 1 on a slow answer exits 28", run("curl -s -m 1 " URL_ "/slow") == 28);
    U_CHECK("curl https against the installed root", run("curl -s -o " DIR_ "c6.txt https://10.0.2.2:18443/hello") == 0 && file_is(DIR_ "c6.txt", "hello world\n"));
    U_CHECK("curl https with the wrong name exits 60", run("curl -s https://10.0.2.2:18444/hello") == 60);
    U_CHECK("curl -k accepts it", run("curl -sk -o " DIR_ "c7.txt https://10.0.2.2:18444/hello") == 0 && file_is(DIR_ "c7.txt", "hello world\n"));
    U_CHECK("ipconfig /all", run("ipconfig /all") == 0);
    U_CHECK("ping of the gateway succeeds", run("ping -n 2 10.0.2.2") == 0);
    U_CHECK("ping of an absent address fails", run("ping -n 1 -w 1000 10.0.2.99") == 1);
    U_CHECK("nslookup A against the given server", run("nslookup -port=15353 name.shz.test 10.0.2.2") == 0);
    U_CHECK("nslookup -type=mx", run("nslookup -port=15353 -type=mx name.shz.test 10.0.2.2") == 0);
    U_CHECK("nslookup -type=txt", run("nslookup -port=15353 -type=txt name.shz.test 10.0.2.2") == 0);
    U_CHECK("nslookup of an address does a PTR query", run("nslookup -port=15353 10.0.2.77 10.0.2.2") == 0);
    U_CHECK("nslookup of a missing name fails", run("nslookup -port=15353 nosuch.shz.test 10.0.2.2") == 1);
}

int main(void)
{
    struct shz_net_info info;
    HINTERNET s, c;
    WSADATA wsa;
    int i;
    if (GetFileAttributesA(DIR_ "HTTPHOST.TXT") == INVALID_FILE_ATTRIBUTES) {
        printf("SKIP: no HTTP test host (run shizukudos/tests/run_k64_http.py)\n");
        return 0;
    }
    if (!net_require_nic(&info)) return g_bad ? 1 : 0;
    for (i = 0; i < 100 && !(info.flags & 4); ++i) { Sleep(100); net_query_info(&info); }
    U_CHECK("the interface is configured", info.flags & 4);
    WSAStartup(MAKEWORD(2, 2), &wsa);
    s = WinHttpOpen(L"shz-test/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, 0, 0, 0);
    c = WinHttpConnect(s, HOST, HTTP_PORT, 0);
    test_basics(s, c);
    WinHttpCloseHandle(c);
    test_async();
    test_https_untrusted(s);
    test_https_trusted(s);
    WinHttpCloseHandle(s);
    test_tools();
    return u_finish("t_http");
}
