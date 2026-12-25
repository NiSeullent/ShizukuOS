/* SPDX-License-Identifier: GPL-2.0-only
 * WinINet transfers against the HTTP/HTTPS servers of shizukudos/tests/run_k64_http.py, plus InternetCrackUrl (which
 * needs no network). Without the runner's HTTPHOST.TXT marker or a NIC the transfer part prints SKIP and succeeds. */
#include "nettest.h"
#include <wininet.h>
#include "u_check.h"

#define DIR_ "C:\\SHZ\\TESTS\\"
#define URL_ "http://10.0.2.2:18080"

static int read_all(HINTERNET h, char *buf, DWORD cap, DWORD *len)
{
    DWORD got = 0;
    *len = 0;
    do {
        if (!InternetReadFile(h, buf + *len, cap - *len, &got)) return 0;
        *len += got;
    } while (got && *len < cap);
    if (*len < cap) buf[*len] = 0;
    return 1;
}

static DWORD status_of(HINTERNET h)
{
    DWORD v = 0, n = 4;
    return HttpQueryInfoA(h, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER, &v, &n, 0) ? v : 0;
}

static void test_crack(void)
{
    URL_COMPONENTSA uc;
    char host[64], path[64], extra[64], user[32];
    memset(&uc, 0, sizeof uc);
    uc.dwStructSize = sizeof uc;
    uc.lpszHostName = host; uc.dwHostNameLength = sizeof host;
    uc.lpszUrlPath = path; uc.dwUrlPathLength = sizeof path;
    uc.lpszExtraInfo = extra; uc.dwExtraInfoLength = sizeof extra;
    uc.lpszUserName = user; uc.dwUserNameLength = sizeof user;
    U_CHECK("InternetCrackUrlA splits an https URL", InternetCrackUrlA("https://me@h.example:444/a/b?c=1#d", 0, 0, &uc) && uc.nScheme == INTERNET_SCHEME_HTTPS && uc.nPort == 444 &&
            !strcmp(host, "h.example") && !strcmp(path, "/a/b") && !strcmp(extra, "?c=1#d") && !strcmp(user, "me"));
    memset(&uc, 0, sizeof uc);
    uc.dwStructSize = sizeof uc;
    uc.dwHostNameLength = 1; uc.dwUrlPathLength = 1;
    U_CHECK("ftp URL: default port 21, pointer mode", InternetCrackUrlA("ftp://files.example/pub", 0, 0, &uc) && uc.nScheme == INTERNET_SCHEME_FTP && uc.nPort == 21 && uc.dwHostNameLength == 13 && uc.dwUrlPathLength == 4);
}

typedef struct {
    HANDLE event;
    DWORD error;
    HINTERNET created;
} async_state;

static void CALLBACK on_status(HINTERNET h, DWORD_PTR context, DWORD status, LPVOID info, DWORD len)
{
    async_state *st = (async_state *)context;
    (void)h; (void)len;
    if (!st) return;
    if (status == INTERNET_STATUS_HANDLE_CREATED) st->created = (HINTERNET)((INTERNET_ASYNC_RESULT *)info)->dwResult;
    if (status == INTERNET_STATUS_REQUEST_COMPLETE) {
        st->error = ((INTERNET_ASYNC_RESULT *)info)->dwError;
        SetEvent(st->event);
    }
}

static void test_transfers(void)
{
    static char buf[65536];
    HINTERNET net = InternetOpenA("shz-wininet", INTERNET_OPEN_TYPE_DIRECT, 0, 0, 0), h, c, r;
    DWORD n = 0, size, v;
    char line[256];
    U_CHECK("InternetOpenA", net != 0);

    h = InternetOpenUrlA(net, URL_ "/hello", 0, 0, INTERNET_FLAG_RELOAD, 0);
    U_CHECK("InternetOpenUrl + InternetReadFile", h && status_of(h) == 200 && read_all(h, buf, sizeof buf - 1, &n) && !strcmp(buf, "hello world\n"));
    strcpy(line, "X-Shz");
    size = sizeof line;
    U_CHECK("HttpQueryInfo(CUSTOM) by name", HttpQueryInfoA(h, HTTP_QUERY_CUSTOM, line, &size, 0) && !strcmp(line, "yes"));
    size = sizeof line;
    U_CHECK("HttpQueryInfo(RAW_HEADERS_CRLF)", HttpQueryInfoA(h, HTTP_QUERY_RAW_HEADERS_CRLF, buf, (size = sizeof buf, &size), 0) && !memcmp(buf, "HTTP/1.1 200 OK\r\n", 17));
    InternetCloseHandle(h);

    h = InternetOpenUrlA(net, URL_ "/redirect", 0, 0, 0, 0);
    size = sizeof line;
    U_CHECK("redirect followed; INTERNET_OPTION_URL names the target", h && read_all(h, buf, sizeof buf - 1, &n) && !strcmp(buf, "hello world\n") && InternetQueryOptionA(h, INTERNET_OPTION_URL, line, &size) && !strcmp(line, URL_ "/hello"));
    InternetCloseHandle(h);

    c = InternetConnectA(net, "10.0.2.2", 18080, 0, 0, INTERNET_SERVICE_HTTP, 0, 0);
    r = HttpOpenRequestA(c, "POST", "/echo", 0, 0, 0, 0, 0);
    U_CHECK("HttpOpenRequest + HttpSendRequest POST is echoed", r && HttpSendRequestA(r, "Content-Type: text/x-shz\r\nX-Token: 9\r\n", (DWORD)-1L, (void *)"wininet", 7) && status_of(r) == 200 && read_all(r, buf, sizeof buf - 1, &n) && !strcmp(buf, "wininet"));
    size = sizeof line;
    strcpy(line, "X-Seen");
    U_CHECK("...with the headers as sent", HttpQueryInfoA(r, HTTP_QUERY_CUSTOM, line, &size, 0) && !strcmp(line, "POST /echo 7 text/x-shz 9"));
    InternetCloseHandle(r);

    r = HttpOpenRequestA(c, "GET", "/gzip", 0, 0, 0, 0, 0);
    v = TRUE;
    U_CHECK("INTERNET_OPTION_HTTP_DECODING decodes gzip", InternetSetOptionA(r, INTERNET_OPTION_HTTP_DECODING, &v, 4) && HttpSendRequestA(r, 0, 0, 0, 0) && read_all(r, buf, sizeof buf - 1, &n) && n == 40000 && !memcmp(buf + 39992, "shizuku\n", 8));
    InternetCloseHandle(r);

    r = HttpOpenRequestA(c, "GET", "/chunked", 0, 0, 0, 0, 0);
    U_CHECK("chunked body", r && HttpSendRequestA(r, 0, 0, 0, 0) && read_all(r, buf, sizeof buf - 1, &n) && !strcmp(buf, "first chunk|second chunk|third"));
    InternetCloseHandle(r);
    InternetCloseHandle(c);

    h = InternetOpenUrlA(net, URL_ "/cookie-set", 0, 0, 0, 0);
    InternetCloseHandle(h);
    size = sizeof line;
    U_CHECK("the cookie is visible to InternetGetCookie", InternetGetCookieA(URL_ "/", 0, line, &size) && !strcmp(line, "shz=cookie1"));
    U_CHECK("InternetSetCookie adds one that is then sent", InternetSetCookieA(URL_ "/", "extra", "2") &&
            (h = InternetOpenUrlA(net, URL_ "/cookie-get", 0, 0, 0, 0)) != 0 && read_all(h, buf, sizeof buf - 1, &n) && strstr(buf, "shz=cookie1") && strstr(buf, "extra=2"));
    InternetCloseHandle(h);

    h = InternetOpenUrlA(net, "http://10.0.2.2:1/", 0, 0, 0, 0);
    U_CHECK("a closed port is ERROR_INTERNET_CANNOT_CONNECT", !h && GetLastError() == ERROR_INTERNET_CANNOT_CONNECT);

    /* https: the certificate names another host and its CA is not trusted here */
    h = InternetOpenUrlA(net, "https://10.0.2.2:18444/hello", 0, 0, 0, 0);
    v = GetLastError();
    U_CHECK("https with a bad certificate fails with a certificate error", !h && (v == ERROR_INTERNET_INVALID_CA || v == ERROR_INTERNET_SEC_CERT_CN_INVALID));
    printf("bad certificate: error %lu\n", (unsigned long)v);
    h = InternetOpenUrlA(net, "https://10.0.2.2:18444/hello", 0, 0, INTERNET_FLAG_SECURE | INTERNET_FLAG_IGNORE_CERT_CN_INVALID | INTERNET_FLAG_IGNORE_CERT_DATE_INVALID, 0);
    U_CHECK("...the CN/date flags alone do not accept an unknown CA", !h);
    c = InternetConnectA(net, "10.0.2.2", 18444, 0, 0, INTERNET_SERVICE_HTTP, 0, 0);
    r = HttpOpenRequestA(c, "GET", "/hello", 0, 0, 0, INTERNET_FLAG_SECURE | INTERNET_FLAG_IGNORE_CERT_CN_INVALID, 0);
    v = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_CN_INVALID | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
    U_CHECK("...with every ignore flag set on the request the https GET succeeds", r && InternetSetOptionA(r, INTERNET_OPTION_SECURITY_FLAGS, &v, 4) && HttpSendRequestA(r, 0, 0, 0, 0) && read_all(r, buf, sizeof buf - 1, &n) && !strcmp(buf, "hello world\n"));
    InternetCloseHandle(r);
    InternetCloseHandle(c);
    InternetCloseHandle(net);

    /* asynchronous */
    {
        async_state st = { 0 };
        net = InternetOpenA("shz-wininet-async", INTERNET_OPEN_TYPE_DIRECT, 0, 0, INTERNET_FLAG_ASYNC);
        st.event = CreateEventW(0, FALSE, FALSE, 0);
        InternetSetStatusCallbackA(net, on_status);
        h = InternetOpenUrlA(net, URL_ "/chunked", 0, 0, 0, (DWORD_PTR)&st);
        U_CHECK("async InternetOpenUrl is ERROR_IO_PENDING and completes with a handle", !h && GetLastError() == ERROR_IO_PENDING && WaitForSingleObject(st.event, 15000) == WAIT_OBJECT_0 && !st.error && st.created);
        h = st.created;
        {
            DWORD total = 0;
            int ok = h != 0;
            while (ok && total < sizeof buf - 1) {
                static DWORD got;
                got = 0;
                if (!InternetReadFile(h, buf + total, (DWORD)(sizeof buf - 1) - total, &got)) {
                    ok = GetLastError() == ERROR_IO_PENDING && WaitForSingleObject(st.event, 15000) == WAIT_OBJECT_0 && !st.error;
                }
                if (!got) break;
                total += got;
            }
            buf[total] = 0;
            U_CHECK("async InternetReadFile delivers the body", ok && !strcmp(buf, "first chunk|second chunk|third"));
        }
        InternetCloseHandle(h);
        InternetCloseHandle(net);
    }
}

int main(void)
{
    struct shz_net_info info;
    WSADATA wsa;
    int i;
    test_crack();
    if (GetFileAttributesA(DIR_ "HTTPHOST.TXT") == INVALID_FILE_ATTRIBUTES) {
        printf("SKIP: no HTTP test host (run shizukudos/tests/run_k64_http.py)\n");
        return u_finish("t_wininet");
    }
    if (!net_require_nic(&info)) return u_finish("t_wininet") | (g_bad != 0);
    for (i = 0; i < 100 && !(info.flags & 4); ++i) { Sleep(100); net_query_info(&info); }
    WSAStartup(MAKEWORD(2, 2), &wsa);
    test_transfers();
    return u_finish("t_wininet");
}
