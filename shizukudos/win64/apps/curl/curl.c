/* SPDX-License-Identifier: GPL-2.0-only
 * curl.exe: a small command line HTTP/HTTPS client for ShizukuOS over WinHTTP, with the option names and exit codes of
 * the curl tool for the subset it has (an independent program, not curl's source). Run `curl --help` for the options. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winhttp.h>
#include "shzargs.h"

#define MAX_HEADERS 64
#define MAX_URLS 16

typedef struct {
    const char *urls[MAX_URLS];
    int nurls;
    const char *out, *method, *agent, *user, *referer, *proxy, *dump, *upload, *cookie;
    const char *headers[MAX_HEADERS];
    int nheaders;
    char *data;
    size_t data_len;
    int has_data, head, include, follow, silent, show_error, verbose, fail, insecure, compressed, remote_name;
    unsigned long max_time, connect_timeout, max_redirs;
} options;

static options o;

/* ---------------------------------------------------------------- small helpers */
static size_t slen(const char *s) { return strlen(s); }
static int lower(int c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }
static int starts_i(const char *s, const char *p)
{
    while (*p)
        if (lower(*s++) != lower(*p++)) return 0;
    return 1;
}
static int find_char(const char *s, char c) { int i; for (i = 0; s[i]; ++i) if (s[i] == c) return i; return -1; }

static void write_handle(DWORD std, const char *s, size_t n)
{
    DWORD w;
    WriteFile(GetStdHandle(std), s, (DWORD)n, &w, 0);
}
static void err_str(const char *s) { write_handle(STD_ERROR_HANDLE, s, slen(s)); }

static int fail_with(int code, const char *what, const char *detail)
{
    if (!o.silent || o.show_error) {
        char line[64];
        snprintf(line, sizeof line, "curl: (%d) ", code);
        err_str(line);
        err_str(what);
        if (detail) { err_str(": "); err_str(detail); }
        err_str("\n");
    }
    return code;
}

static WCHAR *widen(const char *s, size_t n)
{
    int len = n ? MultiByteToWideChar(CP_UTF8, 0, s, (int)n, 0, 0) : 0;
    WCHAR *w = calloc((size_t)len + 1, sizeof *w);
    if (w && len) MultiByteToWideChar(CP_UTF8, 0, s, (int)n, w, len);
    return w;
}
static WCHAR *wide(const char *s) { return widen(s, slen(s)); }
static char *narrow(const WCHAR *w)
{
    const int len = WideCharToMultiByte(CP_UTF8, 0, w, -1, 0, 0, 0, 0);
    char *s = malloc((size_t)len + 1);
    if (s) WideCharToMultiByte(CP_UTF8, 0, w, -1, s, len, 0, 0);
    return s;
}

static char *read_file(const char *path, size_t *len)
{
    WCHAR *w = wide(path);
    HANDLE f;
    char *buf = 0;
    size_t cap = 0, n = 0;
    if (!strcmp(path, "-")) f = GetStdHandle(STD_INPUT_HANDLE);
    else f = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    free(w);
    if (f == INVALID_HANDLE_VALUE) return 0;
    for (;;) {
        DWORD got = 0;
        if (cap - n < 4096) {
            char *p = realloc(buf, cap = cap * 2 + 65536);
            if (!p) { free(buf); buf = 0; break; }
            buf = p;
        }
        if (!ReadFile(f, buf + n, (DWORD)(cap - n), &got, 0) || !got) break;
        n += got;
        if (n > (64u << 20)) break;
    }
    if (strcmp(path, "-")) CloseHandle(f);
    *len = n;
    return buf;
}

static int add_data(const char *arg, int raw, int binary)
{
    char *d;
    size_t n = 0, i, k;
    if (!raw && arg[0] == '@') {
        d = read_file(arg + 1, &n);
        if (!d) return fail_with(26, "cannot read", arg + 1);
        if (!binary) {                                          /* -d strips newlines from files */
            for (i = k = 0; i < n; ++i)
                if (d[i] != '\r' && d[i] != '\n') d[k++] = d[i];
            n = k;
        }
    } else {
        n = slen(arg);
        d = malloc(n + 1);
        if (!d) return 27;
        memcpy(d, arg, n);
    }
    {
        const size_t extra = o.has_data ? 1 : 0;                /* several -d are joined with '&' */
        char *all = malloc(o.data_len + extra + n + 1);
        if (!all) return 27;
        if (o.data_len) memcpy(all, o.data, o.data_len);
        if (extra) all[o.data_len] = '&';
        memcpy(all + o.data_len + extra, d, n);
        o.data = all;
        o.data_len += extra + n;
        o.has_data = 1;
        free(d);
    }
    return 0;
}

static unsigned long number(const char *s)
{
    unsigned long v = 0;
    while (*s >= '0' && *s <= '9') v = v * 10 + (unsigned)(*s++ - '0');
    return v;
}

static void usage(void)
{
    static const char text[] =
        "Usage: curl [options] <url>...\n"
        "  -X, --request <method>     request method\n"
        "  -H, --header <line>        extra request header\n"
        "  -d, --data <data|@file>    POST data (--data-binary, --data-raw)\n"
        "  -T, --upload-file <file>   PUT a file\n"
        "  -o, --output <file>        write the body to a file\n"
        "  -O, --remote-name          write to a file named like the URL\n"
        "  -I, --head                 HEAD request\n"
        "  -i, --include              include response headers in the output\n"
        "  -D, --dump-header <file>   write response headers to a file\n"
        "  -L, --location             follow redirects (--max-redirs <n>)\n"
        "  -v, --verbose              show the exchange\n"
        "  -s, --silent  -S, --show-error\n"
        "  -f, --fail                 fail on HTTP status >= 400\n"
        "  -k, --insecure             accept any TLS certificate\n"
        "  -A, --user-agent <name>    -e, --referer <url>   -b, --cookie <data>\n"
        "  -u, --user <user:password> Basic authentication\n"
        "  -x, --proxy <host:port>    HTTP proxy\n"
        "  --compressed               ask for gzip/deflate and decode it\n"
        "  -m, --max-time <seconds>   --connect-timeout <seconds>\n";
    write_handle(STD_OUTPUT_HANDLE, text, sizeof text - 1);
}

/* Returns -1 to go on, else the exit code. */
static int parse(int argc, char **argv)
{
    static const struct { char s; const char *l; int value; } opts[] = {
        { 'X', "request", 1 }, { 'H', "header", 1 }, { 'd', "data", 1 }, { 0, "data-binary", 1 }, { 0, "data-raw", 1 },
        { 0, "data-ascii", 1 }, { 'o', "output", 1 }, { 'O', "remote-name", 0 }, { 'I', "head", 0 }, { 'i', "include", 0 },
        { 'D', "dump-header", 1 }, { 'L', "location", 0 }, { 0, "max-redirs", 1 }, { 'v', "verbose", 0 }, { 's', "silent", 0 },
        { 'S', "show-error", 0 }, { 'f', "fail", 0 }, { 'k', "insecure", 0 }, { 'A', "user-agent", 1 }, { 'e', "referer", 1 },
        { 'u', "user", 1 }, { 'x', "proxy", 1 }, { 0, "compressed", 0 }, { 'm', "max-time", 1 }, { 0, "connect-timeout", 1 },
        { 'T', "upload-file", 1 }, { 'b', "cookie", 1 }, { 0, "url", 1 }, { 'h', "help", 0 }, { 'V', "version", 0 },
        { '#', "progress-bar", 0 }, { 0, "no-progress-meter", 0 },
    };
    const int nopts = (int)(sizeof opts / sizeof *opts);
    int i, k, r;
    o.max_redirs = 50;
    for (i = 1; i < argc; ++i) {
        const char *a = argv[i];
        const char *cluster = 0;
        if (a[0] != '-' || !a[1]) {
            if (o.nurls >= MAX_URLS) return fail_with(2, "too many URLs", 0);
            o.urls[o.nurls++] = a;
            continue;
        }
        if (a[1] != '-') cluster = a + 1;
        do {
            const char *value = 0;
            if (cluster) {
                for (k = 0; k < nopts && opts[k].s != *cluster; ++k) ;
                if (k == nopts) return fail_with(2, "unknown option", a);
                ++cluster;
                if (opts[k].value) {
                    value = *cluster ? cluster : (i + 1 < argc ? argv[++i] : 0);
                    cluster = 0;
                }
            } else {
                for (k = 0; k < nopts && strcmp(opts[k].l, a + 2); ++k) ;
                if (k == nopts) return fail_with(2, "unknown option", a);
                if (opts[k].value) value = i + 1 < argc ? argv[++i] : 0;
            }
            if (opts[k].value && !value) return fail_with(2, "option needs a value", a);
            if (!strcmp(opts[k].l, "request")) o.method = value;
            else if (!strcmp(opts[k].l, "header")) { if (o.nheaders < MAX_HEADERS) o.headers[o.nheaders++] = value; }
            else if (!strcmp(opts[k].l, "data") || !strcmp(opts[k].l, "data-ascii")) { r = add_data(value, 0, 0); if (r) return r; }
            else if (!strcmp(opts[k].l, "data-binary")) { r = add_data(value, 0, 1); if (r) return r; }
            else if (!strcmp(opts[k].l, "data-raw")) { r = add_data(value, 1, 1); if (r) return r; }
            else if (!strcmp(opts[k].l, "output")) o.out = value;
            else if (!strcmp(opts[k].l, "remote-name")) o.remote_name = 1;
            else if (!strcmp(opts[k].l, "head")) o.head = 1;
            else if (!strcmp(opts[k].l, "include")) o.include = 1;
            else if (!strcmp(opts[k].l, "dump-header")) o.dump = value;
            else if (!strcmp(opts[k].l, "location")) o.follow = 1;
            else if (!strcmp(opts[k].l, "max-redirs")) o.max_redirs = number(value);
            else if (!strcmp(opts[k].l, "verbose")) o.verbose = 1;
            else if (!strcmp(opts[k].l, "silent")) o.silent = 1;
            else if (!strcmp(opts[k].l, "show-error")) o.show_error = 1;
            else if (!strcmp(opts[k].l, "fail")) o.fail = 1;
            else if (!strcmp(opts[k].l, "insecure")) o.insecure = 1;
            else if (!strcmp(opts[k].l, "user-agent")) o.agent = value;
            else if (!strcmp(opts[k].l, "referer")) o.referer = value;
            else if (!strcmp(opts[k].l, "user")) o.user = value;
            else if (!strcmp(opts[k].l, "proxy")) o.proxy = value;
            else if (!strcmp(opts[k].l, "compressed")) o.compressed = 1;
            else if (!strcmp(opts[k].l, "max-time")) o.max_time = number(value);
            else if (!strcmp(opts[k].l, "connect-timeout")) o.connect_timeout = number(value);
            else if (!strcmp(opts[k].l, "upload-file")) o.upload = value;
            else if (!strcmp(opts[k].l, "cookie")) o.cookie = value;
            else if (!strcmp(opts[k].l, "url")) { if (o.nurls < MAX_URLS) o.urls[o.nurls++] = value; }
            else if (!strcmp(opts[k].l, "help")) { usage(); return 0; }
            else if (!strcmp(opts[k].l, "version")) { printf("curl (ShizukuOS, WinHTTP)\nProtocols: http https\n"); return 0; }
        } while (cluster && *cluster);
    }
    return -1;
}

/* ---------------------------------------------------------------- the exchange */
static void CALLBACK trace(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    const char *what = status == WINHTTP_CALLBACK_STATUS_RESOLVING_NAME ? "* Resolving "
                     : status == WINHTTP_CALLBACK_STATUS_NAME_RESOLVED ? "* Address "
                     : status == WINHTTP_CALLBACK_STATUS_CONNECTING_TO_SERVER ? "* Trying "
                     : status == WINHTTP_CALLBACK_STATUS_CONNECTED_TO_SERVER ? "* Connected to " : 0;
    (void)h; (void)ctx; (void)len;
    if (what && info) {
        char *s = narrow(info);
        err_str(what); err_str(s ? s : ""); err_str("\n");
        free(s);
    } else if (status == WINHTTP_CALLBACK_STATUS_SECURE_FAILURE && info) {
        char line[64];
        snprintf(line, sizeof line, "* TLS failure, flags 0x%x\n", (unsigned)*(DWORD *)info);
        err_str(line);
    }
}

/* Query a string header block / value as UTF-8 (NULL if absent). */
static char *query(HINTERNET req, DWORD level)
{
    DWORD n = 0;
    WCHAR *w;
    char *s;
    WinHttpQueryHeaders(req, level, WINHTTP_HEADER_NAME_BY_INDEX, 0, &n, WINHTTP_NO_HEADER_INDEX);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER) return 0;
    w = calloc(n + 2, 1);
    if (!w || !WinHttpQueryHeaders(req, level, WINHTTP_HEADER_NAME_BY_INDEX, w, &n, WINHTTP_NO_HEADER_INDEX)) { free(w); return 0; }
    s = narrow(w);
    free(w);
    return s;
}

static void verbose_block(const char *prefix, const char *block)
{
    while (*block) {
        const char *e = block;
        while (*e && *e != '\r' && *e != '\n') ++e;
        err_str(prefix);
        write_handle(STD_ERROR_HANDLE, block, (size_t)(e - block));
        err_str("\n");
        while (*e == '\r') ++e;
        if (*e == '\n') ++e;
        block = e;
    }
}

static HANDLE g_out;
static const char *g_out_name;

static int open_output(void)
{
    WCHAR *w;
    if (g_out) return 0;
    if (!g_out_name || !strcmp(g_out_name, "-")) { g_out = GetStdHandle(STD_OUTPUT_HANDLE); return 0; }
    w = wide(g_out_name);
    g_out = CreateFileW(w, GENERIC_WRITE, FILE_SHARE_READ, 0, CREATE_ALWAYS, 0, 0);
    free(w);
    if (g_out == INVALID_HANDLE_VALUE) { g_out = 0; return fail_with(23, "cannot create", g_out_name); }
    return 0;
}

static int emit(const void *d, size_t n)
{
    DWORD w;
    int r = open_output();
    if (r) return r;
    while (n) {
        if (!WriteFile(g_out, d, (DWORD)n, &w, 0) || !w) return fail_with(23, "write failed", g_out_name);
        d = (const char *)d + w;
        n -= w;
    }
    return 0;
}

static const char *reason(DWORD e, int *code)
{
    switch (e) {
    case ERROR_WINHTTP_NAME_NOT_RESOLVED: *code = 6; return "could not resolve host";
    case ERROR_WINHTTP_CANNOT_CONNECT: *code = 7; return "failed to connect";
    case ERROR_WINHTTP_TIMEOUT: *code = 28; return "operation timed out";
    case ERROR_WINHTTP_SECURE_FAILURE: *code = 60; return "server certificate verification failed (see -k)";
    case ERROR_WINHTTP_SECURE_CHANNEL_ERROR: *code = 35; return "TLS handshake or record error";
    case ERROR_WINHTTP_CONNECTION_ERROR: *code = 56; return "connection lost";
    case ERROR_WINHTTP_INVALID_SERVER_RESPONSE: *code = 8; return "invalid server response";
    case ERROR_WINHTTP_REDIRECT_FAILED: *code = 47; return "redirect failed";
    case ERROR_WINHTTP_INVALID_URL: *code = 3; return "malformed URL";
    case ERROR_WINHTTP_UNRECOGNIZED_SCHEME: *code = 1; return "unsupported protocol";
    default: *code = 2; return "request failed";
    }
}

static int fail_error(DWORD e, const char *url)
{
    int code;
    const char *what = reason(e, &code);
    char line[128];
    snprintf(line, sizeof line, "%s (error %u)", what, (unsigned)e);
    return fail_with(code, line, url);
}

/* The absolute URL of a Location value seen at `base` ("scheme://authority/path"). */
static char *resolve(const char *base, const char *ref)
{
    size_t i, auth, path_end, keep, bl = slen(base), rl = slen(ref);
    char *out;
    for (i = 0; ref[i] && ref[i] != ':' && ref[i] != '/' && ref[i] != '?'; ++i) ;
    if (ref[i] == ':') {
        keep = 0;                                                       /* already absolute */
    } else {
        for (auth = 0; base[auth] && base[auth] != ':'; ++auth) ;
        if (ref[0] == '/' && ref[1] == '/') {
            keep = auth + 1;
        } else {
            for (auth += 3; auth < bl && base[auth] != '/' && base[auth] != '?' && base[auth] != '#'; ++auth) ;
            for (path_end = auth; path_end < bl && base[path_end] != '?' && base[path_end] != '#'; ++path_end) ;
            if (ref[0] == '/') keep = auth;
            else if (ref[0] == '?') keep = path_end;
            else for (keep = path_end; keep > auth && base[keep - 1] != '/'; --keep) ;
        }
    }
    out = malloc(keep + rl + 2);
    if (!out) return 0;
    memcpy(out, base, keep);
    if (keep && ref[0] != '/' && ref[0] != '?' && base[keep - 1] != '/') out[keep++] = '/';
    memcpy(out + keep, ref, rl + 1);
    return out;
}

static int has_header(const char *name)
{
    int i;
    const size_t n = slen(name);
    for (i = 0; i < o.nheaders; ++i)
        if (starts_i(o.headers[i], name) && (o.headers[i][n] == ':' || o.headers[i][n] == ';')) return 1;
    return 0;
}

static void add_header(HINTERNET req, const char *line)
{
    WCHAR *w = wide(line);
    const int colon = find_char(line, ':');
    int i, empty = 0;
    if (!w) return;
    if (colon > 0) {                                                    /* "Name:" with no value removes it */
        for (i = colon + 1; line[i] == ' '; ++i) ;
        empty = !line[i];
    }
    if (colon > 0)
        WinHttpAddRequestHeaders(req, w, (DWORD)-1L, empty ? WINHTTP_ADDREQ_FLAG_REPLACE
                                 : WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);
    free(w);
}

static DWORD remaining_ms(ULONGLONG start)
{
    const ULONGLONG used = GetTickCount64() - start, total = (ULONGLONG)o.max_time * 1000;
    return used >= total ? 1 : (DWORD)(total - used);
}

static int fetch(const char *arg)
{
    HINTERNET session = 0, conn = 0, req = 0;
    char *url, *data = o.data;
    size_t data_len = o.data_len;
    int has_body = o.has_data || o.upload != 0, result = 0, sent_auth_host_ok = 1;
    unsigned long redirects = 0;
    const char *method = o.head ? "HEAD" : o.upload ? "PUT" : o.has_data ? "POST" : "GET";
    char first_host[256] = { 0 };
    const ULONGLONG start = GetTickCount64();
    WCHAR *wagent, *wproxy = 0;
    static char body[16384];

    if (o.upload) {
        data = read_file(o.upload, &data_len);
        if (!data) return fail_with(26, "cannot read", o.upload);
    }
    {
        const char *p = arg;
        while (*p && !(p[0] == ':' && p[1] == '/' && p[2] == '/') && *p != '/') ++p;
        url = malloc(slen(arg) + 8);
        if (!url) return 27;
        if (p[0] == ':') memcpy(url, arg, slen(arg) + 1);
        else { memcpy(url, "http://", 7); memcpy(url + 7, arg, slen(arg) + 1); }
    }
    g_out_name = o.out;
    g_out = 0;
    if (o.remote_name && !o.out) {
        const char *p = url, *name = 0, *e;
        while (*p && *p != '/') ++p;                                   /* skip "scheme:" */
        p += p[0] && p[1] ? 2 : 0;
        for (e = p; *e && *e != '?' && *e != '#'; ++e)
            if (*e == '/') name = e + 1;
        if (!name || name == e) { result = fail_with(23, "the URL has no file name for -O", url); goto done; }
        {
            char *n = malloc((size_t)(e - name) + 1);
            if (!n) { result = 27; goto done; }
            memcpy(n, name, (size_t)(e - name));
            n[e - name] = 0;
            g_out_name = n;
        }
    }

    wagent = wide(o.agent ? o.agent : "shz-curl/1.0 (ShizukuOS)");
    if (o.proxy) wproxy = wide(o.proxy);
    session = WinHttpOpen(wagent, o.proxy ? WINHTTP_ACCESS_TYPE_NAMED_PROXY : WINHTTP_ACCESS_TYPE_NO_PROXY, wproxy, 0, 0);
    free(wagent);
    if (!session) { result = fail_error(GetLastError(), url); goto done; }
    if (o.verbose) WinHttpSetStatusCallback(session, trace, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0);

    for (;;) {
        URL_COMPONENTS uc;
        WCHAR *wurl = wide(url), *wmethod, *whost, *wpath;
        DWORD v, status = 0, n, flags;
        char *block, host[256];
        memset(&uc, 0, sizeof uc);
        uc.dwStructSize = sizeof uc;
        uc.dwHostNameLength = 1; uc.dwUrlPathLength = 1; uc.dwUserNameLength = 1; uc.dwPasswordLength = 1;
        if (!wurl || !WinHttpCrackUrl(wurl, 0, 0, &uc)) { result = fail_error(GetLastError(), url); free(wurl); break; }
        whost = calloc(uc.dwHostNameLength + 1, sizeof *whost);
        wpath = calloc(uc.dwUrlPathLength + 2, sizeof *wpath);
        memcpy(whost, uc.lpszHostName, uc.dwHostNameLength * sizeof *whost);
        if (uc.dwUrlPathLength && uc.lpszUrlPath[0] == '/') memcpy(wpath, uc.lpszUrlPath, uc.dwUrlPathLength * sizeof *wpath);
        else { wpath[0] = '/'; if (uc.dwUrlPathLength) memcpy(wpath + 1, uc.lpszUrlPath, uc.dwUrlPathLength * sizeof *wpath); }
        {
            char *h = narrow(whost);
            snprintf(host, sizeof host, "%s:%u", h ? h : "", (unsigned)uc.nPort);
            free(h);
        }
        if (!first_host[0]) memcpy(first_host, host, sizeof host);
        sent_auth_host_ok = !strcmp(first_host, host);

        if (conn) WinHttpCloseHandle(conn);
        conn = WinHttpConnect(session, whost, uc.nPort, 0);
        flags = uc.nScheme == INTERNET_SCHEME_HTTPS ? WINHTTP_FLAG_SECURE : 0;
        wmethod = wide(o.method ? o.method : method);
        req = conn ? WinHttpOpenRequest(conn, wmethod, wpath, 0, 0, 0, flags) : 0;
        free(wmethod); free(whost); free(wpath);
        if (!req) { result = fail_error(GetLastError(), url); free(wurl); break; }

        v = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        WinHttpSetOption(req, WINHTTP_OPTION_REDIRECT_POLICY, &v, sizeof v);
        v = WINHTTP_DISABLE_COOKIES;
        WinHttpSetOption(req, WINHTTP_OPTION_DISABLE_FEATURE, &v, sizeof v);
        if (o.insecure) {
            v = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_CN_INVALID | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID |
                SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;
            WinHttpSetOption(req, WINHTTP_OPTION_SECURITY_FLAGS, &v, sizeof v);
        }
        if (o.compressed) {
            v = 3;                                                      /* WINHTTP_DECOMPRESSION_FLAG_ALL */
            WinHttpSetOption(req, 118 /* WINHTTP_OPTION_DECOMPRESSION */, &v, sizeof v);
        }
        if (o.max_time) {
            const DWORD left = remaining_ms(start);
            WinHttpSetTimeouts(req, (int)left, (int)(o.connect_timeout && o.connect_timeout * 1000 < left ? o.connect_timeout * 1000 : left),
                               (int)left, (int)left);
        } else if (o.connect_timeout) {
            WinHttpSetTimeouts(req, 0, (int)(o.connect_timeout * 1000), 30000, 30000);
        }

        if (!has_header("Accept")) add_header(req, "Accept: */*");
        if (has_body && o.has_data && !has_header("Content-Type")) add_header(req, "Content-Type: application/x-www-form-urlencoded");
        if (o.referer) { char line[2100]; snprintf(line, sizeof line, "Referer: %s", o.referer); add_header(req, line); }
        if (o.cookie && sent_auth_host_ok) {
            char *line = malloc(slen(o.cookie) + 16);
            if (line) { memcpy(line, "Cookie: ", 8); memcpy(line + 8, o.cookie, slen(o.cookie) + 1); add_header(req, line); free(line); }
        }
        for (v = 0; v < (DWORD)o.nheaders; ++v) {
            if (!sent_auth_host_ok && (starts_i(o.headers[v], "Authorization:") || starts_i(o.headers[v], "Cookie:") || starts_i(o.headers[v], "Host:")))
                continue;                                               /* not to another host */
            add_header(req, o.headers[v]);
        }
        if (sent_auth_host_ok && (o.user || uc.dwUserNameLength)) {
            WCHAR *wu, *wp;
            if (o.user) {
                const int colon = find_char(o.user, ':');
                wu = widen(o.user, colon < 0 ? slen(o.user) : (size_t)colon);
                wp = wide(colon < 0 ? "" : o.user + colon + 1);
            } else {
                wu = calloc(uc.dwUserNameLength + 1, sizeof *wu);
                wp = calloc(uc.dwPasswordLength + 1, sizeof *wp);
                memcpy(wu, uc.lpszUserName, uc.dwUserNameLength * sizeof *wu);
                if (uc.dwPasswordLength) memcpy(wp, uc.lpszPassword, uc.dwPasswordLength * sizeof *wp);
            }
            WinHttpSetCredentials(req, WINHTTP_AUTH_TARGET_SERVER, WINHTTP_AUTH_SCHEME_BASIC, wu, wp, 0);
            free(wu); free(wp);
        }
        free(wurl);

        if (!WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0, has_body ? data : 0, has_body ? (DWORD)data_len : 0,
                                has_body ? (DWORD)data_len : 0, 0)) {
            result = fail_error(GetLastError(), url);
            break;
        }
        if (o.verbose && (block = query(req, WINHTTP_QUERY_RAW_HEADERS_CRLF | WINHTTP_QUERY_FLAG_REQUEST_HEADERS)) != 0) {
            verbose_block("> ", block);
            free(block);
        }
        if (!WinHttpReceiveResponse(req, 0)) { result = fail_error(GetLastError(), url); break; }
        n = sizeof status;
        WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, 0, &status, &n, 0);
        block = query(req, WINHTTP_QUERY_RAW_HEADERS_CRLF);
        if (block && o.verbose) verbose_block("< ", block);
        if (block && o.dump) {
            WCHAR *w = wide(o.dump);
            HANDLE f = strcmp(o.dump, "-") ? CreateFileW(w, FILE_APPEND_DATA, FILE_SHARE_READ, 0, redirects ? OPEN_ALWAYS : CREATE_ALWAYS, 0, 0)
                                           : GetStdHandle(STD_OUTPUT_HANDLE);
            DWORD wr;
            free(w);
            if (f != INVALID_HANDLE_VALUE) {
                WriteFile(f, block, (DWORD)slen(block), &wr, 0);
                if (strcmp(o.dump, "-")) CloseHandle(f);
            }
        }
        if (block && (o.include || o.head)) {
            if (!(o.fail && status >= 400) && (result = emit(block, slen(block))) != 0) { free(block); break; }
        }
        free(block);

        if (o.follow && (status == 301 || status == 302 || status == 303 || status == 307 || status == 308)) {
            char *loc = query(req, WINHTTP_QUERY_LOCATION), *next;
            if (loc) {
                if (redirects++ >= o.max_redirs) { result = fail_with(47, "maximum redirects followed", url); break; }
                next = resolve(url, loc);
                free(loc);
                if (!next) { result = 27; break; }
                if (!starts_i(next, "http://") && !starts_i(next, "https://")) { result = fail_with(1, "redirect to an unsupported protocol", next); break; }
                if (starts_i(url, "https://") && starts_i(next, "http://")) { result = fail_with(1, "refusing a redirect from https to http", next); break; }
                if (status == 303 || ((status == 301 || status == 302) && !strcmp(method, "POST"))) {
                    if (!o.head) method = "GET";
                    has_body = 0;
                }
                if (o.verbose) { err_str("* Following redirect to "); err_str(next); err_str("\n"); }
                url = next;
                WinHttpCloseHandle(req);
                req = 0;
                continue;
            }
        }
        if (o.fail && status >= 400) {
            char line[64];
            snprintf(line, sizeof line, "the requested URL returned error: %u", (unsigned)status);
            result = fail_with(22, line, url);
            break;
        }
        for (;;) {
            DWORD got = 0;
            if (o.max_time && GetTickCount64() - start >= (ULONGLONG)o.max_time * 1000) { result = fail_with(28, "operation timed out", url); break; }
            if (!WinHttpReadData(req, body, sizeof body, &got)) { result = fail_error(GetLastError(), url); break; }
            if (!got) break;
            if ((result = emit(body, got)) != 0) break;
        }
        if (!result) result = open_output();                            /* an empty body still creates the -o file */
        break;
    }
done:
    if (g_out && g_out_name && strcmp(g_out_name, "-")) CloseHandle(g_out);
    if (req) WinHttpCloseHandle(req);
    if (conn) WinHttpCloseHandle(conn);
    if (session) WinHttpCloseHandle(session);
    free(wproxy);
    return result;
}

int main(void)
{
    int argc = 0, r, i, result = 0;
    char **argv = shz_args(&argc);
    if (!argv) return 27;
    r = parse(argc, argv);
    if (r >= 0) return r;
    if (!o.nurls) { fail_with(2, "no URL (try curl --help)", 0); return 2; }
    for (i = 0; i < o.nurls; ++i) {
        r = fetch(o.urls[i]);
        if (r) result = r;
    }
    return result;
}
