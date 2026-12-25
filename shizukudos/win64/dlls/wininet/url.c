/* SPDX-License-Identifier: GPL-2.0-only
 * WinINet URL functions: InternetCrackUrl, InternetCreateUrl, InternetCanonicalizeUrl and InternetCombineUrl. */
#pragma GCC diagnostic ignored "-Wattributes"
#include "../winhttp/shzhttp.h"
#include <wininet.h>

#ifndef DLLAPI
#define DLLAPI __declspec(dllexport)
#endif
#define UNRECOGNIZED_SCHEME 12006
#define INVALID_URL 12005

static const struct { const char *name; INTERNET_SCHEME id; INTERNET_PORT port; } SCHEMES[] = {
    { "http", INTERNET_SCHEME_HTTP, 80 }, { "https", INTERNET_SCHEME_HTTPS, 443 }, { "ftp", INTERNET_SCHEME_FTP, 21 },
    { "file", INTERNET_SCHEME_FILE, 0 }, { "mailto", INTERNET_SCHEME_MAILTO, 0 }, { "news", INTERNET_SCHEME_NEWS, 0 },
    { "gopher", INTERNET_SCHEME_GOPHER, 70 }, { "socks", INTERNET_SCHEME_SOCKS, 0 },
};

typedef struct { size_t off, len; } span;
typedef struct { span scheme, host, user, pass, path, extra; INTERNET_SCHEME id; INTERNET_PORT port; } parts;

/* s is a byte copy of the URL (one byte per input character, so the offsets also index a UTF-16 original). */
static DWORD crack(const char *s, parts *p, int want_extra)
{
    hx_url u;
    size_t n = strlen(s), i, sl = 0;
    int k = -1;
    memset(p, 0, sizeof *p);
    while (s[sl] && s[sl] != ':' && s[sl] != '/' && s[sl] != '?' && s[sl] != '#') ++sl;
    if (s[sl] != ':' || !sl) return UNRECOGNIZED_SCHEME;
    for (i = 0; i < sizeof SCHEMES / sizeof *SCHEMES; ++i)
        if (strlen(SCHEMES[i].name) == sl && hx_ieqn(SCHEMES[i].name, s, sl)) k = (int)i;
    p->scheme.len = sl;
    p->id = k >= 0 ? SCHEMES[k].id : INTERNET_SCHEME_UNKNOWN;
    p->port = k >= 0 ? SCHEMES[k].port : 0;
    if (s[sl + 1] == '/' && s[sl + 2] == '/') {
        if (!hx_split_url(s, &u)) return INVALID_URL;
        if (!u.host_len && p->id != INTERNET_SCHEME_FILE) return INVALID_URL;
        p->host.off = (size_t)(u.host - s); p->host.len = u.host_len;
        if (u.user) { p->user.off = (size_t)(u.user - s); p->user.len = u.user_len; }
        if (u.pass) { p->pass.off = (size_t)(u.pass - s); p->pass.len = u.pass_len; }
        if (u.has_port) p->port = (INTERNET_PORT)u.port;
        p->path.off = (size_t)(u.path - s); p->path.len = u.path_len;
        p->extra.off = (size_t)(u.extra - s); p->extra.len = u.extra_len;
    } else {
        for (i = sl + 1; s[i] && s[i] != '?' && s[i] != '#'; ++i) ;
        p->path.off = sl + 1; p->path.len = i - sl - 1;
        p->extra.off = i; p->extra.len = n - i;
    }
    if (!want_extra) { p->path.len += p->extra.len; p->extra.off += p->extra.len; p->extra.len = 0; }
    return 0;
}

static int hexval(char c) { return c >= '0' && c <= '9' ? c - '0' : (c | 32) >= 'a' && (c | 32) <= 'f' ? (c | 32) - 'a' + 10 : -1; }

/* One component into the caller's buffer, or a pointer into the URL when only a length was asked for. */
static DWORD put_part(const char *url, const void *orig, int wide, void **out, DWORD *out_len, span sp, int decode)
{
    size_t i, n = 0;
    if (*out) {
        if (*out_len < sp.len + 1) { *out_len = (DWORD)sp.len + 1; return ERROR_INSUFFICIENT_BUFFER; }
        for (i = 0; i < sp.len; ++i) {
            unsigned c = wide ? ((const WCHAR *)orig)[sp.off + i] : (unsigned char)url[sp.off + i];
            if (decode && c == '%' && i + 2 < sp.len) {
                const int a = hexval(url[sp.off + i + 1]), b = hexval(url[sp.off + i + 2]);
                if (a >= 0 && b >= 0) { c = (unsigned)(a * 16 + b); i += 2; }
            }
            if (wide) ((WCHAR *)*out)[n++] = (WCHAR)c; else ((char *)*out)[n++] = (char)c;
        }
        if (wide) ((WCHAR *)*out)[n] = 0; else ((char *)*out)[n] = 0;
        *out_len = (DWORD)n;
    } else if (*out_len) {
        *out = sp.len ? (char *)orig + sp.off * (wide ? 2 : 1) : 0;
        *out_len = (DWORD)sp.len;
    }
    return 0;
}

static BOOL crack_url(const char *url, const void *orig, DWORD flags, URL_COMPONENTSA *uc, int wide)
{
    parts p;
    DWORD e;
    const int decode = (flags & (ICU_DECODE | ICU_ESCAPE)) != 0;
    e = crack(url, &p, uc->lpszExtraInfo || uc->dwExtraInfoLength);
    if (e) { SetLastError(e); return FALSE; }
    uc->nScheme = p.id;
    uc->nPort = p.port;
#define PUT(f, l, sp, dec) do { DWORD r = put_part(url, orig, wide, (void **)&uc->f, &uc->l, sp, dec); if (r) e = r; } while (0)
    PUT(lpszScheme, dwSchemeLength, p.scheme, 0);
    PUT(lpszHostName, dwHostNameLength, p.host, decode);
    PUT(lpszUserName, dwUserNameLength, p.user, decode);
    PUT(lpszPassword, dwPasswordLength, p.pass, decode);
    PUT(lpszUrlPath, dwUrlPathLength, p.path, decode);
    PUT(lpszExtraInfo, dwExtraInfoLength, p.extra, 0);
#undef PUT
    SetLastError(e);
    return !e;
}

DLLAPI BOOL WINAPI InternetCrackUrlA(LPCSTR url, DWORD len, DWORD flags, LPURL_COMPONENTSA uc)
{
    char *copy;
    BOOL ok;
    DWORD e;
    if (!url || !uc || uc->dwStructSize != sizeof *uc) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    copy = hx_strndup(url, len ? len : strlen(url));
    if (!copy) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    ok = crack_url(copy, url, flags, uc, 0);
    e = GetLastError();
    hx_free(copy);
    SetLastError(e);
    return ok;
}

DLLAPI BOOL WINAPI InternetCrackUrlW(LPCWSTR url, DWORD len, DWORD flags, LPURL_COMPONENTSW uc)
{
    char *copy;
    BOOL ok;
    DWORD e;
    size_t n = 0;
    if (!url || !uc || uc->dwStructSize != sizeof *uc) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (len) n = len; else while (url[n]) ++n;
    copy = hx_w2b(url, n);
    if (!copy) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    ok = crack_url(copy, url, flags, (URL_COMPONENTSA *)uc, 1);       /* same layout: only the string types differ */
    e = GetLastError();
    hx_free(copy);
    SetLastError(e);
    return ok;
}

/* ---- creating and combining ---- */
static void add_part(hx_buf *b, const char *s, DWORD len) { if (s) hb_add(b, s, len ? len : strlen(s)); }

static BOOL create_url(const URL_COMPONENTSA *uc, hx_buf *b)
{
    const char *scheme = 0;
    size_t i;
    INTERNET_PORT def = 0;
    for (i = 0; i < sizeof SCHEMES / sizeof *SCHEMES; ++i)
        if (uc->lpszScheme ? hx_ieqn(uc->lpszScheme, SCHEMES[i].name, uc->dwSchemeLength ? uc->dwSchemeLength : strlen(uc->lpszScheme))
                           : uc->nScheme == SCHEMES[i].id) { scheme = SCHEMES[i].name; def = SCHEMES[i].port; break; }
    if (uc->lpszScheme) add_part(b, uc->lpszScheme, uc->dwSchemeLength);
    else hb_str(b, scheme ? scheme : "http");
    if (!uc->lpszScheme && !scheme) def = 80;
    hb_str(b, "://");
    if (uc->lpszUserName) {
        add_part(b, uc->lpszUserName, uc->dwUserNameLength);
        if (uc->lpszPassword) { hb_str(b, ":"); add_part(b, uc->lpszPassword, uc->dwPasswordLength); }
        hb_str(b, "@");
    }
    add_part(b, uc->lpszHostName, uc->dwHostNameLength);
    if (uc->nPort && uc->nPort != def) { hb_str(b, ":"); hb_uint(b, uc->nPort); }
    if (uc->lpszUrlPath && *uc->lpszUrlPath && *uc->lpszUrlPath != '/') hb_str(b, "/");
    add_part(b, uc->lpszUrlPath, uc->dwUrlPathLength);
    add_part(b, uc->lpszExtraInfo, uc->dwExtraInfoLength);
    return !b->oom;
}

/* *len in characters: on success without the terminator, on a short buffer with it. */
static BOOL deliver(const hx_buf *b, void *out, DWORD *len, int wide)
{
    size_t i;
    if (!out || *len < b->n + 1) { *len = (DWORD)b->n + 1; SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    for (i = 0; i <= b->n; ++i) {
        const char c = i < b->n ? b->p[i] : 0;
        if (wide) ((WCHAR *)out)[i] = (unsigned char)c; else ((char *)out)[i] = c;
    }
    *len = (DWORD)b->n;
    return TRUE;
}

DLLAPI BOOL WINAPI InternetCreateUrlA(LPURL_COMPONENTSA uc, DWORD flags, LPSTR out, LPDWORD len)
{
    hx_buf b = { 0 };
    BOOL ok;
    DWORD e;
    (void)flags;
    if (!uc || !len || uc->dwStructSize != sizeof *uc || !uc->lpszHostName) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    ok = create_url(uc, &b) && deliver(&b, out, len, 0);
    e = GetLastError();
    hb_free(&b);
    SetLastError(e);
    return ok;
}

DLLAPI BOOL WINAPI InternetCreateUrlW(LPURL_COMPONENTSW uc, DWORD flags, LPWSTR out, LPDWORD len)
{
    URL_COMPONENTSA a;
    hx_buf b = { 0 };
    char *s[6];
    const WCHAR *w[6];
    DWORD l[6], e;
    BOOL ok;
    int i;
    (void)flags;
    if (!uc || !len || uc->dwStructSize != sizeof *uc || !uc->lpszHostName) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    w[0] = uc->lpszScheme; l[0] = uc->dwSchemeLength; w[1] = uc->lpszHostName; l[1] = uc->dwHostNameLength;
    w[2] = uc->lpszUserName; l[2] = uc->dwUserNameLength; w[3] = uc->lpszPassword; l[3] = uc->dwPasswordLength;
    w[4] = uc->lpszUrlPath; l[4] = uc->dwUrlPathLength; w[5] = uc->lpszExtraInfo; l[5] = uc->dwExtraInfoLength;
    for (i = 0; i < 6; ++i) {
        size_t n = l[i];
        if (w[i] && !n) while (w[i][n]) ++n;
        s[i] = w[i] ? hx_w2u(w[i], n) : 0;
    }
    memset(&a, 0, sizeof a);
    a.dwStructSize = sizeof a;
    a.nScheme = uc->nScheme;
    a.nPort = uc->nPort;
    a.lpszScheme = s[0]; a.lpszHostName = s[1]; a.lpszUserName = s[2]; a.lpszPassword = s[3];
    a.lpszUrlPath = s[4]; a.lpszExtraInfo = s[5];
    ok = create_url(&a, &b) && deliver(&b, out, len, 1);
    e = GetLastError();
    for (i = 0; i < 6; ++i) hx_free(s[i]);
    hb_free(&b);
    SetLastError(e);
    return ok;
}

/* Escapes the characters that cannot appear in a URL (spaces, controls, quotes, <>, non-ASCII). */
static void canonical(const char *url, DWORD flags, hx_buf *out)
{
    static const char hex[] = "0123456789ABCDEF";
    const char *s = url, *e = url + strlen(url);
    while (s < e && (unsigned char)*s <= 0x20) ++s;
    while (e > s && (unsigned char)e[-1] <= 0x20) --e;
    for (; s < e; ++s) {
        const unsigned char c = (unsigned char)*s;
        const int bad = c <= 0x20 || c >= 0x7f || c == '"' || c == '<' || c == '>';
        if (bad && !(flags & ICU_NO_ENCODE) && !((flags & ICU_ENCODE_SPACES_ONLY) && c != ' ')) {
            char x[3] = { '%', hex[c >> 4], hex[c & 15] };
            hb_add(out, x, 3);
        } else {
            hb_add(out, s, 1);
        }
    }
}

DLLAPI BOOL WINAPI InternetCanonicalizeUrlA(LPCSTR url, LPSTR out, LPDWORD len, DWORD flags)
{
    hx_buf b = { 0 };
    BOOL ok;
    DWORD e;
    if (!url || !len) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    canonical(url, flags, &b);
    ok = deliver(&b, out, len, 0);
    e = GetLastError();
    hb_free(&b);
    SetLastError(e);
    return ok;
}

DLLAPI BOOL WINAPI InternetCanonicalizeUrlW(LPCWSTR url, LPWSTR out, LPDWORD len, DWORD flags)
{
    char *u;
    hx_buf b = { 0 };
    BOOL ok;
    DWORD e;
    if (!url || !len) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    u = hx_w2u(url, (size_t)-1);
    if (u) canonical(u, flags, &b);
    ok = deliver(&b, out, len, 1);
    e = GetLastError();
    hb_free(&b);
    hx_free(u);
    SetLastError(e);
    return ok;
}

static BOOL combine(const char *base, const char *ref, void *out, DWORD *len, DWORD flags, int wide)
{
    hx_buf b = { 0 };
    char *joined = hx_resolve_url(base, ref);
    BOOL ok;
    DWORD e;
    if (!joined) { SetLastError(INVALID_URL); return FALSE; }
    canonical(joined, flags, &b);
    ok = deliver(&b, out, len, wide);
    e = GetLastError();
    hb_free(&b);
    hx_free(joined);
    SetLastError(e);
    return ok;
}

DLLAPI BOOL WINAPI InternetCombineUrlA(LPCSTR base, LPCSTR ref, LPSTR out, LPDWORD len, DWORD flags)
{
    if (!base || !ref || !len) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    return combine(base, ref, out, len, flags, 0);
}

DLLAPI BOOL WINAPI InternetCombineUrlW(LPCWSTR base, LPCWSTR ref, LPWSTR out, LPDWORD len, DWORD flags)
{
    char *b, *r;
    BOOL ok;
    DWORD e;
    if (!base || !ref || !len) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    b = hx_w2u(base, (size_t)-1);
    r = hx_w2u(ref, (size_t)-1);
    ok = b && r && combine(b, r, out, len, flags, 1);
    e = GetLastError();
    hx_free(b);
    hx_free(r);
    SetLastError(e);
    return ok;
}
