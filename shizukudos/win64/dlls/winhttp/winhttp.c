/* SPDX-License-Identifier: GPL-2.0-only
 * winhttp.dll: WinHttpCrackUrl / WinHttpCreateUrl (RFC 3986 http/https, the MSDN component rules). The rest of the API is
 * api.c over the HTTP engine. This file stays self-contained (windows.h and winhttp.h only): the host test
 * shizukudos/tests/test_winhttp_crackurl_6970.py compiles it as a complete translation unit. */
#pragma GCC diagnostic ignored "-Wattributes"   /* mingw declares winhttp.h functions dllimport; this file defines them */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winhttp.h>
#include <string.h>

#ifndef DLLAPI
#define DLLAPI __declspec(dllexport)
#endif

static size_t wlen(const WCHAR *s) { size_t n = 0; while (s[n]) ++n; return n; }
static int scheme_is(const WCHAR *url, const char *prefix)
{
    for (; *prefix; ++url, ++prefix) {
        const WCHAR c = *url >= 'A' && *url <= 'Z' ? (WCHAR)(*url + 32) : *url;
        if (c != (unsigned char)*prefix) return 0;
    }
    return 1;
}

/* ---------------------------------------------------------------- URLs */
DLLAPI BOOL WINAPI WinHttpCrackUrl(LPCWSTR url, DWORD len, DWORD flags, LPURL_COMPONENTS uc)
{
    const WCHAR *p, *host, *hend, *path, *end, *at;
    INTERNET_SCHEME scheme;
    size_t n;
    (void)flags;
    if (!url || !uc || uc->dwStructSize != sizeof *uc) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    n = len ? len : wlen(url);
    end = url + n;
    if (n >= 8 && scheme_is(url, "https://")) { scheme = INTERNET_SCHEME_HTTPS; p = url + 8; }
    else if (n >= 7 && scheme_is(url, "http://")) { scheme = INTERNET_SCHEME_HTTP; p = url + 7; }
    else { SetLastError(ERROR_WINHTTP_UNRECOGNIZED_SCHEME); return FALSE; }
    for (path = p; path < end && *path != '/' && *path != '?' && *path != '#'; ++path) ;
    host = p;
    at = 0;
    for (hend = host; hend < path; ++hend) if (*hend == '@') at = hend;
    if (at) host = at + 1;
    if (*host == '[') {                        /* an IPv6 literal: the port follows the closing bracket */
        const WCHAR *close = host;
        while (close < path && *close != ']') ++close;
        if (close == path || (close + 1 < path && close[1] != ':')) { SetLastError(ERROR_WINHTTP_INVALID_URL); return FALSE; }
        hend = close + 1 < path ? close + 2 : host;
    } else {
        for (hend = path; hend > host && *(hend - 1) != ':'; --hend) ;
    }
    if (hend > host && *(hend - 1) == ':') { INTERNET_PORT port = 0; const WCHAR *d = hend; for (; d < path; ++d) { if (*d < '0' || *d > '9') { SetLastError(ERROR_WINHTTP_INVALID_URL); return FALSE; } port = (INTERNET_PORT)(port * 10 + (*d - '0')); } uc->nPort = port; hend = hend - 1; }
    else { hend = path; uc->nPort = scheme == INTERNET_SCHEME_HTTPS ? INTERNET_DEFAULT_HTTPS_PORT : INTERNET_DEFAULT_HTTP_PORT; }
    if (hend == host) { SetLastError(ERROR_WINHTTP_INVALID_URL); return FALSE; }
    uc->nScheme = scheme;
#define SET(field, len_field, ptr, count) do { \
        if (uc->field) { if (uc->len_field < (count) + 1) { uc->len_field = (DWORD)(count) + 1; SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; } \
            memcpy(uc->field, ptr, (count) * 2); uc->field[count] = 0; uc->len_field = (DWORD)(count); } \
        else if (uc->len_field) { uc->field = (LPWSTR)(ptr); uc->len_field = (DWORD)(count); } } while (0)
    { const WCHAR *sch = url; size_t sn = scheme == INTERNET_SCHEME_HTTPS ? 5 : 4; SET(lpszScheme, dwSchemeLength, sch, sn); }
    SET(lpszHostName, dwHostNameLength, host, (size_t)(hend - host));
    if (at) {
        const WCHAR *col, *u = p;
        for (col = u; col < at && *col != ':'; ++col) ;
        SET(lpszUserName, dwUserNameLength, u, (size_t)(col - u));
        SET(lpszPassword, dwPasswordLength, (col < at ? col + 1 : at), (size_t)(col < at ? at - col - 1 : 0));
    } else { uc->dwUserNameLength = uc->lpszUserName ? 0 : 0; uc->dwPasswordLength = 0; }
    {
        const WCHAR *q;
        for (q = path; q < end && *q != '?' && *q != '#'; ++q) ;
        /* NULL plus nonzero length requests a borrowed ExtraInfo field. */
        const WCHAR *path_end = (uc->lpszExtraInfo || uc->dwExtraInfoLength) ? q : end;
        SET(lpszUrlPath, dwUrlPathLength, path, (size_t)(path_end - path));
        SET(lpszExtraInfo, dwExtraInfoLength, q, (size_t)(end - q));
    }
#undef SET
    return TRUE;
}

DLLAPI BOOL WINAPI WinHttpCreateUrl(LPURL_COMPONENTS uc, DWORD flags, LPWSTR out, LPDWORD len)
{
    WCHAR tmp[4200];
    size_t n = 0, k;
    const WCHAR *sch = uc && uc->lpszScheme ? uc->lpszScheme : (uc && uc->nScheme == INTERNET_SCHEME_HTTPS ? L"https" : L"http");
    (void)flags;
    if (!uc || !len || uc->dwStructSize != sizeof *uc || !uc->lpszHostName) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    k = uc->dwSchemeLength ? uc->dwSchemeLength : wlen(sch);
    if (k > 8) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    memcpy(tmp, sch, k * 2); n = k; tmp[n++] = ':'; tmp[n++] = '/'; tmp[n++] = '/';
    k = uc->dwHostNameLength ? uc->dwHostNameLength : wlen(uc->lpszHostName);
    if (k > 255) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    memcpy(tmp + n, uc->lpszHostName, k * 2); n += k;
    if (uc->nPort && !((uc->nScheme == INTERNET_SCHEME_HTTPS ? INTERNET_DEFAULT_HTTPS_PORT : INTERNET_DEFAULT_HTTP_PORT) == uc->nPort)) {
        WCHAR d[6]; int i = 0; unsigned v = uc->nPort;
        tmp[n++] = ':';
        do { d[i++] = (WCHAR)('0' + v % 10); v /= 10; } while (v);
        while (i) tmp[n++] = d[--i];
    }
    if (uc->lpszUrlPath) { k = uc->dwUrlPathLength ? uc->dwUrlPathLength : wlen(uc->lpszUrlPath); if (k > 2048) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; } memcpy(tmp + n, uc->lpszUrlPath, k * 2); n += k; }
    if (uc->lpszExtraInfo) { k = uc->dwExtraInfoLength ? uc->dwExtraInfoLength : wlen(uc->lpszExtraInfo); if (k > 1000) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; } memcpy(tmp + n, uc->lpszExtraInfo, k * 2); n += k; }
    if (!out || *len < n + 1) { *len = (DWORD)n + 1; SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    memcpy(out, tmp, n * 2); out[n] = 0;
    *len = (DWORD)n;
    return TRUE;
}
