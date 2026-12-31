/* SPDX-License-Identifier: GPL-2.0-only
 * kernel32.dll: initialization files (Get/WritePrivateProfile*). The file is read whole on every call (as Windows re-reads a
 * changed file) and parsed by ini_core.c (host-tested: tests/host/ini_host_test.c). Encoding: UTF-16LE with a byte-order mark,
 * otherwise the ANSI code page (UTF-8 here), an UTF-8 byte-order mark is skipped. A file name without a path lives in the Windows
 * directory, as documented.
 */
#include "k32.h"
#include "ini_core.h"

#define INI_MAX_BYTES (1u << 20)

/* Reads `path` into a freshly allocated UTF-16 buffer; returns it (caller frees) or 0 with GetLastError set. */
static WCHAR *read_text(LPCWSTR path, unsigned *chars)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0, OPEN_EXISTING, 0, 0);
    LARGE_INTEGER size;
    BYTE *raw;
    WCHAR *w;
    DWORD got = 0;
    int n;
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!GetFileSizeEx(h, &size) || size.QuadPart > INI_MAX_BYTES) { CloseHandle(h); shz_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    raw = RtlAllocateHeap(ShzProcessHeap(), 0, (SIZE_T)size.QuadPart + 2);
    w = RtlAllocateHeap(ShzProcessHeap(), 0, ((SIZE_T)size.QuadPart + 2) * sizeof(WCHAR));
    if (!raw || !w || !ReadFile(h, raw, (DWORD)size.QuadPart, &got, 0)) {
        CloseHandle(h);
        if (raw) RtlFreeHeap(ShzProcessHeap(), 0, raw);
        if (w) RtlFreeHeap(ShzProcessHeap(), 0, w);
        shz_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    CloseHandle(h);
    if (got >= 2 && raw[0] == 0xff && raw[1] == 0xfe) {  /* UTF-16LE */
        n = (int)(got - 2) / 2;
        memcpy(w, raw + 2, (size_t)n * sizeof(WCHAR));
    } else {
        const BYTE *p = raw;
        DWORD len = got;
        if (len >= 3 && p[0] == 0xef && p[1] == 0xbb && p[2] == 0xbf) { p += 3; len -= 3; }
        n = len ? MultiByteToWideChar(CP_UTF8, 0, (LPCCH)p, (int)len, w, (int)len + 1) : 0;
    }
    RtlFreeHeap(ShzProcessHeap(), 0, raw);
    *chars = (unsigned)n;
    return w;
}

K32API DWORD WINAPI GetPrivateProfileStringW(LPCWSTR app, LPCWSTR key, LPCWSTR def, LPWSTR out, DWORD size, LPCWSTR file)
{
    static const WCHAR winini[] = { 'w', 'i', 'n', '.', 'i', 'n', 'i', 0 };
    WCHAR path[MAX_PATH];
    const WCHAR *f = file ? file : winini, *p;
    WCHAR *text;
    unsigned chars = 0;
    int found = 0;
    DWORD r;
    if (!out || !size) return 0;
    for (p = f; *p && *p != '\\' && *p != '/' && *p != ':'; ++p) { }
    if (!*p) {                                            /* no path: the Windows directory */
        UINT n = GetWindowsDirectoryW(path, MAX_PATH);
        size_t fl = k32_wlen(f);
        if (!n || n + 1 + fl >= MAX_PATH) { shz_set_last_error(ERROR_FILENAME_EXCED_RANGE); out[0] = 0; return 0; }
        path[n] = '\\';
        memcpy(path + n + 1, f, (fl + 1) * sizeof(WCHAR));
        f = path;
    }
    text = read_text(f, &chars);
    r = ini_get_string((const ini_w *)(text ? text : (WCHAR *)L""), text ? chars : 0, (const ini_w *)app, (const ini_w *)key,
                       (const ini_w *)def, (ini_w *)out, size, &found);
    if (text) RtlFreeHeap(ShzProcessHeap(), 0, text);
    shz_set_last_error(found ? 0 : ERROR_FILE_NOT_FOUND);  /* documented: a missing file, section or key reports ERROR_FILE_NOT_FOUND */
    return r;
}

/* ---------------------------------------------------------------- the other readers */
static WCHAR *wide_of(const char *a)
{
    int n;
    WCHAR *w;
    if (!a) return 0;
    n = MultiByteToWideChar(CP_UTF8, 0, a, -1, 0, 0);
    w = n > 0 ? RtlAllocateHeap(ShzProcessHeap(), 0, (SIZE_T)n * sizeof(WCHAR)) : 0;
    if (w) MultiByteToWideChar(CP_UTF8, 0, a, -1, w, n);
    return w;
}
static void wide_free(WCHAR *w) { if (w) RtlFreeHeap(ShzProcessHeap(), 0, w); }

static UINT parse_profile_int(const WCHAR *s)
{
    UINT v = 0;
    int neg = 0, base = 10;
    while (*s == ' ' || *s == '\t') ++s;
    if (*s == '-' || *s == '+') neg = *s++ == '-';
    if (s[0] == '0' && (s[1] | 32) == 'x') { base = 16; s += 2; }
    for (;; ++s) {
        int d = *s >= '0' && *s <= '9' ? *s - '0' : base == 16 && (*s | 32) >= 'a' && (*s | 32) <= 'f' ? (*s | 32) - 'a' + 10 : -1;
        if (d < 0) break;
        v = v * (UINT)base + (UINT)d;
    }
    return neg ? 0u - v : v;
}

K32API UINT WINAPI GetPrivateProfileIntW(LPCWSTR app, LPCWSTR key, INT def, LPCWSTR file)
{
    WCHAR value[64];
    static const WCHAR none[] = { 1, 0 };                     /* a value no file line can hold */
    if (!app || !key) return (UINT)def;
    GetPrivateProfileStringW(app, key, none, value, 64, file);
    return value[0] == 1 ? (UINT)def : parse_profile_int(value);
}

K32API UINT WINAPI GetPrivateProfileIntA(LPCSTR app, LPCSTR key, INT def, LPCSTR file)
{
    WCHAR *a = wide_of(app), *k = wide_of(key), *f = wide_of(file);
    const UINT r = GetPrivateProfileIntW(a, k, def, f);
    wide_free(a); wide_free(k); wide_free(f);
    return r;
}

K32API DWORD WINAPI GetPrivateProfileStringA(LPCSTR app, LPCSTR key, LPCSTR def, LPSTR out, DWORD size, LPCSTR file)
{
    WCHAR *a = wide_of(app), *k = wide_of(key), *d = wide_of(def), *f = wide_of(file), *w;
    DWORD n, r = 0;
    int got;
    if (!out || !size) { wide_free(a); wide_free(k); wide_free(d); wide_free(f); return 0; }
    w = RtlAllocateHeap(ShzProcessHeap(), 0, ((SIZE_T)size + 2) * sizeof(WCHAR));
    if (w) {
        const int list = !app || !key;                        /* a double-NUL list keeps its inner NULs */
        n = GetPrivateProfileStringW(a, k, d, w, size, f);
        got = n || list ? WideCharToMultiByte(CP_UTF8, 0, w, (int)n + 1, out, (int)size, 0, 0) : 0;
        if (got > 0) r = (DWORD)got - 1;
        else if (!n) out[0] = 0;
        else {                                                /* the multibyte text does not fit: cut it */
            out[size - 1] = 0;
            if (list && size > 1) out[size - 2] = 0;
            r = size - (list ? 2 : 1);
        }
    } else out[0] = 0;
    wide_free(w); wide_free(a); wide_free(k); wide_free(d); wide_free(f);
    return r;
}

K32API DWORD WINAPI GetPrivateProfileSectionNamesW(LPWSTR out, DWORD size, LPCWSTR file)
{
    return GetPrivateProfileStringW(0, 0, 0, out, size, file);
}
K32API DWORD WINAPI GetPrivateProfileSectionNamesA(LPSTR out, DWORD size, LPCSTR file)
{
    return GetPrivateProfileStringA(0, 0, 0, out, size, file);
}

/* ---------------------------------------------------------------- writing */
static BOOL profile_path(LPCWSTR file, WCHAR *path)
{
    static const WCHAR winini[] = { 'w', 'i', 'n', '.', 'i', 'n', 'i', 0 };
    const WCHAR *f = file ? file : winini, *p;
    const size_t fl = k32_wlen(f);
    UINT n = 0;
    for (p = f; *p && *p != '\\' && *p != '/' && *p != ':'; ++p) { }
    if (!*p) {
        n = GetWindowsDirectoryW(path, MAX_PATH);
        if (!n || n + 1 >= MAX_PATH) return FALSE;
        path[n++] = '\\';
    }
    if (n + fl >= MAX_PATH) return FALSE;
    memcpy(path + n, f, (fl + 1) * sizeof(WCHAR));
    return TRUE;
}

/* The file is rewritten beside itself and renamed over the original, so a failed write leaves the old contents. */
static BOOL replace_file(const WCHAR *path, const void *bytes, DWORD len)
{
    static const WCHAR suffix[] = { '.', '~', 'w', 'r', 0 };
    WCHAR tmp[MAX_PATH + 8];
    const size_t n = k32_wlen(path);
    HANDLE h;
    DWORD put = 0;
    BOOL ok;
    memcpy(tmp, path, n * sizeof(WCHAR));
    memcpy(tmp + n, suffix, sizeof suffix);
    h = CreateFileW(tmp, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    ok = WriteFile(h, bytes, len, &put, 0) && put == len && FlushFileBuffers(h);
    CloseHandle(h);
    if (ok) ok = MoveFileExW(tmp, path, MOVEFILE_REPLACE_EXISTING);
    if (!ok) { const DWORD e = GetLastError(); DeleteFileW(tmp); shz_set_last_error(e); }
    return ok;
}

static SRWLOCK g_profile_lock = SRWLOCK_INIT;

static int file_is_utf16(const WCHAR *path)
{
    BYTE head[2] = { 0, 0 };
    DWORD got = 0;
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_EXISTING, 0, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    ReadFile(h, head, 2, &got, 0);
    CloseHandle(h);
    return got == 2 && head[0] == 0xff && head[1] == 0xfe;
}

K32API BOOL WINAPI WritePrivateProfileStringW(LPCWSTR app, LPCWSTR key, LPCWSTR value, LPCWSTR file)
{
    WCHAR path[MAX_PATH], *text, *out;
    unsigned chars = 0, cap, n;
    int utf16;
    BOOL ok = FALSE;
    if (!app) return TRUE;                                    /* a request to flush the cache: there is none */
    if (!profile_path(file, path)) { shz_set_last_error(ERROR_FILENAME_EXCED_RANGE); return FALSE; }
    AcquireSRWLockExclusive(&g_profile_lock);
    utf16 = file_is_utf16(path);
    text = read_text(path, &chars);
    if (!text && GetLastError() != ERROR_FILE_NOT_FOUND) { ReleaseSRWLockExclusive(&g_profile_lock); return FALSE; }
    cap = chars + (unsigned)(k32_wlen(app) + (key ? k32_wlen(key) : 0) + (value ? k32_wlen(value) : 0)) + 16;
    out = RtlAllocateHeap(ShzProcessHeap(), 0, ((SIZE_T)cap + 1) * sizeof(WCHAR));
    n = out ? ini_set_string((const ini_w *)(text ? text : (WCHAR *)L""), text ? chars : 0, (const ini_w *)app, (const ini_w *)key,
                             (const ini_w *)value, (ini_w *)(out + 1), cap) : INI_NO_ROOM;
    if (n == INI_NO_ROOM) shz_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
    else if (utf16) {
        out[0] = 0xfeff;
        ok = replace_file(path, out, (n + 1) * sizeof(WCHAR));
    } else {
        const int bytes = n ? WideCharToMultiByte(CP_UTF8, 0, out + 1, (int)n, 0, 0, 0, 0) : 0;
        char *u = RtlAllocateHeap(ShzProcessHeap(), 0, (SIZE_T)bytes + 1);
        if (u) {
            if (bytes) WideCharToMultiByte(CP_UTF8, 0, out + 1, (int)n, u, bytes, 0, 0);
            ok = replace_file(path, u, (DWORD)bytes);
            RtlFreeHeap(ShzProcessHeap(), 0, u);
        } else shz_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
    }
    if (out) RtlFreeHeap(ShzProcessHeap(), 0, out);
    if (text) RtlFreeHeap(ShzProcessHeap(), 0, text);
    ReleaseSRWLockExclusive(&g_profile_lock);
    return ok;
}

K32API BOOL WINAPI WritePrivateProfileStringA(LPCSTR app, LPCSTR key, LPCSTR value, LPCSTR file)
{
    WCHAR *a = wide_of(app), *k = wide_of(key), *v = wide_of(value), *f = wide_of(file);
    const BOOL r = WritePrivateProfileStringW(a, k, v, f);
    const DWORD e = GetLastError();
    wide_free(a); wide_free(k); wide_free(v); wide_free(f);
    shz_set_last_error(e);
    return r;
}
