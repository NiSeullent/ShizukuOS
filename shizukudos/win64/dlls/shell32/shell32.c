/* SPDX-License-Identifier: GPL-2.0-only
 * shell32.dll - the parts of the shell API that do not need a shell, a desktop or a user profile:
 *   CommandLineToArgvW   the documented command-line splitting rules (see below)
 *   SHGetMalloc          the shell's allocator is the COM task allocator (ole32 CoGetMalloc(MEMCTX_TASK))
 *   Set/GetCurrentProcessExplicitAppUserModelID   a per-process string that is stored and read back (there is no taskbar
 *                        that would use it)
 *   SHGetFolderPathW, SHGetSpecialFolderPathW, SHGetKnownFolderPath   Windows, System and the signed-in account's own
 *                        folders under %USERPROFILE% (Desktop, Documents, Downloads, Music, Pictures, Videos,
 *                        AppData\Roaming and Local). Other folders (Program Files, ProgramData, ...) do not exist here and
 *                        are reported as not found (HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)). No ShellExecute*,
 *                        file-info, icon, notification-area or drag-and-drop functions exist in this file.
 *
 * CommandLineToArgvW rules (MSDN, "Parsing C++ command-line arguments" as applied by shell32): the first argument is the
 * program name, ended by the next quote if it starts with a quote (no escape processing), else by the next blank. Later
 * arguments are separated by blanks/tabs outside quotes; 2n backslashes before a quote give n backslashes and toggle
 * quoting; 2n+1 backslashes before a quote give n backslashes and a literal quote; backslashes not followed by a quote are
 * literal. The one rule MSDN does not spell out for shell32 -- a doubled quote inside a quoted section -- follows the C
 * runtime's (a literal quote, quoting continues). An empty command line yields the path of the
 * current executable as the only argument. The result is one LocalAlloc block (release with LocalFree).
 */
#include "nt.h"
#include <string.h>

extern LPVOID WINAPI CoTaskMemAlloc(SIZE_T);
extern HRESULT WINAPI CoGetMalloc(DWORD, LPVOID *);

static int is_blank(WCHAR c) { return c == ' ' || c == '\t'; }

/* Two-pass parser: with d == NULL it only measures. Returns argc; *chars = characters written incl. NULs. */
static int parse(const WCHAR *s, WCHAR *d, LPWSTR *argv, size_t *chars)
{
    int argc = 1;
    size_t n = 0;
#define EMIT(c) do { if (d) d[n] = (WCHAR)(c); ++n; } while (0)
    while (is_blank(*s)) ++s;
    if (argv) argv[0] = d + n;
    if (*s == '"') {                                          /* the program name ends at the next quote, whatever precedes it */
        ++s;
        while (*s) {
            if (*s == '"') { ++s; break; }
            EMIT(*s);
            ++s;
        }
    } else {
        while (*s && !is_blank(*s)) { EMIT(*s); ++s; }
    }
    EMIT(0);
    for (;;) {
        int in_quotes = 0;
        while (is_blank(*s)) ++s;
        if (!*s) break;
        if (argv) argv[argc] = d + n;
        ++argc;
        for (;;) {                                            /* one argument */
            int copy = 1;
            unsigned bs = 0;
            while (*s == '\\') { ++s; ++bs; }
            if (*s == '"') {
                if ((bs & 1) == 0) {                          /* 2n backslashes: n backslashes, and the quote toggles quoting */
                    if (in_quotes && s[1] == '"') ++s;        /* "" inside a quoted section: one literal quote, still quoted */
                    else { copy = 0; in_quotes = !in_quotes; }
                }                                             /* 2n+1 backslashes: n backslashes and a literal quote */
                bs /= 2;
            }
            while (bs--) EMIT('\\');
            if (!*s || (!in_quotes && is_blank(*s))) break;
            if (copy) EMIT(*s);
            ++s;
        }
        EMIT(0);
    }
#undef EMIT
    *chars = n;
    return argc;
}

DLLAPI LPWSTR *WINAPI CommandLineToArgvW(LPCWSTR cmd, int *numargs)
{
    LPWSTR *argv;
    size_t chars;
    int argc;
    if (!numargs || !cmd) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (!*cmd) {                                              /* documented: an empty string gives the executable's path */
        DWORD cap = MAX_PATH, len;
        for (;;) {
            argv = LocalAlloc(LMEM_FIXED, 2 * sizeof(LPWSTR) + cap * sizeof(WCHAR));
            if (!argv) return 0;
            len = GetModuleFileNameW(0, (LPWSTR)(argv + 2), cap);
            if (!len) { LocalFree(argv); return 0; }
            if (len < cap) break;
            LocalFree(argv);
            cap *= 2;
        }
        argv[0] = (LPWSTR)(argv + 2);
        argv[1] = 0;
        *numargs = 1;
        return argv;
    }
    argc = parse(cmd, 0, 0, &chars);
    argv = LocalAlloc(LMEM_FIXED, ((size_t)argc + 1) * sizeof(LPWSTR) + chars * sizeof(WCHAR));
    if (!argv) return 0;
    parse(cmd, (WCHAR *)(argv + argc + 1), argv, &chars);
    argv[argc] = 0;
    *numargs = argc;
    return argv;
}

/* ---- special folders: Windows, System and the signed-in account's own folders ---- */
#define CSIDL_FLAG_CREATE_F 0x8000                              /* KF_FLAG_CREATE has the same value */
#define CSIDL_FLAG_DONT_VERIFY_ 0x4000
#define HR_NOT_FOUND ((HRESULT)0x80070002)                      /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) */

enum { DIR_WINDOWS, DIR_SYSTEM, DIR_PROFILE };

static const struct folder {
    GUID id;
    int csidl;                                                  /* -1: the folder has no CSIDL */
    int base;
    const WCHAR *below;                                         /* under the profile */
} folders[] = {
    { { 0x625b53c3, 0xab48, 0x4ec1, { 0xba, 0x1f, 0xa1, 0xef, 0x41, 0x46, 0xfc, 0x19 } }, 0x0b, DIR_PROFILE, L"\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu" },
    { { 0xa77f5d77, 0x2e2b, 0x44c3, { 0xa6, 0xa2, 0xab, 0xa6, 0x01, 0x05, 0x4a, 0x51 } }, 0x02, DIR_PROFILE, L"\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs" },
    { { 0xb97d20bb, 0xf46a, 0x4c97, { 0xba, 0x10, 0x5e, 0x36, 0x08, 0x43, 0x08, 0x54 } }, 0x07, DIR_PROFILE, L"\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup" },
    { { 0xf38bf404, 0x1d43, 0x42f2, { 0x93, 0x05, 0x67, 0xde, 0x0b, 0x28, 0xfc, 0x23 } }, 0x24, DIR_WINDOWS, L"" },
    { { 0x1ac14e77, 0x02e7, 0x4e5d, { 0xb7, 0x44, 0x2e, 0xb1, 0xae, 0x51, 0x98, 0xb7 } }, 0x25, DIR_SYSTEM, L"" },
    { { 0x5e6c858f, 0x0e22, 0x4760, { 0x9a, 0xfe, 0xea, 0x33, 0x17, 0xb6, 0x71, 0x73 } }, 0x28, DIR_PROFILE, L"" },
    { { 0xb4bfcc3a, 0xdb2c, 0x424c, { 0xb0, 0x29, 0x7f, 0xe9, 0x9a, 0x87, 0xc6, 0x41 } }, 0x10, DIR_PROFILE, L"\\Desktop" },
    { { 0xb4bfcc3a, 0xdb2c, 0x424c, { 0xb0, 0x29, 0x7f, 0xe9, 0x9a, 0x87, 0xc6, 0x41 } }, 0x00, DIR_PROFILE, L"\\Desktop" },
    { { 0xfdd39ad0, 0x238f, 0x46af, { 0xad, 0xb4, 0x6c, 0x85, 0x48, 0x03, 0x69, 0xc7 } }, 0x05, DIR_PROFILE, L"\\Documents" },
    { { 0x374de290, 0x123f, 0x4565, { 0x91, 0x64, 0x39, 0xc4, 0x92, 0x5e, 0x46, 0x7b } }, -1, DIR_PROFILE, L"\\Downloads" },
    { { 0x4bd8d571, 0x6d19, 0x48d3, { 0xbe, 0x97, 0x42, 0x22, 0x20, 0x08, 0x0e, 0x43 } }, 0x0d, DIR_PROFILE, L"\\Music" },
    { { 0x33e28130, 0x4e1e, 0x4676, { 0x83, 0x5a, 0x98, 0x39, 0x5c, 0x3b, 0xc3, 0xbb } }, 0x27, DIR_PROFILE, L"\\Pictures" },
    { { 0xb7bede81, 0xdf94, 0x4682, { 0xa7, 0xd8, 0x57, 0xa5, 0x26, 0x20, 0xb8, 0x6f } }, -1, DIR_PROFILE, L"\\Pictures\\Screenshots" },
    { { 0x18989b1d, 0x99b5, 0x455b, { 0x84, 0x1c, 0xab, 0x7c, 0x74, 0xe4, 0xdd, 0xfc } }, 0x0e, DIR_PROFILE, L"\\Videos" },
    { { 0x3eb685db, 0x65f9, 0x4cf6, { 0xa0, 0x3a, 0xe3, 0xef, 0x65, 0x72, 0x9f, 0x3d } }, 0x1a, DIR_PROFILE, L"\\AppData\\Roaming" },
    { { 0xf1b32785, 0x6fba, 0x4fcf, { 0x9d, 0x55, 0x7b, 0x8e, 0x7f, 0x15, 0x70, 0x91 } }, 0x1c, DIR_PROFILE, L"\\AppData\\Local" },
};
#define FOLDERS (sizeof folders / sizeof *folders)

static int make_directory(const WCHAR *path)
{
    DWORD a = GetFileAttributesW(path);
    if (a != INVALID_FILE_ATTRIBUTES) return (a & FILE_ATTRIBUTE_DIRECTORY) != 0;
    return CreateDirectoryW(path, 0) != 0;
}

static HRESULT folder_path(const struct folder *f, DWORD flags, WCHAR out[MAX_PATH])
{
    UINT n = 0;
    size_t i, k;
    out[0] = 0;
    if (!f) return HR_NOT_FOUND;
    if (f->base == DIR_WINDOWS) n = GetWindowsDirectoryW(out, MAX_PATH);
    else if (f->base == DIR_SYSTEM) n = GetSystemDirectoryW(out, MAX_PATH);
    else {
        /* A process without a signed-in account has no profile, or the root as one. */
        n = GetEnvironmentVariableW(L"USERPROFILE", out, MAX_PATH);
        if (n <= 3) n = 0;
    }
    if (!n || n >= MAX_PATH) { out[0] = 0; return HR_NOT_FOUND; }
    for (k = 0; f->below[k]; ++k) {
        if (n + k + 1 >= MAX_PATH) { out[0] = 0; return HR_NOT_FOUND; }
        out[n + k] = f->below[k];
    }
    out[n + k] = 0;
    if (flags & CSIDL_FLAG_CREATE_F) {
        for (i = n + 1; i <= n + k; ++i) {                      /* the profile exists; make what is below it */
            WCHAR c = out[i];
            if (c && c != '\\') continue;
            out[i] = 0;
            if (!make_directory(out)) { out[0] = 0; return HR_NOT_FOUND; }
            out[i] = c;
        }
    } else if (!(flags & CSIDL_FLAG_DONT_VERIFY_)) {
        DWORD a = GetFileAttributesW(out);
        if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY)) { out[0] = 0; return HR_NOT_FOUND; }
    }
    return S_OK;
}

static const struct folder *folder_by_csidl(int csidl)
{
    size_t i;
    for (i = 0; i < FOLDERS; ++i)
        if (folders[i].csidl == (csidl & 0xff)) return &folders[i];
    return 0;
}

DLLAPI HRESULT WINAPI SHGetFolderPathW(HWND hwnd, int csidl, HANDLE token, DWORD flags, LPWSTR path)
{
    (void)hwnd; (void)token; (void)flags;
    if (!path) return E_INVALIDARG;
    return folder_path(folder_by_csidl(csidl), (DWORD)csidl & (CSIDL_FLAG_CREATE_F | CSIDL_FLAG_DONT_VERIFY_), path);
}

DLLAPI BOOL WINAPI SHGetSpecialFolderPathW(HWND hwnd, LPWSTR path, int csidl, BOOL create)
{
    return SUCCEEDED(SHGetFolderPathW(hwnd, csidl | (create ? CSIDL_FLAG_CREATE_F : 0), 0, 0, path));
}

DLLAPI HRESULT WINAPI SHGetKnownFolderPath(const GUID *id, DWORD flags, HANDLE token, PWSTR *out)
{
    WCHAR tmp[MAX_PATH], *p;
    const struct folder *f = 0;
    HRESULT hr;
    size_t i, n = 0;
    (void)token;
    if (!out) return E_INVALIDARG;
    *out = 0;
    if (!id) return E_INVALIDARG;
    for (i = 0; i < FOLDERS && !f; ++i)
        if (!memcmp(id, &folders[i].id, sizeof(GUID))) f = &folders[i];
    hr = folder_path(f, flags, tmp);
    if (FAILED(hr)) return hr;
    while (tmp[n]) ++n;
    p = CoTaskMemAlloc((n + 1) * sizeof(WCHAR));
    if (!p) return E_OUTOFMEMORY;
    memcpy(p, tmp, (n + 1) * sizeof(WCHAR));
    *out = p;                                                  /* released with CoTaskMemFree */
    return S_OK;
}

DLLAPI HRESULT WINAPI SHGetMalloc(LPVOID *out) { return CoGetMalloc(1 /* MEMCTX_TASK */, out); }

/* ---- explicit AppUserModelID ---- */
static WCHAR g_appid[129];
static int g_appid_set;

DLLAPI HRESULT WINAPI SetCurrentProcessExplicitAppUserModelID(PCWSTR id)
{
    size_t n = 0;
    if (!id) return E_INVALIDARG;
    while (id[n] && n < 129) ++n;
    if (!n || n > 128) return E_INVALIDARG;                    /* documented limit: 128 characters */
    memcpy(g_appid, id, (n + 1) * sizeof(WCHAR));
    g_appid_set = 1;
    return S_OK;
}

DLLAPI HRESULT WINAPI GetCurrentProcessExplicitAppUserModelID(PWSTR *out)
{
    size_t n = 0;
    WCHAR *p;
    if (!out) return E_INVALIDARG;
    *out = 0;
    if (!g_appid_set) return E_FAIL;                           /* nothing was set explicitly */
    while (g_appid[n]) ++n;
    p = CoTaskMemAlloc((n + 1) * sizeof(WCHAR));
    if (!p) return E_OUTOFMEMORY;
    memcpy(p, g_appid, (n + 1) * sizeof(WCHAR));
    *out = p;                                                  /* the caller frees it with CoTaskMemFree */
    return S_OK;
}
