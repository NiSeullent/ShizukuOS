/* SPDX-License-Identifier: GPL-2.0-only
 * kernel32.dll: functions that ordinary desktop programs import and the other files did not provide: atoms, version and
 * DOS-time helpers, ANSI forms (the thread list of a toolhelp snapshot lives in k32_procinfo.c). Where the system has no
 * such facility (activation contexts, a speaker, process snapshots, file streams) the call fails with an error Windows
 * itself would report, never with a pretended success. */
#include "k32.h"
#include "nt_ipc.h"
#ifndef LF_FACESIZE
#define LF_FACESIZE 32                                /* wincon.h needs it and wingdi.h is not included */
#endif
#include <wincon.h>

static BOOL fail_with(DWORD e) { shz_set_last_error(e); return FALSE; }

static WCHAR *wide_dup(const char *a)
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

/* ---------------------------------------------------------------- the ANSI code page is UTF-8: no DBCS lead bytes */
K32API BOOL WINAPI IsDBCSLeadByte(BYTE c) { (void)c; return FALSE; }
K32API BOOL WINAPI IsDBCSLeadByteEx(UINT cp, BYTE c) { (void)cp; (void)c; return FALSE; }
K32API VOID WINAPI SetFileApisToOEM(VOID) { }                    /* the OEM code page is UTF-8 as well */
K32API VOID WINAPI SetFileApisToANSI(VOID) { }

K32API BOOL WINAPI SetCurrentDirectoryA(LPCSTR dir)
{
    WCHAR *w = wide_dup(dir);
    BOOL r;
    if (!w) return fail_with(ERROR_PATH_NOT_FOUND);
    r = SetCurrentDirectoryW(w);
    wide_free(w);
    return r;
}

/* ---------------------------------------------------------------- versions */
K32API DWORD WINAPI GetVersion(VOID)
{
    OSVERSIONINFOW v;
    v.dwOSVersionInfoSize = sizeof v;
    if (!GetVersionExW(&v)) return 0;
    return (v.dwMajorVersion & 0xff) | ((v.dwMinorVersion & 0xff) << 8) | ((v.dwBuildNumber & 0x7fff) << 16);
}

K32API BOOL WINAPI VerifyVersionInfoA(LPOSVERSIONINFOEXA a, DWORD type, DWORDLONG mask)
{
    OSVERSIONINFOEXW w;
    if (!a) return fail_with(ERROR_BAD_ARGUMENTS);
    memset(&w, 0, sizeof w);
    w.dwOSVersionInfoSize = sizeof w;
    w.dwMajorVersion = a->dwMajorVersion; w.dwMinorVersion = a->dwMinorVersion;
    w.dwBuildNumber = a->dwBuildNumber; w.dwPlatformId = a->dwPlatformId;
    w.wServicePackMajor = a->wServicePackMajor; w.wServicePackMinor = a->wServicePackMinor;
    w.wSuiteMask = a->wSuiteMask; w.wProductType = a->wProductType;
    return VerifyVersionInfoW(&w, type, mask);
}

/* ---------------------------------------------------------------- DOS date and time (no time zone conversion) */
K32API BOOL WINAPI DosDateTimeToFileTime(WORD date, WORD time, LPFILETIME ft)
{
    SYSTEMTIME st;
    memset(&st, 0, sizeof st);
    st.wYear = (WORD)(1980 + (date >> 9));
    st.wMonth = (WORD)((date >> 5) & 15);
    st.wDay = (WORD)(date & 31);
    st.wHour = (WORD)(time >> 11);
    st.wMinute = (WORD)((time >> 5) & 63);
    st.wSecond = (WORD)((time & 31) * 2);
    if (!ft) return fail_with(ERROR_INVALID_PARAMETER);
    return SystemTimeToFileTime(&st, ft);
}

K32API BOOL WINAPI FileTimeToDosDateTime(const FILETIME *ft, LPWORD date, LPWORD time)
{
    SYSTEMTIME st;
    if (!ft || !date || !time) return fail_with(ERROR_INVALID_PARAMETER);
    if (!FileTimeToSystemTime(ft, &st)) return FALSE;
    if (st.wYear < 1980 || st.wYear > 2107) return fail_with(ERROR_INVALID_PARAMETER);
    *date = (WORD)(((st.wYear - 1980) << 9) | (st.wMonth << 5) | st.wDay);
    *time = (WORD)((st.wHour << 11) | (st.wMinute << 5) | (st.wSecond / 2));
    return TRUE;
}

/* ---------------------------------------------------------------- atoms
 * Two tables (global and local), string atoms 0xC000-0xFFFF with reference counts, integer atoms below 0xC000. The
 * global table is this process's own: Kernel64 has no shared one, so another process does not see these atoms. */
#define ATOM_SLOTS 1024
typedef struct { WCHAR *name; unsigned refs; } atom_slot_t;
static atom_slot_t g_atoms[2][ATOM_SLOTS];
static SRWLOCK g_atom_lock = SRWLOCK_INIT;

/* An integer atom: an ordinal below 0xC000 passed as the pointer, or the text "#1234". */
static int int_atom(LPCWSTR name, ATOM *out)
{
    if (((ULONG_PTR)name >> 16) == 0) { *out = (ATOM)(ULONG_PTR)name; return 1; }
    if (name[0] == '#') {
        const WCHAR *p = name + 1;
        ULONG v = 0;
        for (; *p >= '0' && *p <= '9'; ++p) { v = v * 10 + (ULONG)(*p - '0'); if (v > 0xffff) return 0; }
        if (*p || p == name + 1) return 0;
        *out = (ATOM)v;
        return 1;
    }
    return 0;
}

static ATOM atom_add(int table, LPCWSTR name, int create)
{
    ATOM a = 0;
    int i, empty = -1;
    size_t len;
    if (int_atom(name, &a)) {
        if (!a || a >= 0xC000) { shz_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        return a;
    }
    len = k32_wlen(name);
    if (!len || len > 255) { shz_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    AcquireSRWLockExclusive(&g_atom_lock);
    for (i = 0; i < ATOM_SLOTS; ++i) {
        atom_slot_t *s = &g_atoms[table][i];
        if (!s->name) { if (empty < 0) empty = i; continue; }
        if (CompareStringOrdinal(s->name, -1, name, -1, TRUE) == CSTR_EQUAL) {
            if (create) ++s->refs;
            a = (ATOM)(0xC000 + i);
            break;
        }
    }
    if (!a && create && empty >= 0) {
        WCHAR *copy = RtlAllocateHeap(ShzProcessHeap(), 0, (len + 1) * sizeof(WCHAR));
        if (copy) {
            memcpy(copy, name, (len + 1) * sizeof(WCHAR));
            g_atoms[table][empty].name = copy;
            g_atoms[table][empty].refs = 1;
            a = (ATOM)(0xC000 + empty);
        }
    }
    ReleaseSRWLockExclusive(&g_atom_lock);
    if (!a) shz_set_last_error(create ? ERROR_NOT_ENOUGH_MEMORY : ERROR_FILE_NOT_FOUND);
    return a;
}

static ATOM atom_delete(int table, ATOM a)
{
    ATOM r = 0;
    if (a < 0xC000) return 0;
    if (a - 0xC000 >= ATOM_SLOTS) { shz_set_last_error(ERROR_INVALID_HANDLE); return a; }
    AcquireSRWLockExclusive(&g_atom_lock);
    {
        atom_slot_t *s = &g_atoms[table][a - 0xC000];
        if (!s->name) { shz_set_last_error(ERROR_INVALID_HANDLE); r = a; }
        else if (!--s->refs) { RtlFreeHeap(ShzProcessHeap(), 0, s->name); s->name = 0; }
    }
    ReleaseSRWLockExclusive(&g_atom_lock);
    return r;
}

static UINT atom_name(int table, ATOM a, LPWSTR out, int cap)
{
    UINT n = 0;
    if (!out || cap <= 0) { shz_set_last_error(ERROR_MORE_DATA); return 0; }
    if (a && a < 0xC000) {
        WCHAR digits[8];
        int i = 0, k = 0;
        ULONG v = a;
        do { digits[i++] = (WCHAR)('0' + v % 10); v /= 10; } while (v);
        if (k + 1 < cap) out[k++] = '#';
        while (i && k + 1 < cap) out[k++] = digits[--i];
        out[k] = 0;
        return (UINT)k;
    }
    if (a < 0xC000 || a - 0xC000 >= ATOM_SLOTS) { shz_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    AcquireSRWLockShared(&g_atom_lock);
    {
        const WCHAR *s = g_atoms[table][a - 0xC000].name;
        if (s) {
            while (s[n] && n + 1 < (UINT)cap) { out[n] = s[n]; ++n; }
            out[n] = 0;
        }
    }
    ReleaseSRWLockShared(&g_atom_lock);
    if (!n) shz_set_last_error(ERROR_INVALID_HANDLE);
    return n;
}

static ATOM atom_add_a(int table, LPCSTR name, int create)
{
    WCHAR *w;
    ATOM a;
    if (((ULONG_PTR)name >> 16) == 0) return atom_add(table, (LPCWSTR)name, create);
    w = wide_dup(name);
    a = w ? atom_add(table, w, create) : 0;
    wide_free(w);
    return a;
}

static UINT atom_name_a(int table, ATOM a, LPSTR out, int cap)
{
    WCHAR w[256];
    int n;
    if (!out || cap <= 0) { shz_set_last_error(ERROR_MORE_DATA); return 0; }
    if (!atom_name(table, a, w, 256)) return 0;
    n = WideCharToMultiByte(CP_UTF8, 0, w, -1, out, cap, 0, 0);
    if (n <= 0) { out[cap - 1] = 0; return (UINT)cap - 1; }
    return (UINT)n - 1;
}

K32API ATOM WINAPI GlobalAddAtomW(LPCWSTR name) { return atom_add(0, name, 1); }
K32API ATOM WINAPI GlobalAddAtomA(LPCSTR name) { return atom_add_a(0, name, 1); }
K32API ATOM WINAPI GlobalFindAtomW(LPCWSTR name) { return atom_add(0, name, 0); }
K32API ATOM WINAPI GlobalFindAtomA(LPCSTR name) { return atom_add_a(0, name, 0); }
K32API ATOM WINAPI GlobalDeleteAtom(ATOM a) { return atom_delete(0, a); }
K32API UINT WINAPI GlobalGetAtomNameW(ATOM a, LPWSTR out, int cap) { return atom_name(0, a, out, cap); }
K32API UINT WINAPI GlobalGetAtomNameA(ATOM a, LPSTR out, int cap) { return atom_name_a(0, a, out, cap); }
K32API ATOM WINAPI AddAtomW(LPCWSTR name) { return atom_add(1, name, 1); }
K32API ATOM WINAPI AddAtomA(LPCSTR name) { return atom_add_a(1, name, 1); }
K32API ATOM WINAPI FindAtomW(LPCWSTR name) { return atom_add(1, name, 0); }
K32API ATOM WINAPI FindAtomA(LPCSTR name) { return atom_add_a(1, name, 0); }
K32API ATOM WINAPI DeleteAtom(ATOM a) { return atom_delete(1, a); }
K32API UINT WINAPI GetAtomNameW(ATOM a, LPWSTR out, int cap) { return atom_name(1, a, out, cap); }
K32API UINT WINAPI GetAtomNameA(ATOM a, LPSTR out, int cap) { return atom_name_a(1, a, out, cap); }
K32API BOOL WINAPI InitAtomTable(DWORD size) { (void)size; return TRUE; }

/* ---------------------------------------------------------------- environment and console, ANSI */
#undef GetEnvironmentStringsA                             /* mingw maps the A name onto GetEnvironmentStrings */
static LPCH env_block_a(void)
{
    const WCHAR *w = GetEnvironmentStringsW(), *p = w;
    int chars, bytes;
    char *a;
    if (!w) return 0;
    while (*p) p += k32_wlen(p) + 1;
    chars = (int)(p - w) + 1;
    bytes = WideCharToMultiByte(CP_UTF8, 0, w, chars, 0, 0, 0, 0);
    a = bytes > 0 ? RtlAllocateHeap(ShzProcessHeap(), 0, (SIZE_T)bytes) : 0;
    if (!a) { shz_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    WideCharToMultiByte(CP_UTF8, 0, w, chars, a, bytes, 0, 0);
    return a;
}
K32API LPCH WINAPI GetEnvironmentStringsA(VOID) { return env_block_a(); }
/* Windows exports the unsuffixed name as the ANSI form too. */
#undef GetEnvironmentStrings
K32API LPCH WINAPI GetEnvironmentStrings(VOID) { return env_block_a(); }
K32API BOOL WINAPI FreeEnvironmentStringsA(LPCH a)
{
    if (a) RtlFreeHeap(ShzProcessHeap(), 0, a);
    return TRUE;
}

static BOOL console_input_a(HANDLE h, PINPUT_RECORD buf, DWORD len, LPDWORD got, int peek)
{
    DWORD i;
    if (!(peek ? PeekConsoleInputW(h, buf, len, got) : ReadConsoleInputW(h, buf, len, got))) return FALSE;
    for (i = 0; i < *got; ++i)
        if (buf[i].EventType == KEY_EVENT) {
            const WCHAR c = buf[i].Event.KeyEvent.uChar.UnicodeChar;
            buf[i].Event.KeyEvent.uChar.UnicodeChar = 0;
            buf[i].Event.KeyEvent.uChar.AsciiChar = c < 0x80 ? (CHAR)c : '?';     /* one record holds one byte */
        }
    return TRUE;
}
K32API BOOL WINAPI ReadConsoleInputA(HANDLE h, PINPUT_RECORD buf, DWORD len, LPDWORD got) { return console_input_a(h, buf, len, got, 0); }
K32API BOOL WINAPI PeekConsoleInputA(HANDLE h, PINPUT_RECORD buf, DWORD len, LPDWORD got) { return console_input_a(h, buf, len, got, 1); }
K32API BOOL WINAPI VerifyConsoleIoHandle(HANDLE h)
{
    DWORD mode;
    return GetConsoleMode(h, &mode);
}
K32API BOOL WINAPI GenerateConsoleCtrlEvent(DWORD event, DWORD group)
{
    (void)event; (void)group;
    return fail_with(ERROR_NOT_SUPPORTED);                        /* console control events are not delivered */
}
K32API BOOL WINAPI SetConsoleScreenBufferSize(HANDLE h, COORD size)
{
    DWORD mode;
    (void)size;
    if (!GetConsoleMode(h, &mode)) return FALSE;
    return fail_with(ERROR_NOT_SUPPORTED);                        /* the console's size is fixed */
}

/* ---------------------------------------------------------------- threads */
K32API BOOL WINAPI SetThreadContext(HANDLE h, const CONTEXT *ctx)
{
    NTSTATUS st;
    if (!ctx) return fail_with(ERROR_NOACCESS);
    st = NtSetContextThread(h, (PCONTEXT)ctx);
    if (st) return fail_with(RtlNtStatusToDosError(st));
    return TRUE;
}

/* Resources come in one language, so no requested language is applied (the documented result for unknown ones). */
K32API BOOL WINAPI SetThreadPreferredUILanguages(DWORD flags, PCZZWSTR languages, PULONG count)
{
    (void)flags; (void)languages;
    if (count) *count = 0;
    return TRUE;
}

/* ---------------------------------------------------------------- facilities that do not exist */
K32API BOOL WINAPI Beep(DWORD frequency, DWORD duration)
{
    (void)frequency; (void)duration;
    return fail_with(ERROR_NOT_SUPPORTED);                        /* no beeper */
}

K32API BOOL WINAPI GetSystemTimeAdjustment(PDWORD adjustment, PDWORD increment, PBOOL disabled)
{
    if (!adjustment || !increment || !disabled) return fail_with(ERROR_INVALID_PARAMETER);
    *adjustment = *increment = 156250;                            /* 15.625 ms, no periodic adjustment */
    *disabled = TRUE;
    return TRUE;
}

/* File streams: none of the file systems has them; Windows answers this way on FAT. */
K32API HANDLE WINAPI FindFirstStreamW(LPCWSTR name, STREAM_INFO_LEVELS level, LPVOID data, DWORD flags)
{
    (void)name; (void)level; (void)data; (void)flags;
    shz_set_last_error(ERROR_INVALID_PARAMETER);
    return INVALID_HANDLE_VALUE;
}
K32API BOOL WINAPI FindNextStreamW(HANDLE h, LPVOID data) { (void)h; (void)data; return fail_with(ERROR_INVALID_HANDLE); }

/* Process snapshots (PssCaptureSnapshot) return their error code. */
K32API DWORD WINAPI PssCaptureSnapshot(HANDLE process, int flags, DWORD context_flags, HANDLE *snapshot)
{
    (void)process; (void)flags; (void)context_flags;
    if (snapshot) *snapshot = 0;
    return ERROR_NOT_SUPPORTED;
}
K32API DWORD WINAPI PssFreeSnapshot(HANDLE process, HANDLE snapshot) { (void)process; (void)snapshot; return ERROR_INVALID_HANDLE; }
K32API DWORD WINAPI PssQuerySnapshot(HANDLE snapshot, int what, void *buffer, DWORD len)
{
    (void)snapshot; (void)what; (void)buffer; (void)len;
    return ERROR_INVALID_HANDLE;
}

/* Activation contexts (side-by-side manifests) do not exist: every DLL has one version. Creating one fails; activating
 * "no context" succeeds, as it does on Windows. */
K32API HANDLE WINAPI CreateActCtxW(PCACTCTXW ctx)
{
    (void)ctx;
    shz_set_last_error(ERROR_NOT_SUPPORTED);
    return INVALID_HANDLE_VALUE;
}
K32API HANDLE WINAPI CreateActCtxA(PCACTCTXA ctx) { (void)ctx; return CreateActCtxW(0); }
K32API BOOL WINAPI ActivateActCtx(HANDLE ctx, ULONG_PTR *cookie)
{
    if (ctx == INVALID_HANDLE_VALUE || !cookie) return fail_with(ERROR_INVALID_PARAMETER);
    if (ctx) return fail_with(ERROR_INVALID_HANDLE);
    *cookie = 1;
    return TRUE;
}
K32API BOOL WINAPI DeactivateActCtx(DWORD flags, ULONG_PTR cookie) { (void)flags; (void)cookie; return TRUE; }
K32API VOID WINAPI ReleaseActCtx(HANDLE ctx) { (void)ctx; }
K32API VOID WINAPI AddRefActCtx(HANDLE ctx) { (void)ctx; }
K32API BOOL WINAPI GetCurrentActCtx(HANDLE *ctx)
{
    if (!ctx) return fail_with(ERROR_INVALID_PARAMETER);
    *ctx = 0;
    return TRUE;
}

/* ---------------------------------------------------------------- directory change notification handles
 * The handle returned is an event; one overlapped ReadDirectoryChangesW signals it, and FindNextChangeNotification
 * starts the next one. */
typedef struct change_watch {
    struct change_watch *next;
    HANDLE event, dir;
    OVERLAPPED ov;
    DWORD filter;
    BOOL subtree;
    DWORD buffer[1024];
} change_watch_t;
static change_watch_t *g_watches;
static SRWLOCK g_watch_lock = SRWLOCK_INIT;

static BOOL watch_arm(change_watch_t *w)
{
    ResetEvent(w->event);
    memset(&w->ov, 0, sizeof w->ov);
    w->ov.hEvent = w->event;
    return ReadDirectoryChangesW(w->dir, w->buffer, sizeof w->buffer, w->subtree, w->filter, 0, &w->ov, 0);
}

static void watch_free(change_watch_t *w)
{
    if (w->dir && w->dir != INVALID_HANDLE_VALUE) {
        CancelIoEx(w->dir, 0);
        CloseHandle(w->dir);
    }
    if (w->event) CloseHandle(w->event);
    RtlFreeHeap(ShzProcessHeap(), 0, w);
}

K32API HANDLE WINAPI FindFirstChangeNotificationW(LPCWSTR path, BOOL subtree, DWORD filter)
{
    change_watch_t *w = RtlAllocateHeap(ShzProcessHeap(), HEAP_ZERO_MEMORY, sizeof *w);
    DWORD e;
    if (!w) { shz_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    w->subtree = subtree;
    w->filter = filter;
    w->event = CreateEventW(0, TRUE, FALSE, 0);
    w->dir = CreateFileW(path, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0, OPEN_EXISTING,
                         FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, 0);
    if (!w->event || w->dir == INVALID_HANDLE_VALUE || !watch_arm(w)) {
        e = GetLastError();
        watch_free(w);
        shz_set_last_error(e);
        return INVALID_HANDLE_VALUE;
    }
    AcquireSRWLockExclusive(&g_watch_lock);
    w->next = g_watches;
    g_watches = w;
    ReleaseSRWLockExclusive(&g_watch_lock);
    return w->event;
}

K32API HANDLE WINAPI FindFirstChangeNotificationA(LPCSTR path, BOOL subtree, DWORD filter)
{
    WCHAR *p = wide_dup(path);
    HANDLE h;
    if (!p) { shz_set_last_error(ERROR_PATH_NOT_FOUND); return INVALID_HANDLE_VALUE; }
    h = FindFirstChangeNotificationW(p, subtree, filter);
    wide_free(p);
    return h;
}

K32API BOOL WINAPI FindNextChangeNotification(HANDLE h)
{
    change_watch_t *w;
    BOOL ok = FALSE, found = FALSE;
    AcquireSRWLockExclusive(&g_watch_lock);
    for (w = g_watches; w; w = w->next)
        if (w->event == h) {
            found = TRUE;
            ok = WaitForSingleObject(h, 0) == WAIT_OBJECT_0 ? watch_arm(w) : TRUE;
            break;
        }
    ReleaseSRWLockExclusive(&g_watch_lock);
    return found ? ok : fail_with(ERROR_INVALID_HANDLE);
}

K32API BOOL WINAPI FindCloseChangeNotification(HANDLE h)
{
    change_watch_t **pp, *w = 0;
    AcquireSRWLockExclusive(&g_watch_lock);
    for (pp = &g_watches; *pp; pp = &(*pp)->next)
        if ((*pp)->event == h) { w = *pp; *pp = w->next; break; }
    ReleaseSRWLockExclusive(&g_watch_lock);
    if (!w) return fail_with(ERROR_INVALID_HANDLE);
    watch_free(w);
    return TRUE;
}
