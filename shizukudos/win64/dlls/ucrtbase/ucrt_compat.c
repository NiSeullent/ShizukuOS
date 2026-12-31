/* SPDX-License-Identifier: GPL-2.0-only
 * ucrtbase.dll: console character I/O (conio.h), the wide spawn/exec family, _cwait, _umask, _tempnam and _locking,
 * which command-line programs such as CPython import. No Wine or Microsoft CRT source is copied. */
#include "crtint.h"
#include "crtos.h"

typedef struct {
    unsigned short type, pad;
    struct {
        int down;
        unsigned short repeat, vkey, scan, ch;
        os_dword state;
    } key;                                                      /* the other event kinds are not read here */
} os_input_record;

IMP_ os_bool WINAPI_ ReadConsoleInputW(os_handle h, os_input_record *r, os_dword n, os_dword *got);
IMP_ os_bool WINAPI_ PeekConsoleInputW(os_handle h, os_input_record *r, os_dword n, os_dword *got);
IMP_ os_bool WINAPI_ GetNumberOfConsoleInputEvents(os_handle h, os_dword *n);
IMP_ os_bool WINAPI_ GetConsoleMode(os_handle h, os_dword *mode);
IMP_ os_bool WINAPI_ WriteFile(os_handle h, const void *buf, os_dword n, os_dword *written, void *ov);
IMP_ os_dword WINAPI_ GetFileAttributesW(const unsigned short *path);
IMP_ os_bool WINAPI_ LockFile(os_handle h, os_dword lo, os_dword hi, os_dword len_lo, os_dword len_hi);
IMP_ os_bool WINAPI_ UnlockFile(os_handle h, os_dword lo, os_dword hi, os_dword len_lo, os_dword len_hi);
IMP_ void WINAPI_ Sleep(os_dword ms);
IMP_ int WINAPI_ WideCharToMultiByte(unsigned cp, os_dword flags, const unsigned short *w, int wn, char *a, int an,
                                     const char *def, os_bool *used);
extern intptr_t CRTAPI _get_osfhandle(int fd);
extern int64_t CRTAPI _lseeki64(int fd, int64_t off, int whence);
extern wchar16 *CRTAPI _wgetenv(const wchar16 *name);
extern int CRTAPI system(const char *command);

#define STD_IN ((os_dword)-10)
#define STD_OUT ((os_dword)-11)

/* ---------------------------------------------------------------- console characters */
static crt_wint g_pushed = CRT_WEOF;
static int g_scan = -1;                                          /* second half of a function or arrow key */

/* A key press that _getch reports: a character, or a function / arrow / navigation key. */
static int key_counts(const os_input_record *r)
{
    const unsigned v = r->key.vkey;
    if (r->type != 1 || !r->key.down) return 0;
    if (r->key.ch) return 1;
    return (v >= 0x21 && v <= 0x2e) || (v >= 0x70 && v <= 0x87);  /* page/home/end/arrows/insert/delete, F1..F24 */
}

DLLAPI crt_wint CRTAPI _getwch(void)
{
    const os_handle in = GetStdHandle(STD_IN);
    os_input_record r;
    os_dword got = 0;
    if (g_pushed != CRT_WEOF) { const crt_wint c = g_pushed; g_pushed = CRT_WEOF; return c; }
    if (g_scan >= 0) { const int c = g_scan; g_scan = -1; return (crt_wint)c; }
    for (;;) {
        if (!ReadConsoleInputW(in, &r, 1, &got) || !got) return CRT_WEOF;
        if (!key_counts(&r)) continue;
        if (r.key.ch) return r.key.ch;
        g_scan = r.key.scan;
        return (r.key.state & 0x100) ? 0xe0 : 0;                  /* ENHANCED_KEY */
    }
}

DLLAPI int CRTAPI _getch(void)
{
    const crt_wint c = _getwch();
    return c == CRT_WEOF ? CRT_EOF : c > 255 ? '?' : (int)c;
}

DLLAPI crt_wint CRTAPI _putwch(crt_wint c)
{
    const os_handle out = GetStdHandle(STD_OUT);
    const wchar16 w = c;
    os_dword mode, done = 0;
    if (GetConsoleMode(out, &mode)) return WriteConsoleW(out, &w, 1, &done, 0) ? c : CRT_WEOF;
    {
        char bytes[4];
        const int n = WideCharToMultiByte(65001, 0, &w, 1, bytes, sizeof bytes, 0, 0);
        return n > 0 && WriteFile(out, bytes, (os_dword)n, &done, 0) ? c : CRT_WEOF;
    }
}

DLLAPI int CRTAPI _putch(int c)
{
    return _putwch((crt_wint)(c & 0xff)) == CRT_WEOF ? CRT_EOF : c;
}

DLLAPI crt_wint CRTAPI _getwche(void)
{
    const crt_wint c = _getwch();
    if (c != CRT_WEOF && c >= ' ') _putwch(c);
    return c;
}

DLLAPI int CRTAPI _getche(void)
{
    const int c = _getch();
    if (c != CRT_EOF && c >= ' ') _putch(c);
    return c;
}

DLLAPI crt_wint CRTAPI _ungetwch(crt_wint c)
{
    if (c == CRT_WEOF || g_pushed != CRT_WEOF) return CRT_WEOF;
    g_pushed = c;
    return c;
}

DLLAPI int CRTAPI _ungetch(int c)
{
    return _ungetwch((crt_wint)c) == CRT_WEOF ? CRT_EOF : c;
}

DLLAPI int CRTAPI _kbhit(void)
{
    const os_handle in = GetStdHandle(STD_IN);
    os_input_record r[32];
    os_dword n = 0, got = 0, i;
    if (g_pushed != CRT_WEOF || g_scan >= 0) return 1;
    if (!GetNumberOfConsoleInputEvents(in, &n) || !n) return 0;
    if (!PeekConsoleInputW(in, r, n < 32 ? n : 32, &got)) return 0;
    for (i = 0; i < got; ++i) if (key_counts(&r[i])) return 1;
    return 0;
}

/* ---------------------------------------------------------------- spawn and exec */
#define P_WAIT_ 0
#define P_OVERLAY_ 2
#define P_DETACH_ 4

static size_t wlen16(const wchar16 *s) { size_t n = 0; while (s[n]) ++n; return n; }

/* One command-line argument. The Microsoft CRT joins argv with blanks and leaves any quoting to the caller. */
static wchar16 *join_args(const wchar16 *const *argv)
{
    size_t total = 1, at = 0, i;
    wchar16 *line;
    for (i = 0; argv[i]; ++i) {
        total += wlen16(argv[i]) + 1;
        if (total > 32767) { crt_set_errno(CRT_E2BIG); return 0; }
    }
    line = HeapAlloc(GetProcessHeap(), 0, total * sizeof *line);
    if (!line) { crt_set_errno(CRT_ENOMEM); return 0; }
    for (i = 0; argv[i]; ++i) {
        const size_t n = wlen16(argv[i]);
        if (i) line[at++] = ' ';
        crt_memcpy(line + at, argv[i], n * sizeof *line);
        at += n;
    }
    line[at] = 0;
    return line;
}

/* envp as a CreateProcess environment block ("A=1\0B=2\0\0"). */
static wchar16 *join_env(const wchar16 *const *envp)
{
    size_t total = 2, at = 0, i;
    wchar16 *block;
    if (!envp) return 0;
    for (i = 0; envp[i]; ++i) total += wlen16(envp[i]) + 1;
    block = HeapAlloc(GetProcessHeap(), 0, total * sizeof *block);
    if (!block) return 0;
    for (i = 0; envp[i]; ++i) {
        const size_t n = wlen16(envp[i]) + 1;
        crt_memcpy(block + at, envp[i], n * sizeof *block);
        at += n;
    }
    if (!at) block[at++] = 0;
    block[at] = 0;
    return block;
}

DLLAPI intptr_t CRTAPI _wspawnve(int mode, const wchar16 *path, const wchar16 *const *argv, const wchar16 *const *envp)
{
    struct { os_handle process, thread; os_dword pid, tid; } pi = { 0, 0, 0, 0 };
    os_startupinfow si;
    wchar16 *line, *env;
    os_dword code = 0;
    os_bool ok;
    CRT_VALIDATE(path && *path && argv && argv[0] && mode >= P_WAIT_ && mode <= P_DETACH_, CRT_EINVAL, -1);
    line = join_args(argv);
    if (!line) return -1;
    env = join_env(envp);
    if (envp && !env) { HeapFree(GetProcessHeap(), 0, line); crt_set_errno(CRT_ENOMEM); return -1; }
    crt_memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    ok = CreateProcessW(path, line, 0, 0, 1, 0x400 /* CREATE_UNICODE_ENVIRONMENT */ | (mode == P_DETACH_ ? 8 /* DETACHED_PROCESS */ : 0),
                        env, 0, &si, &pi);
    HeapFree(GetProcessHeap(), 0, line);
    if (env) HeapFree(GetProcessHeap(), 0, env);
    if (!ok) { crt_dosmaperr(GetLastError()); return -1; }
    CloseHandle(pi.thread);
    if (mode == P_OVERLAY_) ExitProcess(0);
    if (mode == P_WAIT_) {
        WaitForSingleObject(pi.process, 0xffffffffu);
        GetExitCodeProcess(pi.process, &code);
        CloseHandle(pi.process);
        return (intptr_t)(int)code;
    }
    if (mode == P_DETACH_) { CloseHandle(pi.process); return 0; }
    return (intptr_t)pi.process;
}

DLLAPI intptr_t CRTAPI _wspawnv(int mode, const wchar16 *path, const wchar16 *const *argv)
{
    return _wspawnve(mode, path, argv, 0);
}
DLLAPI intptr_t CRTAPI _wexecve(const wchar16 *path, const wchar16 *const *argv, const wchar16 *const *envp)
{
    return _wspawnve(P_OVERLAY_, path, argv, envp);
}
DLLAPI intptr_t CRTAPI _wexecv(const wchar16 *path, const wchar16 *const *argv)
{
    return _wspawnve(P_OVERLAY_, path, argv, 0);
}

DLLAPI intptr_t CRTAPI _cwait(int *status, intptr_t process, int action)
{
    os_dword code = 0;
    (void)action;
    if (WaitForSingleObject((os_handle)process, 0xffffffffu) != 0 || !GetExitCodeProcess((os_handle)process, &code)) {
        crt_set_errno(CRT_ECHILD);
        return -1;
    }
    if (status) *status = (int)code;
    CloseHandle((os_handle)process);
    return process;
}

DLLAPI int CRTAPI _wsystem(const wchar16 *command)
{
    char *utf8;
    int n, r;
    if (!command) return system(0);
    n = WideCharToMultiByte(65001, 0, command, -1, 0, 0, 0, 0);
    utf8 = n > 0 ? HeapAlloc(GetProcessHeap(), 0, (size_t)n) : 0;
    if (!utf8) { crt_set_errno(CRT_ENOMEM); return -1; }
    WideCharToMultiByte(65001, 0, command, -1, utf8, n, 0, 0);
    r = system(utf8);
    HeapFree(GetProcessHeap(), 0, utf8);
    return r;
}

/* ---------------------------------------------------------------- files */
static int g_umask;

DLLAPI int CRTAPI _umask(int mode)
{
    const int old = g_umask;
    g_umask = mode & 0x180;                                       /* _S_IREAD | _S_IWRITE */
    return old;
}

/* A file name in %TMP% (or dir) that does not exist yet; the caller frees it. */
DLLAPI char *CRTAPI _tempnam(const char *dir, const char *prefix)
{
    static const wchar16 tmpvar[] = { 'T', 'M', 'P', 0 };
    static volatile crt_long counter;
    const wchar16 *tmp = _wgetenv(tmpvar);
    char base[260], *out;
    wchar16 wide[280];
    size_t n = 0, p = 0, i;
    unsigned tries;
    if (tmp && *tmp && (GetFileAttributesW(tmp) != 0xffffffffu)) {
        const int got = WideCharToMultiByte(65001, 0, tmp, -1, base, sizeof base, 0, 0);
        n = got > 0 ? (size_t)got - 1 : 0;
    }
    if (!n && dir) while (dir[n] && n < sizeof base - 1) { base[n] = dir[n]; ++n; }
    if (!n) base[n++] = '\\';
    while (prefix && prefix[p]) ++p;
    if (n + p + 16 >= sizeof base) { crt_set_errno(CRT_ENAMETOOLONG); return 0; }
    if (base[n - 1] != '\\' && base[n - 1] != '/') base[n++] = '\\';
    crt_memcpy(base + n, prefix, p);
    n += p;
    for (tries = 0; tries < 10000; ++tries) {
        unsigned v = (unsigned)__atomic_add_fetch(&counter, 1, __ATOMIC_RELAXED) + GetCurrentProcessId() * 1000u;
        char digits[12];
        size_t d = 0, at = n;
        do { digits[d++] = (char)('0' + v % 10); v /= 10; } while (v);
        while (d) base[at++] = digits[--d];
        base[at] = 0;
        for (i = 0; i <= at; ++i) wide[i] = (unsigned char)base[i];
        if (GetFileAttributesW(wide) == 0xffffffffu) {
            out = crt_malloc(at + 1);
            if (out) crt_memcpy(out, base, at + 1);
            return out;
        }
    }
    crt_set_errno(CRT_EEXIST);
    return 0;
}

/* _locking: lock or unlock nbytes from the current position. Modes: 0 unlock, 1/3 lock with retries, 2/4 try once. */
DLLAPI int CRTAPI _locking(int fd, int mode, crt_long nbytes)
{
    const os_handle h = (os_handle)_get_osfhandle(fd);
    int64_t pos;
    int tries;
    if (h == OS_INVALID_HANDLE) return -1;                        /* errno already EBADF */
    CRT_VALIDATE(mode >= 0 && mode <= 4 && nbytes >= 0, CRT_EINVAL, -1);
    pos = _lseeki64(fd, 0, 1);
    if (pos < 0) return -1;
    if (mode == 0) {
        if (UnlockFile(h, (os_dword)pos, (os_dword)(pos >> 32), (os_dword)nbytes, 0)) return 0;
        crt_set_errno(CRT_EACCES);
        return -1;
    }
    for (tries = 0; tries < (mode == 1 || mode == 3 ? 10 : 1); ++tries) {
        if (tries) Sleep(1000);
        if (LockFile(h, (os_dword)pos, (os_dword)(pos >> 32), (os_dword)nbytes, 0)) return 0;
    }
    crt_set_errno(mode == 1 || mode == 3 ? 36 /* EDEADLOCK */ : CRT_EACCES);
    return -1;
}
