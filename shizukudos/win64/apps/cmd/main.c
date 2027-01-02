/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS 명령 프롬프트 (CMD.EXE). Its own window, with the common commands of cmd.exe, > >> | redirection, %VAR%,
 * history (Up/Down), Tab completion and simple batch files. CMD.EXE /c COMMAND runs one command and writes to the
 * inherited standard output (what C's system() needs). Not implemented: labels, goto, if, for, && and ||.
 */
#include "appkit.h"
#include "../../../abi/shz_auth.h"
#include <tlhelp32.h>

__declspec(dllimport) LONG __stdcall NtShzToken(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);

#define LINES 1500
#define LINE_MAX_CHARS 400
#define INPUT_MAX 512
#define CELL_W 8
#define LINE_H 18
#define PAD 8

typedef struct { WCHAR *s; int n; } line_t;

static line_t lines[LINES];
static int first, count;                          /* ring of output lines; the last one is open (no newline yet) */
static int scroll_back;
static WCHAR input[INPUT_MAX];
static int in_len, in_cur;
static WCHAR history[50][INPUT_MAX];
static int hist_n, hist_at;
static HWND win;
static ak_canvas cv;
static HANDLE sink = INVALID_HANDLE_VALUE;        /* redirected output: a file; else the window (or stdout for /c) */
static int headless, quit_requested, echo_on = 1, batch_depth;
static DWORD last_status;

/* a running external program whose output is shown as it arrives */
static HANDLE child, child_out = INVALID_HANDLE_VALUE;
static DWORD child_pos;
static WCHAR child_temp[MAX_PATH];

static void run_line(const WCHAR *line);

/* ------------------------------------------------------------ output */

static line_t *open_line(void)
{
    if (!count) {
        count = 1;
        lines[first].n = 0;
    }
    return &lines[(first + count - 1) % LINES];
}

static void new_line(void)
{
    if (count == LINES) first = (first + 1) % LINES;
    else ++count;
    lines[(first + count - 1) % LINES].n = 0;
}

static void screen_put(WCHAR c)
{
    line_t *l = open_line();
    if (c == '\n') { new_line(); return; }
    if (c == '\r') return;
    if (c == '\t') {
        do screen_put(' '); while (open_line()->n % 8);
        return;
    }
    if (!l->s) l->s = HeapAlloc(GetProcessHeap(), 0, LINE_MAX_CHARS * sizeof *l->s);
    if (l->n >= LINE_MAX_CHARS) { new_line(); screen_put(c); return; }
    if (l->s) l->s[l->n++] = c;
}

static void out_bytes(HANDLE h, const char *s, int n)
{
    DWORD w;
    while (n > 0 && WriteFile(h, s, (DWORD)n, &w, NULL) && w) { s += w; n -= (int)w; }
}

static void out(const WCHAR *s)
{
    if (sink != INVALID_HANDLE_VALUE || headless) {
        HANDLE h = sink != INVALID_HANDLE_VALUE ? sink : GetStdHandle(STD_OUTPUT_HANDLE);
        char buf[1024];
        int len = lstrlenW(s), at = 0;
        while (at < len) {
            int take = len - at > 300 ? 300 : len - at;
            int n = WideCharToMultiByte(CP_UTF8, 0, s + at, take, buf, sizeof buf, NULL, NULL);
            out_bytes(h, buf, n);
            at += take;
        }
        return;
    }
    for (; *s; ++s) screen_put(*s);
    scroll_back = 0;
}

static void outf2(const WCHAR *a, const WCHAR *b, const WCHAR *c)
{
    out(a);
    out(b);
    out(c);
}

static void say_error(const WCHAR *what)
{
    WCHAR msg[256] = L"";
    FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, GetLastError(), 0, msg, 256, NULL);
    outf2(what, L": ", msg[0] ? msg : L"실패했습니다.\r\n");
    if (msg[0] && msg[lstrlenW(msg) - 1] != '\n') out(L"\r\n");
    last_status = 1;
}

static void out_number(ULONGLONG v, int width, int commas)
{
    WCHAR t[40];
    int i = 39, digits = 0;
    t[i] = 0;
    do {
        if (commas && digits && digits % 3 == 0) t[--i] = ',';
        t[--i] = (WCHAR)('0' + v % 10);
        v /= 10;
        ++digits;
    } while (v);
    for (digits = 39 - i; digits < width; ++digits) out(L" ");
    out(t + i);
}

static void out_2(int v)
{
    WCHAR t[3] = {(WCHAR)('0' + v / 10 % 10), (WCHAR)('0' + v % 10), 0};
    out(t);
}

static void current_dir(WCHAR *d)
{
    if (!GetCurrentDirectoryW(MAX_PATH, d)) lstrcpyW(d, L"C:\\");
}

static void prompt_text(WCHAR *p)
{
    current_dir(p);
    lstrcatW(p, L">");
}

/* ------------------------------------------------------------ parsing */

static int is_space(WCHAR c) { return c == ' ' || c == '\t'; }

/* Next argument (quotes removed) from *s; 0 when none. */
static int next_arg(const WCHAR **s, WCHAR *dst, int cap)
{
    const WCHAR *p = *s;
    int q = 0, n = 0, any = 0;
    while (is_space(*p)) ++p;
    for (; *p && (q || !is_space(*p)); ++p) {
        any = 1;
        if (*p == '"') { q = !q; continue; }
        if (n + 1 < cap) dst[n++] = *p;
    }
    dst[n] = 0;
    *s = p;
    return any;
}

static const WCHAR *skip_space(const WCHAR *s)
{
    while (is_space(*s)) ++s;
    return s;
}

static void expand_vars(const WCHAR *src, WCHAR *dst, int cap)
{
    DWORD n = ExpandEnvironmentStringsW(src, dst, (DWORD)cap);
    if (!n || n > (DWORD)cap) lstrcpynW(dst, src, cap);
}

static void join(WCHAR *dst, const WCHAR *dir, const WCHAR *name)
{
    int n;
    lstrcpynW(dst, dir, MAX_PATH);
    n = lstrlenW(dst);
    if (n && dst[n - 1] != '\\' && n < MAX_PATH - 1) { dst[n++] = '\\'; dst[n] = 0; }
    lstrcpynW(dst + n, name, MAX_PATH - n);
}

static const WCHAR *leaf_of(const WCHAR *path)
{
    const WCHAR *p, *leaf = path;
    for (p = path; *p; ++p) if (*p == '\\' || *p == '/' || *p == ':') leaf = p + 1;
    return leaf;
}

static int is_dir(const WCHAR *p)
{
    DWORD a = GetFileAttributesW(p);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

static int has_wild(const WCHAR *s)
{
    for (; *s; ++s) if (*s == '*' || *s == '?') return 1;
    return 0;
}

/* ------------------------------------------------------------ built-in commands */

static void cmd_cd(const WCHAR *args)
{
    WCHAR path[MAX_PATH], rest[MAX_PATH];
    const WCHAR *p = skip_space(args);
    if ((p[0] == '/' && (p[1] == 'd' || p[1] == 'D'))) p = skip_space(p + 2);
    if (!*p) {
        current_dir(path);
        outf2(path, L"\r\n", L"");
        return;
    }
    lstrcpynW(rest, p, MAX_PATH);                    /* cmd accepts spaces without quotes here */
    if (rest[0] == '"') { const WCHAR *q = rest; next_arg(&q, path, MAX_PATH); }
    else lstrcpynW(path, rest, MAX_PATH);
    if (!SetCurrentDirectoryW(path)) say_error(path);
}

static void cmd_dir(const WCHAR *args)
{
    WCHAR a[MAX_PATH], spec[MAX_PATH], folder[MAX_PATH], full[MAX_PATH];
    const WCHAR *s = args;
    int bare = 0, files = 0, dirs = 0;
    ULONGLONG bytes = 0, avail = 0;
    WIN32_FIND_DATAW fd;
    HANDLE h;
    spec[0] = 0;
    while (next_arg(&s, a, MAX_PATH)) {
        if (!lstrcmpiW(a, L"/b")) bare = 1;
        else if (a[0] != '/') lstrcpynW(spec, a, MAX_PATH);
    }
    if (!spec[0]) current_dir(spec);
    if (!GetFullPathNameW(spec, MAX_PATH, full, NULL)) lstrcpynW(full, spec, MAX_PATH);
    if (is_dir(full)) {
        lstrcpynW(folder, full, MAX_PATH);
        join(spec, full, L"*");
    } else {
        WCHAR *leaf;
        lstrcpynW(folder, full, MAX_PATH);
        leaf = (WCHAR *)leaf_of(folder);
        if (leaf > folder) leaf[-1] = 0;
        lstrcpynW(spec, full, MAX_PATH);
        if (lstrlenW(folder) == 2 && folder[1] == ':') lstrcatW(folder, L"\\");
    }
    h = FindFirstFileW(spec, &fd);
    if (h == INVALID_HANDLE_VALUE) { say_error(full); return; }
    if (!bare) outf2(L" ", folder, L" 디렉터리\r\n\r\n");
    do {
        const int d = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        if (fd.dwFileAttributes & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)) continue;
        if (bare) {
            if (lstrcmpW(fd.cFileName, L".") && lstrcmpW(fd.cFileName, L"..")) outf2(fd.cFileName, L"\r\n", L"");
            continue;
        }
        {
            FILETIME lt;
            SYSTEMTIME t;
            FileTimeToLocalFileTime(&fd.ftLastWriteTime, &lt);
            FileTimeToSystemTime(&lt, &t);
            out_number(t.wYear, 4, 0); out(L"-"); out_2(t.wMonth); out(L"-"); out_2(t.wDay);
            out(L"  "); out_2(t.wHour); out(L":"); out_2(t.wMinute);
        }
        if (d) {
            out(L"    <DIR>          ");
            ++dirs;
        } else {
            const ULONGLONG size = ((ULONGLONG)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
            out(L"    ");
            out_number(size, 14, 1);
            out(L" ");
            bytes += size;
            ++files;
        }
        outf2(fd.cFileName, L"\r\n", L"");
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    if (bare) return;
    out_number((ULONGLONG)files, 16, 0); out(L"개 파일  "); out_number(bytes, 16, 1); out(L" 바이트\r\n");
    out_number((ULONGLONG)dirs, 16, 0); out(L"개 디렉터리");
    {
        ULARGE_INTEGER a_free;
        if (GetDiskFreeSpaceExW(folder, &a_free, NULL, NULL)) {
            avail = a_free.QuadPart;
            out(L"  "); out_number(avail, 16, 1); out(L" 바이트 남음");
        }
    }
    out(L"\r\n");
}

/* Writes a file's text (UTF-8, or UTF-16 with a BOM) to the output; `match` filters lines (find). */
static int dump_file(const WCHAR *path, const WCHAR *match, int ignore_case)
{
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    DWORD size, got = 0;
    char *raw;
    WCHAR *text;
    int n = 0, hits = 0;
    if (f == INVALID_HANDLE_VALUE) { say_error(path); return -1; }
    size = GetFileSize(f, NULL);
    if (size == INVALID_FILE_SIZE || size > 2 * 1024 * 1024) {
        CloseHandle(f);
        outf2(path, L": 너무 큰 파일입니다(2MB까지).\r\n", L"");
        return -1;
    }
    raw = HeapAlloc(GetProcessHeap(), 0, size + 2);
    text = HeapAlloc(GetProcessHeap(), 0, (size + 2) * sizeof *text);
    if (raw && text && ReadFile(f, raw, size, &got, NULL)) {
        if (got >= 2 && (unsigned char)raw[0] == 0xFF && (unsigned char)raw[1] == 0xFE) {
            n = (int)(got - 2) / 2;
            memcpy(text, raw + 2, (size_t)n * sizeof *text);
        } else {
            const int skip = got >= 3 && (unsigned char)raw[0] == 0xEF && (unsigned char)raw[1] == 0xBB ? 3 : 0;
            n = MultiByteToWideChar(CP_UTF8, 0, raw + skip, (int)got - skip, text, (int)size + 1);
        }
        text[n] = 0;
        if (!match) out(text);
        else {
            WCHAR *p = text, needle[128], hay[512];
            lstrcpynW(needle, match, 128);
            if (ignore_case) CharLowerW(needle);
            while (*p) {
                WCHAR *e = p;
                const WCHAR *h;
                int len, k, m = lstrlenW(needle), found = 0;
                while (*e && *e != '\n') ++e;
                len = (int)(e - p);
                lstrcpynW(hay, p, len + 1 > 512 ? 512 : len + 1);
                if (ignore_case) CharLowerW(hay);
                for (h = hay; *h && !found; ++h) {
                    for (k = 0; k < m && h[k] == needle[k]; ++k) {}
                    found = k == m;
                }
                if (found) {
                    WCHAR save = *e;
                    *e = 0;
                    outf2(p, L"\n", L"");
                    *e = save;
                    ++hits;
                }
                p = *e ? e + 1 : e;
            }
        }
    }
    if (raw) HeapFree(GetProcessHeap(), 0, raw);
    if (text) HeapFree(GetProcessHeap(), 0, text);
    CloseHandle(f);
    return hits;
}

static void cmd_type(const WCHAR *args)
{
    WCHAR a[MAX_PATH];
    const WCHAR *s = args;
    int any = 0;
    while (next_arg(&s, a, MAX_PATH)) {
        any = 1;
        dump_file(a, NULL, 0);
    }
    if (!any) out(L"사용법: type 파일\r\n");
    else out(L"\r\n");
}

/* find [/i] "text" [file] and findstr [/i] text [file]; without a file, `stdin_file` (a pipe). */
static void cmd_find(const WCHAR *args, const WCHAR *stdin_file)
{
    WCHAR a[MAX_PATH], needle[128] = L"", path[MAX_PATH] = L"";
    const WCHAR *s = args;
    int ci = 0, hits;
    while (next_arg(&s, a, MAX_PATH)) {
        if (!lstrcmpiW(a, L"/i")) ci = 1;
        else if (!needle[0]) lstrcpynW(needle, a, 128);
        else lstrcpynW(path, a, MAX_PATH);
    }
    if (!needle[0] || (!path[0] && !stdin_file)) { out(L"사용법: find [/i] \"글자\" 파일\r\n"); return; }
    hits = dump_file(path[0] ? path : stdin_file, needle, ci);
    last_status = hits > 0 ? 0 : 1;
}

/* copy / move / ren over one source (wildcards allowed for copy, move and del). */
static void for_each_match(const WCHAR *pattern, const WCHAR *dest, int op, int *done)
{
    WCHAR folder[MAX_PATH], from[MAX_PATH], to[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    WCHAR *leaf;
    lstrcpynW(folder, pattern, MAX_PATH);
    leaf = (WCHAR *)leaf_of(folder);
    *leaf = 0;
    h = FindFirstFileW(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) { say_error(pattern); return; }
    do {
        int ok;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        lstrcpynW(from, folder, MAX_PATH);
        lstrcpynW(from + lstrlenW(from), fd.cFileName, MAX_PATH - lstrlenW(from));
        if (dest) {
            if (is_dir(dest)) join(to, dest, fd.cFileName);
            else lstrcpynW(to, dest, MAX_PATH);
        }
        ok = op == 'c' ? CopyFileW(from, to, FALSE)
           : op == 'm' ? MoveFileExW(from, to, MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED)
                       : DeleteFileW(from);
        if (ok) ++*done;
        else say_error(from);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

static void cmd_files(const WCHAR *args, int op)
{
    WCHAR a[MAX_PATH], src[MAX_PATH] = L"", dst[MAX_PATH] = L"", dir[MAX_PATH], to[MAX_PATH];
    const WCHAR *s = args;
    int done = 0;
    while (next_arg(&s, a, MAX_PATH)) {
        if (a[0] == '/') continue;                        /* /y, /q, /f: nothing asks here anyway */
        if (op == 'd') { for_each_match(a, NULL, 'd', &done); lstrcpynW(src, a, MAX_PATH); continue; }
        if (!src[0]) lstrcpynW(src, a, MAX_PATH);
        else lstrcpynW(dst, a, MAX_PATH);
    }
    if (op == 'd') {
        if (!src[0]) out(L"사용법: del 파일\r\n");
        return;
    }
    if (!src[0] || (op == 'r' && !dst[0])) {
        out(op == 'r' ? L"사용법: ren 원래이름 새이름\r\n" : L"사용법: copy|move 원본 대상\r\n");
        return;
    }
    if (op == 'r') {
        lstrcpynW(dir, src, MAX_PATH);
        *(WCHAR *)leaf_of(dir) = 0;
        lstrcpynW(to, dir, MAX_PATH);
        lstrcpynW(to + lstrlenW(to), leaf_of(dst), MAX_PATH - lstrlenW(to));
        if (!MoveFileExW(src, to, 0)) say_error(src);
        return;
    }
    if (!dst[0]) current_dir(dst);
    if (has_wild(src) && !is_dir(dst)) { out(L"여러 파일의 대상은 폴더여야 합니다.\r\n"); return; }
    if (is_dir(src)) {
        if (op == 'm') {
            if (is_dir(dst)) join(to, dst, leaf_of(src));
            else lstrcpynW(to, dst, MAX_PATH);
            if (!MoveFileExW(src, to, 0)) say_error(src);
            return;
        }
        join(a, src, L"*");
        lstrcpynW(src, a, MAX_PATH);
    }
    for_each_match(src, dst, op, &done);
    out_number((ULONGLONG)done, 9, 0);
    out(op == 'c' ? L"개 파일을 복사했습니다.\r\n" : L"개 파일을 옮겼습니다.\r\n");
}

static void remove_tree(const WCHAR *path, int depth)
{
    WCHAR spec[MAX_PATH], child_path[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    join(spec, path, L"*");
    h = FindFirstFileW(spec, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (!lstrcmpW(fd.cFileName, L".") || !lstrcmpW(fd.cFileName, L"..")) continue;
            join(child_path, path, fd.cFileName);
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && !(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
                if (depth < 32) remove_tree(child_path, depth + 1);
            } else if (!DeleteFileW(child_path))
                say_error(child_path);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    if (!RemoveDirectoryW(path)) say_error(path);
}

static void cmd_rmdir(const WCHAR *args)
{
    WCHAR a[MAX_PATH], path[MAX_PATH] = L"", full[MAX_PATH], cwd[MAX_PATH];
    const WCHAR *s = args;
    int recurse = 0;
    while (next_arg(&s, a, MAX_PATH)) {
        if (!lstrcmpiW(a, L"/s")) recurse = 1;
        else if (a[0] != '/') lstrcpynW(path, a, MAX_PATH);
    }
    if (!path[0]) { out(L"사용법: rmdir [/s] 폴더\r\n"); return; }
    if (!recurse) {
        if (!RemoveDirectoryW(path)) say_error(path);
        return;
    }
    current_dir(cwd);
    if (!GetFullPathNameW(path, MAX_PATH, full, NULL) || lstrlenW(full) <= 3 || !lstrcmpiW(full, cwd)) {
        out(L"드라이브 전체나 지금 폴더는 지울 수 없습니다.\r\n");
        return;
    }
    remove_tree(full, 0);
}

static void cmd_set(const WCHAR *args)
{
    const WCHAR *p = skip_space(args), *eq;
    WCHAR name[256];
    for (eq = p; *eq && *eq != '='; ++eq) {}
    if (*eq == '=') {
        lstrcpynW(name, p, (int)(eq - p) + 1 > 256 ? 256 : (int)(eq - p) + 1);
        SetEnvironmentVariableW(name, eq[1] ? eq + 1 : NULL);
        return;
    }
    {
        WCHAR *env = GetEnvironmentStringsW(), *e;
        const int n = lstrlenW(p);
        if (!env) return;
        for (e = env; *e; e += lstrlenW(e) + 1) {
            if (*e == '=') continue;
            if (n && CompareStringW(LOCALE_USER_DEFAULT, NORM_IGNORECASE, e, n < lstrlenW(e) ? n : lstrlenW(e), p, n) != CSTR_EQUAL)
                continue;
            outf2(e, L"\r\n", L"");
        }
        FreeEnvironmentStringsW(env);
    }
}

static void cmd_whoami(void)
{
    static shz_auth_users u;
    WCHAR name[33];
    unsigned i, k;
    if (NtShzToken(SHZ_AUTH_USERS, 0, sizeof u, (ULONG_PTR)&u) >= 0)
        for (i = 0; i < u.count && i < SHZ_AUTH_USER_LIMIT; ++i)
            if (u.user[i].uid == u.current_uid) {
                for (k = 0; k < 32 && u.user[i].name[k]; ++k) name[k] = (WCHAR)u.user[i].name[k];
                name[k] = 0;
                outf2(name, L"\r\n", L"");
                return;
            }
    {
        DWORD n = 33;
        if (GetUserNameW(name, &n)) outf2(name, L"\r\n", L"");
    }
}

static void cmd_tasklist(void)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W e;
    if (snap == INVALID_HANDLE_VALUE) { say_error(L"tasklist"); return; }
    e.dwSize = sizeof e;
    out(L"   PID  이름\r\n");
    if (Process32FirstW(snap, &e))
        do {
            out_number(e.th32ProcessID, 6, 0);
            outf2(L"  ", e.szExeFile, L"\r\n");
        } while (Process32NextW(snap, &e));
    CloseHandle(snap);
}

static void cmd_taskkill(const WCHAR *args)
{
    WCHAR a[64];
    const WCHAR *s = args;
    DWORD pid = 0;
    while (next_arg(&s, a, 64))
        if (!lstrcmpiW(a, L"/pid") && next_arg(&s, a, 64)) {
            const WCHAR *d;
            for (pid = 0, d = a; *d >= '0' && *d <= '9'; ++d) pid = pid * 10 + (DWORD)(*d - '0');
        }
    if (!pid) { out(L"사용법: taskkill /pid 번호\r\n"); return; }
    {
        HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
        if (!h || !TerminateProcess(h, 1)) say_error(L"taskkill");
        else out(L"끝냈습니다.\r\n");
        if (h) CloseHandle(h);
    }
}

static void cmd_help(void)
{
    out(L"명령:\r\n"
        L"  cd, dir, type, copy, move, del, ren, md, rmdir [/s]\r\n"
        L"  echo, set, find, findstr, more, cls, title, ver, date, time\r\n"
        L"  whoami, hostname, tasklist, taskkill /pid N, start, exit\r\n"
        L"  shutdown /s|/r|/l [/t 초], shutdown /a\r\n"
        L"  > 파일, >> 파일, | find, %변수%, 위/아래 화살표(이전 명령), Tab(이름 채우기)\r\n"
        L"프로그램 이름을 입력하면 실행합니다. 예: notepad, mspaint, calc\r\n");
}

/* ------------------------------------------------------------ programs and batch files */

static const WCHAR *ext_of(const WCHAR *path)
{
    const WCHAR *p, *dot = L"";
    for (p = leaf_of(path); *p; ++p) if (*p == '.') dot = p;
    return dot;
}

/* Finds `name` as typed (with .exe, .bat or .cmd added when it has no extension), here and in the system folder. */
static int find_program(const WCHAR *name, WCHAR *found)
{
    static const WCHAR *const alias[][2] = {{L"notepad", L"editor"}, {L"mspaint", L"paint"}, {L"snippingtool", L"snip"},
                                            {L"explorer", L"shzshell"}};
    static const WCHAR *const exts[] = {L"", L".exe", L".bat", L".cmd"};
    WCHAR base[MAX_PATH], try_path[MAX_PATH];
    const int has_dir = leaf_of(name) != name;
    unsigned i, k;
    lstrcpynW(base, name, MAX_PATH - 8);
    for (i = 0; i < sizeof alias / sizeof alias[0]; ++i)
        if (!lstrcmpiW(base, alias[i][0])) lstrcpyW(base, alias[i][1]);
    for (k = 0; k < 2; ++k) {
        if (k == 1 && has_dir) break;
        for (i = 0; i < sizeof exts / sizeof exts[0]; ++i) {
            DWORD a;
            if (i == 0 && !ext_of(base)[0]) continue;
            if (i && ext_of(base)[0]) break;
            if (k == 0) lstrcpynW(try_path, base, MAX_PATH);
            else join(try_path, L"C:\\SHZ\\SYS64", base);
            lstrcatW(try_path, exts[i]);
            a = GetFileAttributesW(try_path);
            if (a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY)) {
                if (!GetFullPathNameW(try_path, MAX_PATH, found, NULL)) lstrcpynW(found, try_path, MAX_PATH);
                return 1;
            }
        }
    }
    return 0;
}

static int is_gui_program(const WCHAR *path)
{
    unsigned char h[1024];
    DWORD got = 0, pe;
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    if (!ReadFile(f, h, sizeof h, &got, NULL)) got = 0;
    CloseHandle(f);
    if (got < 0x40 || h[0] != 'M' || h[1] != 'Z') return 0;
    pe = h[0x3C] | (h[0x3D] << 8) | (h[0x3E] << 16) | ((DWORD)h[0x3F] << 24);
    if (pe > got || got - pe < 0x5E + 2) return 0;
    return h[pe + 0x5C] == 2;                        /* IMAGE_SUBSYSTEM_WINDOWS_GUI */
}

static void run_batch(const WCHAR *path)
{
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    DWORD size, got = 0;
    char *raw;
    WCHAR *text, *p;
    int n;
    if (f == INVALID_HANDLE_VALUE) { say_error(path); return; }
    size = GetFileSize(f, NULL);
    if (batch_depth >= 4 || size == INVALID_FILE_SIZE || size > 64 * 1024) {
        CloseHandle(f);
        out(L"배치 파일이 너무 크거나 너무 깊게 겹쳤습니다.\r\n");
        return;
    }
    raw = HeapAlloc(GetProcessHeap(), 0, size + 1);
    text = HeapAlloc(GetProcessHeap(), 0, (size + 1) * sizeof *text);
    if (raw && text && ReadFile(f, raw, size, &got, NULL)) {
        n = MultiByteToWideChar(CP_UTF8, 0, raw, (int)got, text, (int)size);
        text[n] = 0;
        ++batch_depth;
        for (p = text; *p && !quit_requested;) {
            WCHAR *e = p, save;
            int silent = 0;
            while (*e && *e != '\n') ++e;
            save = *e;
            *e = 0;
            if (e > p && e[-1] == '\r') e[-1] = 0;
            if (*p == '@') { silent = 1; ++p; }
            if (!lstrcmpiW(p, L"echo off")) echo_on = 0;
            else if (!lstrcmpiW(p, L"echo on")) echo_on = 1;
            else if (*skip_space(p) && CompareStringW(LOCALE_USER_DEFAULT, NORM_IGNORECASE, skip_space(p),
                         lstrlenW(skip_space(p)) < 4 ? lstrlenW(skip_space(p)) : 4, L"rem ", 4) != CSTR_EQUAL &&
                     *skip_space(p) != ':') {
                if (echo_on && !silent) {
                    WCHAR pr[MAX_PATH + 2];
                    prompt_text(pr);
                    outf2(pr, p, L"\r\n");
                }
                run_line(p);
                while (child) {                      /* a batch file waits for each program */
                    MSG m;
                    WaitForSingleObject(child, 50);
                    if (win) SendMessageW(win, WM_TIMER, 1, 0);
                    else if (WaitForSingleObject(child, 0) == WAIT_OBJECT_0) { CloseHandle(child); child = NULL; }
                    if (win && PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
                }
            }
            p = save ? e + 1 : e;
        }
        if (!--batch_depth) echo_on = 1;
    }
    if (raw) HeapFree(GetProcessHeap(), 0, raw);
    if (text) HeapFree(GetProcessHeap(), 0, text);
    CloseHandle(f);
}

static void make_temp(WCHAR *path)
{
    WCHAR dir[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, dir)) current_dir(dir);
    if (!GetTempFileNameW(dir, L"cmd", 0, path)) path[0] = 0;
}

/* Runs a program. `stdin_file` feeds a pipe; output goes to `sink`, to our standard output (/c), or is shown. */
static void run_program(const WCHAR *path, const WCHAR *args, const WCHAR *stdin_file, int no_wait)
{
    static WCHAR cmdline[2 * INPUT_MAX];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    SECURITY_ATTRIBUTES sa = {sizeof sa, NULL, TRUE};
    HANDLE in = INVALID_HANDLE_VALUE, o = INVALID_HANDLE_VALUE;
    const int gui = is_gui_program(path);
    int capture = 0;
    ZeroMemory(&si, sizeof si);
    si.cb = sizeof si;
    lstrcpyW(cmdline, L"\"");
    lstrcatW(cmdline, path);
    lstrcatW(cmdline, L"\"");
    if (*skip_space(args)) {
        lstrcatW(cmdline, L" ");
        lstrcpynW(cmdline + lstrlenW(cmdline), skip_space(args), INPUT_MAX);
    }
    if (sink != INVALID_HANDLE_VALUE) {
        DuplicateHandle(GetCurrentProcess(), sink, GetCurrentProcess(), &o, 0, TRUE, DUPLICATE_SAME_ACCESS);
    } else if (headless) {
        o = GetStdHandle(STD_OUTPUT_HANDLE);
    } else if (!gui && !no_wait) {
        make_temp(child_temp);
        o = CreateFileW(child_temp, GENERIC_WRITE, FILE_SHARE_READ, &sa, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, NULL);
        capture = o != INVALID_HANDLE_VALUE;
    }
    if (stdin_file) in = CreateFileW(stdin_file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, NULL);
    if (o != INVALID_HANDLE_VALUE || in != INVALID_HANDLE_VALUE) {
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = in != INVALID_HANDLE_VALUE ? in : GetStdHandle(STD_INPUT_HANDLE);
        si.hStdOutput = o;
        si.hStdError = o;
    }
    if (!CreateProcessW(path, cmdline, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        say_error(path);
    } else {
        CloseHandle(pi.hThread);
        if (capture) {
            child = pi.hProcess;
            child_pos = 0;
            child_out = CreateFileW(child_temp, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        } else {
            if (!no_wait && (!gui || sink != INVALID_HANDLE_VALUE || headless)) {
                WaitForSingleObject(pi.hProcess, INFINITE);
                GetExitCodeProcess(pi.hProcess, &last_status);
            }
            CloseHandle(pi.hProcess);
        }
    }
    if (o != INVALID_HANDLE_VALUE && !headless) CloseHandle(o);
    else if (o != INVALID_HANDLE_VALUE && sink != INVALID_HANDLE_VALUE) CloseHandle(o);
    if (in != INVALID_HANDLE_VALUE) CloseHandle(in);
}

static void cmd_start(const WCHAR *args)
{
    WCHAR a[MAX_PATH], path[MAX_PATH];
    const WCHAR *s = args;
    if (!next_arg(&s, a, MAX_PATH)) { out(L"사용법: start 프로그램|파일|폴더\r\n"); return; }
    if (find_program(a, path) && !lstrcmpiW(ext_of(path), L".exe")) {
        run_program(path, s, NULL, 1);
        return;
    }
    if ((INT_PTR)ShellExecuteW(NULL, NULL, a, *skip_space(s) ? skip_space(s) : NULL, NULL, SW_SHOWNORMAL) <= 32) say_error(a);
}

/* "cmd /c COMMAND" typed here runs in this window, so its output is shown, piped or redirected like any command. */
static int nested_command(const WCHAR *path, const WCHAR *args)
{
    static WCHAR line[INPUT_MAX];
    const WCHAR *s = skip_space(args);
    int n;
    if (lstrcmpiW(leaf_of(path), L"cmd.exe") || s[0] != '/' || (s[1] != 'c' && s[1] != 'C')) return 0;
    lstrcpynW(line, skip_space(s + 2), INPUT_MAX);
    n = lstrlenW(line);
    if (n > 1 && line[0] == '"' && line[n - 1] == '"') { line[n - 1] = 0; memmove(line, line + 1, (size_t)(n - 1) * sizeof *line); }
    run_line(line);
    return 1;
}

/* One command without redirection. `stdin_file` is set for the right side of a pipe. */
static void run_command(const WCHAR *line, const WCHAR *stdin_file)
{
    WCHAR name[MAX_PATH], path[MAX_PATH];
    const WCHAR *p = skip_space(line), *args;
    int n = 0;
    if (!*p) return;
    while (p[n] && !is_space(p[n]) && p[n] != '"' && n < MAX_PATH - 1) {
        /* "cd.." and "echo." work without a space */
        if (n && (p[n] == '\\' || p[n] == '.') &&
            ((n == 2 && !lstrcmpiW((name[n] = 0, name), L"cd")) || (n == 4 && !lstrcmpiW((name[n] = 0, name), L"echo"))))
            break;
        name[n] = p[n];
        ++n;
    }
    name[n] = 0;
    args = p + n;
    if (p[0] == '"') {
        args = p;
        next_arg(&args, name, MAX_PATH);
    }
    if (lstrlenW(name) == 2 && name[1] == ':') {
        WCHAR root[4] = {name[0], ':', '\\', 0};
        if (!SetCurrentDirectoryW(root)) say_error(name);
    } else if (!lstrcmpiW(name, L"cd") || !lstrcmpiW(name, L"chdir")) cmd_cd(args);
    else if (!lstrcmpiW(name, L"dir")) cmd_dir(args);
    else if (!lstrcmpiW(name, L"type") || !lstrcmpiW(name, L"more")) {
        if (!*skip_space(args) && stdin_file) dump_file(stdin_file, NULL, 0);
        else cmd_type(args);
    } else if (!lstrcmpiW(name, L"find") || !lstrcmpiW(name, L"findstr")) cmd_find(args, stdin_file);
    else if (!lstrcmpiW(name, L"copy")) cmd_files(args, 'c');
    else if (!lstrcmpiW(name, L"move")) cmd_files(args, 'm');
    else if (!lstrcmpiW(name, L"del") || !lstrcmpiW(name, L"erase")) cmd_files(args, 'd');
    else if (!lstrcmpiW(name, L"ren") || !lstrcmpiW(name, L"rename")) cmd_files(args, 'r');
    else if (!lstrcmpiW(name, L"md") || !lstrcmpiW(name, L"mkdir")) {
        WCHAR a[MAX_PATH];
        const WCHAR *s = args;
        if (!next_arg(&s, a, MAX_PATH)) out(L"사용법: md 폴더\r\n");
        else if (!CreateDirectoryW(a, NULL)) say_error(a);
    } else if (!lstrcmpiW(name, L"rd") || !lstrcmpiW(name, L"rmdir")) cmd_rmdir(args);
    else if (!lstrcmpiW(name, L"echo")) {
        const WCHAR *t = *args ? args + 1 : args;
        if (!*skip_space(args) && *args != '.') outf2(L"ECHO가 ", echo_on ? L"설정" : L"해제", L"되어 있습니다.\r\n");
        else outf2(t, L"\r\n", L"");
    } else if (!lstrcmpiW(name, L"set")) cmd_set(args);
    else if (!lstrcmpiW(name, L"cls")) {
        first = 0;
        count = 0;
    } else if (!lstrcmpiW(name, L"exit")) quit_requested = 1;
    else if (!lstrcmpiW(name, L"title")) {
        if (win) SetWindowTextW(win, *skip_space(args) ? skip_space(args) : L"명령 프롬프트");
    } else if (!lstrcmpiW(name, L"ver")) out(L"ShizukuOS (ShizukuDOS 10) x64\r\n");
    else if (!lstrcmpiW(name, L"date")) {
        SYSTEMTIME t;
        GetLocalTime(&t);
        out_number(t.wYear, 4, 0); out(L"-"); out_2(t.wMonth); out(L"-"); out_2(t.wDay); out(L"\r\n");
    } else if (!lstrcmpiW(name, L"time")) {
        SYSTEMTIME t;
        GetLocalTime(&t);
        out_2(t.wHour); out(L":"); out_2(t.wMinute); out(L":"); out_2(t.wSecond); out(L"\r\n");
    } else if (!lstrcmpiW(name, L"whoami")) cmd_whoami();
    else if (!lstrcmpiW(name, L"hostname")) {
        WCHAR host[64];
        DWORD k = 64;
        if (GetComputerNameW(host, &k)) outf2(host, L"\r\n", L"");
    } else if (!lstrcmpiW(name, L"tasklist")) cmd_tasklist();
    else if (!lstrcmpiW(name, L"taskkill")) cmd_taskkill(args);
    else if (!lstrcmpiW(name, L"start")) cmd_start(args);
    else if (!lstrcmpiW(name, L"help")) cmd_help();
    else if (find_program(name, path)) {
        if (!lstrcmpiW(ext_of(path), L".bat") || !lstrcmpiW(ext_of(path), L".cmd")) run_batch(path);
        else if (nested_command(path, args)) {}
        else if (!lstrcmpiW(ext_of(path), L".exe")) run_program(path, args, stdin_file, 0);
        else if ((INT_PTR)ShellExecuteW(NULL, NULL, path, NULL, NULL, SW_SHOWNORMAL) <= 32) say_error(path);
    } else {
        outf2(L"'", name, L"'은(는) 내부 또는 외부 명령, 실행할 수 있는 프로그램, 또는 배치 파일이 아닙니다.\r\n");
        last_status = 9009;
    }
}

/* Splits off > >> and | (outside quotes) and runs the parts. */
static void run_line(const WCHAR *raw)
{
    static int depth;
    WCHAR *line, pipe_temp[MAX_PATH], next_temp[MAX_PATH];
    WCHAR *p, *part, *redirect = NULL;
    int q = 0, append = 0;
    HANDLE saved = sink;
    if (depth > 6) return;
    line = HeapAlloc(GetProcessHeap(), 0, 2 * INPUT_MAX * sizeof *line);
    if (!line) return;
    ++depth;
    expand_vars(raw, line, 2 * INPUT_MAX);
    pipe_temp[0] = 0;
    part = line;
    for (p = line;; ++p) {
        if (*p == '"') q = !q;
        if (!*p || (!q && *p == '|')) {
            const int piped = *p == '|';
            WCHAR *target = redirect;
            *p = 0;
            next_temp[0] = 0;
            if (piped) {
                make_temp(next_temp);
                sink = CreateFileW(next_temp, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, 0, NULL);
            } else if (target) {
                WCHAR name[MAX_PATH];
                const WCHAR *t = target;
                next_arg(&t, name, MAX_PATH);
                sink = lstrcmpiW(name, L"nul")
                    ? CreateFileW(name, GENERIC_WRITE, FILE_SHARE_READ, NULL, append ? OPEN_ALWAYS : CREATE_ALWAYS, 0, NULL)
                    : CreateFileW(next_temp, 0, 0, NULL, OPEN_EXISTING, 0, NULL);
                if (sink == INVALID_HANDLE_VALUE && lstrcmpiW(name, L"nul")) {
                    sink = saved;
                    say_error(name);
                    break;
                }
                if (append && sink != INVALID_HANDLE_VALUE) SetFilePointer(sink, 0, NULL, FILE_END);
            }
            run_command(part, pipe_temp[0] ? pipe_temp : NULL);
            if (sink != saved && sink != INVALID_HANDLE_VALUE) CloseHandle(sink);
            sink = saved;
            if (pipe_temp[0]) DeleteFileW(pipe_temp);
            lstrcpyW(pipe_temp, next_temp);
            if (!piped) break;
            part = p + 1;
            redirect = NULL;
            continue;
        }
        if (!q && *p == '>' && !redirect) {
            if (p > part && (p[-1] == '1' || p[-1] == '2') && (p - 1 == part || is_space(p[-2]))) p[-1] = ' ';
            *p++ = 0;
            append = *p == '>';
            if (append) ++p;
            redirect = p;
            --p;
        }
    }
    if (pipe_temp[0]) DeleteFileW(pipe_temp);
    --depth;
    HeapFree(GetProcessHeap(), 0, line);
}

/* ------------------------------------------------------------ window */

static int wide_char(WCHAR c)
{
    return (c >= 0x1100 && c <= 0x115F) || (c >= 0x2E80 && c <= 0x9FFF) || (c >= 0xAC00 && c <= 0xD7A3) ||
           (c >= 0xF900 && c <= 0xFAFF) || (c >= 0xFF00 && c <= 0xFF60);
}

static int columns(void)
{
    int n = (cv.w - 2 * PAD) / CELL_W;
    return n < 20 ? 20 : n;
}

/* Rows one logical line needs; draws them when y0 >= 0. `cursor` = a cell index to mark, or -1. */
static int layout(const WCHAR *s, int n, int y0, int cursor, uint32_t ink)
{
    int i, col = 0, row = 0;
    const int cols = columns();
    for (i = 0; i <= n; ++i) {
        const int w = i < n && wide_char(s[i]) ? 2 : 1;
        if (i == n && i != cursor) break;
        if (col + w > cols) { col = 0; ++row; }
        if (y0 >= 0) {
            const int y = y0 + row * LINE_H;
            if (y >= -LINE_H && y < cv.h) {
                if (i == cursor) ak_rect(&cv, PAD + col * CELL_W, y + LINE_H - 3, w * CELL_W, 2, 0, 0xE6E6E6);
                if (i < n && s[i] != ' ') {
                    WCHAR g[2] = {s[i], 0};
                    ak_text(&cv, PAD + col * CELL_W - 3, y, w * CELL_W + 6, LINE_H, g, 14, 0, ink, DT_CENTER);
                }
            }
        }
        col += w;
    }
    return row + 1;
}

static void paint(void)
{
    static WCHAR prompt_line[MAX_PATH + 2 + INPUT_MAX];
    line_t *l = count ? &lines[(first + count - 1) % LINES] : NULL;
    int i, y, rows, start = 0, total = 0, cursor = -1;
    ak_clear(&cv, 0x101216);
    if (!child) {
        /* the prompt and input continue the open line */
        if (l && l->n) new_line();
        prompt_text(prompt_line);
        start = lstrlenW(prompt_line);
        lstrcpynW(prompt_line + start, input, INPUT_MAX);
        total = start + in_len;
        cursor = start + in_cur;
    }
    y = cv.h - PAD;
    if (!child) {
        rows = layout(prompt_line, total, -1, cursor, 0);
        y -= rows * LINE_H;
        if (!scroll_back) layout(prompt_line, total, y, cursor, 0xF2F2F2);
    }
    y += scroll_back * LINE_H;
    for (i = count - 1; i >= 0 && y > 0; --i) {
        line_t *x = &lines[(first + i) % LINES];
        if (i == count - 1 && !x->n) continue;       /* the empty open line */
        rows = layout(x->s ? x->s : L"", x->n, -1, -1, 0);
        y -= rows * LINE_H;
        if (y < cv.h - PAD) layout(x->s ? x->s : L"", x->n, y, -1, 0xD8D8D8);
    }
    /* when everything fits, start at the top */
    if (i < 0 && y > PAD && !scroll_back) {
        const int shift = y - PAD;
        ak_clear(&cv, 0x101216);
        y = PAD;
        for (i = 0; i < count; ++i) {
            line_t *x = &lines[(first + i) % LINES];
            if (i == count - 1 && !x->n) continue;
            y += layout(x->s ? x->s : L"", x->n, y, -1, 0xD8D8D8) * LINE_H;
        }
        (void)shift;
        if (!child) layout(prompt_line, total, y, cursor, 0xF2F2F2);
    }
}

static void redraw(void)
{
    InvalidateRect(win, NULL, FALSE);
}

/* Shows what the running program has written since the last look; ends it when it exits. */
static void poll_child(void)
{
    char buf[2048];
    WCHAR w[2049];
    DWORD got = 0;
    int done, n, pass;
    if (!child) return;
    done = WaitForSingleObject(child, 0) == WAIT_OBJECT_0;
    for (pass = 0; child_out != INVALID_HANDLE_VALUE && pass < (done ? 512 : 16); ++pass) {
        SetFilePointer(child_out, (LONG)child_pos, NULL, FILE_BEGIN);
        if (!ReadFile(child_out, buf, sizeof buf, &got, NULL) || !got) break;
        if (got == sizeof buf && !done) {                 /* do not split a UTF-8 sequence */
            while (got && (buf[got - 1] & 0xC0) == 0x80) --got;
            if (got) --got;
        }
        if (!got) break;
        n = MultiByteToWideChar(CP_UTF8, 0, buf, (int)got, w, 2048);
        w[n] = 0;
        out(w);
        child_pos += got;
        redraw();
    }
    if (done) {
        GetExitCodeProcess(child, &last_status);
        CloseHandle(child);
        child = NULL;
        if (child_out != INVALID_HANDLE_VALUE) CloseHandle(child_out);
        child_out = INVALID_HANDLE_VALUE;
        DeleteFileW(child_temp);
        if (count && open_line()->n) out(L"\n");
        redraw();
    }
}

static void enter(void)
{
    WCHAR pr[MAX_PATH + 2], line[INPUT_MAX];
    lstrcpynW(line, input, INPUT_MAX);
    prompt_text(pr);
    if (count && open_line()->n) out(L"\n");
    outf2(pr, line, L"\n");
    if (line[0] && (!hist_n || lstrcmpW(history[(hist_n - 1) % 50], line))) lstrcpyW(history[hist_n++ % 50], line);
    hist_at = hist_n;
    in_len = in_cur = 0;
    input[0] = 0;
    run_line(line);
    if (!child && count && open_line()->n) out(L"\n");
    if (quit_requested) DestroyWindow(win);
}

static void set_input(const WCHAR *s)
{
    lstrcpynW(input, s, INPUT_MAX);
    in_len = in_cur = lstrlenW(input);
}

/* Completes the word before the cursor from the names in its folder. */
static void complete(void)
{
    WCHAR word[MAX_PATH], spec[MAX_PATH], name[MAX_PATH], full[INPUT_MAX];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    int start = in_cur, q = 0, n;
    while (start > 0 && (q || !is_space(input[start - 1]))) {
        if (input[start - 1] == '"') q = !q;
        --start;
    }
    for (n = 0; start + n < in_cur && n < MAX_PATH - 2; ++n) word[n] = input[start + n];
    word[n] = 0;
    {
        int k = 0, m;
        for (m = 0; word[m]; ++m) if (word[m] != '"') word[k++] = word[m];
        word[k] = 0;
    }
    lstrcpynW(spec, word, MAX_PATH - 1);
    lstrcatW(spec, L"*");
    h = FindFirstFileW(spec, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    while ((!lstrcmpW(fd.cFileName, L".") || !lstrcmpW(fd.cFileName, L"..")) && FindNextFileW(h, &fd)) {}
    FindClose(h);
    if (!lstrcmpW(fd.cFileName, L".") || !lstrcmpW(fd.cFileName, L"..")) return;
    lstrcpynW(name, word, MAX_PATH);
    *(WCHAR *)leaf_of(name) = 0;
    lstrcpynW(name + lstrlenW(name), fd.cFileName, MAX_PATH - lstrlenW(name));
    {
        int quote = 0, k;
        for (k = 0; name[k]; ++k) quote |= is_space(name[k]);
        lstrcpynW(full, input, start + 1);
        if (quote) lstrcatW(full, L"\"");
        lstrcatW(full, name);
        if (quote) lstrcatW(full, L"\"");
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY && !quote) lstrcatW(full, L"\\");
        n = lstrlenW(full);
        if (n + in_len - in_cur < INPUT_MAX) {
            lstrcatW(full, input + in_cur);
            set_input(full);
            in_cur = n;
        }
    }
}

static void paste(void)
{
    if (!OpenClipboard(win)) return;
    {
        HANDLE h = GetClipboardData(CF_UNICODETEXT);
        const WCHAR *s = h ? GlobalLock(h) : NULL;
        if (s) {
            for (; *s && *s != '\n' && *s != '\r' && in_len < INPUT_MAX - 1; ++s) {
                const WCHAR c = *s == '\t' ? ' ' : *s;
                memmove(input + in_cur + 1, input + in_cur, (size_t)(in_len - in_cur + 1) * sizeof *input);
                input[in_cur++] = c;
                ++in_len;
            }
            GlobalUnlock(h);
        }
    }
    CloseClipboard();
}

static void key(WPARAM vk)
{
    const int ctrl = GetKeyState(VK_CONTROL) < 0;
    if (child) {
        if (ctrl && vk == 'C') {
            TerminateProcess(child, 0xC000013A);
            out(L"^C\n");
        }
        return;
    }
    scroll_back = vk == VK_PRIOR ? scroll_back + 10 : vk == VK_NEXT ? (scroll_back > 10 ? scroll_back - 10 : 0) : 0;
    switch (vk) {
    case VK_RETURN: enter(); break;
    case VK_LEFT: if (in_cur) --in_cur; break;
    case VK_RIGHT: if (in_cur < in_len) ++in_cur; break;
    case VK_HOME: in_cur = 0; break;
    case VK_END: in_cur = in_len; break;
    case VK_ESCAPE: set_input(L""); break;
    case VK_DELETE:
        if (in_cur < in_len) {
            memmove(input + in_cur, input + in_cur + 1, (size_t)(in_len - in_cur) * sizeof *input);
            --in_len;
        }
        break;
    case VK_UP:
        if (hist_at > 0 && hist_at > hist_n - 50) set_input(history[--hist_at % 50]);
        break;
    case VK_DOWN:
        if (hist_at < hist_n) ++hist_at;
        set_input(hist_at < hist_n ? history[hist_at % 50] : L"");
        break;
    case VK_TAB: complete(); break;
    case 'V': if (ctrl) paste(); break;
    case 'C':
        if (ctrl) {                                   /* abandon the line, as cmd does */
            WCHAR pr[MAX_PATH + 2];
            prompt_text(pr);
            outf2(pr, input, L"^C\n");
            set_input(L"");
        }
        break;
    }
}

static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    switch (m) {
    case WM_CREATE: win = w; SetTimer(w, 1, 100, NULL); return 0;
    case WM_TIMER: poll_child(); return 0;
    case WM_SIZE: redraw(); return 0;
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        RECT rc;
        HDC dc = BeginPaint(w, &ps);
        GetClientRect(w, &rc);
        if (ak_canvas_size(&cv, rc.right, rc.bottom)) {
            paint();
            ak_present(&cv, dc);
        }
        EndPaint(w, &ps);
        return 0;
    }
    case WM_CHAR:
        if (!child && wp >= 0x20 && wp != 0x7F && in_len < INPUT_MAX - 1) {
            memmove(input + in_cur + 1, input + in_cur, (size_t)(in_len - in_cur + 1) * sizeof *input);
            input[in_cur++] = (WCHAR)wp;
            ++in_len;
            scroll_back = 0;
        } else if (!child && wp == '\b' && in_cur) {
            memmove(input + in_cur - 1, input + in_cur, (size_t)(in_len - in_cur + 1) * sizeof *input);
            --in_cur;
            --in_len;
        }
        redraw();
        return 0;
    case WM_KEYDOWN:
        key(wp);
        if (IsWindow(w)) redraw();
        return 0;
    case WM_MOUSEWHEEL:
        scroll_back += GET_WHEEL_DELTA_WPARAM(wp) > 0 ? 3 : -3;
        if (scroll_back < 0) scroll_back = 0;
        if (scroll_back > count * 2) scroll_back = count * 2;
        redraw();
        return 0;
    case WM_RBUTTONUP:
        if (!child) { paste(); redraw(); }
        return 0;
    case WM_DESTROY:
        if (child) TerminateProcess(child, 1);
        win = NULL;
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

int main(void)
{
    const WCHAR *s = GetCommandLineW();
    WCHAR a[MAX_PATH], home[MAX_PATH];
    next_arg(&s, a, MAX_PATH);                       /* program name */
    s = skip_space(s);
    if (s[0] == '/' && (s[1] == 'c' || s[1] == 'C')) {
        static WCHAR line[INPUT_MAX];
        int n;
        s = skip_space(s + 2);
        lstrcpynW(line, s, INPUT_MAX);
        n = lstrlenW(line);
        if (n > 1 && line[0] == '"' && line[n - 1] == '"') { line[n - 1] = 0; memmove(line, line + 1, (size_t)(n - 1) * sizeof *line); }
        headless = 1;
        run_line(line);
        return (int)last_status;
    }
    if (GetEnvironmentVariableW(L"USERPROFILE", home, MAX_PATH)) SetCurrentDirectoryW(home);
    if (!ak_window(L"ShzConsole", L"명령 프롬프트", proc, 80 * CELL_W + 2 * PAD, 25 * LINE_H + 2 * PAD,
                   WS_OVERLAPPEDWINDOW))
        return 1;
    out(L"ShizukuOS 명령 프롬프트. help를 입력하면 명령 목록이 나옵니다.\n\n");
    if (s[0] == '/' && (s[1] == 'k' || s[1] == 'K')) run_line(skip_space(s + 2));
    redraw();
    return ak_run();
}
