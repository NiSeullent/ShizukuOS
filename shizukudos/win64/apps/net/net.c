/* SPDX-License-Identifier: GPL-2.0-only
 * net.exe: "net view" and "net use" as on Windows for SMB 2/3 servers, plus the file commands (dir, copy, type, md, rd,
 * del, ren) that Windows gets from UNC paths, which this system does not redirect. Over shzsmb.dll; run `net help`.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winerror.h>
#include "shzargs.h"
#include "shzsmb.h"

typedef struct {
    const char *cmd, *args[8];
    int nargs, del, yes, help;
    const char *user, *password;
    DWORD flags;
    WORD port, dialect;
} options;

static options o;

static int ieq_n(const char *a, const char *b, int n)        /* ASCII case-insensitive, at most n characters */
{
    for (; n; ++a, ++b, --n) {
        const int x = *a >= 'A' && *a <= 'Z' ? *a + 32 : *a, y = *b >= 'A' && *b <= 'Z' ? *b + 32 : *b;
        if (x != y) return 0;
        if (!x) break;
    }
    return 1;
}
static int ieq(const char *a, const char *b) { return ieq_n(a, b, -1); }
static SHZSMB_OPTIONS so;
static WCHAR g_user[512], g_password[512];

static void out_n(DWORD std, const char *s, size_t n)
{
    DWORD w;
    WriteFile(GetStdHandle(std), s, (DWORD)n, &w, 0);
}
static void out(const char *s) { out_n(STD_OUTPUT_HANDLE, s, strlen(s)); }
static void err(const char *s) { out_n(STD_ERROR_HANDLE, s, strlen(s)); }

/* wide text to stdout; control characters of server supplied names become '?' so they cannot drive the terminal */
static void outw(const WCHAR *w, int pad)
{
    char u[1600];
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, u, sizeof u, 0, 0), i, chars = 0;
    if (n <= 0) return;
    for (i = 0; u[i]; ++i) {
        const unsigned char c = (unsigned char)u[i];
        if (c < 32 || c == 127) u[i] = '?';
        if ((c & 0xc0) != 0x80) ++chars;
    }
    out_n(STD_OUTPUT_HANDLE, u, (size_t)i);
    for (; chars < pad; ++chars) out(" ");
}

static int fail(DWORD code, const char *what)
{
    char line[96];
    const char *text = "";
    switch (code) {
    case ERROR_ACCESS_DENIED: text = "Access is denied."; break;
    case ERROR_BAD_NETPATH: text = "The network path was not found."; break;
    case ERROR_BAD_NET_NAME: text = "The network name cannot be found."; break;
    case ERROR_LOGON_FAILURE: text = "The user name or password is incorrect."; break;
    case ERROR_INVALID_PASSWORD: text = "A password is required (use /password: or * )."; break;
    case ERROR_ACCOUNT_RESTRICTION: text = "Account restriction: the server offered only guest access (use /guestok to accept it)."; break;
    case ERROR_FILE_NOT_FOUND: text = "The file was not found."; break;
    case ERROR_PATH_NOT_FOUND: text = "The path was not found."; break;
    case ERROR_ALREADY_EXISTS: case ERROR_FILE_EXISTS: text = "The file already exists."; break;
    case ERROR_DIR_NOT_EMPTY: text = "The directory is not empty."; break;
    case ERROR_NETNAME_DELETED: text = "The connection to the server was lost."; break;
    case ERROR_DATA_CHECKSUM_ERROR: text = "The server's reply was not correctly signed."; break;
    case ERROR_ENCRYPTION_FAILED: text = "Encryption is required but not available with this server."; break;
    case ERROR_NOT_SUPPORTED: text = "The server does not support this request (SMB 2.1 or later is needed)."; break;
    case ERROR_NOT_CONNECTED: text = "The network connection could not be found."; break;
    case ERROR_INVALID_NAME: text = "The name is not valid."; break;
    case ERROR_DISK_FULL: text = "There is not enough space on the disk."; break;
    }
    snprintf(line, sizeof line, "net: %s%sSystem error %u. ", what ? what : "", what ? ": " : "", (unsigned)code);
    err(line);
    err(text);
    err("\n");
    return 2;
}

static int usage(void)
{
    out("net view \\\\server [options]                  list the shares of a server\n"
        "net use                                      list remembered connections\n"
        "net use \\\\server\\share [password|*] [options]\n"
        "net use \\\\server\\share /delete | net use * /delete\n"
        "net dir \\\\server\\share[\\path][\\pattern]\n"
        "net copy <source> <destination> [/y]         either side may be \\\\server\\share\\...\n"
        "net type \\\\server\\share\\file\n"
        "net md | rd | del \\\\server\\share\\path\n"
        "net ren \\\\server\\share\\path <new path in the share>\n"
        "net register | unregister                    make WNet* (mpr.dll) use this client (administrator)\n"
        "options: /user:[domain\\]name  /password:text  /encrypt  /guestok  /dialect:2.1|3.0|3.02|3.11\n"
        "A port other than 445 is written \\\\server@port\\share. UNC paths are not opened by other programs' CreateFile.\n");
    return 1;
}

static int wide(const char *s, WCHAR *w, int cap)
{
    return MultiByteToWideChar(CP_UTF8, 0, s, -1, w, cap) > 0;
}

/* reads a password without echo where the console supports it */
static int prompt_password(void)
{
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0, got = 0;
    int console = GetConsoleMode(in, &mode), n = 0;
    char line[512], c;
    err("Type the password: ");
    if (console) SetConsoleMode(in, mode & ~(DWORD)ENABLE_ECHO_INPUT);
    while (n < (int)sizeof line - 1 && ReadFile(in, &c, 1, &got, 0) && got == 1 && c != '\n')
        if (c != '\r') line[n++] = c;
    line[n] = 0;
    if (console) SetConsoleMode(in, mode);
    err("\n");
    n = wide(line, g_password, 512);
    SecureZeroMemory(line, sizeof line);
    return n;
}

static int parse(int argc, char **argv)
{
    int i;
    for (i = 1; i < argc; ++i) {
        const char *a = argv[i];
        if (a[0] == '/') {
            if (ieq(a, "/delete") || ieq(a, "/d")) o.del = 1;
            else if (ieq(a, "/y")) o.yes = 1;
            else if (ieq(a, "/?") || ieq(a, "/help")) o.help = 1;
            else if (ieq_n(a, "/user:", 6)) o.user = a + 6;
            else if (ieq_n(a, "/password:", 10)) o.password = a + 10;
            else if (ieq(a, "/encrypt")) o.flags |= SHZSMB_ENCRYPT;
            else if (ieq(a, "/guestok")) o.flags |= SHZSMB_ALLOW_GUEST;
            else if (ieq_n(a, "/dialect:", 9)) {
                const char *d = a + 9;
                if (!strcmp(d, "2.1")) o.dialect = 0x0210;
                else if (!strcmp(d, "3.0")) o.dialect = 0x0300;
                else if (!strcmp(d, "3.02")) o.dialect = 0x0302;
                else if (!strcmp(d, "3.11")) o.dialect = 0x0311;
                else return 0;
            } else return 0;
        } else if (!o.cmd) o.cmd = a;
        else if (o.nargs < 8) o.args[o.nargs++] = a;
        else return 0;
    }
    return 1;
}

static int set_options(void)
{
    memset(&so, 0, sizeof so);
    so.flags = o.flags;
    so.min_dialect = so.max_dialect = o.dialect;
    if (o.user) {
        if (!wide(o.user, g_user, 512)) return 0;
        so.user = g_user;
    }
    if (o.password) {
        if (!strcmp(o.password, "*")) { if (!prompt_password()) return 0; }
        else if (!wide(o.password, g_password, 512)) return 0;
        so.password = g_password;
    }
    return 1;
}

/* ShzSmbConnect, asking for the password when a user was named without one and none is remembered */
static DWORD connect_share(const WCHAR *unc, SHZSMB_SHARE **s)
{
    DWORD e = ShzSmbConnect(unc, &so, s);
    if (e == ERROR_INVALID_PASSWORD && so.user && !so.password && prompt_password()) {
        so.password = g_password;
        e = ShzSmbConnect(unc, &so, s);
    }
    return e;
}

/* "\\server\share\a\b" -> the part after the share ("" for none) */
static const WCHAR *inner_of(const WCHAR *unc)
{
    int seps = 0;
    const WCHAR *p;
    for (p = unc + 2; *p; ++p)
        if ((*p == '\\' || *p == '/') && ++seps == 2) return p + 1;
    return L"";
}
static int is_unc(const char *s) { return (s[0] == '\\' || s[0] == '/') && (s[1] == '\\' || s[1] == '/'); }

/* ---------------------------------------------------------------- view / use */
static unsigned g_count;
static void CALLBACK print_share(LPCWSTR name, DWORD type, LPCWSTR remark, void *context)
{
    static const char *kinds[] = { "Disk", "Print", "Device", "IPC" };
    (void)context;
    if (type & 0x80000000u) return;                    /* administrative shares are not shown, as on Windows */
    if (name[0] && name[lstrlenW(name) - 1] == '$') return;                                   /* nor hidden ones */
    outw(name, 24);
    out(" ");
    out((type & 0xffff) < 4 ? kinds[type & 0xffff] : "?");
    out("    ");
    outw(remark, 0);
    out("\n");
    ++g_count;
}

static int cmd_view(void)
{
    WCHAR server[600];
    DWORD e;
    if (o.nargs != 1 || !is_unc(o.args[0]) || !wide(o.args[0], server, 600)) return usage();
    e = ShzSmbEnumShares(server, &so, print_share, 0);
    if (e == ERROR_INVALID_PASSWORD && so.user && !so.password && prompt_password()) {
        so.password = g_password;
        e = ShzSmbEnumShares(server, &so, print_share, 0);
    }
    if (e) return fail(e, "view");
    out("The command completed successfully.\n");
    return 0;
}

static void CALLBACK print_use(LPCWSTR remote, LPCWSTR user, void *context)
{
    (void)context;
    outw(remote, 40);
    out(" ");
    outw(user[0] ? user : L"(anonymous)", 0);
    out("\n");
    ++g_count;
}

static int cmd_use(void)
{
    WCHAR unc[600];
    DWORD e;
    if (!o.nargs && !o.del) {
        g_count = 0;
        e = ShzSmbUseEnum(print_use, 0);
        if (e) return fail(e, "use");
        if (!g_count) out("There are no entries in the list.\n");
        return 0;
    }
    if (o.nargs < 1 || o.nargs > 2) return usage();
    if (o.del) {
        if (!strcmp(o.args[0], "*")) e = ShzSmbUseDelete(0);
        else if (is_unc(o.args[0]) && wide(o.args[0], unc, 600)) e = ShzSmbUseDelete(unc);
        else return usage();
        if (e) return fail(e, "use");
        out("The connection was deleted.\n");
        return 0;
    }
    if (!is_unc(o.args[0]) || !wide(o.args[0], unc, 600)) return usage();      /* drive letters are not supported */
    if (o.nargs == 2) {
        o.password = o.args[1];
        if (!set_options()) return usage();
    }
    e = ShzSmbUseAdd(unc, &so);
    if (e == ERROR_INVALID_PASSWORD && so.user && !so.password && prompt_password()) {
        so.password = g_password;
        e = ShzSmbUseAdd(unc, &so);
    }
    if (e) return fail(e, "use");
    out("The command completed successfully.\n");
    return 0;
}

/* ---------------------------------------------------------------- files */
typedef struct { unsigned files, dirs; ULONGLONG bytes; } dir_total;

static BOOL CALLBACK print_entry(const WIN32_FIND_DATAW *f, void *context)
{
    dir_total *t = (dir_total *)context;
    SYSTEMTIME st;
    FILETIME local;
    char line[80];
    const ULONGLONG size = (ULONGLONG)f->nFileSizeHigh << 32 | f->nFileSizeLow;
    memset(&st, 0, sizeof st);
    if (FileTimeToLocalFileTime(&f->ftLastWriteTime, &local)) FileTimeToSystemTime(&local, &st);
    if (f->dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
        snprintf(line, sizeof line, "%04u-%02u-%02u  %02u:%02u    <DIR>          ", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute);
        ++t->dirs;
    } else {
        snprintf(line, sizeof line, "%04u-%02u-%02u  %02u:%02u    %14llu ", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute,
                 (unsigned long long)size);
        ++t->files;
        t->bytes += size;
    }
    out(line);
    outw(f->cFileName, 0);
    out("\n");
    return TRUE;
}

static int cmd_dir(void)
{
    WCHAR unc[1200], path[1024], *pattern = 0;
    SHZSMB_SHARE *s;
    dir_total t = { 0, 0, 0 };
    char line[96];
    const WCHAR *in;
    size_t n, i, last = 0;
    DWORD e;
    if (o.nargs != 1 || !is_unc(o.args[0]) || !wide(o.args[0], unc, 1200)) return usage();
    e = connect_share(unc, &s);
    if (e) return fail(e, "dir");
    in = inner_of(unc);
    for (n = 0; in[n] && n < 1023; ++n) path[n] = in[n];
    path[n] = 0;
    for (i = 0; i < n; ++i) if (path[i] == '\\' || path[i] == '/') last = i + 1;
    for (i = last; i < n; ++i) if (path[i] == '*' || path[i] == '?') pattern = path + last;
    if (pattern) {
        static WCHAR pat[256];
        for (i = 0; pattern[i] && i < 255; ++i) pat[i] = pattern[i];
        pat[i] = 0;
        path[last ? last - 1 : 0] = 0;
        pattern = pat;
    }
    e = ShzSmbList(s, path, pattern, print_entry, &t);
    ShzSmbDisconnect(s);
    if (e) return fail(e, "dir");
    snprintf(line, sizeof line, "    %u File(s) %llu bytes\n    %u Dir(s)\n", t.files, (unsigned long long)t.bytes, t.dirs);
    out(line);
    return 0;
}

static const WCHAR *base_name(const WCHAR *p)
{
    const WCHAR *b = p;
    for (; *p; ++p) if (*p == '\\' || *p == '/' || *p == ':') b = p + 1;
    return b;
}

static void join(WCHAR *dst, size_t cap, const WCHAR *dir, const WCHAR *name)
{
    size_t n = 0;
    while (dir[n] && n + 2 < cap) { dst[n] = dir[n]; ++n; }
    if (n && dst[n - 1] != '\\' && dst[n - 1] != '/' && dst[n - 1] != ':') dst[n++] = '\\';
    while (*name && n + 1 < cap) dst[n++] = *name++;
    dst[n] = 0;
}

static int cmd_copy(void)
{
    WCHAR src[1200], dst[1200], full[1200], tmp[MAX_PATH], tmpfile[MAX_PATH];
    SHZSMB_SHARE *s = 0, *d = 0;
    WIN32_FIND_DATAW info;
    int from_unc, to_unc;
    DWORD e = 0, attr;
    if (o.nargs != 2 || !wide(o.args[0], src, 1200) || !wide(o.args[1], dst, 1200)) return usage();
    from_unc = is_unc(o.args[0]);
    to_unc = is_unc(o.args[1]);
    if (!from_unc && !to_unc) { err("net: copy needs a \\\\server\\share path on one side\n"); return 1; }
    if (from_unc && (e = connect_share(src, &s))) return fail(e, "copy");
    if (to_unc && (e = connect_share(dst, &d))) goto done;
    /* a destination that is a directory receives the source's name */
    if (to_unc) {
        e = ShzSmbStat(d, inner_of(dst), &info);
        if (!e && (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) { join(full, 1200, dst, base_name(src)); memcpy(dst, full, sizeof dst); }
        else if (e && e != ERROR_FILE_NOT_FOUND) goto done;
        e = 0;
    } else {
        attr = GetFileAttributesW(dst);
        if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY)) { join(full, 1200, dst, base_name(src)); memcpy(dst, full, sizeof dst); }
    }
    if (from_unc && to_unc) {                              /* through a local temporary file */
        if (!GetTempPathW(MAX_PATH, tmp) || !GetTempFileNameW(tmp, L"smb", 0, tmpfile)) { e = GetLastError(); goto done; }
        e = ShzSmbCopyToLocal(s, inner_of(src), tmpfile, FALSE);
        if (!e) e = ShzSmbCopyFromLocal(d, tmpfile, inner_of(dst), !o.yes);
        DeleteFileW(tmpfile);
    } else if (from_unc) e = ShzSmbCopyToLocal(s, inner_of(src), dst, !o.yes);
    else e = ShzSmbCopyFromLocal(d, src, inner_of(dst), !o.yes);
done:
    ShzSmbDisconnect(s);
    ShzSmbDisconnect(d);
    if (e) return fail(e, "copy");
    out("        1 file(s) copied.\n");
    return 0;
}

static int cmd_one_path(const char *cmd)
{
    WCHAR unc[1200], to[1024];
    SHZSMB_SHARE *s;
    DWORD e;
    const int ren = !strcmp(cmd, "ren");
    if (o.nargs != 1 + ren || !is_unc(o.args[0]) || !wide(o.args[0], unc, 1200)) return usage();
    if (ren && !wide(o.args[1], to, 1024)) return usage();
    e = connect_share(unc, &s);
    if (e) return fail(e, cmd);
    if (ren) e = ShzSmbRename(s, inner_of(unc), to, o.yes);
    else if (!strcmp(cmd, "md")) e = ShzSmbCreateDirectory(s, inner_of(unc));
    else if (!strcmp(cmd, "rd")) e = ShzSmbRemoveDirectory(s, inner_of(unc));
    else if (!strcmp(cmd, "del")) e = ShzSmbDelete(s, inner_of(unc));
    else {                                                      /* type */
        SHZSMB_FILE *f;
        e = ShzSmbOpen(s, inner_of(unc), GENERIC_READ, OPEN_EXISTING, &f);
        if (!e) {
            static char buf[65536];
            ULONGLONG off = 0;
            DWORD n;
            while (!(e = ShzSmbRead(f, off, buf, sizeof buf, &n)) && n) { out_n(STD_OUTPUT_HANDLE, buf, n); off += n; }
            ShzSmbCloseFile(f);
        }
    }
    ShzSmbDisconnect(s);
    return e ? fail(e, cmd) : 0;
}

int main(int argc, char **argv)
{
    char **a = shz_args(&argc);
    int rc;
    if (a) argv = a;
    if (!parse(argc, argv) || o.help || !o.cmd) return usage();
    if (ieq(o.cmd, "help")) { usage(); return 0; }
    if (!set_options()) return usage();
    if (ieq(o.cmd, "register") || ieq(o.cmd, "unregister")) {
        const DWORD e = ieq(o.cmd, "register") ? ShzSmbRegisterProvider() : ShzSmbUnregisterProvider();
        if (e) return fail(e, o.cmd);
        out("The command completed successfully.\n");
        return 0;
    }
    if (ieq(o.cmd, "view")) rc = cmd_view();
    else if (ieq(o.cmd, "use")) rc = cmd_use();
    else if (ieq(o.cmd, "dir")) rc = cmd_dir();
    else if (ieq(o.cmd, "copy")) rc = cmd_copy();
    else if (ieq(o.cmd, "type")) rc = cmd_one_path("type");
    else if (ieq(o.cmd, "md")) rc = cmd_one_path("md");
    else if (ieq(o.cmd, "rd")) rc = cmd_one_path("rd");
    else if (ieq(o.cmd, "del")) rc = cmd_one_path("del");
    else if (ieq(o.cmd, "ren")) rc = cmd_one_path("ren");
    else rc = usage();
    SecureZeroMemory(g_password, sizeof g_password);
    return rc;
}
