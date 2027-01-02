/* SPDX-License-Identifier: GPL-2.0-only
 * shzsmb.dll / net.exe in the guest. Without arguments (the ordinary test run): known-answer and name checks only, no network
 * and no registry change. With "server user password" (tests/run_k64_smb.py, a Samba server with the shares share, public
 * and secret): the whole client, net.exe in child processes and WNet* through mpr.dll. */
#include "k32test.h"
#include <winnetwk.h>
#include "shzsmb.h"

#define BIG (3u * 1024 * 1024 + 77)

static WCHAR server[128], share_unc[160], secret_unc[160], public_unc[160], user_w[64], password_w[64];
static char server_a[128], user_a[64], password_a[64];

static void widen(const char *s, WCHAR *w, int cap) { int i; for (i = 0; s[i] && i + 1 < cap; ++i) w[i] = (WCHAR)(unsigned char)s[i]; w[i] = 0; }
static void join(WCHAR *out, const WCHAR *a, const WCHAR *b) { while (*a) *out++ = *a++; while (*b) *out++ = *b++; *out = 0; }

static void offline(void)
{
    SHZSMB_SHARE *s = 0;
    CHECK(ShzSmbSelfTest() == 0, "MS-NLMP 4.2.4 NTLMv2 values and client signing/sealing keys");
    CHECK(ShzSmbConnect(L"C:\\x", 0, &s) == ERROR_BAD_NETPATH && !s, "a local path is not a network name");
    CHECK(ShzSmbConnect(L"\\\\server", 0, &s) == ERROR_BAD_NET_NAME && !s, "a server without a share is refused");
    CHECK(ShzSmbConnect(L"\\\\server@99999\\share", 0, &s) == ERROR_BAD_NETPATH, "port out of range");
}

typedef struct { const WCHAR *want; int found; unsigned count; ULONGLONG size; DWORD attributes; } find_t;
static BOOL CALLBACK find_cb(const WIN32_FIND_DATAW *f, void *context)
{
    find_t *x = (find_t *)context;
    ++x->count;
    if (k32t_weq(f->cFileName, x->want)) { x->found = 1; x->size = f->nFileSizeLow; x->attributes = f->dwFileAttributes; }
    return TRUE;
}

static unsigned shares_found;
static void CALLBACK share_cb(LPCWSTR name, DWORD type, LPCWSTR remark, void *context)
{
    (void)type; (void)remark; (void)context;
    if (k32t_weq(name, L"share")) shares_found |= 1;
    if (k32t_weq(name, L"public")) shares_found |= 2;
    if (k32t_weq(name, L"secret")) shares_found |= 4;
}

static int write_local(const WCHAR *path, const BYTE *data, DWORD n)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    DWORD put = 0;
    int ok;
    if (h == INVALID_HANDLE_VALUE) return 0;
    ok = WriteFile(h, data, n, &put, 0) && put == n;
    CloseHandle(h);
    return ok;
}

static int local_equals(const WCHAR *path, const BYTE *data, DWORD n)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    BYTE *back = (BYTE *)HeapAlloc(GetProcessHeap(), 0, n + 1);
    DWORD got = 0, total = 0;
    int ok = 0;
    if (h != INVALID_HANDLE_VALUE && back) {
        while (ReadFile(h, back + total, n + 1 - total, &got, 0) && got) total += got;
        ok = total == n && !memcmp(back, data, n);
    }
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    HeapFree(GetProcessHeap(), 0, back);
    return ok;
}

static DWORD run_net(const char *args)
{
    char cmd[640];
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    DWORD code = 999;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    snprintf(cmd, sizeof cmd, "C:\\SHZ\\SYS64\\NET.EXE %s", args);
    printf("> %s\n", cmd);
    if (!CreateProcessA("C:\\SHZ\\SYS64\\NET.EXE", cmd, 0, 0, TRUE, 0, 0, 0, &si, &pi)) return 998;
    if (WaitForSingleObject(pi.hProcess, 180000) == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &code);
    else TerminateProcess(pi.hProcess, 997);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return code;
}

static void files(SHZSMB_SHARE *s)
{
    BYTE *data = (BYTE *)HeapAlloc(GetProcessHeap(), 0, BIG), part[64];
    find_t f = { L"hello.txt", 0, 0, 0, 0 };
    SHZSMB_FILE *file = 0;
    WIN32_FIND_DATAW info;
    DWORD i, n = 0, e;
    for (i = 0; i < BIG; ++i) data[i] = (BYTE)(i * 7 + (i >> 9));
    e = ShzSmbList(s, L"", 0, find_cb, &f);
    CHECKV(!e && f.found, "root listing has the server's file", "error %u count %u", (unsigned)e, f.count);
    CHECK(write_local(L"C:\\smb_up.bin", data, BIG), "local source file");
    e = ShzSmbCreateDirectory(s, L"guestdir");
    CHECKV(!e, "create directory on the share", "%u", (unsigned)e);
    CHECK(ShzSmbCreateDirectory(s, L"guestdir") == ERROR_ALREADY_EXISTS, "creating it again fails");
    e = ShzSmbCopyFromLocal(s, L"C:\\smb_up.bin", L"guestdir\\upload.bin", TRUE);
    CHECKV(!e, "upload 3 MiB", "%u", (unsigned)e);
    CHECK(ShzSmbCopyFromLocal(s, L"C:\\smb_up.bin", L"guestdir\\upload.bin", TRUE) != 0, "upload does not overwrite when told not to");
    e = ShzSmbStat(s, L"guestdir/upload.bin", &info);
    CHECK(!e && info.nFileSizeLow == BIG && !(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY), "stat of the upload");
    e = ShzSmbCopyToLocal(s, L"guestdir\\upload.bin", L"C:\\smb_down.bin", FALSE);
    CHECKV(!e && local_equals(L"C:\\smb_down.bin", data, BIG), "download equals the upload", "%u", (unsigned)e);
    e = ShzSmbOpen(s, L"guestdir\\upload.bin", GENERIC_READ | GENERIC_WRITE, OPEN_EXISTING, &file);
    CHECK(!e && ShzSmbFileSize(file) == BIG, "open read/write");
    if (!e) {
        e = ShzSmbWrite(file, 1000, "patched", 7, &n);
        CHECK(!e && n == 7, "write at an offset");
        e = ShzSmbRead(file, 998, part, 11, &n);
        CHECK(!e && n == 11 && !memcmp(part + 2, "patched", 7) && part[0] == data[998], "read it back");
        e = ShzSmbRead(file, BIG - 5, part, 64, &n);
        CHECK(!e && n == 5, "read stops at the end of the file");
        CHECK(!ShzSmbSetEndOfFile(file, 4096), "truncate");
        CHECK(!ShzSmbCloseFile(file), "close");
    }
    e = ShzSmbStat(s, L"guestdir\\upload.bin", &info);
    CHECK(!e && info.nFileSizeLow == 4096, "the new size is on the server");
    CHECK(ShzSmbRemoveDirectory(s, L"guestdir") == ERROR_DIR_NOT_EMPTY, "a directory with content is not removed");
    CHECK(!ShzSmbRename(s, L"guestdir\\upload.bin", L"guestdir\\renamed.bin", FALSE), "rename");
    CHECK(ShzSmbStat(s, L"guestdir\\upload.bin", &info) == ERROR_FILE_NOT_FOUND, "old name is gone");
    CHECK(!ShzSmbDelete(s, L"guestdir\\renamed.bin"), "delete");
    CHECK(!ShzSmbRemoveDirectory(s, L"guestdir"), "remove the empty directory");
    CHECK(ShzSmbStat(s, L"..\\x", &info) == ERROR_INVALID_NAME, "no .. components");
    e = ShzSmbCopyFromLocal(s, L"C:\\smb_up.bin", L"guest_upload.bin", FALSE);
    CHECKV(!e, "leave one upload for the host to compare", "%u", (unsigned)e);
    HeapFree(GetProcessHeap(), 0, data);
}

static void sessions(void)
{
    SHZSMB_OPTIONS o;
    SHZSMB_SHARE *s = 0;
    SHZSMB_INFO info;
    find_t f = { L"readme.txt", 0, 0, 0, 0 };
    DWORD e = 0, i;
    static const WORD dialects[3] = { 0x0210, 0x0300, 0x0302 };
    memset(&o, 0, sizeof o);
    o.user = user_w;
    o.password = password_w;
    for (i = 0; i < 15; ++i) {                     /* the address may still be on its way (DHCP) */
        e = ShzSmbConnect(share_unc, &o, &s);
        if (e != ERROR_BAD_NETPATH) break;
        Sleep(2000);
    }
    CHECKV(!e, "connect with user and password", "error %u", (unsigned)e);
    if (e) return;
    ShzSmbGetInfo(s, &info);
    printf("dialect %04x signing %d encrypted %d\n", info.dialect, info.signing, info.encrypted);
    CHECK(info.dialect == 0x0311 && info.signing && !info.encrypted && !info.guest, "SMB 3.1.1, signed");
    files(s);
    ShzSmbDisconnect(s);

    CHECK(CreateFileW(L"\\\\10.0.2.100@4450\\share\\hello.txt", GENERIC_READ, 0, 0, OPEN_EXISTING, 0, 0) == INVALID_HANDLE_VALUE,
          "CreateFileW does not redirect UNC names (documented)");

    e = ShzSmbConnect(secret_unc, &o, &s);
    CHECKV(!e, "share that requires encryption", "%u", (unsigned)e);
    if (!e) {
        ShzSmbGetInfo(s, &info);
        CHECK(info.encrypted && info.signing, "encrypted");
        e = ShzSmbStat(s, L"s.txt", (WIN32_FIND_DATAW *)HeapAlloc(GetProcessHeap(), 0, sizeof(WIN32_FIND_DATAW)));
        CHECKV(!e, "a request over the sealed channel", "%u", (unsigned)e);
        ShzSmbDisconnect(s);
    }
    for (i = 0; i < 3; ++i) {
        o.min_dialect = o.max_dialect = dialects[i];
        o.flags = dialects[i] >= 0x0300 ? SHZSMB_ENCRYPT : 0;
        e = ShzSmbConnect(share_unc, &o, &s);
        CHECKV(!e, "older dialect connects", "dialect %04x error %u", dialects[i], (unsigned)e);
        if (!e) {
            find_t h = { L"hello.txt", 0, 0, 0, 0 };
            ShzSmbGetInfo(s, &info);
            e = ShzSmbList(s, L"", 0, find_cb, &h);
            CHECKV(info.dialect == dialects[i] && info.signing && info.encrypted == (i > 0) && !e && h.found,
                   "older dialect works", "dialect %04x error %u", info.dialect, (unsigned)e);
            ShzSmbDisconnect(s);
        }
    }
    o.min_dialect = o.max_dialect = 0;
    o.flags = 0;
    o.password = L"wrong";
    CHECK(ShzSmbConnect(share_unc, &o, &s) == ERROR_LOGON_FAILURE, "wrong password");
    o.user = L"nobody-here";
    CHECK(ShzSmbConnect(public_unc, &o, &s) == ERROR_ACCOUNT_RESTRICTION, "a password logon answered as guest is refused");
    o.user = L"guest";
    o.password = L"";
    o.flags = SHZSMB_ALLOW_GUEST;
    e = ShzSmbConnect(public_unc, &o, &s);
    CHECKV(!e, "guest logon when asked for", "%u", (unsigned)e);
    if (!e) {
        ShzSmbGetInfo(s, &info);
        e = ShzSmbList(s, L"", 0, find_cb, &f);
        CHECK(info.guest && !info.signing && !e && f.found, "guest sees the public share");
        ShzSmbDisconnect(s);
    }
    memset(&o, 0, sizeof o);
    o.user = user_w;
    o.password = password_w;
    shares_found = 0;
    e = ShzSmbEnumShares(server, &o, share_cb, 0);
    CHECKV(!e && shares_found == 7, "share list of the server", "error %u found %u", (unsigned)e, shares_found);
}

static unsigned uses;
static void CALLBACK use_cb(LPCWSTR remote, LPCWSTR user, void *context)
{
    (void)context;
    if (k32t_weq(remote, share_unc) && k32t_weq(user, user_w)) ++uses;
}

static void net_tool(void)
{
    char args[512];
    SHZSMB_SHARE *s = 0;
    snprintf(args, sizeof args, "view \\\\%s /user:%s /password:%s", server_a, user_a, password_a);
    CHECK(run_net(args) == 0, "net view lists the shares");
    snprintf(args, sizeof args, "use \\\\%s\\share %s /user:%s", server_a, password_a, user_a);
    CHECK(run_net(args) == 0, "net use connects and remembers");
    CHECK(run_net("use") == 0, "net use lists");
    uses = 0;
    CHECK(!ShzSmbUseEnum(use_cb, 0) && uses == 1, "the connection made by net.exe is seen by another process");
    CHECK(!ShzSmbConnect(share_unc, 0, &s), "connect without credentials uses the remembered ones");
    ShzSmbDisconnect(s);
    snprintf(args, sizeof args, "dir \\\\%s\\share", server_a);
    CHECK(run_net(args) == 0, "net dir without a password");
    snprintf(args, sizeof args, "type \\\\%s\\share\\hello.txt", server_a);
    CHECK(run_net(args) == 0, "net type");
    snprintf(args, sizeof args, "copy \\\\%s\\share\\hello.txt C:\\hello-copy.txt /y", server_a);
    CHECK(run_net(args) == 0 && GetFileAttributesW(L"C:\\hello-copy.txt") != INVALID_FILE_ATTRIBUTES, "net copy from the share");
    snprintf(args, sizeof args, "copy C:\\hello-copy.txt \\\\%s\\share\\from-net.txt", server_a);
    CHECK(run_net(args) == 0, "net copy to the share");
    CHECK(run_net(args) != 0, "net copy refuses to overwrite without /y");
    snprintf(args, sizeof args, "md \\\\%s\\share\\netdir", server_a);
    CHECK(run_net(args) == 0, "net md");
    snprintf(args, sizeof args, "copy \\\\%s\\share\\from-net.txt \\\\%s\\share\\netdir", server_a, server_a);
    CHECK(run_net(args) == 0, "net copy between share paths");
    snprintf(args, sizeof args, "ren \\\\%s\\share\\netdir\\from-net.txt netdir\\renamed.txt", server_a);
    CHECK(run_net(args) == 0, "net ren");
    snprintf(args, sizeof args, "del \\\\%s\\share\\netdir\\renamed.txt", server_a);
    CHECK(run_net(args) == 0, "net del");
    snprintf(args, sizeof args, "rd \\\\%s\\share\\netdir", server_a);
    CHECK(run_net(args) == 0, "net rd");
    snprintf(args, sizeof args, "use \\\\%s\\share /delete", server_a);
    CHECK(run_net(args) == 0, "net use /delete");
    CHECK(ShzSmbConnect(share_unc, 0, &s) == ERROR_ACCESS_DENIED, "afterwards only anonymous access is left");
}

static void wnet(void)
{
    HMODULE mpr;
    __typeof__(&WNetAddConnection2W) add;
    __typeof__(&WNetCancelConnection2W) cancel;
    __typeof__(&WNetOpenEnumW) open_enum;
    __typeof__(&WNetEnumResourceW) next;
    __typeof__(&WNetCloseEnum) close_enum;
    NETRESOURCEW r;
    BYTE buf[4096];
    HANDLE h = 0;
    DWORD e, count, size, n, i;
    int found = 0;
    CHECK(!ShzSmbRegisterProvider(), "register the network provider");
    mpr = LoadLibraryW(L"mpr.dll");
    CHECK(mpr != 0, "load mpr.dll");
    if (!mpr) return;
#define BIND(v, name) v = (__typeof__(v))GetProcAddress(mpr, name)
    BIND(add, "WNetAddConnection2W");
    BIND(cancel, "WNetCancelConnection2W");
    BIND(open_enum, "WNetOpenEnumW");
    BIND(next, "WNetEnumResourceW");
    BIND(close_enum, "WNetCloseEnum");
    if (!add || !cancel || !open_enum || !next || !close_enum) return;
    memset(&r, 0, sizeof r);
    r.dwType = RESOURCETYPE_DISK;
    r.lpRemoteName = share_unc;
    e = add(&r, password_w, user_w, 0);
    CHECKV(e == NO_ERROR, "WNetAddConnection2W", "%u", (unsigned)e);
    e = open_enum(RESOURCE_CONNECTED, RESOURCETYPE_DISK, 0, 0, &h);
    CHECKV(e == NO_ERROR, "enumerate connections", "%u", (unsigned)e);
    if (!e) {
        count = 16;
        size = sizeof buf;
        e = next(h, &count, buf, &size);
        for (i = 0; e == NO_ERROR && i < count; ++i)
            if (k32t_weq(((NETRESOURCEW *)buf)[i].lpRemoteName, share_unc)) found = 1;
        CHECKV(found, "the connection is listed", "%u count %u", (unsigned)e, (unsigned)count);
        close_enum(h);
    }
    memset(&r, 0, sizeof r);
    r.dwScope = RESOURCE_GLOBALNET;
    r.dwType = RESOURCETYPE_DISK;
    r.dwUsage = RESOURCEUSAGE_CONTAINER;
    r.lpRemoteName = server;
    r.lpProvider = L"ShizukuOS SMB Network";
    e = open_enum(RESOURCE_GLOBALNET, RESOURCETYPE_DISK, 0, &r, &h);
    CHECKV(e == NO_ERROR, "enumerate the server's shares", "%u", (unsigned)e);
    if (!e) {
        found = 0;
        for (n = 0; n < 16; ++n) {
            count = 16;
            size = sizeof buf;
            if (next(h, &count, buf, &size) != NO_ERROR || !count) break;
            for (i = 0; i < count; ++i)
                if (k32t_weq(((NETRESOURCEW *)buf)[i].lpRemoteName, share_unc)) found = 1;
        }
        CHECK(found, "\\\\server\\share is among them");
        close_enum(h);
    }
    e = cancel(share_unc, 0, FALSE);
    CHECKV(e == NO_ERROR, "WNetCancelConnection2W", "%u", (unsigned)e);
    CHECK(cancel(share_unc, 0, FALSE) != NO_ERROR, "cancelling again fails");
    FreeLibrary(mpr);
    CHECK(!ShzSmbUnregisterProvider(), "unregister the provider");
}

int main(int argc, char **argv)
{
    offline();
    if (argc > 3) {
        snprintf(server_a, sizeof server_a, "%s", argv[1]);
        snprintf(user_a, sizeof user_a, "%s", argv[2]);
        snprintf(password_a, sizeof password_a, "%s", argv[3]);
        widen("\\\\", server, 3);
        widen(server_a, server + 2, 126);
        join(share_unc, server, L"\\share");
        join(secret_unc, server, L"\\secret");
        join(public_unc, server, L"\\public");
        widen(user_a, user_w, 64);
        widen(password_a, password_w, 64);
        sessions();
        net_tool();
        wnet();
        printf(k32t_failed ? "SHZ-SMB-FAIL\n" : "SHZ-SMB-PASS\n");
        printf("SHZ-SMB-CHECKS %d checked %d failed\n", k32t_checks, k32t_failed);
    }
    return k32t_finish("T_SMB");
}
