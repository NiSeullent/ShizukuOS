/* SPDX-License-Identifier: GPL-2.0-only
 * The recovery app's backup, verify and restore on a folder under C:\ (apps/shzrecovery/backup.h). */
/* backup.h first: zip.h pulls in <stdio.h>, which k32test.h's printf macro would rewrite */
#include "../apps/shzrecovery/backup.h"
#include "k32test.h"

static WCHAR work[BK_PATH];
static WCHAR path_buf[8][BK_PATH];

/* <work folder>\name, valid until eight more calls */
static const WCHAR *at(const WCHAR *name)
{
    static unsigned next;
    WCHAR *p = path_buf[next++ & 7];
    bk_join(p, work, name);
    return p;
}

static int put(const WCHAR *path, const void *data, DWORD n)
{
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD done = 0;
    int ok = f != INVALID_HANDLE_VALUE && WriteFile(f, data, n, &done, NULL) && done == n;
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    return ok;
}

static int same(const WCHAR *path, const void *data, DWORD n)
{
    static unsigned char got[200001];
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    DWORD done = 0;
    int ok = f != INVALID_HANDLE_VALUE && ReadFile(f, got, sizeof got, &done, NULL) && done == n && !memcmp(got, data, n);
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    return ok;
}

/* File data must reach a static buffer nobody has written yet: an initialised one is a shared image page, and in an
 * image mapped from disk so is a zero one. */
static unsigned char untouched_data[3 * 4096] = {1};
static unsigned char untouched_zero[3 * 4096];

static int read_into(const WCHAR *path, unsigned char *buf, DWORD n)
{
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    DWORD done = 0;
    int ok = f != INVALID_HANDLE_VALUE && ReadFile(f, buf, n, &done, NULL) && done == n;
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    return ok;
}

int main(void)
{
    static unsigned char big[200000];
    static bk_state st, verify, restore;
    unsigned i;
    WCHAR profile[BK_PATH];
    for (i = 0; i < sizeof big; ++i) big[i] = (unsigned char)(i * 7 + (i >> 9));
    /* a signed-in user may only write in the profile; the boot test run has no session and uses C:\ */
    if (GetEnvironmentVariableW(L"USERPROFILE", profile, BK_PATH)) bk_join(work, profile, L"T_BACKUP");
    if (!work[0] || (!CreateDirectoryW(work, NULL) && GetLastError() != ERROR_ALREADY_EXISTS)) {
        work[0] = 0;
        bk_cat(work, L"C:\\T_BACKUP");
        CreateDirectoryW(work, NULL);
    }
    CreateDirectoryW(at(L"src"), NULL);
    CreateDirectoryW(at(L"src\\folder"), NULL);
    CHECK(put(at(L"src\\one.txt"), "hello", 5) && put(at(L"src\\folder\\big.bin"), big, sizeof big) &&
          put(at(L"src\\folder\\empty"), "", 0), "source files written");
    CHECKV(read_into(at(L"src\\folder\\big.bin"), untouched_data + 4096, 8192) && !memcmp(untouched_data + 4096, big, 8192),
           "a read into untouched initialised data", "error %u", (unsigned)GetLastError());
    CHECKV(read_into(at(L"src\\folder\\big.bin"), untouched_zero + 4096, 8192) && !memcmp(untouched_zero + 4096, big, 8192),
           "a read into untouched zero data", "error %u", (unsigned)GetLastError());
    DeleteFileW(at(L"copy.zip"));
    i = bk_backup(at(L"src"), at(L"copy.zip"), &st) == 1;
    { char why[600]; WideCharToMultiByte(CP_UTF8, 0, st.error, -1, why, sizeof why, NULL, NULL);
      CHECKV(i, "backup succeeds", "%s, error %u", why, (unsigned)GetLastError()); }
    CHECKV(st.files == 3 && st.bytes == 5 + sizeof big && !st.failed, "backup counts the three files", "files=%ld bytes=%lld",
           (long)st.files, (long long)st.bytes);
    CHECK(bk_verify(at(L"copy.zip"), &verify) == 1 && verify.files == 3 && verify.bytes == 5 + sizeof big,
          "verify reads the same counts");
    CHECK(bk_restore(at(L"copy.zip"), at(L"out"), &restore) == 1 && restore.files == 3 && !restore.failed,
          "restore writes the three files");
    CHECK(same(at(L"out\\one.txt"), "hello", 5) && same(at(L"out\\folder\\big.bin"), big, sizeof big) &&
          same(at(L"out\\folder\\empty"), "", 0), "restored content is identical");
    ZeroMemory(&restore, sizeof restore);
    CHECK(put(at(L"out\\one.txt"), "mine", 4) && bk_restore(at(L"copy.zip"), at(L"out"), &restore) == 1 &&
          restore.skipped == 3 && same(at(L"out\\one.txt"), "mine", 4), "restore never overwrites an existing file");
    return k32t_finish("t_backup");
}
