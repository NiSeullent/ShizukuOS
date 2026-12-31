/* SPDX-License-Identifier: GPL-2.0-only
 * Backup and restore of a folder as an ordinary ZIP (minizip), so the copy opens on any computer.
 * Data safety: the archive is written beside its final name, flushed, read back in full (CRC and the counts in
 * SHZ-BACKUP.txt) and only then renamed; an existing backup is never replaced. Restore reads the whole archive first,
 * then writes only new files: nothing that exists is overwritten. */
#ifndef SHZ_BACKUP_H
#define SHZ_BACKUP_H
#include <windows.h>
#include <zip.h>
#include <unzip.h>
#include <iowin32.h>
#include "safe_name.h"

#define BK_PATH 1024
#define BK_CHUNK 65536
#define BK_MANIFEST "SHZ-BACKUP.txt"
#define BK_PREFIX "files/"

typedef struct bk_state {
    volatile LONG files, failed, skipped, cancel;
    volatile LONGLONG bytes;
    WCHAR error[200];
} bk_state;

static unsigned char bk_chunk[BK_CHUNK];

static int bk_len(const WCHAR *s) { int n = 0; while (s[n]) ++n; return n; }
static int bk_cat(WCHAR *d, const WCHAR *s)
{
    int n = bk_len(d), i;
    for (i = 0; s[i]; ++i) {
        if (n + i + 1 >= BK_PATH) return 0;
        d[n + i] = s[i];
    }
    d[n + i] = 0;
    return 1;
}
static int bk_join(WCHAR *out, const WCHAR *dir, const WCHAR *name)
{
    out[0] = 0;
    if (!bk_cat(out, dir)) return 0;
    if (bk_len(out) && out[bk_len(out) - 1] != L'\\' && !bk_cat(out, L"\\")) return 0;
    return bk_cat(out, name);
}
static int bk_fail(bk_state *st, const WCHAR *why) { lstrcpynW(st->error, why, 200); return 0; }

/* Case-insensitive "is path inside dir". */
static int bk_inside(const WCHAR *path, const WCHAR *dir)
{
    WCHAR a[BK_PATH], b[BK_PATH];
    int n;
    if (!GetFullPathNameW(path, BK_PATH, a, NULL) || !GetFullPathNameW(dir, BK_PATH, b, NULL)) return 1;
    n = bk_len(b);
    if (n && b[n - 1] == L'\\') b[--n] = 0;
    if (bk_len(a) <= n || a[n] != L'\\') return 0;
    a[n] = 0;
    return !lstrcmpiW(a, b);
}

static void bk_zip_time(HANDLE f, zip_fileinfo *info)
{
    FILETIME ft, local;
    SYSTEMTIME t;
    ZeroMemory(info, sizeof *info);
    if (GetFileTime(f, NULL, NULL, &ft) && FileTimeToLocalFileTime(&ft, &local) && FileTimeToSystemTime(&local, &t)) {
        info->tmz_date.tm_year = t.wYear; info->tmz_date.tm_mon = t.wMonth - 1; info->tmz_date.tm_mday = t.wDay;
        info->tmz_date.tm_hour = t.wHour; info->tmz_date.tm_min = t.wMinute; info->tmz_date.tm_sec = t.wSecond;
    }
}

static int bk_zip_new(zipFile z, const char *name, const zip_fileinfo *info)
{
    return zipOpenNewFileInZip4_64(z, name, info, NULL, 0, NULL, 0, NULL, Z_DEFLATED, 1, 0, -MAX_WBITS, 8,
                                   Z_DEFAULT_STRATEGY, NULL, 0, 0, 0x800 /* UTF-8 names */, 1) == ZIP_OK;
}

/* "files/<rel with '/'>" (plus '/' for a folder) */
static int bk_entry_name(const WCHAR *rel, int folder, char *out, int cap)
{
    WCHAR w[BK_PATH];
    int i, n;
    lstrcpynW(w, rel, BK_PATH - 1);
    for (i = 0; w[i]; ++i)
        if (w[i] == L'\\') w[i] = L'/';
    if (folder) { w[i] = L'/'; w[i + 1] = 0; }
    lstrcpynA(out, BK_PREFIX, cap);
    n = lstrlenA(out);
    return bk_safe_rel((const bk_wchar *)w) && WideCharToMultiByte(CP_UTF8, 0, w, -1, out + n, cap - n, NULL, NULL) > 0;
}

/* 0 only when the archive itself can no longer be written; a file that cannot be read is counted and skipped. */
static int bk_add_file(zipFile z, const WCHAR *path, const char *name, bk_state *st)
{
    zip_fileinfo info;
    DWORD got = 0;
    int ok = 1;
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) { InterlockedIncrement(&st->failed); return 1; }
    bk_zip_time(f, &info);
    if (!bk_zip_new(z, name, &info)) { CloseHandle(f); return 0; }
    for (;;) {
        if (!ReadFile(f, bk_chunk, BK_CHUNK, &got, NULL)) { ok = 0; InterlockedIncrement(&st->failed); break; }
        if (!got) break;
        if (st->cancel || zipWriteInFileInZip(z, bk_chunk, got) != ZIP_OK) { CloseHandle(f); zipCloseFileInZip(z); return 0; }
        InterlockedExchangeAdd64(&st->bytes, got);
    }
    CloseHandle(f);
    if (zipCloseFileInZip(z) != ZIP_OK) return 0;
    if (ok) InterlockedIncrement(&st->files);
    return ok ? 1 : 0;                                     /* a half-read file must not look complete */
}

static int bk_walk(zipFile z, const WCHAR *root, const WCHAR *rel, int depth, bk_state *st)
{
    WIN32_FIND_DATAW fd;
    WCHAR dir[BK_PATH], pattern[BK_PATH], path[BK_PATH], child[BK_PATH];
    char name[BK_PATH * 3];
    HANDLE h;
    int ok = 1;
    if (depth > 64) { InterlockedIncrement(&st->failed); return 1; }
    if (!(rel[0] ? bk_join(dir, root, rel) : (dir[0] = 0, bk_cat(dir, root))) || !bk_join(pattern, dir, L"*")) {
        InterlockedIncrement(&st->failed);
        return 1;
    }
    h = FindFirstFileW(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        if (GetLastError() != ERROR_FILE_NOT_FOUND) InterlockedIncrement(&st->failed);
        return 1;
    }
    do {
        if (fd.cFileName[0] == L'.' && (!fd.cFileName[1] || (fd.cFileName[1] == L'.' && !fd.cFileName[2]))) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if (!(rel[0] ? bk_join(child, rel, fd.cFileName) : (child[0] = 0, bk_cat(child, fd.cFileName))) ||
            !bk_join(path, dir, fd.cFileName) ||
            !bk_entry_name(child, fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY ? 1 : 0, name, sizeof name)) {
            InterlockedIncrement(&st->failed);
            continue;
        }
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            zip_fileinfo info;
            ZeroMemory(&info, sizeof info);
            ok = bk_zip_new(z, name, &info) && zipCloseFileInZip(z) == ZIP_OK && bk_walk(z, root, child, depth + 1, st);
        } else
            ok = bk_add_file(z, path, name, st);
    } while (ok && !st->cancel && FindNextFileW(h, &fd));
    FindClose(h);
    return ok && !st->cancel;
}

static unzFile bk_open(const WCHAR *path)
{
    zlib_filefunc64_def fn;
    fill_win32_filefunc64W(&fn);
    return unzOpen2_64(path, &fn);
}

/* The current entry's name below files/, or 0 for the manifest, or -1 for anything this program did not write. */
static int bk_current(unzFile z, unz_file_info64 *info, WCHAR *rel)
{
    char raw[BK_PATH * 3];
    if (unzGetCurrentFileInfo64(z, info, raw, sizeof raw, NULL, 0, NULL, 0) != UNZ_OK || info->size_filename >= sizeof raw ||
        (info->flag & 1))
        return -1;
    if (!lstrcmpA(raw, BK_MANIFEST)) return 0;
    if (lstrlenA(raw) <= 6 || CompareStringA(LOCALE_INVARIANT, 0, raw, 6, BK_PREFIX, 6) != CSTR_EQUAL ||
        !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, raw + 6, -1, rel, BK_PATH) || !bk_safe_rel((const bk_wchar *)rel))
        return -1;
    return 1;
}

static unsigned long long bk_number(const char *text, const char *key)
{
    const char *p = text;
    const int k = lstrlenA(key);
    unsigned long long v = 0;
    for (; *p; ++p)
        if ((p == text || p[-1] == '\n') && CompareStringA(LOCALE_INVARIANT, 0, p, k, key, k) == CSTR_EQUAL) {
            for (p += k; *p >= '0' && *p <= '9'; ++p) v = v * 10 + (unsigned)(*p - '0');
            return v;
        }
    return ~0ull;
}

/* Reads every byte of the archive: each entry's CRC, and the file and byte counts the manifest promised. */
static int bk_verify(const WCHAR *zip, bk_state *st)
{
    unzFile z = bk_open(zip);
    unsigned long long files = 0, bytes = 0;
    char manifest[512];
    WCHAR rel[BK_PATH];
    int rc, have = 0;
    if (!z) return bk_fail(st, L"백업 파일을 열 수 없습니다");
    for (rc = unzGoToFirstFile(z); rc == UNZ_OK; rc = unzGoToNextFile(z)) {
        unz_file_info64 info;
        unsigned long long n = 0;
        int got, kind = bk_current(z, &info, rel), len = 0;
        if (kind < 0 || have || st->cancel || unzOpenCurrentFile(z) != UNZ_OK) break;
        while ((got = unzReadCurrentFile(z, bk_chunk, BK_CHUNK)) > 0) {
            if (!kind && len + got < (int)sizeof manifest) { CopyMemory(manifest + len, bk_chunk, got); len += got; }
            n += (unsigned)got;
            if (kind) InterlockedExchangeAdd64(&st->bytes, got);      /* the backup compares this with its files */
        }
        if (unzCloseCurrentFile(z) != UNZ_OK || got < 0 || n != info.uncompressed_size) break;
        if (!kind) {
            manifest[len] = 0;
            have = 1;
        } else if (rel[bk_len(rel) - 1] != L'/') {
            ++files;
            bytes += n;
            InterlockedIncrement(&st->files);
        }
    }
    unzClose(z);
    if (rc != UNZ_END_OF_LIST_OF_FILE || !have || bk_number(manifest, "files=") != files || bk_number(manifest, "bytes=") != bytes)
        return bk_fail(st, L"백업 파일이 손상되었거나 끝까지 만들어지지 않았습니다");
    return 1;
}

static int bk_backup(const WCHAR *src, const WCHAR *zip, bk_state *st)
{
    WCHAR part[BK_PATH];
    zlib_filefunc64_def fn;
    zipFile z;
    zip_fileinfo info;
    char manifest[256];
    HANDLE f;
    int ok, n;
    bk_state check;
    if (bk_inside(zip, src)) return bk_fail(st, L"백업 파일은 백업할 폴더 밖에 저장해야 합니다");
    if (GetFileAttributesW(zip) != INVALID_FILE_ATTRIBUTES) return bk_fail(st, L"같은 이름의 파일이 이미 있습니다");
    part[0] = 0;
    if (!bk_cat(part, zip) || !bk_cat(part, L".part")) return bk_fail(st, L"경로가 너무 깁니다");
    fill_win32_filefunc64W(&fn);
    z = zipOpen2_64(part, APPEND_STATUS_CREATE, NULL, &fn);
    if (!z) return bk_fail(st, L"백업 파일을 만들 수 없습니다. 드라이브에 쓸 수 있는지 확인하세요");
    ok = bk_walk(z, src, L"", 0, st);
    if (ok) {
        n = wsprintfA(manifest, "SHZBACKUP 1\nfiles=%lu\nbytes=%I64u\nskipped=%lu\n", (unsigned long)st->files,
                      (unsigned long long)st->bytes, (unsigned long)st->failed);
        ZeroMemory(&info, sizeof info);
        ok = bk_zip_new(z, BK_MANIFEST, &info) && zipWriteInFileInZip(z, manifest, n) == ZIP_OK && zipCloseFileInZip(z) == ZIP_OK;
    }
    if (zipClose(z, NULL) != ZIP_OK) ok = 0;
    if (ok) {
        f = CreateFileW(part, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        ok = f != INVALID_HANDLE_VALUE && FlushFileBuffers(f);
        if (f != INVALID_HANDLE_VALUE && !CloseHandle(f)) ok = 0;
    }
    if (ok) {
        ZeroMemory(&check, sizeof check);
        ok = bk_verify(part, &check) && check.files == st->files && check.bytes == st->bytes;
    }
    if (ok) ok = MoveFileExW(part, zip, MOVEFILE_WRITE_THROUGH) != 0;
    if (!ok) {
        DeleteFileW(part);
        return bk_fail(st, st->cancel ? L"백업을 취소했습니다" : L"백업하지 못했습니다. 드라이브의 남은 공간을 확인하세요");
    }
    return 1;
}

/* Creates the folders above path. */
static void bk_parents(WCHAR *path)
{
    int i;
    for (i = 3; path[i]; ++i)
        if (path[i] == L'\\') {
            path[i] = 0;
            CreateDirectoryW(path, NULL);
            path[i] = L'\\';
        }
}

static int bk_restore(const WCHAR *zip, const WCHAR *dest, bk_state *st)
{
    bk_state check;
    unzFile z;
    WCHAR rel[BK_PATH], target[BK_PATH];
    int rc, i;
    ZeroMemory(&check, sizeof check);
    if (!bk_verify(zip, &check)) return bk_fail(st, check.error);      /* nothing is written from a damaged archive */
    z = bk_open(zip);
    if (!z) return bk_fail(st, L"백업 파일을 열 수 없습니다");
    CreateDirectoryW(dest, NULL);
    for (rc = unzGoToFirstFile(z); rc == UNZ_OK && !st->cancel; rc = unzGoToNextFile(z)) {
        unz_file_info64 info;
        const int kind = bk_current(z, &info, rel);
        HANDLE f;
        int got, good = 1;
        if (!kind) continue;
        if (kind < 0 || !bk_join(target, dest, rel)) { InterlockedIncrement(&st->failed); continue; }
        for (i = bk_len(dest); target[i]; ++i)
            if (target[i] == L'/') target[i] = L'\\';
        bk_parents(target);
        if (target[bk_len(target) - 1] == L'\\') continue;
        f = CreateFileW(target, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f == INVALID_HANDLE_VALUE) {
            if (GetLastError() == ERROR_FILE_EXISTS || GetLastError() == ERROR_ALREADY_EXISTS) InterlockedIncrement(&st->skipped);
            else InterlockedIncrement(&st->failed);
            continue;
        }
        if (unzOpenCurrentFile(z) != UNZ_OK) good = 0;
        else {
            while ((got = unzReadCurrentFile(z, bk_chunk, BK_CHUNK)) > 0) {
                DWORD put = 0;
                if (!WriteFile(f, bk_chunk, (DWORD)got, &put, NULL) || put != (DWORD)got) { good = 0; break; }
                InterlockedExchangeAdd64(&st->bytes, got);
            }
            if (got < 0) good = 0;
            if (unzCloseCurrentFile(z) != UNZ_OK) good = 0;
        }
        if (!FlushFileBuffers(f)) good = 0;
        if (!CloseHandle(f)) good = 0;
        if (good) InterlockedIncrement(&st->files);
        else { DeleteFileW(target); InterlockedIncrement(&st->failed); }
    }
    unzClose(z);
    if (st->cancel) return bk_fail(st, L"복원을 취소했습니다");
    return 1;
}
#endif
