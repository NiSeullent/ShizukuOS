/* SPDX-License-Identifier: GPL-2.0-only
 * Sandbox: vault I/O on Win32 and the box <-> vault copy (store.h). */
#include <windows.h>
#include <bcrypt.h>
#include <string.h>
#include "store.h"

static WCHAR dir[STORE_PATH];
static store_item items[VAULT_FILES_MAX];
static uint32_t nitems;

static void copy_w(WCHAR *d, int cap, const WCHAR *s)
{
    int i = 0;
    while (s[i] && i + 1 < cap) { d[i] = s[i]; ++i; }
    d[i] = 0;
}

static void cat_w(WCHAR *d, int cap, const WCHAR *s)
{
    int n = lstrlenW(d);
    copy_w(d + n, cap - n, s);
}

/* ---------------------------------------------------------------- vault_io */
static void full_name(WCHAR *out, const char *name)
{
    int n, i;
    copy_w(out, STORE_PATH, dir);
    cat_w(out, STORE_PATH, L"\\");
    n = lstrlenW(out);
    for (i = 0; name[i] && n + i + 1 < STORE_PATH; ++i) out[n + i] = (WCHAR)(unsigned char)name[i];
    out[n + i] = 0;
}

static void *io_open(void *ctx, const char *name, int create)
{
    WCHAR p[STORE_PATH];
    HANDLE h;
    (void)ctx;
    full_name(p, name);
    h = CreateFileW(p, create ? GENERIC_WRITE : GENERIC_READ, FILE_SHARE_READ, NULL, create ? CREATE_ALWAYS : OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL, NULL);
    return h == INVALID_HANDLE_VALUE ? NULL : (void *)h;
}

static int io_read(void *ctx, void *file, void *buf, uint32_t n)
{
    DWORD got = 0;
    (void)ctx;
    return ReadFile((HANDLE)file, buf, n, &got, NULL) ? (int)got : -1;
}

static int io_write(void *ctx, void *file, const void *buf, uint32_t n)
{
    DWORD put = 0;
    (void)ctx;
    return WriteFile((HANDLE)file, buf, n, &put, NULL) && put == n ? 0 : -1;
}

static int io_flush(void *ctx, void *file) { (void)ctx; return FlushFileBuffers((HANDLE)file) ? 0 : -1; }
static void io_close(void *ctx, void *file) { (void)ctx; CloseHandle((HANDLE)file); }

static int io_remove(void *ctx, const char *name)
{
    WCHAR p[STORE_PATH];
    (void)ctx;
    full_name(p, name);
    return DeleteFileW(p) ? 0 : -1;
}

static int io_list(void *ctx, void (*entry)(void *, const char *), void *arg)
{
    WCHAR p[STORE_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    (void)ctx;
    copy_w(p, STORE_PATH, dir);
    cat_w(p, STORE_PATH, L"\\*");
    h = FindFirstFileW(p, &fd);
    if (h == INVALID_HANDLE_VALUE) return -1;
    do {
        char name[64];
        int i;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        for (i = 0; fd.cFileName[i] && i < 63; ++i) name[i] = fd.cFileName[i] < 128 ? (char)fd.cFileName[i] : '?';
        name[i] = 0;
        entry(arg, name);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return 0;
}

static int io_random(void *ctx, void *buf, size_t n)
{
    (void)ctx;
    return BCryptGenRandom(NULL, buf, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 ? 0 : -1;
}

static const vault_io io = { NULL, io_open, io_read, io_write, io_flush, io_close, io_remove, io_list, io_random };

/* CreateDirectoryW for every prefix */
static void make_path(const WCHAR *path)
{
    WCHAR p[STORE_PATH];
    int i;
    copy_w(p, STORE_PATH, path);
    for (i = 3; p[i]; ++i)
        if (p[i] == L'\\') {
            p[i] = 0;
            CreateDirectoryW(p, NULL);
            p[i] = L'\\';
        }
    CreateDirectoryW(p, NULL);
}

const vault_io *store_open(void)
{
    DWORD n = GetEnvironmentVariableW(L"APPDATA", dir, STORE_PATH - 80);
    if (n && n < STORE_PATH - 80) cat_w(dir, STORE_PATH, L"\\SHZ\\Sandbox");
    else copy_w(dir, STORE_PATH, L"C:\\SandboxVault");      /* not under C:\SHZ, which boxed programs can read */
    make_path(dir);
    return &io;
}

const WCHAR *store_dir(void) { return dir; }

int store_volatile(void)
{
    WCHAR root[4] = L"C:\\", fs[16];
    root[0] = dir[0];
    if (!GetVolumeInformationW(root, NULL, 0, NULL, NULL, NULL, fs, 16)) return 0;
    return !lstrcmpW(fs, L"SHZFS");
}

/* ---------------------------------------------------------------- box <-> vault */
uint32_t store_count(void) { return nitems; }
const store_item *store_at(uint32_t i) { return i < nitems ? &items[i] : NULL; }

void store_forget(void)
{
    SecureZeroMemory(items, sizeof items);
    nitems = 0;
}

void store_win_path(WCHAR *out, const WCHAR *home, const char *rel)
{
    int n, m;
    copy_w(out, STORE_PATH, home);
    cat_w(out, STORE_PATH, L"\\");
    n = lstrlenW(out);
    m = MultiByteToWideChar(CP_UTF8, 0, rel, -1, out + n, STORE_PATH - n);
    if (!m) out[n] = 0;
    for (; out[n]; ++n) if (out[n] == L'/') out[n] = L'\\';
}

const WCHAR *store_base_name(const WCHAR *path)
{
    const WCHAR *b = path;
    for (; *path; ++path) if (*path == L'\\' || *path == L'/') b = path + 1;
    return b;
}

static int read_source(void *arg, void *buf, uint32_t cap)
{
    DWORD got = 0;
    return ReadFile((HANDLE)arg, buf, cap, &got, NULL) ? (int)got : -1;
}

static int write_sink(void *arg, const void *buf, uint32_t n)
{
    DWORD put = 0;
    return WriteFile((HANDLE)arg, buf, n, &put, NULL) && put == n ? 0 : -1;
}

static uint64_t ft64(FILETIME t) { return (uint64_t)t.dwHighDateTime << 32 | t.dwLowDateTime; }

static store_item *item_find(const char *path)
{
    uint32_t i;
    for (i = 0; i < nitems; ++i)
        if (!strcmp(items[i].path, path)) return &items[i];
    return NULL;
}

/* Parents of rel (under home), one by one. */
static void make_parents(const WCHAR *home, const WCHAR *full)
{
    WCHAR p[STORE_PATH];
    int i, start = lstrlenW(home) + 1;
    copy_w(p, STORE_PATH, full);
    for (i = start; p[i]; ++i)
        if (p[i] == L'\\') {
            p[i] = 0;
            CreateDirectoryW(p, NULL);
            p[i] = L'\\';
        }
}

int store_materialize(vault *v, const WCHAR *home)
{
    uint32_t i;
    store_forget();
    for (i = 0; i < vault_count(v); ++i) {
        const vault_entry *e = vault_at(v, i);
        WCHAR p[STORE_PATH];
        WIN32_FILE_ATTRIBUTE_DATA a;
        store_item *it;
        store_win_path(p, home, e->path);
        make_parents(home, p);
        if (e->flags & VAULT_DIR) {
            if (!CreateDirectoryW(p, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) return VAULT_EIO;
        } else {
            FILETIME t;
            HANDLE h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            int st;
            if (h == INVALID_HANDLE_VALUE) return VAULT_EIO;
            st = vault_get(v, e->path, write_sink, h);
            t.dwLowDateTime = (DWORD)e->mtime;
            t.dwHighDateTime = (DWORD)(e->mtime >> 32);
            SetFileTime(h, NULL, NULL, &t);
            CloseHandle(h);
            if (st) return st;
        }
        if (nitems == VAULT_FILES_MAX) return VAULT_ELIMIT;
        if (!GetFileAttributesExW(p, GetFileExInfoStandard, &a)) return VAULT_EIO;
        it = &items[nitems++];
        memcpy(it->path, e->path, sizeof it->path);
        it->dir = (e->flags & VAULT_DIR) != 0;
        it->size = it->dir ? 0 : (uint64_t)a.nFileSizeHigh << 32 | a.nFileSizeLow;
        it->mtime = it->dir ? 0 : ft64(a.ftLastWriteTime);
    }
    return VAULT_OK;
}

typedef struct { vault *v; const WCHAR *home; int complete, error; } walk_t;

static void walk(walk_t *w, const char *rel, unsigned depth)
{
    WCHAR pattern[STORE_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    if (rel[0]) store_win_path(pattern, w->home, rel);
    else copy_w(pattern, STORE_PATH, w->home);
    cat_w(pattern, STORE_PATH, L"\\*");
    h = FindFirstFileW(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        if (GetLastError() != ERROR_FILE_NOT_FOUND || !rel[0]) w->complete = 0;
        return;
    }
    do {
        char path[VAULT_PATH_MAX], name[VAULT_PATH_MAX];
        const int is_dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        uint64_t size, mtime;
        store_item *it;
        size_t n = strlen(rel), m;
        if (!lstrcmpW(fd.cFileName, L".") || !lstrcmpW(fd.cFileName, L"..")) continue;
        if (!WideCharToMultiByte(CP_UTF8, 0, fd.cFileName, -1, name, sizeof name, NULL, NULL) ||
            (m = strlen(name)) + n + 2 > VAULT_PATH_MAX) {
            w->error = VAULT_ELIMIT;                         /* too long a path to keep: say so, lose nothing else */
            continue;
        }
        if (n) { memcpy(path, rel, n); path[n++] = '/'; }
        memcpy(path + n, name, m + 1);
        if (!vault_path_ok(path)) { w->error = VAULT_EINVAL; continue; }
        size = is_dir ? 0 : (uint64_t)fd.nFileSizeHigh << 32 | fd.nFileSizeLow;
        mtime = is_dir ? 0 : ft64(fd.ftLastWriteTime);
        it = item_find(path);
        if (!it || it->dir != is_dir || it->size != size || it->mtime != mtime) {
            int st = VAULT_OK;
            if (!it && nitems == VAULT_FILES_MAX) { w->error = VAULT_ELIMIT; continue; }
            if (w->v) {
                if (is_dir) st = vault_put(w->v, path, 0, VAULT_DIR, NULL, NULL);
                else {
                    WCHAR full[STORE_PATH];
                    HANDLE f;
                    store_win_path(full, w->home, path);
                    f = CreateFileW(full, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                                    OPEN_EXISTING, 0, NULL);
                    if (f == INVALID_HANDLE_VALUE) st = VAULT_EIO;
                    else {
                        st = vault_put(w->v, path, mtime, 0, read_source, f);
                        CloseHandle(f);
                    }
                }
            }
            if (st) {                                        /* keep what the vault already has; try again later */
                w->error = st;
                if (it) it->seen = 1;
                continue;
            }
            if (!it) {
                it = &items[nitems++];
                memcpy(it->path, path, sizeof it->path);
            }
            it->dir = is_dir;
            it->size = size;
            it->mtime = mtime;
        }
        it->seen = 1;
        if (is_dir) {
            if (depth < 24) walk(w, path, depth + 1);
            else w->complete = 0;
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

int store_sync(vault *v, const WCHAR *home)
{
    walk_t w = { v, home, 1, VAULT_OK };
    uint32_t i;
    for (i = 0; i < nitems; ++i) items[i].seen = 0;
    walk(&w, "", 0);
    if (w.complete)
        for (i = 0; i < nitems;) {
            if (items[i].seen) { ++i; continue; }
            if (v) vault_remove(v, items[i].path);           /* already gone there is fine */
            items[i] = items[--nitems];
        }
    else if (!w.error) w.error = VAULT_EIO;
    if (v) {
        const int st = vault_commit(v);
        if (st) return st;
    }
    return w.error;
}
