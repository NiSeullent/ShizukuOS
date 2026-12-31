/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS 압축: open and extract ZIP archives and create new ones (minizip + zlib); open and extract ISO 9660 disc
 * images (iso9660.h). Entry names are untrusted: an entry
 * that would land outside the destination folder is refused, existing files are not overwritten, and a CRC mismatch
 * removes the partial file. */
#include "appkit.h"
#include <zip.h>
#include <unzip.h>
#include <iowin32.h>
#include "shzcrt.h"
#include "iso9660.h"

#define MAX_ENTRIES 2000
#define ROW 34
#define TOP 112
#define CHUNK 65536

static struct entry {
    WCHAR name[MAX_PATH];
    unsigned long long size, packed, offset;             /* offset: where an ISO image holds the file */
} entries[MAX_ENTRIES];
static int disc;                                        /* the open archive is a disc image */
static WCHAR inputs[MAX_ENTRIES][MAX_PATH];             /* files chosen for a new archive */
static int entry_n, input_n, scroll, creating, truncated;
static WCHAR archive_path[MAX_PATH], status[200];
static ak_canvas cv;
static ak_buttons bs;
static unsigned char chunk[CHUNK];

static void set_status(const WCHAR *a, unsigned long long n, const WCHAR *b)
{
    ak_copy(status, 200, a);
    if (b) { ak_cat_u(status, 200, n, 1); ak_cat(status, 200, b); }
}

/* UTF-8 when the archive says so or the bytes are valid UTF-8, else the Korean code page older tools used. */
static int entry_name(const char *raw, int utf8, WCHAR *out, int cap)
{
    if (MultiByteToWideChar(CP_UTF8, utf8 ? 0 : MB_ERR_INVALID_CHARS, raw, -1, out, cap)) return 1;
    if (MultiByteToWideChar(949, 0, raw, -1, out, cap)) return 1;
    return MultiByteToWideChar(CP_ACP, 0, raw, -1, out, cap) != 0;
}

static unzFile open_zip(const WCHAR *path)
{
    zlib_filefunc64_def fn;
    fill_win32_filefunc64W(&fn);
    return unzOpen2_64(path, &fn);
}

static int iso_read(void *ctx, uint64_t off, void *buf, uint32_t len)
{
    LARGE_INTEGER at;
    DWORD got = 0;
    at.QuadPart = (LONGLONG)off;
    return SetFilePointerEx((HANDLE)ctx, at, NULL, FILE_BEGIN) && ReadFile((HANDLE)ctx, buf, len, &got, NULL) && got == len;
}

static int iso_add(void *ctx, const iso_entry *x)
{
    struct entry *e;
    (void)ctx;
    if (entry_n == MAX_ENTRIES) { truncated = 1; return 0; }
    e = &entries[entry_n++];
    ak_copy(e->name, MAX_PATH, (const WCHAR *)x->path);
    e->size = e->packed = x->size;
    e->offset = x->offset;
    return 1;
}

static void load_iso(HWND w, const WCHAR *path)
{
    static iso_walk walk;
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    LARGE_INTEGER size;
    int ok = 0;
    if (f != INVALID_HANDLE_VALUE && GetFileSizeEx(f, &size)) {
        ZeroMemory(&walk, sizeof walk);
        walk.read = iso_read;
        walk.entry = iso_add;
        walk.ctx = f;
        walk.size = (uint64_t)size.QuadPart;
        creating = entry_n = scroll = truncated = 0;
        ok = iso_list(&walk);
        if (walk.skipped) truncated = 1;
    }
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    if (!ok) {
        MessageBoxW(w, L"디스크 이미지(ISO 9660)로 열 수 없습니다.", L"압축", MB_OK | MB_ICONERROR);
        return;
    }
    disc = 1;
    ak_copy(archive_path, MAX_PATH, path);
    set_status(truncated ? L"일부 항목은 표시할 수 없습니다. 항목 " : L"디스크 이미지 · 항목 ", (unsigned)entry_n, L"개");
    printf("ARCHIVE ISO entries=%d skipped=%d joliet=%d\n", entry_n, walk.skipped, walk.joliet);
    InvalidateRect(w, NULL, FALSE);
}

static void load(HWND w, const WCHAR *path)
{
    unzFile z;
    int rc;
    if (ak_ext_match(path, L";.iso;")) { load_iso(w, path); return; }
    z = open_zip(path);
    if (!z) {
        MessageBoxW(w, L"ZIP 파일로 열 수 없습니다.", L"압축", MB_OK | MB_ICONERROR);
        return;
    }
    creating = 0;
    disc = 0;
    entry_n = 0;
    scroll = 0;
    truncated = 0;
    ak_copy(archive_path, MAX_PATH, path);
    for (rc = unzGoToFirstFile(z); rc == UNZ_OK; rc = unzGoToNextFile(z)) {
        unz_file_info64 info;
        char raw[MAX_PATH * 3];
        struct entry *e;
        if (unzGetCurrentFileInfo64(z, &info, raw, sizeof raw, NULL, 0, NULL, 0) != UNZ_OK) break;
        if (entry_n == MAX_ENTRIES || info.size_filename >= sizeof raw) { truncated = 1; continue; }
        e = &entries[entry_n];
        if (!entry_name(raw, (info.flag & 0x800) != 0, e->name, MAX_PATH)) { truncated = 1; continue; }
        e->size = info.uncompressed_size;
        e->packed = info.compressed_size;
        ++entry_n;
    }
    unzClose(z);
    set_status(truncated ? L"일부 항목은 표시할 수 없습니다. 항목 " : L"항목 ", (unsigned)entry_n, L"개");
    InvalidateRect(w, NULL, FALSE);
}

/* dest\name with '/' turned into '\'; 0 when the name is absolute, has a drive or climbs out of dest. */
static int safe_target(const WCHAR *dest, const WCHAR *name, WCHAR *out, int cap)
{
    int i, seg = 0;
    if (!name[0] || name[0] == L'/' || name[0] == L'\\') return 0;
    for (i = 0;; ++i) {
        WCHAR c = name[i];
        if (c == L':' || (c && c < 32) || c == L'*' || c == L'?' || c == L'"' || c == L'<' || c == L'>' || c == L'|') return 0;
        if (c == L'/' || c == L'\\' || !c) {
            int len = i - seg, k;
            if (len > 0) {                                  /* no "." / ".." / names that end in dot or space */
                for (k = seg; k < i && (name[k] == L'.' || name[k] == L' '); ++k) {}
                if (k == i || name[i - 1] == L'.' || name[i - 1] == L' ') return 0;
            }
            seg = i + 1;
            if (!c) break;
        }
    }
    if (ak_len(dest) + 1 + ak_len(name) >= cap) return 0;
    ak_path_join(out, cap, dest, name);
    for (i = ak_len(dest); out[i]; ++i)
        if (out[i] == L'/') out[i] = L'\\';
    return 1;
}

/* Creates every folder above path (and path itself when it ends in '\'). */
static void make_parents(WCHAR *path)
{
    int i;
    for (i = 3; path[i]; ++i)
        if (path[i] == L'\\') {
            path[i] = 0;
            CreateDirectoryW(path, NULL);
            path[i] = L'\\';
        }
}

static void extract_all(HWND w)
{
    WCHAR dest[MAX_PATH], target[MAX_PATH], q[MAX_PATH + 80];
    unzFile z;
    int rc, ok = 0, skipped = 0, n;
    unsigned long long total = 0;
    ULARGE_INTEGER avail, size, free_bytes;
    if (!archive_path[0] || creating) return;
    ak_copy(dest, MAX_PATH, archive_path);                  /* "<folder>\name" next to "name.zip" */
    for (n = ak_len(dest) - 1; n > 0 && dest[n] != L'.' && dest[n] != L'\\'; --n) {}
    if (dest[n] == L'.') dest[n] = 0;
    else ak_cat(dest, MAX_PATH, L"_풀기");
    ak_copy(q, MAX_PATH + 80, L"다음 폴더에 풀까요?\n");
    ak_cat(q, MAX_PATH + 80, dest);
    if (MessageBoxW(w, q, L"압축", MB_YESNO | MB_ICONQUESTION) != IDYES) return;
    CreateDirectoryW(dest, NULL);
    for (n = 0; n < entry_n; ++n) total += entries[n].size;
    if (GetDiskFreeSpaceExW(dest, &avail, &size, &free_bytes) && total > avail.QuadPart) {
        MessageBoxW(w, L"남은 공간이 부족합니다.", L"압축", MB_OK | MB_ICONERROR);
        return;
    }
    if (disc) {
        HANDLE in = CreateFileW(archive_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (in == INVALID_HANDLE_VALUE) return;
        for (n = 0; n < entry_n; ++n) {
            struct entry *e = &entries[n];
            unsigned long long done = 0;
            HANDLE f;
            int good = 1;
            if (!safe_target(dest, e->name, target, MAX_PATH)) { ++skipped; continue; }
            make_parents(target);
            if (target[ak_len(target) - 1] == L'\\') continue;
            f = CreateFileW(target, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
            if (f == INVALID_HANDLE_VALUE) { ++skipped; continue; }
            while (good && done < e->size) {
                DWORD want = e->size - done > CHUNK ? CHUNK : (DWORD)(e->size - done), put = 0;
                good = iso_read(in, e->offset + done, chunk, want) && WriteFile(f, chunk, want, &put, NULL) && put == want;
                done += want;
            }
            if (!CloseHandle(f)) good = 0;
            if (good) ++ok;
            else { DeleteFileW(target); ++skipped; }
        }
        CloseHandle(in);
        goto report;
    }
    z = open_zip(archive_path);
    if (!z) return;
    for (rc = unzGoToFirstFile(z); rc == UNZ_OK; rc = unzGoToNextFile(z)) {
        unz_file_info64 info;
        char raw[MAX_PATH * 3];
        WCHAR name[MAX_PATH];
        HANDLE f;
        int got, good = 1;
        unsigned long long written = 0;
        if (unzGetCurrentFileInfo64(z, &info, raw, sizeof raw, NULL, 0, NULL, 0) != UNZ_OK) break;
        if (info.size_filename >= sizeof raw || !entry_name(raw, (info.flag & 0x800) != 0, name, MAX_PATH) ||
            !safe_target(dest, name, target, MAX_PATH) || (info.flag & 1)) { ++skipped; continue; }
        make_parents(target);
        if (target[ak_len(target) - 1] == L'\\') continue;   /* a folder entry */
        f = CreateFileW(target, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f == INVALID_HANDLE_VALUE) { ++skipped; continue; }
        if (unzOpenCurrentFile(z) != UNZ_OK) good = 0;
        else {
            while ((got = unzReadCurrentFile(z, chunk, CHUNK)) > 0) {
                DWORD put = 0;
                written += (unsigned)got;
                if (written > info.uncompressed_size || !WriteFile(f, chunk, (DWORD)got, &put, NULL) || put != (DWORD)got) {
                    good = 0;
                    break;
                }
            }
            if (got < 0 || written != info.uncompressed_size) good = 0;
            if (unzCloseCurrentFile(z) != UNZ_OK) good = 0;  /* CRC check */
        }
        if (!CloseHandle(f)) good = 0;
        if (good) ++ok;
        else { DeleteFileW(target); ++skipped; }
    }
    unzClose(z);
report:
    printf("ARCHIVE EXTRACT ok=%d skipped=%d\n", ok, skipped);
    set_status(L"파일 ", (unsigned)ok, L"개를 풀었습니다");
    if (skipped) {
        ak_cat(status, 200, L" · 건너뜀 ");
        ak_cat_u(status, 200, (unsigned)skipped, 1);
        ak_cat(status, 200, L"개 (이미 있거나 위험하거나 손상됨)");
    }
}

static void add_input(const WCHAR *path)
{
    if (input_n < MAX_ENTRIES) ak_copy(inputs[input_n++], MAX_PATH, path);
    else truncated = 1;
}

static void add_folder(const WCHAR *dir, int depth)
{
    WIN32_FIND_DATAW fd;
    WCHAR pattern[MAX_PATH], path[MAX_PATH];
    HANDLE h;
    if (depth > 16) return;
    ak_path_join(pattern, MAX_PATH, dir, L"*");
    h = FindFirstFileW(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.cFileName[0] == L'.' && (!fd.cFileName[1] || (fd.cFileName[1] == L'.' && !fd.cFileName[2]))) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if (ak_len(dir) + ak_len(fd.cFileName) + 2 >= MAX_PATH) { truncated = 1; continue; }
        ak_path_join(path, MAX_PATH, dir, fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) add_folder(path, depth + 1);
        else add_input(path);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

/* Length of the folder prefix shared by every chosen file: entry names are relative to it. */
static int common_prefix(void)
{
    int i, j, n;
    if (!input_n) return 0;
    for (n = ak_len(inputs[0]); n > 0 && inputs[0][n - 1] != L'\\'; --n) {}
    for (i = 1; i < input_n; ++i) {
        for (j = 0; j < n && inputs[i][j] == inputs[0][j]; ++j) {}
        while (j > 0 && inputs[0][j - 1] != L'\\') --j;
        n = j;
    }
    return n;
}

static void write_archive(HWND w)
{
    WCHAR out[MAX_PATH], temp[MAX_PATH];
    zlib_filefunc64_def fn;
    zipFile z;
    int i, n, prefix = common_prefix(), ok = 1, failed = 0;
    if (!input_n) { set_status(L"먼저 파일을 추가하세요", 0, NULL); return; }
    if (!ak_pick_file(w, L"압축 파일 저장", L";.zip;", 1, L"압축.zip", out, MAX_PATH)) return;
    if (!ak_ext_match(out, L";.zip;")) ak_cat(out, MAX_PATH, L".zip");
    if (GetFileAttributesW(out) != INVALID_FILE_ATTRIBUTES &&
        MessageBoxW(w, L"같은 이름의 파일이 있습니다. 바꿀까요?", L"압축", MB_YESNO | MB_ICONWARNING) != IDYES) return;
    ak_copy(temp, MAX_PATH, out);                           /* write aside, replace only when complete */
    ak_cat(temp, MAX_PATH, L".part");
    fill_win32_filefunc64W(&fn);
    z = zipOpen2_64(temp, APPEND_STATUS_CREATE, NULL, &fn);
    if (!z) { set_status(L"압축 파일을 만들 수 없습니다", 0, NULL); return; }
    for (i = 0; i < input_n && ok; ++i) {
        char name[MAX_PATH * 3];
        HANDLE f;
        DWORD got = 0;
        WCHAR rel[MAX_PATH];
        zip_fileinfo info;
        FILETIME ft, local;
        SYSTEMTIME st;
        if (!lstrcmpiW(inputs[i], temp) || !lstrcmpiW(inputs[i], out)) continue;
        f = CreateFileW(inputs[i], GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (f == INVALID_HANDLE_VALUE) { ++failed; continue; }
        ak_copy(rel, MAX_PATH, inputs[i] + prefix);
        for (n = 0; rel[n]; ++n) if (rel[n] == L'\\') rel[n] = L'/';
        ZeroMemory(&info, sizeof info);
        if (GetFileTime(f, NULL, NULL, &ft) && FileTimeToLocalFileTime(&ft, &local) && FileTimeToSystemTime(&local, &st)) {
            info.tmz_date.tm_year = st.wYear; info.tmz_date.tm_mon = st.wMonth - 1; info.tmz_date.tm_mday = st.wDay;
            info.tmz_date.tm_hour = st.wHour; info.tmz_date.tm_min = st.wMinute; info.tmz_date.tm_sec = st.wSecond;
        }
        if (!WideCharToMultiByte(CP_UTF8, 0, rel, -1, name, sizeof name, NULL, NULL) ||
            zipOpenNewFileInZip4_64(z, name, &info, NULL, 0, NULL, 0, NULL, Z_DEFLATED, 6, 0, -MAX_WBITS, 8,
                                    Z_DEFAULT_STRATEGY, NULL, 0, 0, 0x800 /* UTF-8 names */, 1) != ZIP_OK) {
            CloseHandle(f);
            ok = 0;
            break;
        }
        for (;;) {
            if (!ReadFile(f, chunk, CHUNK, &got, NULL)) { ok = 0; break; }
            if (!got) break;
            if (zipWriteInFileInZip(z, chunk, got) != ZIP_OK) { ok = 0; break; }
        }
        CloseHandle(f);
        if (zipCloseFileInZip(z) != ZIP_OK) ok = 0;
    }
    if (zipClose(z, NULL) != ZIP_OK) ok = 0;
    if (ok && MoveFileExW(temp, out, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        load(w, out);
        set_status(L"압축했습니다. 파일 ", (unsigned)entry_n, L"개");
        if (failed) ak_cat(status, 200, L" (열 수 없는 파일은 빠졌습니다)");
    } else {
        DeleteFileW(temp);
        set_status(L"압축하지 못했습니다", 0, NULL);
    }
}

static int rows_total(void) { return creating ? input_n : entry_n; }
static int visible(void) { int v = (cv.h - TOP - 46) / ROW; return v < 1 ? 1 : v; }

static void clamp_scroll(void)
{
    if (scroll > rows_total() - visible()) scroll = rows_total() - visible();
    if (scroll < 0) scroll = 0;
}

static void paint(void)
{
    int i, y = TOP, w = cv.w, x;
    WCHAR size[32];
    ak_clear(&cv, AK_BG);
    ak_buttons_reset(&bs);
    ak_toolbar(&cv, 56);
    ak_tool(&cv, &bs, 12, 11, 84, 34, 1, AK_SYM_OPEN, L"열기", AK_NORMAL);
    ak_tool(&cv, &bs, 104, 11, 112, 34, 2, AK_SYM_EXTRACT, L"모두 풀기", !creating && entry_n ? AK_PRIMARY : AK_NORMAL);
    x = w - 362;
    if (x < 224) x = 224;
    ak_tool(&cv, &bs, x, 11, 112, 34, 3, AK_SYM_ADD_FILE, L"파일 추가", AK_NORMAL);
    ak_tool(&cv, &bs, x + 120, 11, 112, 34, 4, AK_SYM_FOLDER, L"폴더 추가", AK_NORMAL);
    ak_tool(&cv, &bs, x + 240, 11, 110, 34, 5, AK_SYM_ARCHIVE, L"압축하기", creating && input_n ? AK_PRIMARY : AK_NORMAL);
    clamp_scroll();
    if (!rows_total()) {
        ak_app_icon(&cv, "archive", w / 2 - 56, cv.h / 2 - 104, 112);
        ak_text(&cv, 0, cv.h / 2 + 22, w, 30, L"압축 파일을 열거나 새로 만드세요", 17, AK_SEMIBOLD, AK_TEXT, DT_CENTER);
        ak_text(&cv, 0, cv.h / 2 + 52, w, 24, L"ZIP·ISO 파일을 풀고, 파일과 폴더를 ZIP으로 묶을 수 있습니다", 13, 0, AK_MUTED, DT_CENTER);
    } else {
        ak_text(&cv, 20, 62, w - 40, 24, creating ? L"새 압축 파일에 넣을 항목" : archive_path, 13, AK_SEMIBOLD, AK_TEXT,
                DT_LEFT | DT_PATH_ELLIPSIS);
        ak_card(&cv, 16, TOP - 24, w - 32, cv.h - TOP + 24 - 40, SHZ_RADIUS_CARD);
        ak_text(&cv, 58, TOP - 22, 200, 20, L"이름", 11, AK_SEMIBOLD, AK_MUTED, DT_LEFT);
        if (!creating) {
            ak_text(&cv, w - 230, TOP - 22, 90, 20, L"크기", 11, AK_SEMIBOLD, AK_MUTED, DT_RIGHT);
            ak_text(&cv, w - 130, TOP - 22, 90, 20, L"압축 크기", 11, AK_SEMIBOLD, AK_MUTED, DT_RIGHT);
        }
        ak_rect(&cv, 17, TOP - 2, w - 34, 1, 0, AK_LINE);
        for (i = scroll; i < rows_total() && i < scroll + visible(); ++i, y += ROW) {
            const WCHAR *name = creating ? inputs[i] : entries[i].name;
            int n = ak_len(name), dir = n && (name[n - 1] == L'/' || name[n - 1] == L'\\');
            if (i & 1) ak_rect(&cv, 22, y + 1, w - 44, ROW - 2, SHZ_RADIUS_CONTROL, ak_dark ? 0x303036u : 0xF7F8FBu);
            ak_app_icon(&cv, ak_file_icon(name, dir), 30, y + 5, 24);
            ak_text(&cv, 62, y, w - (creating ? 90 : 300), ROW, name, 13, 0, AK_TEXT, DT_LEFT | DT_END_ELLIPSIS);
            if (!creating) {
                size[0] = 0; ak_cat_size(size, 32, entries[i].size);
                ak_text(&cv, w - 230, y, 90, ROW, size, 13, 0, AK_TEXT, DT_RIGHT);
                size[0] = 0; ak_cat_size(size, 32, entries[i].packed);
                ak_text(&cv, w - 130, y, 90, ROW, size, 13, 0, AK_MUTED, DT_RIGHT);
            }
        }
        ak_scrollbar(&cv, w - 26, TOP + 2, visible() * ROW - 4, rows_total(), visible(), scroll);
    }
    ak_text(&cv, 20, cv.h - 32, w - 40, 26, status, 12, 0, AK_MUTED, DT_LEFT | DT_END_ELLIPSIS);
}

static void command(HWND w, int id)
{
    WCHAR path[MAX_PATH];
    int n;
    if (id == 1 && ak_pick_file(w, L"압축 파일·디스크 이미지 열기", L";.zip;.iso;", 0, NULL, path, MAX_PATH)) load(w, path);
    else if (id == 2) extract_all(w);
    else if ((id == 3 || id == 4) &&
             ak_pick_file(w, id == 3 ? L"추가할 파일" : L"추가할 폴더 안의 파일 하나를 고르세요", NULL, 0, NULL, path, MAX_PATH)) {
        if (!creating) { creating = 1; input_n = 0; scroll = 0; truncated = 0; }
        if (id == 3) add_input(path);
        else {
            for (n = ak_len(path); n > 0 && path[n - 1] != L'\\'; --n) {}
            path[n > 3 ? n - 1 : n] = 0;
            add_folder(path, 0);
        }
        set_status(truncated ? L"너무 많아 일부만 담았습니다: " : L"", (unsigned)input_n, L"개 선택");
    } else if (id == 5) write_archive(w);
    InvalidateRect(w, NULL, FALSE);
}

static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    int id;
    switch (m) {
    case WM_ERASEBKGND: return 1;
    case WM_SIZE: InvalidateRect(w, NULL, FALSE); return 0;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        RECT rc;
        HDC dc = BeginPaint(w, &ps);
        GetClientRect(w, &rc);
        if (ak_canvas_size(&cv, rc.right, rc.bottom)) { paint(); ak_present(&cv, dc); }
        EndPaint(w, &ps);
        return 0;
    }
    case WM_MOUSEWHEEL:
        scroll -= (short)HIWORD(wp) / 40;
        clamp_scroll();
        InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_MOUSEMOVE: case WM_MOUSELEAVE: case WM_LBUTTONDOWN: case WM_LBUTTONUP: case WM_LBUTTONDBLCLK:
        id = ak_mouse(&bs, w, m == WM_LBUTTONDBLCLK ? WM_LBUTTONDOWN : m, lp);
        if (id) command(w, id);
        return 0;
    case WM_DESTROY:
        ak_canvas_free(&cv);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

int main(void)
{
    WCHAR path[MAX_PATH];
    HWND w = ak_window(L"ShzArchive", L"압축", proc, 720, 520, WS_OVERLAPPEDWINDOW);
    if (!w) return 1;
    if (ak_argument(path, MAX_PATH)) load(w, path);
    return ak_run();
}
