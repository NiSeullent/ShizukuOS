/* SPDX-License-Identifier: GPL-2.0-only
 * What the Media Center shows: media files found in the user's folders and removable volumes, and the games and
 * programs that are really installed. Favourites and recent items persist in the user's profile. No sample entries. */
#include <windows.h>
#include "mc.h"
#include "shzmedia.h"

mc_library mc_lib;

#define SCAN_DEPTH 3
#define KIND_LIMIT 200
static int kind_count[MC_KINDS];
#define COVER_PX 420
#define COVER_KEEP 48
/* covers held in memory, oldest first out: a large photo folder must not eat the machine */
static int held[COVER_KEEP], held_next, held_count;


static uint32_t hash_name(const WCHAR *s)
{
    uint32_t h = 2166136261u;
    for (; *s; ++s) h = (h ^ *s) * 16777619u;
    return h;
}

static uint32_t tone_for(const WCHAR *name)
{
    static const uint32_t tones[] = {0x2563EB, 0x7C3AED, 0xDB2777, 0xEA580C, 0x0D9488, 0x4F46E5, 0x0891B2, 0xBE123C};
    return tones[hash_name(name) % (sizeof tones / sizeof tones[0])];
}

static int same_path(const WCHAR *a, const WCHAR *b)
{
    return CompareStringOrdinal(a, -1, b, -1, TRUE) == CSTR_EQUAL;
}

static mc_item *add_item(int kind, const WCHAR *title, const WCHAR *path, uint64_t size)
{
    mc_item *it;
    int i;
    if (mc_lib.count >= MC_MAX_ITEMS || kind_count[kind] >= KIND_LIMIT) return NULL;
    for (i = 0; i < mc_lib.count; ++i)
        if (same_path(mc_lib.item[i].path, path)) return NULL;
    it = &mc_lib.item[mc_lib.count++];
    ++kind_count[kind];
    ZeroMemory(it, sizeof *it);
    it->kind = kind;
    it->size = size;
    it->playable = 1;
    it->glyph = kind == MC_MUSIC ? MC_G_NOTE : kind == MC_PHOTO ? MC_G_PHOTO : MC_G_FILM;
    ak_copy(it->title, MC_TITLE, title);
    ak_copy(it->path, MAX_PATH, path);
    it->tone = tone_for(title);
    return it;
}

static void add_file(const WCHAR *dir, const WCHAR *name, uint64_t size)
{
    WCHAR path[MAX_PATH], title[MC_TITLE];
    int i, dot = -1, kind;
    for (i = 0; name[i]; ++i)
        if (name[i] == L'.') dot = i;
    if (dot <= 0) return;
    if (ak_ext_match(name, AK_IMAGE_EXTS)) kind = MC_PHOTO;
    else if (shzm_kind(name) == SHZM_KIND_AUDIO) kind = MC_MUSIC;
    else if (shzm_kind(name) == SHZM_KIND_VIDEO) kind = MC_VIDEO;
    else return;
    if (ak_len(dir) + ak_len(name) + 2 > MAX_PATH) return;
    ak_path_join(path, MAX_PATH, dir, name);
    ak_copy(title, dot + 1 < MC_TITLE ? dot + 1 : MC_TITLE, name);
    /* folder artwork belongs to the music next to it, not to the picture list */
    if (kind == MC_PHOTO && (!lstrcmpiW(title, L"cover") || !lstrcmpiW(title, L"folder"))) return;
    add_item(kind, title, path, size);
}

static void scan_dir(const WCHAR *dir, int depth)
{
    WCHAR pattern[MAX_PATH], sub[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    int seen = 0;
    if (ak_len(dir) + 3 >= MAX_PATH) return;
    ak_path_join(pattern, MAX_PATH, dir, L"*");
    h = FindFirstFileW(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.cFileName[0] == L'.' || (fd.dwFileAttributes & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM))) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            /* never walk the operating system itself when a whole volume is scanned */
            if (depth + 1 >= SCAN_DEPTH || (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
                !lstrcmpiW(fd.cFileName, L"SHZ") || !lstrcmpiW(fd.cFileName, L"Windows") ||
                !lstrcmpiW(fd.cFileName, L"Program Files") || !lstrcmpiW(fd.cFileName, L"EFI") ||
                ak_len(dir) + ak_len(fd.cFileName) + 2 > MAX_PATH)
                continue;
            ak_path_join(sub, MAX_PATH, dir, fd.cFileName);
            scan_dir(sub, depth + 1);
        } else
            add_file(dir, fd.cFileName, ((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow);
    } while (++seen < 2000 && FindNextFileW(h, &fd));
    FindClose(h);
}

typedef struct program { int kind, glyph; uint32_t tone; const WCHAR *title, *exe, *icon; } program;

static const program programs[] = {
    {MC_GAME, MC_G_MINE, 0x2563EB, L"지뢰 찾기", L"GAMES.EXE", L"mines"},
    {MC_GAME, MC_G_SNAKE, 0x15803D, L"뱀 게임", L"SNAKE.EXE", L"snake"},
    {MC_GAME, MC_G_DISCS, 0x0F766E, L"리버시", L"REVERSI.EXE", L"reversi"},
    {MC_GAME, MC_G_GRID, 0xB45309, L"스도쿠", L"SUDOKU.EXE", L"sudoku"},
    {MC_APP, MC_G_GLOBE, 0x0369A1, L"Terrasphere", L"TERRASPHERE.EXE", L"browser"},
    {MC_APP, MC_G_PHOTO, 0x9D174D, L"Sapphire 사진", L"SAPPHIRE.EXE", L"photos"},
    {MC_APP, MC_G_CALC, 0x6D28D9, L"계산기", L"CALC.EXE", L"calculator"},
    {MC_APP, MC_G_BRUSH, 0xC2410C, L"그림판", L"PAINT.EXE", L"paint"},
    {MC_APP, MC_G_CLOCK, 0x1D4ED8, L"시계", L"CLOCK.EXE", L"clock"},
    {MC_APP, MC_G_BOX, 0x92400E, L"압축", L"ARCHIVE.EXE", L"archive"},
    {MC_APP, MC_G_PULSE, 0x047857, L"작업 관리자", L"TASKMGR.EXE", L"taskmgr"},
    {MC_APP, MC_G_INFO, 0x4338CA, L"시스템 정보", L"SYSINFO.EXE", L"sysinfo"},
    {MC_APP, MC_G_TEXT, 0xA21CAF, L"문자표", L"CHARMAP.EXE", L"charmap"},
};

static void add_programs(void)
{
    unsigned i;
    for (i = 0; i < sizeof programs / sizeof programs[0]; ++i) {
        WCHAR path[MAX_PATH] = L"C:\\SHZ\\SYS64\\";
        mc_item *it;
        ak_cat(path, MAX_PATH, programs[i].exe);
        if (GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES) continue;
        it = add_item(programs[i].kind, programs[i].title, path, 0);
        if (!it) continue;
        it->glyph = programs[i].glyph;
        it->icon = programs[i].icon;
        it->tone = programs[i].tone;
        it->playable = 1;
    }
}

/* ---------------------------------------------------------------- persistence: "F|R <16 hex time> <path>" lines */

static int state_path(WCHAR *out, const WCHAR *suffix)
{
    DWORD n = GetEnvironmentVariableW(L"USERPROFILE", out, MAX_PATH);
    if (!n || n + 40 >= MAX_PATH) ak_copy(out, MAX_PATH, L"C:");
    ak_cat(out, MAX_PATH, L"\\MediaCenter.lst");
    ak_cat(out, MAX_PATH, suffix);
    return 1;
}

static void load_state(void)
{
    WCHAR file[MAX_PATH], line[MAX_PATH + 24], *text;
    DWORD bytes = 0;
    unsigned char *raw;
    int i, n, len = 0;
    state_path(file, L"");
    raw = ak_read_whole(file, &bytes);
    if (!raw) return;
    text = (WCHAR *)raw;
    n = (int)(bytes / sizeof(WCHAR));
    for (i = 0; i < n; ++i) {
        if (text[i] != L'\n') {
            if (len + 1 < (int)(sizeof line / sizeof line[0])) line[len++] = text[i];
            continue;
        }
        line[len] = 0;
        if (len > 19 && (line[0] == L'F' || line[0] == L'R') && line[1] == L' ' && line[18] == L' ') {
            uint64_t t = 0;
            int k, m;
            for (k = 2; k < 18; ++k) {
                WCHAR c = line[k];
                t = t << 4 | (uint64_t)(c >= L'a' ? c - L'a' + 10 : c - L'0');
            }
            for (m = 0; m < mc_lib.count; ++m)
                if (same_path(mc_lib.item[m].path, line + 19)) {
                    if (line[0] == L'F') mc_lib.item[m].favourite = 1;
                    mc_lib.item[m].used = t;
                }
        }
        len = 0;
    }
    HeapFree(GetProcessHeap(), 0, raw);
}

void mc_library_save(void)
{
    static WCHAR out[64 * 1024];
    WCHAR file[MAX_PATH], temp[MAX_PATH];
    int i, k, n = 0;
    for (i = 0; i < mc_lib.count; ++i) {
        const mc_item *it = &mc_lib.item[i];
        int len = ak_len(it->path);
        if (!it->favourite && !it->used) continue;
        if (n + len + 24 >= (int)(sizeof out / sizeof out[0])) break;
        out[n++] = it->favourite ? L'F' : L'R';
        out[n++] = L' ';
        for (k = 15; k >= 0; --k) out[n++] = L"0123456789abcdef"[(it->used >> (k * 4)) & 15];
        out[n++] = L' ';
        CopyMemory(out + n, it->path, (size_t)len * sizeof(WCHAR));
        n += len;
        out[n++] = L'\n';
    }
    state_path(file, L"");
    state_path(temp, L".new");
    if (ak_write_whole(temp, out, (size_t)n * sizeof(WCHAR)) && !MoveFileExW(temp, file, MOVEFILE_REPLACE_EXISTING))
        DeleteFileW(temp);
}

void mc_library_touch(int index)
{
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    mc_lib.item[index].used = (uint64_t)ft.dwHighDateTime << 32 | ft.dwLowDateTime;
    mc_library_save();
}

void mc_library_scan(void)
{
    static const WCHAR *const user[] = {L"Music", L"Pictures", L"Videos", L"Downloads", L"Documents", L"Desktop"};
    WCHAR profile[MAX_PATH], dir[MAX_PATH];
    unsigned i;
    DWORD n;
    for (i = 0; i < (unsigned)mc_lib.count; ++i) ak_image_free(&mc_lib.item[i].cover);
    mc_lib.count = 0;
    held_count = held_next = 0;
    mc_lib.unplayable_audio = 0;
    ZeroMemory(kind_count, sizeof kind_count);

    n = GetEnvironmentVariableW(L"USERPROFILE", profile, MAX_PATH);
    if (n && n + 20 < MAX_PATH)
        for (i = 0; i < sizeof user / sizeof user[0]; ++i) {
            ak_path_join(dir, MAX_PATH, profile, user[i]);
            scan_dir(dir, 0);
        }
    scan_dir(L"C:\\SHZ\\MEDIA", 1);
    {
        DWORD drives = GetLogicalDrives();
        WCHAR root[4] = L"D:\\";
        for (i = 3; i < 26; ++i)
            if (drives & (1u << i)) { root[0] = (WCHAR)(L'A' + i); scan_dir(root, 0); }
    }
    add_programs();
    load_state();
}

static void hold(int index)
{
    if (held_count == COVER_KEEP) {
        mc_item *old = &mc_lib.item[held[held_next]];
        if (old->cover_state == 1) { ak_image_free(&old->cover); old->cover_state = 0; }
    } else
        ++held_count;
    held[held_next] = index;
    held_next = (held_next + 1) % COVER_KEEP;
}

/* Decodes a picture and keeps it no larger than a card needs. */
static int load_scaled(ak_image *dst, const WCHAR *path)
{
    ak_image full = {0, 0, 0}, small = {0, 0, 0};
    int w, h, x, y;
    if (!ak_image_load(&full, path)) return 0;
    if (full.w <= COVER_PX && full.h <= COVER_PX) { *dst = full; return 1; }
    w = full.w >= full.h ? COVER_PX : (int)((int64_t)full.w * COVER_PX / full.h);
    h = full.w >= full.h ? (int)((int64_t)full.h * COVER_PX / full.w) : COVER_PX;
    if (!ak_image_new(&small, w < 1 ? 1 : w, h < 1 ? 1 : h, 0)) { ak_image_free(&full); return 0; }
    for (y = 0; y < small.h; ++y) {
        int y0 = (int)((int64_t)y * full.h / small.h), y1 = (int)((int64_t)(y + 1) * full.h / small.h);
        for (x = 0; x < small.w; ++x) {
            int x0 = (int)((int64_t)x * full.w / small.w), x1 = (int)((int64_t)(x + 1) * full.w / small.w);
            unsigned r = 0, g = 0, b = 0, a = 0, c = 0;
            int sx, sy;
            for (sy = y0; sy < (y1 > y0 ? y1 : y0 + 1); sy += 1 + (y1 - y0) / 4)
                for (sx = x0; sx < (x1 > x0 ? x1 : x0 + 1); sx += 1 + (x1 - x0) / 4) {
                    uint32_t p = full.px[(size_t)sy * full.w + sx];
                    a += p >> 24; r += (p >> 16) & 255; g += (p >> 8) & 255; b += p & 255; ++c;
                }
            small.px[y * small.w + x] = (a / c) << 24 | (r / c) << 16 | (g / c) << 8 | (b / c);
        }
    }
    ak_image_free(&full);
    *dst = small;
    return 1;
}

/* the picture inside the file: embedded cover art of music, a frame of a video */
static int engine_cover(mc_item *it)
{
    uint32_t *px;
    int w, h;
    if (!shzm_thumbnail(it->path, COVER_PX, COVER_PX, &px, &w, &h)) return 0;
    if (ak_image_new(&it->cover, w, h, 0)) {
        int i;
        for (i = 0; i < w * h; ++i) it->cover.px[i] = px[i] | 0xFF000000u;
        it->cover_state = 1;
    }
    shzm_free(px);
    return it->cover_state == 1;
}

int mc_library_load_cover(int index)
{
    mc_item *it = &mc_lib.item[index];
    if (it->cover_state) return 0;
    it->cover_state = -1;
    if (it->kind == MC_PHOTO) {
        if (load_scaled(&it->cover, it->path)) { it->cover_state = 1; hold(index); }
        return 1;
    }
    if (it->kind == MC_MUSIC) {
        static const WCHAR *const ext[] = {L".png", L".jpg", L".jpeg", L".webp"};
        WCHAR art[MAX_PATH], dir[MAX_PATH];
        unsigned k;
        int i, dot = 0, slash = 0;
        for (i = 0; it->path[i]; ++i) {
            if (it->path[i] == L'.') dot = i;
            if (it->path[i] == L'\\') slash = i;
        }
        for (k = 0; k < 4; ++k) {                       /* same name as the track */
            ak_copy(art, dot + 1, it->path);
            ak_cat(art, MAX_PATH, ext[k]);
            if (GetFileAttributesW(art) != INVALID_FILE_ATTRIBUTES && load_scaled(&it->cover, art)) {
                it->cover_state = 1;
                hold(index);
                return 1;
            }
        }
        ak_copy(dir, slash + 1, it->path);
        for (k = 0; k < 8; ++k) {                       /* or the folder's cover */
            ak_path_join(art, MAX_PATH, dir, k < 4 ? L"cover" : L"folder");
            ak_cat(art, MAX_PATH, ext[k % 4]);
            if (GetFileAttributesW(art) != INVALID_FILE_ATTRIBUTES && load_scaled(&it->cover, art)) {
                it->cover_state = 1;
                hold(index);
                return 1;
            }
        }
        if (engine_cover(it)) { hold(index); return 1; }
    }
    if (it->kind == MC_VIDEO) {
        if (engine_cover(it)) hold(index);
        return 1;
    }
    return 0;
}
