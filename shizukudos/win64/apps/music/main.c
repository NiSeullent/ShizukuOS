/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS Music: plays MP3, AAC/M4A, FLAC, Ogg Vorbis, Opus, WAV, WMA and the other formats of the media engine
 * (shzmedia.dll), with tags and cover art. The list on the left is what is really in C:\SHZ\MEDIA, the user's Music
 * folder and D:\. Muzik (muzik.exe) stays the console player.
 *
 * Also: playlists (.m3u8: open, and Ctrl+S saves the list), shuffle (S), repeat (R), synchronised lyrics from the
 * .lrc file next to a song (L), A-B repeat (A, B), a sleep timer (T), searching the list (type, or Ctrl+F), carrying
 * on where the last run stopped, and the keyboard's media keys even while another window is in front. */
#include <windows.h>
#include "appkit.h"
#include "shzmedia.h"
#include "music_list.h"
#include "shzcrt.h"

#define MAX_TRACKS 512
#define MAX_LYRICS 800
#define MAX_TEXT_FILE (256 * 1024)
#define SIDE 236
#define ROW 40
#define LIST_TOP 52
#define AUDIO_EXTS L";.mp3;.m4a;.aac;.flac;.ogg;.oga;.opus;.wav;.wma;.aiff;.aif;.ape;.wv;.mka;.ac3;"
#define OPEN_EXTS L";.mp3;.m4a;.aac;.flac;.ogg;.oga;.opus;.wav;.wma;.aiff;.aif;.ape;.wv;.mka;.ac3;.m3u8;.m3u;"
#define WM_MEDIA (WM_APP + 1)

enum { ID_PREV = 1, ID_PLAY, ID_NEXT, ID_OPEN, ID_SEEK, ID_VOL, ID_SHUFFLE, ID_REPEAT, ID_AB, ID_LYRICS, ID_SLEEP,
       ID_SAVELIST, ID_STOP, ID_TRACK = 100 };
enum { REPEAT_OFF, REPEAT_ALL, REPEAT_ONE };

static HWND wnd;
static ak_canvas cv;
static ak_buttons bs;
static struct track { WCHAR path[MAX_PATH]; WCHAR title[SHZM_TEXT]; } tracks[MAX_TRACKS];
static int ntracks, current = -1, list_top, volume = 80;
static shzm_player *player;
static shzm_info info;
static uint32_t *cover;
static int cover_w, cover_h;
static WCHAR message[160];
static int shuffle, repeat_mode, show_lyrics = 1, resume_at, started;
static int ab_stage, ab_a, ab_b;                             /* 0 off, 1 A set, 2 looping */
static int sleep_minutes;
static ULONGLONG sleep_until, last_saved;
static char *lrc_text;
static ml_lyric lyrics[MAX_LYRICS];
static int nlyrics;
static WCHAR query[64], note[160];
static int shown[MAX_TRACKS], nshown;                       /* the tracks that match the search */
static int history[MAX_TRACKS], nhistory;                   /* what shuffle already played, newest last */
static unsigned char played[MAX_TRACKS];                     /* songs of this shuffle round */

/* ---------------------------------------------------------------- tracks */

static const WCHAR *base_name(const WCHAR *p)
{
    const WCHAR *n = p;
    for (; *p; ++p) if (*p == L'\\') n = p + 1;
    return n;
}

static void display_name(WCHAR *out, int cap, const WCHAR *path)
{
    int n;
    ak_copy(out, cap, base_name(path));
    for (n = ak_len(out) - 1; n > 0; --n) if (out[n] == L'.') { out[n] = 0; break; }
}

static int add_track(const WCHAR *path)
{
    int i;
    for (i = 0; i < ntracks; ++i) if (!lstrcmpiW(tracks[i].path, path)) return i;
    if (ntracks >= MAX_TRACKS) return -1;
    ak_copy(tracks[ntracks].path, MAX_PATH, path);
    tracks[ntracks].title[0] = 0;
    return ntracks++;
}

static void scan(const WCHAR *dir)
{
    WIN32_FIND_DATAW fd;
    WCHAR p[MAX_PATH];
    HANDLE h;
    ak_path_join(p, MAX_PATH, dir, L"*");
    h = FindFirstFileW(p, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY || shzm_kind(fd.cFileName) != SHZM_KIND_AUDIO) continue;
        ak_path_join(p, MAX_PATH, dir, fd.cFileName);
        add_track(p);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

/* A whole small file, NUL terminated; NULL if missing, too large or unreadable. */
static char *read_small(const WCHAR *path, DWORD *bytes)
{
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    LARGE_INTEGER size;
    char *d = NULL;
    DWORD got = 0;
    if (f == INVALID_HANDLE_VALUE) return NULL;
    if (GetFileSizeEx(f, &size) && size.QuadPart <= MAX_TEXT_FILE) d = HeapAlloc(GetProcessHeap(), 0, (size_t)size.QuadPart + 1);
    if (d && (!ReadFile(f, d, (DWORD)size.QuadPart, &got, NULL) || got != (DWORD)size.QuadPart)) {
        HeapFree(GetProcessHeap(), 0, d);
        d = NULL;
    }
    CloseHandle(f);
    if (d) { d[got] = 0; *bytes = got; }
    return d;
}

/* UTF-8, or the Korean code page older files use. */
static void from_bytes(const char *d, int n, WCHAR *out, int cap)
{
    int got = 0;
    if (n > 0) {
        got = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, d, n, out, cap - 1);
        if (!got) got = MultiByteToWideChar(949, 0, d, n, out, cap - 1);
    }
    out[got > 0 ? got : 0] = 0;
}

static void load_lyrics(const WCHAR *track)
{
    WCHAR p[MAX_PATH];
    DWORD n = 0;
    int i;
    if (lrc_text) HeapFree(GetProcessHeap(), 0, lrc_text);
    lrc_text = NULL;
    nlyrics = 0;
    ak_copy(p, MAX_PATH - 4, track);
    for (i = ak_len(p) - 1; i > 0 && p[i] != L'.' && p[i] != L'\\'; --i) {}
    if (p[i] != L'.') return;
    p[i] = 0;
    ak_cat(p, MAX_PATH, L".lrc");
    lrc_text = read_small(p, &n);
    if (lrc_text) nlyrics = ml_lrc(lrc_text, n, lyrics, MAX_LYRICS);
    if (nlyrics) printf("MUSIC LYRICS lines=%d\n", nlyrics);
}

/* Adds the files of a playlist; relative names are relative to the playlist's folder. Returns the first one. */
static int load_list(const WCHAR *path)
{
    static ml_span spans[MAX_TRACKS];
    WCHAR dir[MAX_PATH], name[MAX_PATH], full[MAX_PATH];
    DWORD n = 0;
    char *d = read_small(path, &n);
    int i, count, first = -1, added = 0, k;
    if (!d) { ak_copy(message, 160, L"재생 목록을 열 수 없습니다"); return -1; }
    count = ml_m3u(d, n, spans, MAX_TRACKS);
    ak_copy(dir, MAX_PATH, path);
    for (i = ak_len(dir); i > 0 && dir[i - 1] != L'\\'; --i) {}
    dir[i] = 0;
    for (i = 0; i < count; ++i) {
        if (spans[i].len >= MAX_PATH) continue;
        from_bytes(d + spans[i].off, (int)spans[i].len, name, MAX_PATH);
        for (k = 0; name[k]; ++k) if (name[k] == L'/') name[k] = L'\\';
        if (!name[0] || (name[0] == L'\\' && name[1] == L'\\')) continue;   /* no network paths */
        if (name[1] == L':') ak_copy(full, MAX_PATH, name);
        else if (ak_len(dir) + ak_len(name) < MAX_PATH) { ak_copy(full, MAX_PATH, dir); ak_cat(full, MAX_PATH, name); }
        else continue;
        if (shzm_kind(full) != SHZM_KIND_AUDIO || GetFileAttributesW(full) == INVALID_FILE_ATTRIBUTES) continue;
        k = add_track(full);
        if (k >= 0) { ++added; if (first < 0) first = k; }
    }
    HeapFree(GetProcessHeap(), 0, d);
    printf("MUSIC PLAYLIST tracks=%d\n", added);
    return first;
}

/* Case-insensitive substring. */
static int contains(const WCHAR *text, const WCHAR *part)
{
    WCHAR piece[64];
    int n = ak_len(part), len = ak_len(text), i;
    for (i = 0; i + n <= len; ++i) {
        ak_copy(piece, n + 1, text + i);
        if (!lstrcmpiW(piece, part)) return 1;
    }
    return 0;
}

static void filter(void)
{
    int i;
    WCHAR name[MAX_PATH];
    nshown = 0;
    for (i = 0; i < ntracks; ++i) {
        if (query[0]) {
            if (tracks[i].title[0]) ak_copy(name, MAX_PATH, tracks[i].title);
            else display_name(name, MAX_PATH, tracks[i].path);
            if (!contains(name, query)) continue;
        }
        shown[nshown++] = i;
    }
}

static int write_text(const WCHAR *path, const char *d, DWORD n)
{
    WCHAR temp[MAX_PATH];
    HANDLE f;
    DWORD put = 0;
    int ok;
    if (ak_len(path) + 6 >= MAX_PATH) return 0;
    ak_copy(temp, MAX_PATH, path);
    ak_cat(temp, MAX_PATH, L".part");
    f = CreateFileW(temp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    ok = WriteFile(f, d, n, &put, NULL) && put == n;
    if (!CloseHandle(f)) ok = 0;
    if (ok) ok = MoveFileExW(temp, path, MOVEFILE_REPLACE_EXISTING);
    if (!ok) DeleteFileW(temp);
    return ok;
}

static void save_list(void)
{
    WCHAR path[MAX_PATH];
    char *d, line[MAX_PATH * 3];
    size_t at = 0, cap = (size_t)ntracks * sizeof line + 16;
    int i, n;
    if (!ntracks || !ak_pick_file(wnd, L"재생 목록 저장", L";.m3u8;", 1, L"내 목록.m3u8", path, MAX_PATH)) return;
    if (!ak_ext_match(path, L";.m3u8;.m3u;")) ak_cat(path, MAX_PATH, L".m3u8");
    d = HeapAlloc(GetProcessHeap(), 0, cap);
    if (!d) return;
    CopyMemory(d, "#EXTM3U\r\n", 9);
    at = 9;
    for (i = 0; i < ntracks; ++i) {
        n = WideCharToMultiByte(CP_UTF8, 0, tracks[i].path, -1, line, sizeof line, NULL, NULL);
        if (n <= 1) continue;
        CopyMemory(d + at, line, (size_t)(n - 1));
        at += (size_t)(n - 1);
        d[at++] = '\r'; d[at++] = '\n';
    }
    n = write_text(path, d, (DWORD)at);
    HeapFree(GetProcessHeap(), 0, d);
    ak_copy(note, 160, n ? L"재생 목록을 저장했습니다" : L"재생 목록을 저장하지 못했습니다");
    printf("MUSIC PLAYLIST-SAVED ok=%d tracks=%d\n", n, ntracks);
}

static int state_path(WCHAR *out)
{
    DWORD got = GetEnvironmentVariableW(L"USERPROFILE", out, MAX_PATH);
    if (!got || got >= MAX_PATH - 32 || GetFileAttributesW(out) == INVALID_FILE_ATTRIBUTES) ak_copy(out, MAX_PATH, L"C:\\SHZ");
    ak_cat(out, MAX_PATH, L"\\ShizukuMusic.ini");
    return 1;
}

/* Where we are, so that the next start can carry on. */
static void save_state(void)
{
    WCHAR path[MAX_PATH];
    char d[MAX_PATH * 3 + 160], file[MAX_PATH * 3] = "";
    int n;
    if (current >= 0) WideCharToMultiByte(CP_UTF8, 0, tracks[current].path, -1, file, sizeof file, NULL, NULL);
    n = snprintf(d, sizeof d, "volume=%d\nshuffle=%d\nrepeat=%d\nposition=%lld\ntrack=%s\n", volume, shuffle, repeat_mode,
                (long long)(player ? shzm_position(player) : 0), file);
    state_path(path);
    write_text(path, d, (DWORD)n);
    last_saved = GetTickCount64();
}

static int state_number(const char *d, const char *key, int lo, int hi, int fallback)
{
    const char *p = strstr(d, key);
    long long v = 0;
    int digits = 0;
    if (!p) return fallback;
    for (p += strlen(key); *p >= '0' && *p <= '9' && digits < 10; ++p, ++digits) v = v * 10 + *p - '0';
    return digits && v >= lo && v <= hi ? (int)v : fallback;
}

/* The settings of the last run; returns the index of its song (added to the list) or -1. */
static int load_state(void)
{
    WCHAR path[MAX_PATH], track[MAX_PATH];
    DWORD n = 0;
    char *d, *t;
    int found = -1, end;
    state_path(path);
    d = read_small(path, &n);
    if (!d) return -1;
    volume = state_number(d, "volume=", 0, 100, volume);
    shuffle = state_number(d, "shuffle=", 0, 1, 0);
    repeat_mode = state_number(d, "repeat=", 0, 2, 0);
    resume_at = state_number(d, "position=", 0, 0x7FFFFFFF, 0);
    t = strstr(d, "track=");
    if (t) {
        for (t += 6, end = 0; t[end] && t[end] != '\n' && t[end] != '\r'; ++end) {}
        from_bytes(t, end, track, MAX_PATH);
        if (track[0] && shzm_kind(track) == SHZM_KIND_AUDIO && GetFileAttributesW(track) != INVALID_FILE_ATTRIBUTES)
            found = add_track(track);
    }
    HeapFree(GetProcessHeap(), 0, d);
    return found;
}

static void stop_playback(void)
{
    if (player) shzm_close(player);
    player = NULL;
    shzm_free(cover);
    cover = NULL;
    ZeroMemory(&info, sizeof info);
}

static void play_at(int n, int paused, long long start)
{
    shzm_config cfg = { sizeof cfg, SHZM_NO_VIDEO, NULL, WM_MEDIA, 0, 0, 0 };
    if (n < 0 || n >= ntracks) return;
    stop_playback();
    current = n;
    message[0] = note[0] = 0;
    ab_stage = 0;
    cfg.notify = wnd;
    if (paused) cfg.flags |= SHZM_START_PAUSED;
    cfg.start_ms = start;
    load_lyrics(tracks[n].path);
    player = shzm_open(tracks[n].path, &cfg);
    if (!player) { ak_copy(message, 160, shzm_last_error()); return; }
    shzm_set_volume(player, volume, 0);
    info.size = sizeof info;
    shzm_get_info(player, &info);
    if (info.title[0]) ak_copy(tracks[n].title, SHZM_TEXT, info.title);
    if (!info.has_cover || !shzm_thumbnail(tracks[n].path, 380, 380, &cover, &cover_w, &cover_h)) cover = NULL;
    {   /* the window's title names the track (the Dock, the switcher and the music widget show it) */
        WCHAR t[MAX_PATH + 16];
        if (tracks[n].title[0]) ak_copy(t, MAX_PATH, tracks[n].title);
        else display_name(t, MAX_PATH, tracks[n].path);
        ak_cat(t, MAX_PATH + 16, L" - 음악");
        SetWindowTextW(wnd, t);
    }
    filter();
    printf("MUSIC PLAY index=%d paused=%d start=%lld\n", n, paused, start);
}

static void play_track(int n) { play_at(n, 0, 0); }

/* The song after (step 1) or before (step -1) the current one, following shuffle. -1 = the list is over. */
static int neighbour(int step, int wrap)
{
    static unsigned seed;
    int n;
    if (!ntracks) return -1;
    if (current < 0) return 0;
    if (shuffle) {
        if (step < 0) return nhistory ? history[--nhistory] : current;
        if (!seed) seed = GetTickCount() | 1;
        if (nhistory == MAX_TRACKS) { memmove(history, history + 1, (MAX_TRACKS - 1) * sizeof history[0]); --nhistory; }
        history[nhistory++] = current;
        /* every song once per round; without repeat the round ends the list */
        seed ^= seed << 13; seed ^= seed >> 17; seed ^= seed << 5;
        n = ml_shuffle_next(played, ntracks, current, wrap, seed);
        return n;
    }
    n = current + step;
    if (n < 0) n = wrap ? ntracks - 1 : 0;
    if (n >= ntracks) n = wrap ? 0 : -1;
    return n;
}

static void toggle_ab(int which)
{
    if (!player) return;
    if (which == 'A' || (which == 0 && ab_stage == 0)) {
        ab_a = (int)shzm_position(player); ab_stage = 1;
        ak_copy(note, 160, L"구간 반복: 시작점을 정했습니다. 끝점에서 B");
    } else if ((which == 'B' || which == 0) && ab_stage == 1 && shzm_position(player) > ab_a + 500) {
        ab_b = (int)shzm_position(player); ab_stage = 2;
        ak_copy(note, 160, L"구간 반복 중");
        shzm_seek(player, ab_a);
    } else {
        ab_stage = 0;
        ak_copy(note, 160, L"구간 반복을 껐습니다");
    }
    printf("MUSIC AB stage=%d a=%d b=%d\n", ab_stage, ab_a, ab_stage == 2 ? ab_b : 0);
}

static void sleep_cycle(void)
{
    sleep_minutes = sleep_minutes == 0 ? 15 : sleep_minutes == 15 ? 30 : sleep_minutes == 30 ? 60 : 0;
    sleep_until = sleep_minutes ? GetTickCount64() + (ULONGLONG)sleep_minutes * 60000 : 0;
    note[0] = 0;
    if (sleep_minutes) { ak_cat_u(note, 160, (unsigned)sleep_minutes, 1); ak_cat(note, 160, L"분 뒤에 멈춥니다"); }
    else ak_copy(note, 160, L"취침 타이머를 껐습니다");
    printf("MUSIC SLEEP minutes=%d\n", sleep_minutes);
}

static void toggle(void)
{
    if (player && shzm_state(player) == SHZM_PLAYING) shzm_pause(player);
    else if (player && shzm_state(player) != SHZM_FAILED) shzm_play(player);
    else if (ntracks) play_track(current >= 0 ? current : 0);
}

static void seek_by(int ms)
{
    if (player) shzm_seek(player, shzm_position(player) + ms);
}

static void set_volume(int v)
{
    volume = v < 0 ? 0 : v > 100 ? 100 : v;
    if (player) shzm_set_volume(player, volume, 0);
}

/* ---------------------------------------------------------------- view */

static void cat_time(WCHAR *t, int cap, long long ms)
{
    unsigned s = ms > 0 ? (unsigned)(ms / 1000) : 0;
    if (s >= 3600) {
        ak_cat_u(t, cap, s / 3600, 1);
        ak_cat(t, cap, L":");
        ak_cat_u(t, cap, s / 60 % 60, 2);
    } else {
        ak_cat_u(t, cap, s / 60, 1);
    }
    ak_cat(t, cap, L":");
    ak_cat_u(t, cap, s % 60, 2);
}

static int bar_x, bar_w, bar_y, vol_x, vol_w, vol_y;

static int list_rows(void) { int n = (cv.h - LIST_TOP - 8) / ROW; return n < 1 ? 1 : n; }

static void draw_cover(int x, int y, int size)
{
    BITMAPINFO bi = { 0 };
    int w = cover_w, h = cover_h, ww = size, hh = size;
    if (w > h) hh = h * size / w;
    else ww = w * size / h;
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    SetStretchBltMode(cv.dc, HALFTONE);
    StretchDIBits(cv.dc, x + (size - ww) / 2, y + (size - hh) / 2, ww, hh, 0, 0, w, h, cover, &bi, DIB_RGB_COLORS, SRCCOPY);
}

static void paint(void)
{
    int i, rows = list_rows(), mx = SIDE, mw = cv.w - SIDE, art, ax, y, bx, state = player ? shzm_state(player) : 0;
    WCHAR t[MAX_PATH];
    long long pos = player ? shzm_position(player) : 0, len = player ? shzm_duration(player) : 0;

    ak_clear(&cv, AK_BG);
    ak_buttons_reset(&bs);
    ak_rect(&cv, 0, 0, SIDE, cv.h, 0, AK_SIDEBAR);
    ak_rect(&cv, SIDE - 1, 0, 1, cv.h, 0, AK_LINE);
    if (query[0]) {
        ak_copy(t, MAX_PATH, L"찾기: ");
        ak_cat(t, MAX_PATH, query);
        ak_text(&cv, 18, 12, SIDE - 112, 28, t, 14, AK_BOLD, AK_ACCENT, DT_LEFT | DT_END_ELLIPSIS);
    } else
        ak_text(&cv, 18, 12, 100, 28, L"보관함", 17, AK_BOLD, AK_TEXT, DT_LEFT);
    ak_tool(&cv, &bs, SIDE - 84, 11, 34, 30, ID_SAVELIST, AK_SYM_SAVE, NULL, AK_FLAT);
    ak_tool(&cv, &bs, SIDE - 46, 11, 34, 30, ID_OPEN, AK_SYM_OPEN, NULL, AK_FLAT);
    if (!ntracks)
        ak_text(&cv, 18, LIST_TOP + 12, SIDE - 36, 80, L"음악 파일이 없습니다. 위의 열기 단추로 파일을 고르세요.", 13,
                AK_REGULAR, AK_MUTED, DT_WORDBREAK);
    for (int row = list_top; row < nshown && row < list_top + rows; ++row) {
        uint32_t ink;
        i = shown[row];
        y = LIST_TOP + (row - list_top) * ROW;
        ink = ak_face(&cv, &bs, 8, y + 2, SIDE - 16, ROW - 4, ID_TRACK + i, i == current ? AK_NAV_SELECTED : AK_FLAT,
                      SHZ_RADIUS_CONTROL);
        ak_app_icon(&cv, "file-audio", 14, y + 8, 24);
        if (tracks[i].title[0]) ak_copy(t, MAX_PATH, tracks[i].title);
        else display_name(t, MAX_PATH, tracks[i].path);
        ak_text(&cv, 46, y + 2, SIDE - 62, ROW - 4, t, 13, i == current ? AK_SEMIBOLD : AK_REGULAR, ink,
                DT_LEFT | DT_END_ELLIPSIS);
    }
    ak_scrollbar(&cv, SIDE - 8, LIST_TOP, rows * ROW, nshown, rows, list_top);

    art = cv.h - 336;
    if (art > 220) art = 220;
    if (art > mw - 60) art = mw - 60;
    if (art < 64) art = 64;
    ax = mx + (mw - art) / 2;
    y = 26;
    ak_shadow(&cv, ax, y, art, art, 18, 26, 12, ak_dark ? 130 : 80);
    if (show_lyrics && nlyrics) {                          /* the line being sung, with its neighbours */
        int at = ml_at(lyrics, nlyrics, pos), k, lh = 30, cy = y + art / 2 - lh / 2;
        WCHAR line[200];
        ak_rect(&cv, mx + 16, y, mw - 32, art, 14, ak_dark ? 0x26262Cu : 0xF3F4F8u);
        for (k = -4; k <= 4; ++k) {
            int li = (at < 0 ? 0 : at) + k, ly = cy + k * lh;
            if (li < 0 || li >= nlyrics || ly < y + 4 || ly + lh > y + art - 4) continue;
            from_bytes(lrc_text + lyrics[li].off, lyrics[li].len > 190 ? 190 : (int)lyrics[li].len, line, 200);
            ak_text(&cv, mx + 24, ly, mw - 48, lh, line, li == at ? 17 : 13, li == at ? AK_BOLD : AK_REGULAR,
                    li == at ? AK_ACCENT : AK_MUTED, DT_CENTER | DT_END_ELLIPSIS);
        }
    } else if (cover) {
        draw_cover(ax, y, art);
    } else {
        ak_gradient(&cv, ax, y, art, art, 18, 0xFF6A88u, 0x8A4BE8u);
        ak_symbol(&cv, AK_SYM_NOTE, ax + art / 2.0f, y + art / 2.0f, art * 0.48f, 0xFFFFFFu);
    }
    y += art + 20;
    if (info.title[0]) ak_copy(t, MAX_PATH, info.title);
    else if (current >= 0) display_name(t, MAX_PATH, tracks[current].path);
    else ak_copy(t, MAX_PATH, L"재생할 곡을 고르세요");
    ak_text(&cv, mx + 20, y, mw - 40, 28, t, 19, AK_BOLD, AK_TEXT, DT_CENTER | DT_END_ELLIPSIS);
    y += 28;
    t[0] = 0;
    if (message[0]) ak_copy(t, MAX_PATH, message);
    else if (note[0]) ak_copy(t, MAX_PATH, note);
    else if (player && shzm_error(player)[0]) ak_copy(t, MAX_PATH, shzm_error(player));
    else if (player) {
        if (info.artist[0]) ak_cat(t, MAX_PATH, info.artist);
        if (info.artist[0] && info.album[0]) ak_cat(t, MAX_PATH, L"  ·  ");
        if (info.album[0]) ak_cat(t, MAX_PATH, info.album);
        if (!info.artist[0] && !info.album[0]) {
            ak_cat(t, MAX_PATH, info.audio_codec);
            ak_cat(t, MAX_PATH, L"  ·  ");
            ak_cat_u(t, MAX_PATH, info.sample_rate, 1);
            ak_cat(t, MAX_PATH, L" Hz");
        }
    }
    ak_text(&cv, mx + 20, y, mw - 40, 20, t, 12, AK_REGULAR, message[0] ? AK_DANGER : AK_MUTED, DT_CENTER | DT_END_ELLIPSIS);

    bar_x = mx + 32;
    bar_w = mw - 64;
    bar_y = y + 34;
    ak_rect(&cv, bar_x, bar_y, bar_w, 6, 3, ak_dark ? 0x46464Eu : 0xD6DAE4u);
    if (len > 0) {
        int at = (int)(bar_w * pos / len);
        ak_rect(&cv, bar_x, bar_y, at, 6, 3, AK_ACCENT);
        ak_circle(&cv, (float)(bar_x + at), bar_y + 3.0f, 7, 0xFFFFFFu);
        if (ab_stage) ak_rect(&cv, bar_x + (int)(bar_w * (long long)ab_a / len), bar_y - 6, 3, 18, 1, AK_DANGER);
        if (ab_stage == 2) ak_rect(&cv, bar_x + (int)(bar_w * (long long)ab_b / len), bar_y - 6, 3, 18, 1, AK_DANGER);
    }
    ak_hotspot(&bs, bar_x - 8, bar_y - 10, bar_w + 16, 26, ID_SEEK);
    t[0] = 0;
    cat_time(t, 16, pos);
    ak_text(&cv, bar_x, bar_y + 14, 70, 18, t, 11, AK_MEDIUM, AK_MUTED, DT_LEFT);
    t[0] = 0;
    cat_time(t, 16, len);
    ak_text(&cv, bar_x + bar_w - 70, bar_y + 14, 70, 18, t, 11, AK_MEDIUM, AK_MUTED, DT_RIGHT);

    y = bar_y + 40;
    bx = mx + mw / 2;
    ak_tool(&cv, &bs, bx - 92, y + 8, 40, 40, ID_PREV, AK_SYM_PREV, NULL, AK_FLAT);
    ak_shadow(&cv, bx - 28, y, 56, 56, 28, 12, 5, 80);
    ak_face(&cv, &bs, bx - 28, y, 56, 56, ID_PLAY, AK_PRIMARY, 28);
    ak_symbol(&cv, state == SHZM_PLAYING ? AK_SYM_PAUSE : AK_SYM_PLAY, bx + (state == SHZM_PLAYING ? 0.0f : 2.0f), y + 28.0f,
              26, 0xFFFFFFu);
    ak_tool(&cv, &bs, bx + 52, y + 8, 40, 40, ID_NEXT, AK_SYM_NEXT, NULL, AK_FLAT);

    vol_w = mw > 360 ? 160 : mw - 140;
    vol_x = bx - vol_w / 2 + 10;
    vol_y = y + 74;
    ak_symbol(&cv, AK_SYM_VOLUME, vol_x - 22.0f, vol_y + 3.0f, 18, AK_MUTED);
    ak_rect(&cv, vol_x, vol_y, vol_w, 6, 3, ak_dark ? 0x46464Eu : 0xD6DAE4u);
    ak_rect(&cv, vol_x, vol_y, vol_w * volume / 100, 6, 3, AK_ACCENT);
    ak_shadow(&cv, vol_x + vol_w * volume / 100 - 8, vol_y - 5, 16, 16, 8, 5, 2, 90);
    ak_circle(&cv, (float)(vol_x + vol_w * volume / 100), vol_y + 3.0f, 8, 0xFFFFFFu);
    ak_hotspot(&bs, vol_x - 8, vol_y - 10, vol_w + 16, 26, ID_VOL);

    {   /* playback modes */
        int bw = (mw - 40) / 5, x0;
        if (bw > 84) bw = 84;
        x0 = mx + (mw - bw * 5) / 2;
        ak_button_add(&cv, &bs, x0, vol_y + 24, bw - 6, 28, ID_SHUFFLE, L"셔플", shuffle ? AK_PRIMARY : AK_NORMAL, 12);
        ak_button_add(&cv, &bs, x0 + bw, vol_y + 24, bw - 6, 28, ID_REPEAT,
                      repeat_mode == REPEAT_ONE ? L"한 곡" : repeat_mode == REPEAT_ALL ? L"전체" : L"반복",
                      repeat_mode ? AK_PRIMARY : AK_NORMAL, 12);
        ak_button_add(&cv, &bs, x0 + bw * 2, vol_y + 24, bw - 6, 28, ID_AB, ab_stage == 1 ? L"A→?" : L"A-B",
                      ab_stage ? AK_PRIMARY : AK_NORMAL, 12);
        ak_button_add(&cv, &bs, x0 + bw * 3, vol_y + 24, bw - 6, 28, ID_LYRICS, L"가사",
                      show_lyrics && nlyrics ? AK_PRIMARY : AK_NORMAL, 12);
        ak_button_add(&cv, &bs, x0 + bw * 4, vol_y + 24, bw - 6, 28, ID_SLEEP,
                      sleep_minutes == 15 ? L"15분" : sleep_minutes == 30 ? L"30분" : sleep_minutes == 60 ? L"60분" : L"취침",
                      sleep_minutes ? AK_PRIMARY : AK_NORMAL, 12);
    }
}

/* ---------------------------------------------------------------- window */

static void open_dialog(void)
{
    WCHAR p[MAX_PATH];
    int n;
    if (!ak_pick_file(wnd, L"음악·재생 목록 열기", OPEN_EXTS, 0, NULL, p, MAX_PATH)) return;
    n = ak_ext_match(p, L";.m3u8;.m3u;") ? load_list(p) : add_track(p);
    query[0] = 0;
    filter();
    if (n >= 0) play_track(n);
}

static void command(int id)
{
    if (id >= ID_TRACK) { play_track(id - ID_TRACK); return; }
    switch (id) {
    case ID_PLAY: toggle(); break;
    case ID_PREV:
        if (player && shzm_position(player) > 3000) shzm_seek(player, 0);
        else if (ntracks) play_track(neighbour(-1, 1));
        break;
    case ID_NEXT: if (ntracks) play_track(neighbour(1, 1)); break;
    case ID_OPEN: open_dialog(); break;
    case ID_SHUFFLE:
        shuffle = !shuffle; nhistory = 0;
        ZeroMemory(played, sizeof played);
        ak_copy(note, 160, shuffle ? L"셔플 켬" : L"셔플 끔");
        printf("MUSIC SHUFFLE on=%d\n", shuffle);
        break;
    case ID_REPEAT:
        repeat_mode = (repeat_mode + 1) % 3;
        ak_copy(note, 160, repeat_mode == REPEAT_ONE ? L"한 곡 반복" : repeat_mode == REPEAT_ALL ? L"전체 반복" : L"반복 끔");
        printf("MUSIC REPEAT mode=%d\n", repeat_mode);
        break;
    case ID_AB: toggle_ab(0); break;
    case ID_LYRICS:
        show_lyrics = !show_lyrics;
        if (!nlyrics) ak_copy(note, 160, L"이 곡과 같은 이름의 .lrc 가사 파일이 없습니다");
        break;
    case ID_SLEEP: sleep_cycle(); break;
    case ID_SAVELIST: save_list(); break;
    }
}

static void drag(int which, int x)
{
    if (which == ID_VOL && vol_w > 0) set_volume((x - vol_x) * 100 / vol_w);
    else if (which == ID_SEEK && bar_w > 0 && player) {
        int at = x - bar_x;
        if (at < 0) at = 0;
        if (at > bar_w) at = bar_w;
        shzm_seek(player, shzm_duration(player) * at / bar_w);
    }
}

static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    static int dragging;
    int id, x = (short)LOWORD(lp), y = (short)HIWORD(lp);
    switch (m) {
    case WM_CREATE: SetTimer(w, 1, 100, NULL); return 0;
    case WM_TIMER:
        if (sleep_until && GetTickCount64() >= sleep_until) {
            sleep_until = 0; sleep_minutes = 0;
            if (player) shzm_pause(player);
            ak_copy(note, 160, L"취침 타이머로 멈췄습니다");
            printf("MUSIC SLEEP fired\n");
        }
        if (player && ab_stage == 2 && shzm_position(player) >= ab_b) shzm_seek(player, ab_a);
        if (player && shzm_state(player) == SHZM_PLAYING) {
            if (GetTickCount64() - last_saved > 5000) save_state();
            InvalidateRect(w, NULL, FALSE);
        }
        return 0;
    case WM_MEDIA:
        if ((shzm_player *)lp != player || !player) return 0;
        if (wp == SHZM_EV_STATE) {
            if (shzm_state(player) == SHZM_ENDED) {
                int next = repeat_mode == REPEAT_ONE || ab_stage == 2 ? current : neighbour(1, repeat_mode == REPEAT_ALL);
                if (ab_stage == 2) { shzm_play(player); shzm_seek(player, ab_a); }
                else if (next >= 0) play_track(next);
            }
            else if (shzm_state(player) == SHZM_FAILED) { ak_copy(message, 160, shzm_error(player)); stop_playback(); }
        }
        InvalidateRect(w, NULL, FALSE);
        return 0;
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
        list_top -= (short)HIWORD(wp) / 40;
        if (list_top > nshown - list_rows()) list_top = nshown - list_rows();
        if (list_top < 0) list_top = 0;
        InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_LBUTTONDOWN:
    case WM_LBUTTONDBLCLK:
        id = ak_hit(&bs, x, y);
        if (id == ID_VOL || id == ID_SEEK) {
            dragging = id;
            SetCapture(w);
            drag(id, x);
            InvalidateRect(w, NULL, FALSE);
            return 0;
        }
        ak_mouse(&bs, w, WM_LBUTTONDOWN, lp);
        return 0;
    case WM_MOUSEMOVE:
        if (dragging == ID_VOL) { drag(dragging, x); InvalidateRect(w, NULL, FALSE); return 0; }
        if (!dragging) ak_mouse(&bs, w, m, lp);
        return 0;
    case WM_MOUSELEAVE: ak_mouse(&bs, w, m, lp); return 0;
    case WM_LBUTTONUP:
        if (dragging) {
            if (dragging == ID_SEEK) drag(dragging, x);
            dragging = 0;
            ReleaseCapture();
            InvalidateRect(w, NULL, FALSE);
            return 0;
        }
        id = ak_mouse(&bs, w, m, lp);
        if (id) { command(id); InvalidateRect(w, NULL, FALSE); }
        return 0;
    case WM_CHAR:                                          /* typing searches the list */
        if (GetKeyState(VK_CONTROL) < 0) return 0;
        {
            int n = ak_len(query);
            if (wp == 8) { if (n) query[n - 1] = 0; }
            else if (wp == 27) query[0] = 0;
            else if (wp >= 33 && n < 62 && (n || !wcschr(L"sSrRaAbBlLtT", (WCHAR)wp))) { query[n] = (WCHAR)wp; query[n + 1] = 0; }
            else if (wp == 32 && n && n < 62) { query[n] = L' '; query[n + 1] = 0; }
            else return 0;
            list_top = 0;
            filter();
            printf("MUSIC SEARCH shown=%d\n", nshown);
            InvalidateRect(w, NULL, FALSE);
        }
        return 0;
    case WM_KEYDOWN:
        id = 0;
        if (query[0] && wp != VK_RETURN && wp != VK_UP && wp != VK_DOWN && wp != VK_LEFT && wp != VK_RIGHT &&
            GetKeyState(VK_CONTROL) >= 0) return 0;       /* letters belong to the search */
        if (query[0] && wp == VK_RETURN) {
            if (nshown) play_track(shown[0]);
            query[0] = 0;
            filter();
            InvalidateRect(w, NULL, FALSE);
            return 0;
        }
        if (wp == VK_SPACE) id = ID_PLAY;
        else if (wp == VK_LEFT) seek_by(-5000);
        else if (wp == VK_RIGHT) seek_by(5000);
        else if (wp == VK_UP) set_volume(volume + 8);
        else if (wp == VK_DOWN) set_volume(volume - 8);
        else if (wp == 'O' && GetKeyState(VK_CONTROL) < 0) id = ID_OPEN;
        else if (wp == 'S' && GetKeyState(VK_CONTROL) < 0) id = ID_SAVELIST;
        else if (wp == 'F' && GetKeyState(VK_CONTROL) < 0) { ak_copy(note, 160, L"제목을 입력하면 목록에서 찾습니다"); }
        else if (GetKeyState(VK_CONTROL) < 0) {}
        else if (wp == 'S') id = ID_SHUFFLE;
        else if (wp == 'R') id = ID_REPEAT;
        else if (wp == 'L') id = ID_LYRICS;
        else if (wp == 'T') id = ID_SLEEP;
        else if (wp == 'A' || wp == 'B') toggle_ab((int)wp);
        else id = ak_key(&bs, w, wp);
        if (id) command(id);
        InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_HOTKEY:
        if (wp == ID_PLAY) toggle();
        else if (wp == ID_NEXT || wp == ID_PREV) command((int)wp);
        else if (wp == ID_STOP && player) { shzm_pause(player); shzm_seek(player, 0); }
        printf("MUSIC MEDIAKEY id=%d\n", (int)wp);
        InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_APPCOMMAND:                 /* the music widget's buttons: same as the media keys */
        id = GET_APPCOMMAND_LPARAM(lp) == APPCOMMAND_MEDIA_PLAY_PAUSE ? ID_PLAY
             : GET_APPCOMMAND_LPARAM(lp) == APPCOMMAND_MEDIA_NEXTTRACK ? ID_NEXT
             : GET_APPCOMMAND_LPARAM(lp) == APPCOMMAND_MEDIA_PREVIOUSTRACK ? ID_PREV : 0;
        if (!id) break;
        SendMessageW(w, WM_HOTKEY, (WPARAM)id, 0);
        return TRUE;
    case WM_DESTROY:
        KillTimer(w, 1);
        save_state();
        stop_playback();
        ak_canvas_free(&cv);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

int main(void)
{
    const WCHAR *cmd = GetCommandLineW(), *p;
    WCHAR dir[MAX_PATH], arg[MAX_PATH];
    int n = -1, i;
    DWORD got;
    scan(L"C:\\SHZ\\MEDIA");
    got = GetEnvironmentVariableW(L"USERPROFILE", dir, MAX_PATH);
    if (got && got < MAX_PATH - 8) { ak_cat(dir, MAX_PATH, L"\\Music"); scan(dir); }
    scan(L"D:\\");
    wnd = ak_window(L"ShzMusic", L"음악", proc, 760, 580, WS_OVERLAPPEDWINDOW);
    if (!wnd) return 1;
    started = load_state();
    RegisterHotKey(wnd, ID_PLAY, MOD_NOREPEAT, VK_MEDIA_PLAY_PAUSE);
    RegisterHotKey(wnd, ID_NEXT, MOD_NOREPEAT, VK_MEDIA_NEXT_TRACK);
    RegisterHotKey(wnd, ID_PREV, MOD_NOREPEAT, VK_MEDIA_PREV_TRACK);
    RegisterHotKey(wnd, ID_STOP, MOD_NOREPEAT, VK_MEDIA_STOP);
    /* a file to play may be the last argument, quoted or not */
    for (p = cmd, i = 0; *p; ++p) if (*p == L' ') i = 1;
    if (i && ak_len(cmd) > 4) {
        int end = ak_len(cmd), from;
        if (cmd[end - 1] == L'"') {
            --end;
            for (from = end; from > 0 && cmd[from - 1] != L'"'; --from) {}
        } else
            for (from = end; from > 0 && cmd[from - 1] != L' '; --from) {}
        if (end - from > 4 && end - from < MAX_PATH) {
            for (i = 0; i < end - from; ++i) arg[i] = cmd[from + i];
            arg[i] = 0;
            if (ak_ext_match(arg, L";.m3u8;.m3u;")) n = load_list(arg);
            else if (shzm_kind(arg) != SHZM_KIND_NONE) n = add_track(arg);
        }
    }
    filter();
    if (n >= 0) play_track(n);
    else if (started >= 0) play_at(started, 1, resume_at);   /* paused where the last run stopped */
    printf("MUSIC READY tracks=%d resume=%d\n", ntracks, n < 0 && started >= 0 ? resume_at : -1);
    InvalidateRect(wnd, NULL, FALSE);
    return ak_run();
}
