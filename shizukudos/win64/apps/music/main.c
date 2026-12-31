/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS Music: plays MP3, AAC/M4A, FLAC, Ogg Vorbis, Opus, WAV, WMA and the other formats of the media engine
 * (shzmedia.dll), with tags and cover art. The list on the left is what is really in C:\SHZ\MEDIA, the user's Music
 * folder and D:\. Muzik (muzik.exe) stays the console player. */
#include <windows.h>
#include "appkit.h"
#include "shzmedia.h"

#define MAX_TRACKS 128
#define SIDE 236
#define ROW 40
#define LIST_TOP 52
#define AUDIO_EXTS L";.mp3;.m4a;.aac;.flac;.ogg;.oga;.opus;.wav;.wma;.aiff;.aif;.ape;.wv;.mka;.ac3;"
#define WM_MEDIA (WM_APP + 1)

enum { ID_PREV = 1, ID_PLAY, ID_NEXT, ID_OPEN, ID_SEEK, ID_VOL, ID_TRACK = 100 };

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

static void stop_playback(void)
{
    if (player) shzm_close(player);
    player = NULL;
    shzm_free(cover);
    cover = NULL;
    ZeroMemory(&info, sizeof info);
}

static void play_track(int n)
{
    shzm_config cfg = { sizeof cfg, SHZM_NO_VIDEO, NULL, WM_MEDIA, 0, 0, 0 };
    if (n < 0 || n >= ntracks) return;
    stop_playback();
    current = n;
    message[0] = 0;
    cfg.notify = wnd;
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
    ak_text(&cv, 18, 12, 120, 28, L"보관함", 17, AK_BOLD, AK_TEXT, DT_LEFT);
    ak_tool(&cv, &bs, SIDE - 46, 11, 34, 30, ID_OPEN, AK_SYM_OPEN, NULL, AK_FLAT);
    if (!ntracks)
        ak_text(&cv, 18, LIST_TOP + 12, SIDE - 36, 80, L"음악 파일이 없습니다. 위의 열기 단추로 파일을 고르세요.", 13,
                AK_REGULAR, AK_MUTED, DT_WORDBREAK);
    for (i = list_top, y = LIST_TOP; i < ntracks && i < list_top + rows; ++i, y += ROW) {
        uint32_t ink;
        ink = ak_face(&cv, &bs, 8, y + 2, SIDE - 16, ROW - 4, ID_TRACK + i, i == current ? AK_NAV_SELECTED : AK_FLAT,
                      SHZ_RADIUS_CONTROL);
        ak_app_icon(&cv, "file-audio", 14, y + 8, 24);
        if (tracks[i].title[0]) ak_copy(t, MAX_PATH, tracks[i].title);
        else display_name(t, MAX_PATH, tracks[i].path);
        ak_text(&cv, 46, y + 2, SIDE - 62, ROW - 4, t, 13, i == current ? AK_SEMIBOLD : AK_REGULAR, ink,
                DT_LEFT | DT_END_ELLIPSIS);
    }
    ak_scrollbar(&cv, SIDE - 8, LIST_TOP, rows * ROW, ntracks, rows, list_top);

    art = cv.h - 300;
    if (art > 220) art = 220;
    if (art > mw - 60) art = mw - 60;
    if (art < 64) art = 64;
    ax = mx + (mw - art) / 2;
    y = 26;
    ak_shadow(&cv, ax, y, art, art, 18, 26, 12, ak_dark ? 130 : 80);
    if (cover) {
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
}

/* ---------------------------------------------------------------- window */

static void open_dialog(void)
{
    WCHAR p[MAX_PATH];
    int n;
    if (!ak_pick_file(wnd, L"음악 열기", AUDIO_EXTS, 0, NULL, p, MAX_PATH)) return;
    n = add_track(p);
    if (n >= 0) play_track(n);
}

static void command(int id)
{
    if (id >= ID_TRACK) { play_track(id - ID_TRACK); return; }
    switch (id) {
    case ID_PLAY: toggle(); break;
    case ID_PREV:
        if (player && shzm_position(player) > 3000) shzm_seek(player, 0);
        else if (ntracks) play_track(current > 0 ? current - 1 : ntracks - 1);
        break;
    case ID_NEXT: if (ntracks) play_track((current + 1) % ntracks); break;
    case ID_OPEN: open_dialog(); break;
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
    case WM_TIMER: if (player && shzm_state(player) == SHZM_PLAYING) InvalidateRect(w, NULL, FALSE); return 0;
    case WM_MEDIA:
        if ((shzm_player *)lp != player || !player) return 0;
        if (wp == SHZM_EV_STATE) {
            if (shzm_state(player) == SHZM_ENDED && current + 1 < ntracks) play_track(current + 1);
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
        if (list_top > ntracks - list_rows()) list_top = ntracks - list_rows();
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
    case WM_KEYDOWN:
        id = 0;
        if (wp == VK_SPACE) id = ID_PLAY;
        else if (wp == VK_LEFT) seek_by(-5000);
        else if (wp == VK_RIGHT) seek_by(5000);
        else if (wp == VK_UP) set_volume(volume + 8);
        else if (wp == VK_DOWN) set_volume(volume - 8);
        else if (wp == 'O' && GetKeyState(VK_CONTROL) < 0) id = ID_OPEN;
        else id = ak_key(&bs, w, wp);
        if (id) command(id);
        InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_APPCOMMAND:                 /* media keys and the music widget */
        id = GET_APPCOMMAND_LPARAM(lp) == APPCOMMAND_MEDIA_PLAY_PAUSE ? ID_PLAY
             : GET_APPCOMMAND_LPARAM(lp) == APPCOMMAND_MEDIA_NEXTTRACK ? ID_NEXT
             : GET_APPCOMMAND_LPARAM(lp) == APPCOMMAND_MEDIA_PREVIOUSTRACK ? ID_PREV : 0;
        if (!id) break;
        command(id);
        InvalidateRect(w, NULL, FALSE);
        return TRUE;
    case WM_DESTROY:
        KillTimer(w, 1);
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
    wnd = ak_window(L"ShzMusic", L"음악", proc, 760, 540, WS_OVERLAPPEDWINDOW);
    if (!wnd) return 1;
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
            if (shzm_kind(arg) != SHZM_KIND_NONE) n = add_track(arg);
        }
    }
    if (n >= 0) play_track(n);
    InvalidateRect(wnd, NULL, FALSE);
    return ak_run();
}
