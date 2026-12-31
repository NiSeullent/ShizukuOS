/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS video player (PLAYER.EXE "<file>"): video and music over the media engine (shzmedia.dll), with subtitles,
 * track selection, full screen, and previous/next among the media files of the same folder. */
#include <windows.h>
#include "appkit.h"
#include "shzmedia.h"

#define WM_MEDIA (WM_APP + 1)
#define BAR 76
#define MAX_LIST 512
#define OPEN_EXTS L";.mp4;.m4v;.mkv;.webm;.avi;.mov;.wmv;.asf;.flv;.mpg;.mpeg;.ts;.m2ts;.mts;.vob;.ogv;.3gp;.divx;" \
                  L".mp3;.m4a;.aac;.flac;.ogg;.opus;.wav;.wma;"

enum { ID_PLAY = 1, ID_PREV, ID_NEXT, ID_SUB, ID_AUDIO, ID_FULL, ID_OPEN, ID_SEEK, ID_VOL, ID_MUTE };

static HWND wnd;
static ak_canvas cv;
static ak_buttons bs;
static shzm_player *player;
static shzm_info info;
static WCHAR current[MAX_PATH], list[MAX_LIST][MAX_PATH], message[200];
static int nlist, at = -1, volume = 90, muted, full, bar_shown = 1, dragging;
static DWORD touched, note_until;
static WCHAR note[120];
static RECT windowed;
static int seek_x, seek_w, vol_x, vol_w;

static const WCHAR *base_name(const WCHAR *p)
{
    const WCHAR *n = p;
    for (; *p; ++p) if (*p == L'\\' || *p == L'/') n = p + 1;
    return n;
}

static void say(const WCHAR *text)
{
    ak_copy(note, 120, text);
    note_until = GetTickCount() + 1800;
    InvalidateRect(wnd, NULL, FALSE);
}

static void touch(void)
{
    touched = GetTickCount();
    if (!bar_shown) { bar_shown = 1; InvalidateRect(wnd, NULL, FALSE); }
}

/* the other media files next to this one, in name order */
static void scan_folder(const WCHAR *path)
{
    WIN32_FIND_DATAW fd;
    WCHAR dir[MAX_PATH], pattern[MAX_PATH], full_path[MAX_PATH];
    HANDLE h;
    int i, n = ak_len(path), kind = shzm_kind(path);

    nlist = 0;
    at = -1;
    while (n > 0 && path[n - 1] != L'\\' && path[n - 1] != L'/') --n;
    if (!n || n >= MAX_PATH - 2) return;
    ak_copy(dir, n + 1, path);
    ak_copy(pattern, MAX_PATH, dir);
    ak_cat(pattern, MAX_PATH, L"*");
    h = FindFirstFileW(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY || shzm_kind(fd.cFileName) != kind) continue;
        ak_copy(full_path, MAX_PATH, dir);
        ak_cat(full_path, MAX_PATH, fd.cFileName);
        for (i = nlist; i > 0 && lstrcmpiW(list[i - 1], full_path) > 0; --i) ak_copy(list[i], MAX_PATH, list[i - 1]);
        ak_copy(list[i], MAX_PATH, full_path);
        ++nlist;
    } while (nlist < MAX_LIST && FindNextFileW(h, &fd));
    FindClose(h);
    for (i = 0; i < nlist; ++i) if (!lstrcmpiW(list[i], path)) at = i;
}

static void video_size(void)
{
    RECT rc;
    GetClientRect(wnd, &rc);
    if (player) shzm_set_video_size(player, rc.right, rc.bottom - (full ? 0 : BAR));
}

static void close_media(void)
{
    if (player) shzm_close(player);
    player = NULL;
    ZeroMemory(&info, sizeof info);
}

static void open_media(const WCHAR *path)
{
    shzm_config cfg = { sizeof cfg, 0, NULL, WM_MEDIA, 0, 0, 0 };
    WCHAR title[MAX_PATH + 32];
    RECT rc;

    close_media();
    ak_copy(current, MAX_PATH, path);
    message[0] = 0;
    GetClientRect(wnd, &rc);
    cfg.notify = wnd;
    cfg.video_width = rc.right;
    cfg.video_height = rc.bottom - (full ? 0 : BAR);
    player = shzm_open(path, &cfg);
    ak_copy(title, MAX_PATH + 32, base_name(path));
    ak_cat(title, MAX_PATH + 32, L" - 플레이어");
    SetWindowTextW(wnd, title);
    if (!player) {
        ak_copy(message, 200, shzm_last_error());
    } else {
        shzm_set_volume(player, volume, muted);
        info.size = sizeof info;
        shzm_get_info(player, &info);
    }
    touch();
    InvalidateRect(wnd, NULL, FALSE);
}

static void step(int by)
{
    if (nlist > 0 && at >= 0 && at + by >= 0 && at + by < nlist) {
        at += by;
        open_media(list[at]);
    } else {
        say(by > 0 ? L"마지막 파일입니다" : L"첫 파일입니다");
    }
}

static void pick(void)
{
    WCHAR path[MAX_PATH];
    if (!ak_pick_file(wnd, L"동영상 열기", OPEN_EXTS, 0, NULL, path, MAX_PATH)) return;
    scan_folder(path);
    open_media(path);
}

static void toggle(void)
{
    if (!player) { if (current[0]) open_media(current); else pick(); return; }
    if (shzm_state(player) == SHZM_PLAYING) shzm_pause(player);
    else shzm_play(player);
    touch();
}

static void seek_by(int ms)
{
    if (!player) return;
    shzm_seek(player, shzm_position(player) + ms);
    touch();
}

static void set_volume(int v)
{
    WCHAR t[40];
    volume = v < 0 ? 0 : v > 100 ? 100 : v;
    muted = 0;
    if (player) shzm_set_volume(player, volume, muted);
    ak_copy(t, 40, L"음량 ");
    ak_cat_u(t, 40, (unsigned)volume, 1);
    ak_cat(t, 40, L"%");
    say(t);
}

static void toggle_mute(void)
{
    muted = !muted;
    if (player) shzm_set_volume(player, volume, muted);
    say(muted ? L"음소거" : L"음소거 해제");
}

static void next_subtitle(void)
{
    WCHAR name[96], t[120];
    int n = player ? shzm_subtitle_count(player) : 0, i;
    if (!n) { say(L"자막이 없습니다"); return; }
    i = shzm_subtitle_current(player) + 1;
    if (i >= n) i = -1;
    shzm_subtitle_select(player, i);
    if (i < 0) { say(L"자막 끔"); return; }
    shzm_subtitle_name(player, i, name, 96);
    ak_copy(t, 120, L"자막: ");
    ak_cat(t, 120, name);
    say(t);
}

static void next_audio(void)
{
    WCHAR name[96], t[120];
    int n = player ? shzm_audio_count(player) : 0, i;
    if (n < 2) { say(L"음성 트랙이 하나뿐입니다"); return; }
    i = (shzm_audio_current(player) + 1) % n;
    shzm_audio_select(player, i);
    shzm_audio_name(player, i, name, 96);
    ak_copy(t, 120, L"음성: ");
    ak_cat(t, 120, name);
    say(t);
}

static void set_full(int on)
{
    if (on == full) return;
    full = on;
    if (on) {
        GetWindowRect(wnd, &windowed);
        SetWindowLongPtrW(wnd, GWL_STYLE, WS_POPUP | WS_VISIBLE);
        SetWindowPos(wnd, HWND_TOPMOST, 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN), SWP_FRAMECHANGED);
    } else {
        SetWindowLongPtrW(wnd, GWL_STYLE, WS_OVERLAPPEDWINDOW | WS_VISIBLE);
        SetWindowPos(wnd, HWND_NOTOPMOST, windowed.left, windowed.top, windowed.right - windowed.left,
                     windowed.bottom - windowed.top, SWP_FRAMECHANGED);
    }
    bar_shown = 1;
    video_size();
    touch();
    InvalidateRect(wnd, NULL, FALSE);
}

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

static void outlined(int x, int y, int w, int h, const WCHAR *s, int px, UINT flags)
{
    int dx, dy;
    for (dy = -1; dy <= 1; ++dy)
        for (dx = -1; dx <= 1; ++dx)
            if (dx || dy) ak_text(&cv, x + dx * 2, y + dy * 2, w, h, s, px, AK_SEMIBOLD, 0x000000u, flags);
    ak_text(&cv, x, y, w, h, s, px, AK_SEMIBOLD, 0xFFFFFFu, flags);
}

/* a flat button on the dark control bar: ak_tool would ink it with the light theme's text colour */
static void bar_button(int x, int y, int w, int id, int sym)
{
    ak_face(&cv, &bs, x, y, w, 36, id, AK_FLAT, SHZ_RADIUS_CONTROL);
    ak_symbol(&cv, sym, x + w / 2.0f, y + 18.0f, 19, 0xE8E8EEu);
}

static void paint(void)
{
    const uint32_t *px;
    int w, h, area = cv.h - (full ? 0 : BAR), y, bx, state = player ? shzm_state(player) : 0, shown = 0;
    long long pos = player ? shzm_position(player) : 0, len = player ? shzm_duration(player) : 0;
    WCHAR t[600];

    ak_buttons_reset(&bs);
    ak_rect(&cv, 0, 0, cv.w, cv.h, 0, 0x000000u);
    if (player && info.has_video && shzm_frame_acquire(player, &px, &w, &h)) {
        /* copy the picture into the canvas; it was scaled to this area */
        int ox = (cv.w - w) / 2, oy = (area - h) / 2, row, x0 = ox < 0 ? -ox : 0, cols = w - x0;
        if (ox + x0 + cols > cv.w) cols = cv.w - ox - x0;
        GdiFlush();
        for (row = 0; row < h && cols > 0; ++row) {
            if (oy + row < 0 || oy + row >= cv.h) continue;
            CopyMemory(cv.px + (size_t)(oy + row) * cv.w + ox + x0, px + (size_t)row * w + x0, (size_t)cols * 4);
        }
        shzm_frame_release(player);
        shown = 1;
    }
    if (player && !shown) {
        ak_symbol(&cv, AK_SYM_NOTE, cv.w / 2.0f, area / 2.0f - 30, area > 260 ? 110.0f : 60.0f, 0x8A8A92u);
        if (info.title[0]) ak_copy(t, 600, info.title);
        else ak_copy(t, 600, base_name(current));
        ak_text(&cv, 20, area / 2 + 46, cv.w - 40, 30, t, 20, AK_BOLD, 0xFFFFFFu, DT_CENTER | DT_END_ELLIPSIS);
        ak_text(&cv, 20, area / 2 + 78, cv.w - 40, 22, info.artist, 14, AK_REGULAR, 0xB0B0B8u, DT_CENTER | DT_END_ELLIPSIS);
    }
    if (!player) {
        ak_text(&cv, 30, area / 2 - 40, cv.w - 60, 30, message[0] ? message : L"동영상이나 음악 파일을 여세요", 18, AK_SEMIBOLD,
                0xFFFFFFu, DT_CENTER | DT_END_ELLIPSIS);
        ak_face(&cv, &bs, cv.w / 2 - 60, area / 2 + 6, 120, 38, ID_OPEN, AK_PRIMARY, 19);
        ak_text(&cv, cv.w / 2 - 60, area / 2 + 6, 120, 38, L"파일 열기", 14, AK_SEMIBOLD, 0xFFFFFFu,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }
    if (player && shzm_subtitle_text(player, t, 600) && t[0]) {
        int size = area / 19 < 15 ? 15 : area / 19, lines = 1, i, height;
        for (i = 0; t[i]; ++i) if (t[i] == L'\n') ++lines;
        height = (lines + 1) * size * 4 / 3;
        outlined(cv.w / 16, area - height - (full && bar_shown ? BAR : size / 2), cv.w - cv.w / 8, height, t, size,
                 DT_CENTER | DT_WORDBREAK);
    }
    if (player && (shzm_error(player)[0])) outlined(12, 10, cv.w - 24, 24, shzm_error(player), 14, DT_LEFT);
    if (note[0] && GetTickCount() < note_until) outlined(12, 34, cv.w - 24, 26, note, 16, DT_RIGHT);

    if (full && !bar_shown) return;
    y = cv.h - BAR;
    ak_rect(&cv, 0, y, cv.w, BAR, 0, 0x18181Cu);
    seek_x = 70;
    seek_w = cv.w - 140;
    ak_rect(&cv, seek_x, y + 12, seek_w, 5, 2, 0x48484Fu);
    if (len > 0 && seek_w > 0) {
        int x = (int)(seek_w * pos / len);
        ak_rect(&cv, seek_x, y + 12, x, 5, 2, SHZ_DARK_ACCENT);
        ak_circle(&cv, (float)(seek_x + x), y + 14.5f, 6, 0xFFFFFFu);
    }
    ak_hotspot(&bs, seek_x - 6, y + 2, seek_w + 12, 24, ID_SEEK);
    t[0] = 0;
    cat_time(t, 16, pos);
    ak_text(&cv, 8, y + 6, 56, 18, t, 12, AK_MEDIUM, 0xD0D0D6u, DT_RIGHT);
    t[0] = 0;
    cat_time(t, 16, len);
    ak_text(&cv, cv.w - 62, y + 6, 56, 18, t, 12, AK_MEDIUM, 0xD0D0D6u, DT_LEFT);

    y += 30;
    bx = cv.w / 2;
    bar_button(bx - 74, y + 2, 38, ID_PREV, AK_SYM_PREV);
    ak_face(&cv, &bs, bx - 24, y - 2, 46, 44, ID_PLAY, AK_PRIMARY, 22);
    ak_symbol(&cv, state == SHZM_PLAYING ? AK_SYM_PAUSE : AK_SYM_PLAY, bx - 1.0f, y + 20.0f, 20, 0xFFFFFFu);
    bar_button(bx + 34, y + 2, 38, ID_NEXT, AK_SYM_NEXT);
    bar_button(10, y + 2, 38, ID_OPEN, AK_SYM_OPEN);
    if (muted) ak_tool(&cv, &bs, 52, y + 2, 34, 36, ID_MUTE, AK_SYM_VOLUME, NULL, AK_PRIMARY);
    else bar_button(52, y + 2, 34, ID_MUTE, AK_SYM_VOLUME);
    vol_x = 96;
    vol_w = cv.w > 640 ? 110 : 60;
    ak_rect(&cv, vol_x, y + 18, vol_w, 4, 2, 0x48484Fu);
    ak_rect(&cv, vol_x, y + 18, muted ? 0 : vol_w * volume / 100, 4, 2, 0xD8D8DEu);
    ak_hotspot(&bs, vol_x - 6, y + 6, vol_w + 12, 28, ID_VOL);
    ak_face(&cv, &bs, cv.w - 186, y + 4, 52, 32, ID_SUB, AK_FLAT, SHZ_RADIUS_CONTROL);
    ak_text(&cv, cv.w - 186, y + 4, 52, 32, L"자막", 13, AK_SEMIBOLD, 0xE8E8EEu, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    ak_face(&cv, &bs, cv.w - 130, y + 4, 52, 32, ID_AUDIO, AK_FLAT, SHZ_RADIUS_CONTROL);
    ak_text(&cv, cv.w - 130, y + 4, 52, 32, L"음성", 13, AK_SEMIBOLD, 0xE8E8EEu, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    bar_button(cv.w - 48, y + 2, 38, ID_FULL, AK_SYM_FIT);
}

static void command(int id)
{
    switch (id) {
    case ID_PLAY: toggle(); break;
    case ID_PREV:
        if (player && shzm_position(player) > 3000) shzm_seek(player, 0);
        else step(-1);
        break;
    case ID_NEXT: step(1); break;
    case ID_SUB: next_subtitle(); break;
    case ID_AUDIO: next_audio(); break;
    case ID_FULL: set_full(!full); break;
    case ID_OPEN: pick(); break;
    case ID_MUTE: toggle_mute(); break;
    }
}

static void drag(int which, int x)
{
    if (which == ID_SEEK && player && seek_w > 0) {
        int off = x - seek_x;
        off = off < 0 ? 0 : off > seek_w ? seek_w : off;
        shzm_seek(player, shzm_duration(player) * off / seek_w);
    } else if (which == ID_VOL && vol_w > 0) {
        set_volume((x - vol_x) * 100 / vol_w);
    }
}

static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    int id, x = (short)LOWORD(lp), y = (short)HIWORD(lp);
    static DWORD last_click;
    static int last_x = -1, last_y = -1;

    switch (m) {
    case WM_CREATE: SetTimer(w, 1, 200, NULL); return 0;
    case WM_TIMER:
        if (full && bar_shown && player && shzm_state(player) == SHZM_PLAYING && !dragging &&
            GetTickCount() - touched > 3000) bar_shown = 0;
        /* pictures repaint by themselves; this moves the bar, the subtitles of paused files and the notes */
        InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_MEDIA:
        if (!player || (shzm_player *)lp != player) return 0;
        if (wp == SHZM_EV_STATE && shzm_state(player) == SHZM_ENDED && at >= 0 && at + 1 < nlist) step(1);
        else if (wp == SHZM_EV_STATE && shzm_state(player) == SHZM_FAILED) {
            ak_copy(message, 200, shzm_error(player));
            close_media();
        }
        InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_ERASEBKGND: return 1;
    case WM_SIZE: if (player) video_size(); InvalidateRect(w, NULL, FALSE); return 0;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        RECT rc;
        HDC dc = BeginPaint(w, &ps);
        GetClientRect(w, &rc);
        if (ak_canvas_size(&cv, rc.right, rc.bottom)) { paint(); ak_present(&cv, dc); }
        EndPaint(w, &ps);
        return 0;
    }
    case WM_MOUSEWHEEL: set_volume(volume + ((short)HIWORD(wp) > 0 ? 5 : -5)); return 0;
    case WM_LBUTTONDOWN:
    case WM_LBUTTONDBLCLK:
        touch();
        id = ak_hit(&bs, x, y);
        if (id == ID_SEEK || id == ID_VOL) {
            dragging = id;
            SetCapture(w);
            drag(id, x);
            InvalidateRect(w, NULL, FALSE);
            return 0;
        }
        if (!id && (full ? !bar_shown || y < cv.h - BAR : y < cv.h - BAR)) {
            /* a click on the picture pauses; a double click switches full screen */
            DWORD now = GetTickCount();
            if (m == WM_LBUTTONDBLCLK || (now - last_click < 350 && x - last_x < 6 && last_x - x < 6 && y - last_y < 6 &&
                                          last_y - y < 6)) {
                last_click = 0;
                toggle();
                set_full(!full);
            } else {
                last_click = now;
                last_x = x;
                last_y = y;
                toggle();
            }
            return 0;
        }
        ak_mouse(&bs, w, WM_LBUTTONDOWN, lp);
        return 0;
    case WM_MOUSEMOVE: {
        static int mx = -1, my = -1;
        if (x != mx || y != my) { mx = x; my = y; touch(); }
        if (dragging) { drag(dragging, x); InvalidateRect(w, NULL, FALSE); return 0; }
        ak_mouse(&bs, w, m, lp);
        return 0;
    }
    case WM_MOUSELEAVE: ak_mouse(&bs, w, m, lp); return 0;
    case WM_LBUTTONUP:
        if (dragging) {
            dragging = 0;
            ReleaseCapture();
            InvalidateRect(w, NULL, FALSE);
            return 0;
        }
        id = ak_mouse(&bs, w, m, lp);
        if (id) { command(id); InvalidateRect(w, NULL, FALSE); }
        return 0;
    case WM_KEYDOWN:
        switch (wp) {
        case VK_SPACE: case 'K': case VK_MEDIA_PLAY_PAUSE: toggle(); break;
        case VK_MEDIA_STOP: if (player) { shzm_pause(player); shzm_seek(player, 0); } break;
        case VK_LEFT: seek_by(-5000); break;
        case VK_RIGHT: seek_by(5000); break;
        case 'J': seek_by(-10000); break;
        case 'L': seek_by(10000); break;
        case VK_HOME: if (player) shzm_seek(player, 0); break;
        case VK_UP: set_volume(volume + 5); break;
        case VK_DOWN: set_volume(volume - 5); break;
        case 'M': toggle_mute(); break;
        case 'F': case VK_RETURN: set_full(!full); break;
        case VK_ESCAPE: set_full(0); break;
        case 'S': next_subtitle(); break;
        case 'A': next_audio(); break;
        case 'N': case VK_NEXT: step(1); break;
        case 'P': case VK_PRIOR: step(-1); break;
        case 'O': pick(); break;
        }
        InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_DESTROY:
        KillTimer(w, 1);
        close_media();
        ak_canvas_free(&cv);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

int main(void)
{
    static WCHAR arg[MAX_PATH];

    wnd = ak_window(L"ShzPlayer", L"플레이어", proc, 880, 571, WS_OVERLAPPEDWINDOW);
    if (!wnd) return 1;
    if (ak_argument(arg, MAX_PATH) && arg[0]) {
        scan_folder(arg);
        open_media(arg);
    }
    return ak_run();
}
