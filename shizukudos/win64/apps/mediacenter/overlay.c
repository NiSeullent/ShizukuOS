/* SPDX-License-Identifier: GPL-2.0-only
 * The in-game menu (Win+G, Shift+Tab, or the controller's guide button or Back+Start, while a game started here is
 * running): back to the game, volume, screenshot, what the game is using, end the game. A layered window of our own over the game; the game itself is not touched. */
#include <windows.h>
#include <psapi.h>
#include "mc.h"
#include "shzcrt.h"

enum { ROW_RESUME, ROW_VOLUME, ROW_SHOT, ROW_QUIT, ROW_COUNT };
#define PW 440
#define PH 456
#define OV_TIMER 1

static HWND wnd;
static ak_canvas cv;
static int row, confirm, scale = 100;
static int pad;                                   /* the last input here came from a controller */
static ULONGLONG cpu_before, wall_before;
static int cpu_percent = -1;

#define P(v) ((v) * scale / 100)

static void sample(void)
{
    FILETIME created, exited, kernel, user;
    ULONGLONG cpu, wall = GetTickCount64();
    SYSTEM_INFO si;
    if (!mc_game_running() || !GetProcessTimes(mc_game_process(), &created, &exited, &kernel, &user)) { cpu_percent = -1; return; }
    cpu = ((ULONGLONG)kernel.dwHighDateTime << 32 | kernel.dwLowDateTime) +
          ((ULONGLONG)user.dwHighDateTime << 32 | user.dwLowDateTime);
    GetSystemInfo(&si);
    if (wall_before && wall > wall_before && cpu >= cpu_before) {
        ULONGLONG p = (cpu - cpu_before) / 100 / ((wall - wall_before) * (si.dwNumberOfProcessors ? si.dwNumberOfProcessors : 1));
        cpu_percent = p > 100 ? 100 : (int)p;
    }
    cpu_before = cpu;
    wall_before = wall;
}

static void panel_origin(int *x, int *y)
{
    *x = (GetSystemMetrics(SM_CXSCREEN) - P(PW)) / 2;
    *y = (GetSystemMetrics(SM_CYSCREEN) - P(PH)) / 2;
}

static void row_rect(int i, RECT *r)
{
    int x, y;
    panel_origin(&x, &y);
    SetRect(r, x + P(20), y + P(196) + i * P(60), x + P(PW - 20), y + P(196) + i * P(60) + P(52));
}

static void meter(int x, int y, int w, const WCHAR *value, const WCHAR *label)
{
    ak_rect(&cv, x, y, w, P(56), P(10), 0x2A2D38);
    ak_text(&cv, x, y + P(7), w, P(24), value, P(17), AK_BOLD, 0xFFFFFF, DT_CENTER);
    ak_text(&cv, x, y + P(33), w, P(16), label, P(12), 0, 0x9AA0B4, DT_CENTER);
}

/* everything outside the panel is a translucent shade: per-pixel alpha, premultiplied */
static void set_alpha(int px, int py, int pw, int ph, int radius)
{
    int x, y;
    for (y = 0; y < cv.h; ++y) {
        uint32_t *line = cv.px + (size_t)y * cv.w;
        for (x = 0; x < cv.w; ++x) {
            int inside = x >= px && x < px + pw && y >= py && y < py + ph;
            if (inside) {
                int cx = x < px + radius ? px + radius - x : x >= px + pw - radius ? x - (px + pw - radius - 1) : 0;
                int cy = y < py + radius ? py + radius - y : y >= py + ph - radius ? y - (py + ph - radius - 1) : 0;
                if (cx && cy && cx * cx + cy * cy > radius * radius) inside = 0;
            }
            line[x] = inside ? line[x] | 0xFF000000u : 0x9C000000u;
        }
    }
}

static void paint(void)
{
    const shzg_game *g = mc_game_current();
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN), x, y, i, muted = 0, volume, mw;
    WCHAR line[200], clock[32];
    PROCESS_MEMORY_COUNTERS pm;
    MEMORYSTATUSEX mem;
    HDC screen;
    POINT src = {0, 0}, dst = {0, 0};
    SIZE size;
    BLENDFUNCTION blend = {AC_SRC_OVER, 0, 255, AC_SRC_ALPHA};
    if (!wnd || !g || !ak_canvas_size(&cv, sw, sh)) return;
    panel_origin(&x, &y);
    ak_clear(&cv, 0x000000);
    ak_rect(&cv, x, y, P(PW), P(PH), P(22), 0x1C1E27);
    ak_frame(&cv, x, y, P(PW), P(PH), P(22), 0x454959);

    ak_text(&cv, x + P(24), y + P(18), P(PW - 48), P(20), L"게임 중", P(12), AK_BOLD, SHZ_DARK_ACCENT, DT_LEFT);
    ak_text(&cv, x + P(24), y + P(40), P(PW - 48), P(32), g->r.title, P(24), AK_BOLD, 0xFFFFFF, DT_LEFT | DT_END_ELLIPSIS);
    line[0] = 0;
    ak_cat(line, 200, L"이번 플레이 ");
    shzg_play_time(mc_game_seconds(), clock, 32, L"시간", L"분", L"1분 미만");
    ak_cat(line, 200, clock[0] ? clock : L"방금 시작");
    ak_text(&cv, x + P(24), y + P(76), P(PW - 48), P(20), line, P(13), 0, 0x9AA0B4, DT_LEFT);

    mw = P((PW - 40 - 16) / 3);
    line[0] = 0;
    if (cpu_percent < 0) ak_copy(line, 200, L"–");
    else { ak_cat_u(line, 200, (unsigned)cpu_percent, 1); ak_cat(line, 200, L"%"); }
    meter(x + P(20), y + P(108), mw, line, L"게임 CPU");
    ZeroMemory(&pm, sizeof pm);
    pm.cb = sizeof pm;
    line[0] = 0;
    if (K32GetProcessMemoryInfo(mc_game_process(), &pm, sizeof pm)) ak_cat_size(line, 200, pm.WorkingSetSize);
    else ak_copy(line, 200, L"–");
    meter(x + P(28) + mw, y + P(108), mw, line, L"게임 메모리");
    ZeroMemory(&mem, sizeof mem);
    mem.dwLength = sizeof mem;
    line[0] = 0;
    if (GlobalMemoryStatusEx(&mem)) ak_cat_size(line, 200, mem.ullAvailPhys);
    else ak_copy(line, 200, L"–");
    meter(x + P(36) + 2 * mw, y + P(108), mw, line, L"남은 메모리");

    volume = mc_volume_get(&muted);
    for (i = 0; i < ROW_COUNT; ++i) {
        RECT r;
        int h;
        row_rect(i, &r);
        h = r.bottom - r.top;
        ak_rect(&cv, r.left, r.top, r.right - r.left, h, P(12), i == row ? 0x343A52 : 0x252833);
        if (i == row) ak_frame(&cv, r.left, r.top, r.right - r.left, h, P(12), SHZ_DARK_ACCENT);
        if (i == ROW_RESUME)
            ak_text(&cv, r.left + P(18), r.top, P(300), h, L"게임 계속하기", P(16), AK_BOLD, 0xFFFFFF, DT_LEFT);
        else if (i == ROW_SHOT)
            ak_text(&cv, r.left + P(18), r.top, P(300), h, L"스크린샷 찍기", P(16), AK_BOLD, 0xFFFFFF, DT_LEFT);
        else if (i == ROW_QUIT)
            ak_text(&cv, r.left + P(18), r.top, P(360), h,
                    !confirm ? L"게임 끝내기" : pad ? L"끝내기: A를 한 번 더" : L"끝내기: Enter를 한 번 더", P(16),
                    AK_BOLD, confirm ? 0xFF8A80 : 0xFFFFFF, DT_LEFT);
        else {
            ak_text(&cv, r.left + P(18), r.top, P(110), h, muted ? L"음소거" : L"음량", P(16), AK_BOLD, 0xFFFFFF, DT_LEFT);
            if (volume < 0)
                ak_text(&cv, r.left + P(120), r.top, P(240), h, L"오디오 장치 없음", P(13), 0, 0x9AA0B4, DT_RIGHT);
            else {
                int bx = r.left + P(112), bw = r.right - r.left - P(190);
                ak_rect(&cv, bx, r.top + h / 2 - P(3), bw, P(6), P(3), 0x50556A);
                if (volume) ak_rect(&cv, bx, r.top + h / 2 - P(3), bw * volume / 100, P(6), P(3),
                                    muted ? 0x838BA3 : SHZ_DARK_ACCENT);
                line[0] = 0;
                ak_cat_u(line, 200, (unsigned)volume, 1);
                ak_cat(line, 200, L"%");
                ak_text(&cv, r.right - P(70), r.top, P(52), h, line, P(13), 0, 0xC9CDDA, DT_RIGHT);
            }
        }
    }
    ak_text(&cv, x, y + P(PH - 26), P(PW), P(18), pad ? L"B 닫기 · ← → 음량 · X 음소거" : L"Esc 닫기 · ← → 음량 · M 음소거",
            P(12), 0, 0x838BA3, DT_CENTER);
    GdiFlush();
    set_alpha(x, y, P(PW), P(PH), P(22));
    size.cx = sw;
    size.cy = sh;
    screen = GetDC(NULL);
    UpdateLayeredWindow(wnd, screen, &dst, &size, cv.dc, &src, 0, &blend, ULW_ALPHA);
    ReleaseDC(NULL, screen);
}

int mc_overlay_visible(void) { return wnd != NULL; }

void mc_overlay_close(int back_to_game)
{
    HWND w = wnd;
    if (!w) return;
    wnd = NULL;
    KillTimer(w, OV_TIMER);
    DestroyWindow(w);
    ak_canvas_free(&cv);
    if (back_to_game) mc_game_focus();
}

static void volume(int delta)
{
    int muted = 0, v = mc_volume_get(&muted);
    if (v >= 0) mc_volume_set(v + delta, delta ? 0 : !muted);
    paint();
}

static void activate_row(void)
{
    if (row == ROW_RESUME) mc_overlay_close(1);
    else if (row == ROW_VOLUME) volume(0);
    else if (row == ROW_SHOT) {
        mc_overlay_close(1);                           /* the menu must be off the screen before the picture */
        mc_screenshot();
    } else if (!confirm) { confirm = 1; paint(); }
    else {
        mc_overlay_close(0);
        mc_game_quit();
    }
}

static int row_at(int x, int y)
{
    POINT p = {x, y};
    int i;
    for (i = 0; i < ROW_COUNT; ++i) {
        RECT r;
        row_rect(i, &r);
        if (PtInRect(&r, p)) return i;
    }
    return -1;
}

void mc_overlay_key(WPARAM vk, int from_pad)
{
    if (!wnd) return;
    if (pad != from_pad) { pad = from_pad; paint(); }
    if (vk == VK_ESCAPE || vk == VK_BACK) mc_overlay_close(1);
    else if (vk == VK_UP) { row = (row + ROW_COUNT - 1) % ROW_COUNT; confirm = 0; paint(); }
    else if (vk == VK_DOWN || vk == VK_TAB) { row = (row + 1) % ROW_COUNT; confirm = 0; paint(); }
    else if (vk == VK_LEFT && row == ROW_VOLUME) volume(-5);
    else if (vk == VK_RIGHT && row == ROW_VOLUME) volume(5);
    else if (vk == VK_OEM_PLUS || vk == VK_ADD || vk == VK_VOLUME_UP) volume(5);
    else if (vk == VK_OEM_MINUS || vk == VK_SUBTRACT || vk == VK_VOLUME_DOWN) volume(-5);
    else if (vk == 'M') volume(0);
    else if (vk == VK_RETURN || vk == VK_SPACE) activate_row();
}

static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    switch (m) {
    case WM_KEYDOWN:
        mc_overlay_key(wp, 0);
        return 0;
    case WM_MOUSEMOVE: {
        int i = row_at((short)LOWORD(lp), (short)HIWORD(lp));
        if (i >= 0 && i != row) { row = i; confirm = 0; paint(); }
        return 0;
    }
    case WM_LBUTTONDOWN: {
        int x = (short)LOWORD(lp), y = (short)HIWORD(lp), i = row_at(x, y), px, py;
        panel_origin(&px, &py);
        if (i == ROW_VOLUME) {
            RECT r;
            int bx, bw;
            row_rect(i, &r);
            bx = r.left + P(112);
            bw = r.right - r.left - P(190);
            row = i;
            if (bw > 0 && x >= bx - P(8) && x <= bx + bw + P(8)) mc_volume_set((x - bx) * 100 / bw, 0);
            paint();
        } else if (i >= 0) {
            if (row != i) confirm = 0;
            row = i;
            activate_row();
        } else if (x < px || x >= px + P(PW) || y < py || y >= py + P(PH))
            mc_overlay_close(1);                       /* a click on the shade goes back to the game */
        return 0;
    }
    case WM_TIMER:
        sample();
        SetWindowPos(w, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
        paint();
        return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

void mc_overlay_open(int from_pad)
{
    static int registered;
    WNDCLASSEXW wc;
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN), zx, zy;
    if (wnd || !mc_game_running()) return;
    if (!registered) {
        ZeroMemory(&wc, sizeof wc);
        wc.cbSize = sizeof wc;
        wc.lpfnWndProc = proc;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"ShzGameMenu";
        wc.hCursor = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
        if (!RegisterClassExW(&wc)) return;
        registered = 1;
    }
    zx = sw * 100 / 1100;
    zy = sh * 100 / 720;
    scale = zx < zy ? zx : zy;
    if (scale < 90) scale = 90;
    pad = from_pad;
    row = ROW_RESUME;
    confirm = 0;
    cpu_percent = -1;
    wall_before = 0;
    wnd = CreateWindowExW(WS_EX_LAYERED | WS_EX_TOPMOST, L"ShzGameMenu", L"게임 메뉴", WS_POPUP, 0, 0, sw, sh, NULL, NULL,
                          GetModuleHandleW(NULL), NULL);
    if (!wnd) return;
    sample();
    ShowWindow(wnd, SW_SHOW);
    paint();
    SetForegroundWindow(wnd);
    SetFocus(wnd);
    SetTimer(wnd, OV_TIMER, 700, NULL);
    printf("MEDIACENTER GAMEMENU open\n");
}
