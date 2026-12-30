/* SPDX-License-Identifier: GPL-2.0-only
 * See winctl.h. Uses only documented user32 calls; failures leave windows where they are. */
#include "shzcrt.h"
#include "winctl.h"
#include "center.h"
#include "layout.h"
#include "icons.h"
#include "gfx.h"
#include "popup.h"

#define SWITCH_CLASS L"ShizukuSwitcher"
#define SWITCH_MAX 24
#define SWITCH_TIMER 7

static HWND g_restore[SHZ_MAX_TASKS];
static int g_nrestore;
static HWND g_switch, g_list[SWITCH_MAX];
static int g_nlist, g_index;

static BOOL Has(const WCHAR *s, const WCHAR *needle)
{
    SIZE_T i, j, n = ShzWcsLen(s), m = ShzWcsLen(needle);
    for (i = 0; m && i + m <= n; ++i) {
        for (j = 0; j < m && s[i + j] == needle[j]; ++j) { }
        if (j == m) return TRUE;
    }
    return FALSE;
}

int ShzIconForWindow(HWND hwnd)
{
    static const struct { const WCHAR *cls; int icon; } known[] = {
        { SHZ_CLASS_FILES, SHZ_ICON_FOLDER }, { L"ShizukuTextEditor", SHZ_ICON_EDITOR },
        { L"ShizukuSearch", SHZ_ICON_SEARCH }, { L"ShizukuSettings", SHZ_ICON_SETTINGS },
        { SHZ_CLASS_RUN, SHZ_ICON_RUN }, { L"ShizukuTerrasphere", SHZ_ICON_BROWSER },
        { L"ShzCalc", SHZ_ICON_CALC }, { L"ShzPaint", SHZ_ICON_PAINT }, { L"ShzArchive", SHZ_ICON_ARCHIVE },
        { L"ShzClock", SHZ_ICON_CLOCK }, { L"ShzCharMap", SHZ_ICON_CHARMAP }, { L"ShzTaskMgr", SHZ_ICON_TASKS },
        { L"ShzSysInfo", SHZ_ICON_INFO }, { L"ShzSnake", SHZ_ICON_SNAKE }, { L"ShzReversi", SHZ_ICON_REVERSI },
        { L"ShzSudoku", SHZ_ICON_SUDOKU }, { L"SapphireWindow", SHZ_ICON_IMAGE }, { L"SHZ_MINES", SHZ_ICON_GAME },
        { L"ShzMediaCenter", SHZ_ICON_MEDIACENTER },
    };
    WCHAR name[96];
    unsigned i;
    if (GetClassNameW(hwnd, name, 96) > 0)
        for (i = 0; i < sizeof known / sizeof known[0]; ++i)
            if (!lstrcmpW(name, known[i].cls)) return known[i].icon;
    if (GetWindowTextW(hwnd, name, 96) > 0) {
        if (Has(name, L"Sapphire")) return SHZ_ICON_IMAGE;
        if (Has(name, L"Muzik")) return SHZ_ICON_MUSIC;
        if (Has(name, L"\uC9C0\uB8B0") || Has(name, L"Mine") || Has(name, L"\uAC8C\uC784")) return SHZ_ICON_GAME;
    }
    return SHZ_ICON_WINDOW;
}

void ShzShowDesktop(void)
{
    int i, live = 0;
    ShzStartMenuClose();
    ShzTasksRefresh();
    for (i = 0; i < g_shell.ntasks; ++i)
        if (IsWindow(g_shell.tasks[i].hwnd) && !IsIconic(g_shell.tasks[i].hwnd)) ++live;
    if (live) {
        g_nrestore = 0;
        for (i = 0; i < g_shell.ntasks && g_nrestore < SHZ_MAX_TASKS; ++i) {
            HWND h = g_shell.tasks[i].hwnd;
            if (IsWindow(h) && !IsIconic(h)) { g_restore[g_nrestore++] = h; ShowWindow(h, SW_MINIMIZE); }
        }
    } else {
        for (i = 0; i < g_nrestore; ++i)
            if (IsWindow(g_restore[i]) && IsIconic(g_restore[i])) ShowWindow(g_restore[i], SW_RESTORE);
        if (g_nrestore && IsWindow(g_restore[g_nrestore - 1])) SetForegroundWindow(g_restore[g_nrestore - 1]);
        g_nrestore = 0;
    }
    ShzTaskbarInvalidate();
}

void ShzSnapWindow(HWND hwnd, UINT vk)
{
    RECT wa, r;
    int w;
    if (!hwnd || !ShzIsTaskWnd(hwnd)) return;
    if (vk == VK_UP) { ShowWindow(hwnd, SW_MAXIMIZE); return; }
    if (vk == VK_DOWN) { ShowWindow(hwnd, IsZoomed(hwnd) ? SW_RESTORE : SW_MINIMIZE); return; }
    if (vk != VK_LEFT && vk != VK_RIGHT) return;
    if (IsZoomed(hwnd) || IsIconic(hwnd)) ShowWindow(hwnd, SW_RESTORE);
    if (!SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0) || !GetWindowRect(hwnd, &r)) return;
    w = (wa.right - wa.left) / 2;
    if (!GetPropW(hwnd, L"ShzSnapSize"))               /* user32 restores this size when the window is dragged away */
        SetPropW(hwnd, L"ShzSnapSize", (HANDLE)(LONG_PTR)(DWORD)MAKELONG(r.right - r.left, r.bottom - r.top));
    if (GetWindowLongPtrW(hwnd, GWL_STYLE) & WS_THICKFRAME)
        SetWindowPos(hwnd, NULL, vk == VK_LEFT ? wa.left : wa.right - w, wa.top, w, wa.bottom - wa.top,
                     SWP_NOZORDER | SWP_NOACTIVATE);
    else                                               /* fixed-size window: move only */
        SetWindowPos(hwnd, NULL, vk == VK_LEFT ? wa.left : wa.right - (r.right - r.left), wa.top, 0, 0,
                     SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
}

enum { WM_ID_ACTIVATE = 1, WM_ID_MINIMIZE, WM_ID_MAXIMIZE, WM_ID_LEFT, WM_ID_RIGHT, WM_ID_CLOSE };

static void WindowMenuDone(int id, LPARAM context)
{
    HWND h = (HWND)context;
    if (!IsWindow(h)) { ShzTasksRefresh(); ShzTaskbarInvalidate(); return; }
    switch (id) {
    case WM_ID_ACTIVATE: if (IsIconic(h)) ShowWindow(h, SW_RESTORE); SetForegroundWindow(h); break;
    case WM_ID_MINIMIZE: ShowWindow(h, SW_MINIMIZE); break;
    case WM_ID_MAXIMIZE: ShowWindow(h, IsZoomed(h) ? SW_RESTORE : SW_MAXIMIZE); SetForegroundWindow(h); break;
    case WM_ID_LEFT: ShzSnapWindow(h, VK_LEFT); SetForegroundWindow(h); break;
    case WM_ID_RIGHT: ShzSnapWindow(h, VK_RIGHT); SetForegroundWindow(h); break;
    case WM_ID_CLOSE: PostMessageW(h, WM_CLOSE, 0, 0); break;
    }
    ShzTasksRefresh();
    ShzTaskbarInvalidate();
}

void ShzWindowMenu(HWND target, int x, int y)
{
    SHZ_POPUP_ITEM items[] = {
        { WM_ID_ACTIVATE, L"\uC804\uD658", -1, FALSE },                                      /* 전환 */
        { WM_ID_MINIMIZE, L"\uCD5C\uC18C\uD654", -1, FALSE },                                /* 최소화 */
        { WM_ID_MAXIMIZE, L"\uCD5C\uB300\uD654", -1, FALSE },                                /* 최대화 */
        { WM_ID_LEFT, L"\uC67C\uCABD\uC5D0 \uB9DE\uCDA4", -1, FALSE },                       /* 왼쪽에 맞춤 */
        { WM_ID_RIGHT, L"\uC624\uB978\uCABD\uC5D0 \uB9DE\uCDA4", -1, FALSE },                /* 오른쪽에 맞춤 */
        { 0, NULL, -1, FALSE },
        { WM_ID_CLOSE, L"\uB2EB\uAE30", -1, FALSE },                                         /* 닫기 */
    };
    if (!IsWindow(target)) return;
    if (IsIconic(target)) items[1].disabled = TRUE;
    if (IsZoomed(target)) items[2].label = L"\uC774\uC804 \uD06C\uAE30\uB85C";              /* 이전 크기로 */
    ShzPopupShow(items, (int)(sizeof items / sizeof items[0]), x, y, WindowMenuDone, (LPARAM)target);
}

/* ---------------- Alt+Tab ---------------- */

static BOOL CALLBACK Collect(HWND hwnd, LPARAM lp)
{
    (void)lp;
    if (g_nlist < SWITCH_MAX && ShzIsTaskWnd(hwnd)) g_list[g_nlist++] = hwnd;   /* EnumWindows is z-order */
    return TRUE;
}

#define TILE_W ShzPx(168)
#define TILE_H ShzPx(118)

static int Columns(void)
{
    int cols = (GetSystemMetrics(SM_CXSCREEN) - ShzPx(80)) / TILE_W;
    if (cols > 6) cols = 6;
    if (cols < 1) cols = 1;
    return g_nlist < cols ? g_nlist : cols;
}

static void SwitchCommit(void)
{
    HWND h = g_index >= 0 && g_index < g_nlist ? g_list[g_index] : NULL;
    KillTimer(g_switch, SWITCH_TIMER);
    ShowWindow(g_switch, SW_HIDE);
    if (h && IsWindow(h)) {
        if (IsIconic(h)) ShowWindow(h, SW_RESTORE);
        SetForegroundWindow(h);
    }
    ShzTaskbarInvalidate();
}

static void SwitchPaint(HWND hwnd)
{
    PAINTSTRUCT ps;
    SHZ_BACK back;
    RECT c, tile, icon, text;
    const SHZ_THEME *th = TH();
    HDC screen = BeginPaint(hwnd, &ps), dc;
    int i, cols = Columns();
    WCHAR title[96];
    if (!screen) return;
    GetClientRect(hwnd, &c);
    dc = ShzBackBegin(&back, screen, c.right, c.bottom);
    ShzFill(dc, &c, TC(th->start_bg_top));
    ShzGfxOutline(dc, &c, ShzPx(th->window_corner_radius), TC(th->start_frame), 255);
    for (i = 0; i < g_nlist && cols; ++i) {
        tile.left = ShzPx(10) + (i % cols) * TILE_W; tile.top = ShzPx(10) + (i / cols) * TILE_H;
        tile.right = tile.left + TILE_W - ShzPx(8); tile.bottom = tile.top + TILE_H - ShzPx(8);
        if (i == g_index) {
            ShzGfxRound(dc, &tile, ShzPx(th->window_corner_radius), TC(th->selection_top), TC(th->selection_bottom), 255);
            ShzGfxOutline(dc, &tile, ShzPx(th->window_corner_radius), TC(th->selection_border), 255);
        }
        icon.left = tile.left + (tile.right - tile.left - ShzPx(52)) / 2; icon.top = tile.top + ShzPx(10);
        icon.right = icon.left + ShzPx(52); icon.bottom = icon.top + ShzPx(52);
        ShzDrawIcon(dc, &icon, ShzIconForWindow(g_list[i]), TC(th->border_focus));
        if (GetWindowTextW(g_list[i], title, 96) <= 0) ShzWcsCopy(title, 96, L"-");
        text = tile; text.left += ShzPx(8); text.right -= ShzPx(8); text.top = icon.bottom + ShzPx(6);
        SetTextColor(dc, TC(i == g_index ? th->selection_text : th->menu_text));
        ShzDrawText(dc, title, &text, DT_SINGLELINE | DT_CENTER | DT_END_ELLIPSIS);
    }
    ShzBackEnd(&back);
    EndPaint(hwnd, &ps);
}

static LRESULT CALLBACK SwitchProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_PAINT: SwitchPaint(hwnd); return 0;
    case WM_ERASEBKGND: return 1;
    case WM_MOUSEACTIVATE: return MA_NOACTIVATE;
    case WM_TIMER:
        if (wp == SWITCH_TIMER && !(GetAsyncKeyState(VK_MENU) & 0x8000)) SwitchCommit();
        return 0;
    case WM_LBUTTONUP: {
        int cols = Columns(), x = (short)LOWORD(lp) - ShzPx(10), y = (short)HIWORD(lp) - ShzPx(10), i;
        if (!cols || x < 0 || y < 0 || x / TILE_W >= cols) return 0;
        i = y / TILE_H * cols + x / TILE_W;
        if (i < g_nlist) { g_index = i; SwitchCommit(); }
        return 0; }
    case WM_DESTROY:
        if (hwnd == g_switch) g_switch = NULL;
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

BOOL ShzSwitcherRegister(void)
{
    WNDCLASSEXW wc;
    ZeroMemory(&wc, sizeof wc);
    wc.cbSize = sizeof wc; wc.style = CS_DROPSHADOW; wc.lpfnWndProc = SwitchProc; wc.hInstance = g_shell.inst;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW); wc.lpszClassName = SWITCH_CLASS;
    return RegisterClassExW(&wc) != 0;
}

void ShzSwitcherDestroy(void)
{
    if (g_switch) { KillTimer(g_switch, SWITCH_TIMER); DestroyWindow(g_switch); g_switch = NULL; }
}

void ShzSwitcherStep(BOOL backwards)
{
    int w, h, cols, rows;
    if (g_switch && IsWindowVisible(g_switch)) {
        if (g_nlist) g_index = (g_index + (backwards ? g_nlist - 1 : 1)) % g_nlist;
        InvalidateRect(g_switch, NULL, FALSE);
        return;
    }
    ShzStartMenuClose();
    ShzPopupClose();
    ShzCenterClose();
    g_nlist = 0;
    EnumWindows(Collect, 0);
    if (!g_nlist) return;
    /* the first entry is the window in front: start on the next one, as people expect from Alt+Tab */
    g_index = backwards ? g_nlist - 1 : (g_nlist > 1 && g_list[0] == GetForegroundWindow() ? 1 : 0);
    cols = Columns();
    rows = (g_nlist + cols - 1) / cols;
    w = cols * TILE_W + ShzPx(12); h = rows * TILE_H + ShzPx(12);
    if (!g_switch) {
        g_switch = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_TOPMOST | WS_EX_NOACTIVATE, SWITCH_CLASS, L"", WS_POPUP,
                                   0, 0, w, h, NULL, NULL, g_shell.inst, NULL);
        if (!g_switch) { ShzSetStatus(IDS_ERR_WINDOW, GetLastError()); return; }
    }
    SetWindowPos(g_switch, HWND_TOPMOST, (GetSystemMetrics(SM_CXSCREEN) - w) / 2,
                 (GetSystemMetrics(SM_CYSCREEN) - h) / 2, w, h, SWP_NOACTIVATE);
    ShzRoundWindow(g_switch, w, h, ShzPx(TH()->window_corner_radius));
    ShowWindow(g_switch, SW_SHOWNOACTIVATE);
    InvalidateRect(g_switch, NULL, TRUE);
    if (!SetTimer(g_switch, SWITCH_TIMER, 40, NULL)) SwitchCommit();   /* cannot watch the Alt key: act now */
}
