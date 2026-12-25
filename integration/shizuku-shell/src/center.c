/* SPDX-License-Identifier: GPL-2.0-only
 * See center.h. Six tiles in two columns; a filled tile is on. Keyboard: arrows move, Enter or Space acts, Escape
 * closes. Original ShizukuOS code. */
#include "shzcrt.h"
#include "center.h"
#include "layout.h"
#include "icons.h"
#include "gfx.h"
#include "popup.h"
#include "calendar.h"
#include "catalog.h"
#include "winctl.h"
#include "shz_ime.h"
#include "shzdesign.h"

#define CENTER_CLASS L"ShizukuCenter"
#define PAD    ShzPx(12)
#define HEAD   ShzPx(30)
#define TILE_W ShzPx(140)
#define TILE_H ShzPx(60)
#define GAP    ShzPx(8)

#define DIR_1  L"E:\\SHZ"
#define DIR_2  L"E:\\SHZ\\THEME"
#define F_DARK L"E:\\SHZ\\THEME\\DARK.ON"            /* present: dark appearance */
#define F_FLAT L"E:\\SHZ\\THEME\\SHADOW.OFF"         /* present: no window shadows */

enum { T_DARK, T_SHADOW, T_HANGUL, T_DESKTOP, T_SETTINGS, T_APPS, T_COUNT };

typedef BOOL (WINAPI *SET_LOOK)(DWORD);

static HWND g_center, g_previous;
static DWORD g_look = SHZ_LOOK_SHADOWS, g_closed_tick;
static int g_sel = -1;

/* ---------------------------------------------------------------- appearance */
static BOOL Present(const WCHAR *path)
{
    return GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES;
}

/* A marker file is the whole record, so it is either there or not: no partial state can be read back. */
static void Persist(const WCHAR *path, BOOL present)
{
    HANDLE h;
    BOOL ok;
    if (present) {
        CreateDirectoryW(DIR_1, NULL);
        CreateDirectoryW(DIR_2, NULL);
        h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        ok = h != INVALID_HANDLE_VALUE;
        if (ok) CloseHandle(h);
    } else ok = DeleteFileW(path) || GetLastError() == ERROR_FILE_NOT_FOUND || GetLastError() == ERROR_PATH_NOT_FOUND;
    if (!ok) printf("SHZ-SHELL LOOK persist-failed win32=0x%lx\n", (unsigned long)GetLastError());
}

static BOOL SetLook(DWORD flags)
{
    /* ShizukuOS user32 only: on another Windows (the host preview) the export is absent and nothing changes */
    HMODULE u = GetModuleHandleW(L"user32.dll");
    SET_LOOK set = u ? (SET_LOOK)(void *)GetProcAddress(u, "ShzSetDesktopAppearance") : NULL;
    return set && set(flags);
}

void ShzLookStartup(void)
{
    g_look = (Present(F_DARK) ? SHZ_LOOK_DARK : 0) | (Present(F_FLAT) ? 0 : SHZ_LOOK_SHADOWS);
    ShzThemeSetDark((g_look & SHZ_LOOK_DARK) != 0);
}

void ShzLookApply(void)
{
    BOOL ok = SetLook(g_look);
    printf("SHZ-SHELL LOOK dark=%u shadows=%u applied=%u\n", (g_look & SHZ_LOOK_DARK) ? 1u : 0u,
           (g_look & SHZ_LOOK_SHADOWS) ? 1u : 0u, ok ? 1u : 0u);
}

void ShzLookReset(void) { SetLook(0); }

static void Toggle(DWORD bit)
{
    g_look ^= bit;
    if (bit == SHZ_LOOK_DARK) {
        Persist(F_DARK, (g_look & SHZ_LOOK_DARK) != 0);
        ShzThemeSetDark((g_look & SHZ_LOOK_DARK) != 0);
        ShzThemeShellReload();                       /* republishes the current theme and relayouts every shell window */
    } else Persist(F_FLAT, (g_look & SHZ_LOOK_SHADOWS) == 0);
    ShzLookApply();
}

BOOL ShzHangulOn(void)
{
    HANDLE h = OpenEventW(SYNCHRONIZE, FALSE, SHZ_IME_EVENT_NAME);
    BOOL on = h && WaitForSingleObject(h, 0) == WAIT_OBJECT_0;
    if (h) CloseHandle(h);
    return on;
}

void ShzHangulToggle(void)
{
    HANDLE h = OpenEventW(EVENT_MODIFY_STATE | SYNCHRONIZE, FALSE, SHZ_IME_EVENT_NAME);
    if (!h) return;
    if (WaitForSingleObject(h, 0) == WAIT_OBJECT_0) ResetEvent(h); else SetEvent(h);
    CloseHandle(h);
    ShzTaskbarInvalidate();
}

/* ---------------------------------------------------------------- panel */
static RECT TileRect(int i)
{
    RECT r;
    r.left = PAD + (i % 2) * (TILE_W + GAP);
    r.top = PAD + HEAD + (i / 2) * (TILE_H + GAP);
    r.right = r.left + TILE_W;
    r.bottom = r.top + TILE_H;
    return r;
}

static int Hit(int x, int y)
{
    POINT p = { x, y };
    int i;
    for (i = 0; i < T_COUNT; ++i) { RECT r = TileRect(i); if (PtInRect(&r, p)) return i; }
    return -1;
}

static void Paint(HWND hwnd)
{
    static const WCHAR *const label[T_COUNT] = {
        L"\uB2E4\uD06C \uBAA8\uB4DC",             /* 다크 모드 */
        L"\uCC3D \uADF8\uB9BC\uC790",             /* 창 그림자 */
        L"\uD55C\uAE00 \uC785\uB825",             /* 한글 입력 */
        L"\uBC14\uD0D5 \uD654\uBA74",             /* 바탕 화면 */
        L"\uC124\uC815",                          /* 설정 */
        L"\uBAA8\uB4E0 \uC571" };                 /* 모든 앱 */
    static const int icon[T_COUNT] = { SHZ_ICON_THEME, SHZ_ICON_WINDOW, SHZ_ICON_EDITOR, SHZ_ICON_COMPUTER,
                                       SHZ_ICON_SETTINGS, SHZ_ICON_APPS };
    PAINTSTRUCT ps;
    SHZ_BACK back;
    RECT c, r, t;
    const SHZ_THEME *th = TH();
    HDC screen = BeginPaint(hwnd, &ps), dc;
    int i;
    if (!screen) return;
    GetClientRect(hwnd, &c);
    dc = ShzBackBegin(&back, screen, c.right, c.bottom);
    ShzFill(dc, &c, TC(th->start_bg_top));
    ShzGfxOutline(dc, &c, ShzPx(th->window_corner_radius), TC(th->start_frame), 255);
    r = c; r.left = PAD + ShzPx(4); r.top = PAD - ShzPx(4); r.bottom = r.top + HEAD;
    SetTextColor(dc, TC(th->menu_text));
    ShzDrawText(dc, L"\uC81C\uC5B4 \uC13C\uD130", &r, DT_SINGLELINE | DT_VCENTER);          /* 제어 센터 */
    for (i = 0; i < T_COUNT; ++i) {
        const BOOL toggle = i <= T_HANGUL;
        const BOOL on = i == T_DARK ? (g_look & SHZ_LOOK_DARK) != 0 : i == T_SHADOW ? (g_look & SHZ_LOOK_SHADOWS) != 0 :
                        i == T_HANGUL ? ShzHangulOn() : FALSE;
        r = TileRect(i);
        ShzGfxRound(dc, &r, ShzPx(12), TC(on ? th->selection_top : th->buttons_normal_top),
                    TC(on ? th->selection_bottom : th->buttons_normal_bottom), 255);
        ShzGfxOutline(dc, &r, ShzPx(12), TC(i == g_sel ? th->border_focus : on ? th->selection_border : th->buttons_edge), 255);
        t = r; t.left += ShzPx(10); t.right = t.left + ShzPx(24);
        t.top += (r.bottom - r.top - ShzPx(24)) / 2; t.bottom = t.top + ShzPx(24);
        ShzDrawIcon(dc, &t, icon[i], TC(th->border_focus));
        t = r; t.left += ShzPx(42); t.right -= ShzPx(6);
        SetTextColor(dc, TC(on ? th->selection_text : th->buttons_text));
        if (toggle) {
            t.top += ShzPx(8); t.bottom = t.top + ShzPx(22);
            ShzDrawTextPx(dc, label[i], &t, DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS, ShzPx(14));
            OffsetRect(&t, 0, ShzPx(22));
            ShzDrawTextPx(dc, on ? L"\uCF2C" : L"\uB054", &t, DT_SINGLELINE | DT_VCENTER, ShzPx(12));   /* 켬 / 끔 */
        } else ShzDrawTextPx(dc, label[i], &t, DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS, ShzPx(14));
    }
    ShzBackEnd(&back);
    EndPaint(hwnd, &ps);
}

void ShzCenterClose(void)
{
    if (g_center && IsWindowVisible(g_center)) g_closed_tick = GetTickCount();
    ShzHideFlyout(g_center, g_previous);
}

void ShzCenterDestroy(void)
{
    if (g_center) { DestroyWindow(g_center); g_center = NULL; }
}

static void Act(int i)
{
    switch (i) {
    case T_DARK: Toggle(SHZ_LOOK_DARK); break;
    case T_SHADOW: Toggle(SHZ_LOOK_SHADOWS); break;
    case T_HANGUL: ShzHangulToggle(); break;
    case T_DESKTOP: ShzCenterClose(); ShzShowDesktop(); return;
    case T_SETTINGS: ShzCenterClose(); ShzCommandInvoke(SHZ_CMD_SETTINGS); return;
    case T_APPS: ShzCenterClose(); ShzStartMenuToggle(); return;
    default: return;
    }
    if (g_center) InvalidateRect(g_center, NULL, FALSE);
}

static LRESULT CALLBACK Proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_PAINT: Paint(hwnd); return 0;
    case WM_ERASEBKGND: return 1;
    case WM_MOUSEMOVE: {
        int i = Hit((short)LOWORD(lp), (short)HIWORD(lp));
        if (i != g_sel) { g_sel = i; InvalidateRect(hwnd, NULL, FALSE); }
        return 0; }
    case WM_LBUTTONUP: Act(Hit((short)LOWORD(lp), (short)HIWORD(lp))); return 0;
    case WM_KEYDOWN:
        if (wp == VK_ESCAPE) ShzCenterClose();
        else if (wp == VK_RETURN || wp == VK_SPACE) Act(g_sel);
        else if (wp == VK_LEFT || wp == VK_RIGHT || wp == VK_UP || wp == VK_DOWN || wp == VK_TAB) {
            int step = wp == VK_LEFT ? -1 : wp == VK_UP ? -2 : wp == VK_DOWN ? 2 : 1;
            g_sel = g_sel < 0 ? 0 : (g_sel + step + T_COUNT) % T_COUNT;
            InvalidateRect(hwnd, NULL, FALSE);
        }
        return 0;
    case WM_ACTIVATE:
        if (LOWORD(wp) == WA_INACTIVE) ShzCenterClose();
        return 0;
    case WM_DESTROY:
        if (hwnd == g_center) g_center = NULL;
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

BOOL ShzCenterRegister(void)
{
    WNDCLASSEXW wc;
    ZeroMemory(&wc, sizeof wc);
    wc.cbSize = sizeof wc; wc.style = CS_DROPSHADOW; wc.lpfnWndProc = Proc; wc.hInstance = g_shell.inst;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW); wc.lpszClassName = CENTER_CLASS;
    return RegisterClassExW(&wc) != 0;
}

void ShzCenterToggle(int right, int top)
{
    int w = 2 * PAD + 2 * TILE_W + GAP, h = 2 * PAD + HEAD + 3 * TILE_H + 2 * GAP, x = right - w;
    if (g_center && IsWindowVisible(g_center)) { ShzCenterClose(); return; }
    if (GetTickCount() - g_closed_tick < 250) return;     /* the click that dismissed it must not reopen it */
    ShzStartMenuClose();
    ShzPopupClose();
    ShzCalendarClose();
    if (x < 0) x = 0;
    if (!g_center) {
        g_center = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_TOPMOST, CENTER_CLASS, L"", WS_POPUP, x, top, w, h,
                                   NULL, NULL, g_shell.inst, NULL);
        if (!g_center) { ShzSetStatus(IDS_ERR_WINDOW, GetLastError()); return; }
    } else SetWindowPos(g_center, HWND_TOPMOST, x, top, w, h, SWP_NOACTIVATE);
    g_previous = GetForegroundWindow();
    g_sel = -1;
    ShzRoundWindow(g_center, w, h, ShzPx(TH()->window_corner_radius));
    ShowWindow(g_center, SW_SHOW);
    SetForegroundWindow(g_center);
    SetFocus(g_center);
    InvalidateRect(g_center, NULL, TRUE);
}
