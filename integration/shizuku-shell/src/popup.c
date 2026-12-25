/* SPDX-License-Identifier: GPL-2.0-only
 * See popup.h. Keyboard: Up/Down, Enter, Escape. Mouse: hover and click; clicking elsewhere closes it. */
#include "shzcrt.h"
#include "popup.h"
#include "layout.h"
#include "icons.h"
#include "gfx.h"

#define POPUP_CLASS L"ShizukuPopup"

static HWND g_popup;
static struct { int id, icon; BOOL disabled; WCHAR label[64]; RECT r; } g_item[SHZ_POPUP_MAX];
static int g_count, g_sel = -1;
static SHZ_POPUP_FN g_fn;
static LPARAM g_context;
static HWND g_previous;

BOOL ShzPopupIsOpen(void) { return g_popup && IsWindowVisible(g_popup); }

void ShzPopupClose(void)
{
    ShzHideFlyout(g_popup, g_previous);
}

void ShzPopupDestroy(void)
{
    if (g_popup) { DestroyWindow(g_popup); g_popup = NULL; }
}

static BOOL Usable(int i) { return i >= 0 && i < g_count && g_item[i].id && !g_item[i].disabled; }

static void Invoke(int i)
{
    SHZ_POPUP_FN fn = g_fn;
    LPARAM context = g_context;
    int id;
    if (!Usable(i)) return;
    id = g_item[i].id;
    ShzPopupClose();
    if (fn) fn(id, context);
}

static void Step(int dir)
{
    int i = g_sel, n;
    for (n = 0; n < g_count; ++n) {
        i += dir;
        if (i < 0) i = g_count - 1;
        if (i >= g_count) i = 0;
        if (Usable(i)) { g_sel = i; return; }
    }
}

static int Hit(int x, int y)
{
    POINT p = { x, y };
    int i;
    for (i = 0; i < g_count; ++i) if (PtInRect(&g_item[i].r, p)) return i;
    return -1;
}

static void Paint(HWND hwnd)
{
    PAINTSTRUCT ps;
    SHZ_BACK back;
    RECT c, r, icon;
    const SHZ_THEME *th = TH();
    HDC screen = BeginPaint(hwnd, &ps), dc;
    int i;
    if (!screen) return;
    GetClientRect(hwnd, &c);
    dc = ShzBackBegin(&back, screen, c.right, c.bottom);
    ShzFill(dc, &c, TC(th->start_bg_top));
    ShzGfxOutline(dc, &c, ShzPx(th->window_corner_radius), TC(th->start_frame), 255);
    for (i = 0; i < g_count; ++i) {
        r = g_item[i].r;
        if (!g_item[i].id) {
            RECT line = r;
            line.left += ShzPx(8); line.right -= ShzPx(8);
            line.top += (r.bottom - r.top) / 2; line.bottom = line.top + 1;
            ShzFill(dc, &line, TC(th->menu_separator));
            continue;
        }
        if (i == g_sel) ShzGfxRound(dc, &r, ShzPx(th->window_corner_radius) * 2 / 3, TC(th->selection_top), TC(th->selection_bottom), 255);
        if (g_item[i].icon >= 0) {
            icon.left = r.left + ShzPx(8); icon.top = r.top + (r.bottom - r.top - ShzPx(20)) / 2;
            icon.right = icon.left + ShzPx(20); icon.bottom = icon.top + ShzPx(20);
            ShzDrawIcon(dc, &icon, g_item[i].icon, TC(th->border_focus));
        }
        r.left += ShzPx(38); r.right -= ShzPx(8);
        SetTextColor(dc, TC(g_item[i].disabled ? th->menu_disabled_text : i == g_sel ? th->selection_text : th->menu_text));
        ShzDrawText(dc, g_item[i].label, &r, DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS);
    }
    ShzBackEnd(&back);
    EndPaint(hwnd, &ps);
}

static LRESULT CALLBACK Proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_PAINT: Paint(hwnd); return 0;
    case WM_ERASEBKGND: return 1;
    case WM_MOUSEMOVE: {
        int i = Hit((short)LOWORD(lp), (short)HIWORD(lp));
        if (Usable(i) && i != g_sel) { g_sel = i; InvalidateRect(hwnd, NULL, FALSE); }
        return 0; }
    case WM_LBUTTONUP: case WM_RBUTTONUP:
        Invoke(Hit((short)LOWORD(lp), (short)HIWORD(lp)));
        return 0;
    case WM_KEYDOWN: case WM_SYSKEYDOWN:
        if (wp == VK_ESCAPE) ShzPopupClose();
        else if (wp == VK_UP || wp == VK_DOWN) { Step(wp == VK_UP ? -1 : 1); InvalidateRect(hwnd, NULL, FALSE); }
        else if (wp == VK_RETURN || wp == VK_SPACE) Invoke(g_sel);
        return 0;
    case WM_ACTIVATE:
        if (LOWORD(wp) == WA_INACTIVE) ShzPopupClose();
        return 0;
    case WM_DESTROY:
        if (hwnd == g_popup) g_popup = NULL;
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

BOOL ShzPopupRegister(void)
{
    WNDCLASSEXW wc;
    ZeroMemory(&wc, sizeof wc);
    wc.cbSize = sizeof wc; wc.style = CS_DROPSHADOW; wc.lpfnWndProc = Proc; wc.hInstance = g_shell.inst;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW); wc.lpszClassName = POPUP_CLASS;
    return RegisterClassExW(&wc) != 0;
}

void ShzPopupShow(const SHZ_POPUP_ITEM *items, int count, int x, int y, SHZ_POPUP_FN fn, LPARAM context)
{
    int i, pad = ShzPx(6), row = ShzPx(34), sep = ShzPx(9), w = ShzPx(232), h = pad;
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    if (!items || count <= 0) return;
    if (count > SHZ_POPUP_MAX) count = SHZ_POPUP_MAX;
    ShzStartMenuClose();
    g_count = count; g_sel = -1; g_fn = fn; g_context = context;
    for (i = 0; i < count; ++i) {
        int height = items[i].id ? row : sep;
        g_item[i].id = items[i].id; g_item[i].icon = items[i].icon; g_item[i].disabled = items[i].disabled;
        if (!items[i].label || !ShzWcsCopy(g_item[i].label, 64, items[i].label)) g_item[i].label[0] = 0;
        g_item[i].r.left = pad; g_item[i].r.right = w - pad; g_item[i].r.top = h; g_item[i].r.bottom = h + height;
        h += height;
    }
    h += pad;
    if (x + w > sw) x = sw - w;
    if (y + h > sh) y -= h;
    if (x < 0) x = 0;
    if (y < 0) y = 0;
    if (!g_popup) {
        g_popup = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_TOPMOST, POPUP_CLASS, L"", WS_POPUP, x, y, w, h,
                                  NULL, NULL, g_shell.inst, NULL);
        if (!g_popup) { ShzSetStatus(IDS_ERR_WINDOW, GetLastError()); return; }
    } else {
        SetWindowPos(g_popup, HWND_TOPMOST, x, y, w, h, SWP_NOACTIVATE);
    }
    if (!IsWindowVisible(g_popup)) g_previous = GetForegroundWindow();
    ShzRoundWindow(g_popup, w, h, ShzPx(TH()->window_corner_radius));
    ShowWindow(g_popup, SW_SHOW);
    SetForegroundWindow(g_popup);
    SetFocus(g_popup);
    InvalidateRect(g_popup, NULL, TRUE);
}
