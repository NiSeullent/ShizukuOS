/* SPDX-License-Identifier: GPL-2.0-only
 * A child window that shows a player's pictures and subtitles by itself. */
#include "engine.h"

#define CLASS_NAME L"ShzMediaVideo"

static void paint(HWND wnd, shzm_player *p)
{
    PAINTSTRUCT ps;
    HDC dc = BeginPaint(wnd, &ps), mem;
    HBITMAP bitmap, old;
    HBRUSH black = GetStockObject(BLACK_BRUSH);
    const uint32_t *px;
    RECT r;
    wchar_t text[512];
    int w, h;

    GetClientRect(wnd, &r);
    mem = CreateCompatibleDC(dc);
    bitmap = CreateCompatibleBitmap(dc, r.right > 0 ? r.right : 1, r.bottom > 0 ? r.bottom : 1);
    old = SelectObject(mem, bitmap);
    FillRect(mem, &r, black);
    if (p && shzm_frame_acquire(p, &px, &w, &h)) {
        BITMAPINFO bi = { 0 };
        bi.bmiHeader.biSize = sizeof bi.bmiHeader;
        bi.bmiHeader.biWidth = w;
        bi.bmiHeader.biHeight = -h;
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        SetDIBitsToDevice(mem, (r.right - w) / 2, (r.bottom - h) / 2, (DWORD)w, (DWORD)h, 0, 0, 0, (UINT)h, px, &bi,
                          DIB_RGB_COLORS);
        shzm_frame_release(p);
    }
    if (p) {
        shzm_subtitle_text(p, text, 512);
        if (text[0]) {
            HFONT font = CreateFontW(-(r.bottom / 18 > 14 ? r.bottom / 18 : 14), 0, 0, 0, FW_SEMIBOLD, 0, 0, 0,
                                     DEFAULT_CHARSET, 0, 0, ANTIALIASED_QUALITY, 0, L"Pretendard");
            HGDIOBJ was = SelectObject(mem, font);
            RECT box = r, size = r;
            int dx, dy;
            DrawTextW(mem, text, -1, &size, DT_CENTER | DT_WORDBREAK | DT_CALCRECT | DT_NOPREFIX);
            box.top = r.bottom - (size.bottom - size.top) - r.bottom / 20;
            SetBkMode(mem, TRANSPARENT);
            SetTextColor(mem, RGB(0, 0, 0));
            for (dy = -1; dy <= 1; ++dy)
                for (dx = -1; dx <= 1; ++dx) {
                    RECT o = box;
                    OffsetRect(&o, dx * 2, dy * 2);
                    if (dx || dy) DrawTextW(mem, text, -1, &o, DT_CENTER | DT_WORDBREAK | DT_NOPREFIX);
                }
            SetTextColor(mem, RGB(255, 255, 255));
            DrawTextW(mem, text, -1, &box, DT_CENTER | DT_WORDBREAK | DT_NOPREFIX);
            SelectObject(mem, was);
            DeleteObject(font);
        }
    }
    BitBlt(dc, 0, 0, r.right, r.bottom, mem, 0, 0, SRCCOPY);
    SelectObject(mem, old);
    DeleteObject(bitmap);
    DeleteDC(mem);
    EndPaint(wnd, &ps);
}

static LRESULT CALLBACK video_proc(HWND wnd, UINT msg, WPARAM wp, LPARAM lp)
{
    shzm_player *p = (shzm_player *)GetWindowLongPtrW(wnd, GWLP_USERDATA);

    switch (msg) {
    case SHZM_WM_REFRESH:
        InvalidateRect(wnd, NULL, FALSE);
        return 0;
    case WM_SIZE:
        if (p) shzm_set_video_size(p, LOWORD(lp), HIWORD(lp));
        InvalidateRect(wnd, NULL, FALSE);
        return 0;
    case WM_ERASEBKGND:
        return 1;
    case WM_PAINT:
        paint(wnd, p);
        return 0;
    case WM_LBUTTONDOWN:
    case WM_LBUTTONUP:
    case WM_LBUTTONDBLCLK: {
        POINT at = { (short)LOWORD(lp), (short)HIWORD(lp) };
        HWND parent = GetParent(wnd);
        ClientToScreen(wnd, &at);
        ScreenToClient(parent, &at);
        return SendMessageW(parent, msg, wp, MAKELPARAM(at.x, at.y));
    }
    case WM_DESTROY:
        if (p) shzm_player_set_window(p, NULL);
        SetWindowLongPtrW(wnd, GWLP_USERDATA, 0);
        break;
    }
    return DefWindowProcW(wnd, msg, wp, lp);
}

SHZM_API HWND shzm_window_create(shzm_player *p, HWND parent, int x, int y, int w, int h)
{
    static int registered;
    WNDCLASSW wc = { 0 };
    HWND wnd;

    if (!p || !parent || shzm_player_window(p)) return NULL;
    if (!registered) {
        wc.lpfnWndProc = video_proc;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = CLASS_NAME;
        wc.hCursor = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
        if (!RegisterClassW(&wc) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return NULL;
        registered = 1;
    }
    wnd = CreateWindowExW(0, CLASS_NAME, L"", WS_CHILD | WS_VISIBLE, x, y, w, h, parent, NULL, GetModuleHandleW(NULL), NULL);
    if (!wnd) return NULL;
    SetWindowLongPtrW(wnd, GWLP_USERDATA, (LONG_PTR)p);
    shzm_player_set_window(p, wnd);
    shzm_set_video_size(p, w, h);
    InvalidateRect(wnd, NULL, FALSE);
    return wnd;
}
