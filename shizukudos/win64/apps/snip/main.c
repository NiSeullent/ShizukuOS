/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS 캡처 도구: a screenshot of the whole screen (SNIP.EXE /full, the PrtSc key) or of a rectangle dragged with the
 * mouse (Win+Shift+S). The picture goes to the clipboard and to Pictures\Screenshots in the user's folder. SNIP.EXE
 * /record records the screen (record.c). */
#include "appkit.h"

int record_main(void);                                                                     /* record.c */
int snip_write_png(const WCHAR *path, const uint32_t *rows, int w, int h, int stride);      /* png.c */

static int sw, sh;
static uint32_t *shot, *dim;                    /* top-down 0x00RRGGBB, sw x sh */
static HBITMAP shot_bm, dim_bm;
static HDC shot_dc, dim_dc;
static POINT from, to;
static int dragging;
static WCHAR saved_path[MAX_PATH];
static int saved_ok, copied_ok;

static HBITMAP section(int w, int h, uint32_t **bits)
{
    BITMAPINFO bi;
    ZeroMemory(&bi, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    return CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, (void **)bits, NULL, 0);
}

static int take_screen(void)
{
    HDC screen = GetDC(NULL);
    int i, ok;
    sw = GetSystemMetrics(SM_CXSCREEN);
    sh = GetSystemMetrics(SM_CYSCREEN);
    shot_bm = section(sw, sh, &shot);
    dim_bm = section(sw, sh, &dim);
    shot_dc = CreateCompatibleDC(screen);
    dim_dc = CreateCompatibleDC(screen);
    if (!shot_bm || !dim_bm || !shot_dc || !dim_dc) return 0;
    SelectObject(shot_dc, shot_bm);
    SelectObject(dim_dc, dim_bm);
    ok = BitBlt(shot_dc, 0, 0, sw, sh, screen, 0, 0, SRCCOPY);
    ReleaseDC(NULL, screen);
    if (!ok) return 0;
    for (i = 0; i < sw * sh; ++i) {
        const uint32_t p = shot[i];
        dim[i] = ((p >> 16 & 255) * 9 / 16) << 16 | ((p >> 8 & 255) * 9 / 16) << 8 | (p & 255) * 9 / 16;
    }
    return 1;
}

/* <profile>\Pictures\Screenshots\screenshot-YYYYMMDD-HHMMSS.png */
static int target_path(WCHAR *path)
{
    static const WCHAR *const part[] = {L"\\Pictures", L"\\Screenshots"};
    SYSTEMTIME t;
    DWORD n = GetEnvironmentVariableW(L"USERPROFILE", path, MAX_PATH - 64);
    int i;
    if (!n || n >= MAX_PATH - 64) ak_copy(path, MAX_PATH, L"C:\\SHZ");
    for (i = 0; i < 2; ++i) {
        ak_cat(path, MAX_PATH, part[i]);
        CreateDirectoryW(path, NULL);
    }
    GetLocalTime(&t);
    ak_cat(path, MAX_PATH, L"\\screenshot-");
    ak_cat_u(path, MAX_PATH, t.wYear, 4);
    ak_cat_u(path, MAX_PATH, t.wMonth, 2);
    ak_cat_u(path, MAX_PATH, t.wDay, 2);
    ak_cat(path, MAX_PATH, L"-");
    ak_cat_u(path, MAX_PATH, t.wHour, 2);
    ak_cat_u(path, MAX_PATH, t.wMinute, 2);
    ak_cat_u(path, MAX_PATH, t.wSecond, 2);
    ak_cat(path, MAX_PATH, L".png");
    return 1;
}

static int to_clipboard(HWND owner, int x, int y, int w, int h)
{
    uint32_t *bits;
    HBITMAP bm = section(w, h, &bits);
    int row, ok = 0;
    if (!bm) return 0;
    for (row = 0; row < h; ++row) memcpy(bits + (size_t)row * w, shot + (size_t)(y + row) * sw + x, (size_t)w * 4);
    if (OpenClipboard(owner)) {
        EmptyClipboard();
        ok = SetClipboardData(CF_BITMAP, bm) != NULL;
        CloseClipboard();
    }
    if (!ok) DeleteObject(bm);                   /* otherwise the clipboard owns it */
    return ok;
}

/* The chosen rectangle: clipboard and file. */
static void keep(HWND owner, int x, int y, int w, int h)
{
    copied_ok = to_clipboard(owner, x, y, w, h);
    saved_ok = target_path(saved_path) && snip_write_png(saved_path, shot + (size_t)y * sw + x, w, h, sw);
}

static RECT selection(void)
{
    RECT r;
    r.left = from.x < to.x ? from.x : to.x;
    r.top = from.y < to.y ? from.y : to.y;
    r.right = (from.x < to.x ? to.x : from.x) + 1;
    r.bottom = (from.y < to.y ? to.y : from.y) + 1;
    return r;
}

/* ---- the small "saved" card, bottom right, that closes itself ---- */
static LRESULT CALLBACK note_proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    static ak_canvas cv;
    switch (m) {
    case WM_CREATE: SetTimer(w, 1, 3500, NULL); return 0;
    case WM_TIMER: case WM_LBUTTONUP: DestroyWindow(w); return 0;
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        RECT rc;
        HDC dc = BeginPaint(w, &ps);
        GetClientRect(w, &rc);
        if (ak_canvas_size(&cv, rc.right, rc.bottom)) {
            ak_clear(&cv, AK_SURFACE);
            ak_frame(&cv, 0, 0, cv.w, cv.h, 10, AK_BORDER);
            ak_text(&cv, 16, 12, cv.w - 32, 22,
                    saved_ok && copied_ok ? L"스크린샷을 저장하고 복사했습니다" :
                    saved_ok ? L"스크린샷을 저장했습니다 (복사 실패)" :
                    copied_ok ? L"스크린샷을 복사했습니다 (저장 실패)" : L"스크린샷을 저장할 수 없습니다",
                    14, AK_SEMIBOLD, saved_ok || copied_ok ? AK_TEXT : AK_DANGER, DT_LEFT);
            if (saved_ok) ak_text(&cv, 16, 38, cv.w - 32, 20, saved_path, 12, 0, AK_MUTED, DT_LEFT | DT_END_ELLIPSIS);
            ak_present(&cv, dc);
        }
        EndPaint(w, &ps);
        return 0;
    }
    case WM_DESTROY: ak_canvas_free(&cv); PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

static int show_note(void)
{
    WNDCLASSEXW wc;
    HWND w;
    ZeroMemory(&wc, sizeof wc);
    wc.cbSize = sizeof wc;
    wc.lpfnWndProc = note_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.hCursor = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
    wc.lpszClassName = L"ShzSnipNote";
    RegisterClassExW(&wc);
    w = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, wc.lpszClassName, L"캡처", WS_POPUP,
                        sw - 376, sh - 176, 360, 70, NULL, NULL, wc.hInstance, NULL);
    if (!w) return 0;
    ShowWindow(w, SW_SHOWNOACTIVATE);
    UpdateWindow(w);
    return ak_run();
}

/* ---- picking a rectangle over a frozen, dimmed screen ---- */
static LRESULT CALLBACK pick_proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    static HDC back;
    static HBITMAP back_bm;
    switch (m) {
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(w, &ps);
        if (!back) {
            back = CreateCompatibleDC(dc);
            back_bm = CreateCompatibleBitmap(dc, sw, sh);
            SelectObject(back, back_bm);
        }
        BitBlt(back, 0, 0, sw, sh, dim_dc, 0, 0, SRCCOPY);
        if (dragging) {
            RECT r = selection();
            HBRUSH edge = CreateSolidBrush(RGB(255, 255, 255));
            BitBlt(back, r.left, r.top, r.right - r.left, r.bottom - r.top, shot_dc, r.left, r.top, SRCCOPY);
            InflateRect(&r, 1, 1);
            FrameRect(back, &r, edge);
            DeleteObject(edge);
        } else {
            RECT r = {0, 24, sw, 52};
            SetBkMode(back, TRANSPARENT);
            SetTextColor(back, RGB(255, 255, 255));
            SelectObject(back, ak_font(18, 1));
            DrawTextW(back, L"캡처할 영역을 끌어서 고르세요 · Enter: 전체 화면 · Esc: 취소", -1, &r, DT_CENTER | DT_SINGLELINE);
        }
        BitBlt(dc, 0, 0, sw, sh, back, 0, 0, SRCCOPY);
        EndPaint(w, &ps);
        return 0;
    }
    case WM_SETCURSOR: SetCursor(LoadCursorW(NULL, (LPCWSTR)IDC_CROSS)); return TRUE;
    case WM_LBUTTONDOWN:
        from.x = to.x = (short)LOWORD(lp);
        from.y = to.y = (short)HIWORD(lp);
        dragging = 1;
        SetCapture(w);
        InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_MOUSEMOVE:
        if (dragging) {
            to.x = (short)LOWORD(lp);
            to.y = (short)HIWORD(lp);
            InvalidateRect(w, NULL, FALSE);
        }
        return 0;
    case WM_LBUTTONUP:
        if (dragging) {
            RECT r;
            to.x = (short)LOWORD(lp);
            to.y = (short)HIWORD(lp);
            dragging = 0;
            ReleaseCapture();
            r = selection();
            if (r.left < 0) r.left = 0;
            if (r.top < 0) r.top = 0;
            if (r.right > sw) r.right = sw;
            if (r.bottom > sh) r.bottom = sh;
            if (r.right - r.left < 5 || r.bottom - r.top < 5) { InvalidateRect(w, NULL, FALSE); return 0; }
            ShowWindow(w, SW_HIDE);
            keep(w, r.left, r.top, r.right - r.left, r.bottom - r.top);
            DestroyWindow(w);
        }
        return 0;
    case WM_KEYDOWN:
        if (wp == VK_ESCAPE) DestroyWindow(w);
        else if (wp == VK_RETURN) {
            ShowWindow(w, SW_HIDE);
            keep(w, 0, 0, sw, sh);
            DestroyWindow(w);
        }
        return 0;
    case WM_DESTROY:
        if (back) { DeleteDC(back); DeleteObject(back_bm); }
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

int main(void)
{
    WNDCLASSEXW wc;
    HWND w;
    WCHAR arg[16];
    if (ak_argument(arg, 16) && !lstrcmpiW(arg, L"/record")) return record_main();
    if (!take_screen()) {
        MessageBoxW(NULL, L"화면을 캡처할 수 없습니다.", L"캡처 도구", MB_OK | MB_ICONWARNING);
        return 1;
    }
    if (ak_argument(arg, 16) && !lstrcmpiW(arg, L"/full")) {
        keep(NULL, 0, 0, sw, sh);
        show_note();
        return !(saved_ok || copied_ok);
    }
    ZeroMemory(&wc, sizeof wc);
    wc.cbSize = sizeof wc;
    wc.lpfnWndProc = pick_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"ShzSnip";
    RegisterClassExW(&wc);
    w = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW, wc.lpszClassName, L"캡처 도구", WS_POPUP, 0, 0, sw, sh, NULL, NULL,
                        wc.hInstance, NULL);
    if (!w) return 1;
    ShowWindow(w, SW_SHOW);
    SetForegroundWindow(w);
    SetFocus(w);
    UpdateWindow(w);
    ak_run();
    if (saved_ok || copied_ok) show_note();
    return 0;
}
