/* SPDX-License-Identifier: GPL-2.0-only
 * 화면 녹화: SNIP.EXE /record records the whole screen into an animated GIF in Videos\Recordings of the user's folder.
 * A small card shows the time (it is part of the picture: an excluded window would come out as a black box here); clicking it, pressing Esc on it, or starting SNIP.EXE /record
 * again (Win+Shift+R) stops. Frames are at most 640 pixels wide, identical frames are merged into one longer frame,
 * and a recording ends by itself after two minutes. */
#include "appkit.h"
#include "../sapphire/sapphire_gif.h"
#include "../sapphire/sapphire_ops.h"
#include "shzcrt.h"

#define REC_CLASS L"ShzRecord"
#define REC_MAX_WIDTH 640
#define REC_LIMIT_MS (120 * 1000)
#define REC_PERIOD_MS 200

static int scr_w, scr_h, out_w, out_h;
static HDC grab_dc;
static HBITMAP grab_bm;
static uint32_t *grab, *now_px, *held_px;          /* full screen; scaled; the frame not yet written */
static HANDLE file = INVALID_HANDLE_VALUE;
static sgif gif;
static uint8_t buffer[65536];
static size_t buffered;
static ULONGLONG started, held_since;
static int held, frames, failed;
static WCHAR target[MAX_PATH], part[MAX_PATH];

static int flush(void)
{
    DWORD put = 0;
    int ok = !buffered || (WriteFile(file, buffer, (DWORD)buffered, &put, NULL) && put == buffered);
    buffered = 0;
    return ok;
}

static int sink(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    while (n) {
        size_t room = sizeof buffer - buffered, take = n < room ? n : room;
        memcpy(buffer + buffered, p, take);
        buffered += take;
        p += take;
        n -= take;
        if (buffered == sizeof buffer && !flush()) return 0;
    }
    return 1;
}

/* Writes the held frame with the time it stayed on screen. */
static void emit(ULONGLONG until)
{
    ULONGLONG cs = (until - held_since) / 10;
    if (!held) return;
    do {
        int part_cs = cs > 6000 ? 6000 : cs < 2 ? 2 : (int)cs;
        sgif_frame(&gif, held_px, part_cs);
        ++frames;
        cs = cs > (ULONGLONG)part_cs ? cs - part_cs : 0;
    } while (cs);
    held = 0;
}

static void capture(void)
{
    HDC screen = GetDC(NULL);
    ULONGLONG t = GetTickCount64();
    BOOL ok = BitBlt(grab_dc, 0, 0, scr_w, scr_h, screen, 0, 0, SRCCOPY);
    ReleaseDC(NULL, screen);
    if (!ok) return;
    GdiFlush();
    sop_resize(grab, scr_w, scr_h, now_px, out_w, out_h);
    if (held && !memcmp(now_px, held_px, (size_t)out_w * out_h * 4)) return;
    emit(t);
    memcpy(held_px, now_px, (size_t)out_w * out_h * 4);
    held = 1;
    held_since = t;
}

static int make_paths(void)
{
    static const WCHAR *const folder[] = {L"\\Videos", L"\\Recordings"};
    SYSTEMTIME t;
    DWORD n = GetEnvironmentVariableW(L"USERPROFILE", target, MAX_PATH - 64);
    int i;
    if (!n || n >= MAX_PATH - 64) ak_copy(target, MAX_PATH, L"C:\\SHZ");
    for (i = 0; i < 2; ++i) {
        ak_cat(target, MAX_PATH, folder[i]);
        CreateDirectoryW(target, NULL);
    }
    GetLocalTime(&t);
    ak_cat(target, MAX_PATH, L"\\recording-");
    ak_cat_u(target, MAX_PATH, t.wYear, 4);
    ak_cat_u(target, MAX_PATH, t.wMonth, 2);
    ak_cat_u(target, MAX_PATH, t.wDay, 2);
    ak_cat(target, MAX_PATH, L"-");
    ak_cat_u(target, MAX_PATH, t.wHour, 2);
    ak_cat_u(target, MAX_PATH, t.wMinute, 2);
    ak_cat_u(target, MAX_PATH, t.wSecond, 2);
    ak_cat(target, MAX_PATH, L".gif");
    ak_copy(part, MAX_PATH, target);
    ak_cat(part, MAX_PATH, L".part");
    return 1;
}

static int start(void)
{
    BITMAPINFO bi;
    HDC screen;
    scr_w = GetSystemMetrics(SM_CXSCREEN);
    scr_h = GetSystemMetrics(SM_CYSCREEN);
    if (scr_w < 16 || scr_h < 16 || scr_w > 8192 || scr_h > 8192) return 0;
    out_w = scr_w > REC_MAX_WIDTH ? REC_MAX_WIDTH : scr_w;
    out_h = (int)((long long)scr_h * out_w / scr_w);
    ZeroMemory(&bi, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = scr_w;
    bi.bmiHeader.biHeight = -scr_h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    screen = GetDC(NULL);
    grab_dc = CreateCompatibleDC(screen);
    grab_bm = CreateDIBSection(screen, &bi, DIB_RGB_COLORS, (void **)&grab, NULL, 0);
    ReleaseDC(NULL, screen);
    now_px = HeapAlloc(GetProcessHeap(), 0, (size_t)out_w * out_h * 4);
    held_px = HeapAlloc(GetProcessHeap(), 0, (size_t)out_w * out_h * 4);
    if (!grab_dc || !grab_bm || !now_px || !held_px) return 0;
    SelectObject(grab_dc, grab_bm);
    make_paths();
    file = CreateFileW(part, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return 0;
    sgif_begin(&gif, sink, NULL, out_w, out_h);
    started = GetTickCount64();
    return 1;
}

static void finish(void)
{
    int ok;
    emit(GetTickCount64());
    ok = sgif_end(&gif) && flush() && frames > 0 && FlushFileBuffers(file);
    if (!CloseHandle(file)) ok = 0;
    file = INVALID_HANDLE_VALUE;
    if (ok) ok = MoveFileExW(part, target, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
    if (!ok) DeleteFileW(part);
    failed = !ok;
    printf("SNIP RECORD saved=%d frames=%d w=%d h=%d seconds=%u\n", ok, frames, out_w, out_h,
           (unsigned)((GetTickCount64() - started) / 1000));
}

static LRESULT CALLBACK rec_proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    static ak_canvas cv;
    static int done;
    switch (m) {
    case WM_TIMER:
        if (done) { DestroyWindow(w); return 0; }
        capture();
        if (gif.failed || GetTickCount64() - started >= REC_LIMIT_MS) SendMessageW(w, WM_CLOSE, 0, 0);
        else InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_LBUTTONUP:
        if (done) DestroyWindow(w);
        else SendMessageW(w, WM_CLOSE, 0, 0);
        return 0;
    case WM_KEYDOWN:
        if (wp == VK_ESCAPE) SendMessageW(w, WM_CLOSE, 0, 0);
        return 0;
    case WM_CLOSE:
        if (done) { DestroyWindow(w); return 0; }
        KillTimer(w, 1);
        finish();
        done = 1;
        SetTimer(w, 1, 3500, NULL);                     /* show where it went, then leave */
        InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        RECT rc;
        HDC dc = BeginPaint(w, &ps);
        WCHAR t[96];
        GetClientRect(w, &rc);
        if (ak_canvas_size(&cv, rc.right, rc.bottom)) {
            ak_clear(&cv, AK_SURFACE);
            ak_frame(&cv, 0, 0, cv.w, cv.h, 10, AK_BORDER);
            if (!done) {
                unsigned s = (unsigned)((GetTickCount64() - started) / 1000);
                ak_circle(&cv, 24.0f, 24.0f, 8, AK_DANGER);
                ak_copy(t, 96, L"녹화 중  ");
                ak_cat_u(t, 96, s / 60, 1);
                ak_cat(t, 96, L":");
                ak_cat_u(t, 96, s % 60, 2);
                ak_text(&cv, 42, 12, cv.w - 54, 24, t, 15, AK_SEMIBOLD, AK_TEXT, DT_LEFT);
                ak_text(&cv, 16, 42, cv.w - 32, 18, L"눌러서 멈추기 (Win+Shift+R)", 12, 0, AK_MUTED, DT_LEFT);
            } else {
                ak_text(&cv, 16, 12, cv.w - 32, 24, failed ? L"녹화를 저장하지 못했습니다" : L"녹화를 저장했습니다", 14,
                        AK_SEMIBOLD, failed ? AK_DANGER : AK_TEXT, DT_LEFT);
                if (!failed) ak_text(&cv, 16, 42, cv.w - 32, 18, target, 11, 0, AK_MUTED, DT_LEFT | DT_PATH_ELLIPSIS);
            }
            ak_present(&cv, dc);
        }
        EndPaint(w, &ps);
        return 0;
    }
    case WM_DESTROY: ak_canvas_free(&cv); PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

int record_main(void)
{
    WNDCLASSEXW wc;
    HWND w = FindWindowW(REC_CLASS, NULL);
    if (w) { PostMessageW(w, WM_CLOSE, 0, 0); return 0; }   /* the second start stops the first */
    ZeroMemory(&wc, sizeof wc);
    wc.cbSize = sizeof wc;
    wc.lpfnWndProc = rec_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.hCursor = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
    wc.lpszClassName = REC_CLASS;
    RegisterClassExW(&wc);
    w = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, REC_CLASS, L"화면 녹화", WS_POPUP,
                        GetSystemMetrics(SM_CXSCREEN) - 256, GetSystemMetrics(SM_CYSCREEN) - 140, 240, 70, NULL, NULL,
                        wc.hInstance, NULL);
    if (!w) return 1;
    if (!start()) {
        DestroyWindow(w);
        MessageBoxW(NULL, L"화면 녹화를 시작할 수 없습니다.", L"화면 녹화", MB_OK | MB_ICONWARNING);
        return 1;
    }
    ShowWindow(w, SW_SHOWNOACTIVATE);
    UpdateWindow(w);
    printf("SNIP RECORD started w=%d h=%d\n", out_w, out_h);
    SetTimer(w, 1, REC_PERIOD_MS, NULL);
    ak_run();
    return failed;
}
