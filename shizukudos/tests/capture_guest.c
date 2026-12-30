/* SPDX-License-Identifier: GPL-2.0-only
 * Guest check of screen capture (kernel64/gfx_capture.c, gdi32 reads of the screen DC). tests/run_k64_capture.py runs it
 * from the autorun disk and reads the CAPTURE lines on the serial log. */
#include <windows.h>

#ifndef WDA_EXCLUDEFROMCAPTURE
#define WDA_EXCLUDEFROMCAPTURE 0x11
#endif
#define WDA_SECURE 0x5345u                              /* SHZ_WDA_SECURE (shzgfx.h) */

static int failures;

static void say(const char *fmt, ...)
{
    char line[256];
    DWORD n;
    va_list ap;
    va_start(ap, fmt);
    n = (DWORD)wvsprintfA(line, fmt, ap);
    va_end(ap);
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), line, n, &n, 0);
}

static void expect(const char *what, DWORD got, DWORD want)
{
    if (got != want) ++failures;
    say("CAPTURE %s %s got=%08x want=%08x\n", got == want ? "ok" : "FAIL", what, got, want);
}

static void pump(void)
{
    MSG m;
    int i;
    for (i = 0; i < 20; ++i) {
        while (PeekMessageW(&m, 0, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
        Sleep(20);
    }
}

static LRESULT CALLBACK proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_PAINT) {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(h, &ps);
        HBRUSH b = CreateSolidBrush((COLORREF)GetWindowLongPtrW(h, GWLP_USERDATA));
        RECT r;
        GetClientRect(h, &r);
        FillRect(dc, &r, b);
        DeleteObject(b);
        EndPaint(h, &ps);
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

static HWND box(int x, int y, int w, int h, COLORREF colour)
{
    HWND win = CreateWindowExW(WS_EX_TOPMOST, L"cap", L"", WS_POPUP, x, y, w, h, 0, 0, 0, 0);
    SetWindowLongPtrW(win, GWLP_USERDATA, (LONG_PTR)colour);
    ShowWindow(win, SW_SHOW);
    InvalidateRect(win, 0, TRUE);
    UpdateWindow(win);
    return win;
}

/* A window of a second process: its pixels are on the screen and PrintWindow may read it. */
static void other_process(HDC screen, HDC mem)
{
    WCHAR exe[260], cmd[300];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    HWND w = 0;
    int i;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    GetModuleFileNameW(0, exe, 260);
    lstrcpyW(cmd, L"CAPTURE.EXE child");
    expect("second process", (DWORD)CreateProcessW(exe, cmd, 0, 0, FALSE, 0, 0, 0, &si, &pi), 1);
    for (i = 0; i < 100 && !(w = FindWindowW(L"cap", L"other")); ++i) Sleep(100);
    pump();
    expect("its window is on the screen", GetPixel(screen, 650, 450), RGB(255, 255, 0));
    PatBlt(mem, 0, 0, 200, 150, BLACKNESS);
    expect("PrintWindow of it", (DWORD)PrintWindow(w, mem, 0), 1);
    expect("PrintWindow pixel", GetPixel(mem, 50, 50), RGB(255, 255, 0));
    TerminateProcess(pi.hProcess, 0);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

int main(int argc, char **argv)
{
    WNDCLASSW wc;
    HDC screen, mem;
    HBITMAP bmp;
    HWND red, secret, blue, lock;
    BOOL ok;
    DWORD t0, err;
    int i, sw, sh;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = proc;
    wc.lpszClassName = L"cap";
    RegisterClassW(&wc);
    if (argc > 1) {                                       /* the second process of other_process() */
        SetWindowTextW(box(600, 400, 200, 150, RGB(255, 255, 0)), L"other");
        for (i = 0; i < 100; ++i) pump();
        return 0;
    }
    (void)argv;
    sw = GetSystemMetrics(SM_CXSCREEN);
    sh = GetSystemMetrics(SM_CYSCREEN);
    say("CAPTURE start screen=%dx%d\n", sw, sh);

    red = box(100, 100, 200, 150, RGB(255, 0, 0));
    secret = box(350, 100, 200, 150, RGB(0, 255, 0));
    pump();
    screen = GetDC(0);
    expect("window on screen", GetPixel(screen, 150, 150), RGB(255, 0, 0));
    expect("second window", GetPixel(screen, 450, 150), RGB(0, 255, 0));

    expect("set exclude", (DWORD)SetWindowDisplayAffinity(secret, WDA_EXCLUDEFROMCAPTURE), 1);
    pump();
    expect("excluded window is black", GetPixel(screen, 450, 150), 0);
    expect("other window still seen", GetPixel(screen, 150, 150), RGB(255, 0, 0));

    mem = CreateCompatibleDC(screen);
    bmp = CreateCompatibleBitmap(screen, sw, sh);
    SelectObject(mem, bmp);
    t0 = GetTickCount();
    ok = BitBlt(mem, 0, 0, sw, sh, screen, 0, 0, SRCCOPY);
    say("CAPTURE full-screen BitBlt took %u ms\n", GetTickCount() - t0);
    expect("full screenshot", (DWORD)ok, 1);
    expect("screenshot has the window", GetPixel(mem, 150, 150), RGB(255, 0, 0));
    expect("screenshot hides the excluded one", GetPixel(mem, 450, 150), 0);

    blue = box(400, 120, 60, 60, RGB(0, 0, 255));         /* in front of part of the excluded window */
    pump();
    expect("window in front of an excluded one", GetPixel(screen, 420, 140), RGB(0, 0, 255));
    expect("rest of the excluded one", GetPixel(screen, 500, 220), 0);
    DestroyWindow(blue);

    expect("offset blit", (DWORD)BitBlt(mem, 0, 0, 50, 50, screen, 120, 120, SRCCOPY), 1);
    expect("offset blit pixel", GetPixel(mem, 10, 10), RGB(255, 0, 0));
    expect("stretch blit", (DWORD)StretchBlt(mem, 0, 0, 20, 20, screen, 100, 100, 200, 150, SRCCOPY), 1);
    expect("stretch blit pixel", GetPixel(mem, 10, 10), RGB(255, 0, 0));

    t0 = GetTickCount();
    for (i = 0; i < 30; ++i) BitBlt(mem, 0, 0, sw, sh, screen, 0, 0, SRCCOPY);
    say("CAPTURE 30 full frames took %u ms\n", GetTickCount() - t0);

    other_process(screen, mem);

    lock = box(0, 0, sw, sh, RGB(10, 20, 30));
    expect("set secure", (DWORD)SetWindowDisplayAffinity(lock, WDA_SECURE), 1);
    pump();
    SetLastError(0);
    ok = BitBlt(mem, 0, 0, 64, 64, screen, 0, 0, SRCCOPY);
    err = GetLastError();                                 /* before the output below changes it */
    expect("no screenshot of a lock screen", (DWORD)ok, 0);
    expect("error is access denied", err, ERROR_ACCESS_DENIED);
    expect("GetPixel refused too", GetPixel(screen, 150, 150), CLR_INVALID);
    DestroyWindow(lock);
    pump();
    expect("capture works again", GetPixel(screen, 150, 150), RGB(255, 0, 0));

    ReleaseDC(0, screen);
    DestroyWindow(red);
    DestroyWindow(secret);
    say("CAPTURE done failures=%d\n", failures);
    return failures != 0;
}
