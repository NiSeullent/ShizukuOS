/* SPDX-License-Identifier: GPL-2.0-only
 * Step runner of the application compatibility suite (tests/run_app_compat.py). Kernel64 autorun starts it with one
 * argument, a script file; each line is one step on a real program:
 *
 *   run <seconds> <command line>    start, wait for the exit, print the exit code
 *   gui <seconds> <command line>    start, wait for a visible top-level window, ask the host for a screenshot, send
 *                                   WM_CLOSE and wait for the exit
 *   has <path>                      print whether the file exists and its size
 *   type <path>                     print the first 2 KiB of a text file
 *   cd <directory>                  current directory of the following steps
 *
 * Every line it prints starts with "APPCOMPAT:". The host decides pass or fail; this program only reports. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <string.h>
#include "shzcrt.h"

static char script[16384];
static unsigned step;

struct find { DWORD pid; HWND hwnd; unsigned n; };

static BOOL CALLBACK on_window(HWND h, LPARAM lp)
{
    struct find *f = (struct find *)lp;
    DWORD pid = 0;
    RECT r;
    GetWindowThreadProcessId(h, &pid);
    if (pid == f->pid && IsWindowVisible(h) && GetWindowRect(h, &r) && r.right - r.left > 40 && r.bottom - r.top > 30) {
        if (!f->hwnd) f->hwnd = h;
        ++f->n;
    }
    return TRUE;
}

static BOOL CALLBACK close_window(HWND h, LPARAM lp)
{
    DWORD pid = 0;
    GetWindowThreadProcessId(h, &pid);
    if (pid == (DWORD)lp && IsWindowVisible(h)) PostMessageW(h, WM_CLOSE, 0, 0);
    return TRUE;
}

static void widen(const char *s, WCHAR *w, int cap)
{
    if (!MultiByteToWideChar(CP_UTF8, 0, s, -1, w, cap)) w[0] = 0;
}

static int start(const char *cmd, PROCESS_INFORMATION *pi)
{
    static WCHAR w[1024];
    STARTUPINFOW si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    widen(cmd, w, 1024);
    if (!CreateProcessW(0, w, 0, 0, FALSE, 0, 0, 0, &si, pi)) {
        printf("APPCOMPAT: step %u create-failed error=%u\n", step, (unsigned)GetLastError());
        return 0;
    }
    return 1;
}

static void do_run(unsigned seconds, const char *cmd)
{
    PROCESS_INFORMATION pi;
    DWORD code = 0;
    if (!start(cmd, &pi)) return;
    if (WaitForSingleObject(pi.hProcess, seconds * 1000) != WAIT_OBJECT_0) {
        printf("APPCOMPAT: step %u timeout\n", step);
        TerminateProcess(pi.hProcess, 0xdead);
        WaitForSingleObject(pi.hProcess, 5000);
    } else {
        GetExitCodeProcess(pi.hProcess, &code);
        printf("APPCOMPAT: step %u exit code=%u\n", step, (unsigned)code);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

static void do_gui(unsigned seconds, const char *cmd)
{
    PROCESS_INFORMATION pi;
    DWORD code = 0, waited;
    struct find f;
    char title[200];
    WCHAR wt[128], wc[64];
    char cls[100];
    RECT r;
    if (!start(cmd, &pi)) return;
    memset(&f, 0, sizeof f);
    f.pid = pi.dwProcessId;
    for (waited = 0; waited < seconds * 1000; waited += 500) {
        if (WaitForSingleObject(pi.hProcess, 500) == WAIT_OBJECT_0) break;
        f.hwnd = 0; f.n = 0;
        EnumWindows(on_window, (LPARAM)&f);
        if (f.hwnd) break;
    }
    if (!f.hwnd) {
        if (GetExitCodeProcess(pi.hProcess, &code) && code != STILL_ACTIVE)
            printf("APPCOMPAT: step %u exited-without-window code=%u\n", step, (unsigned)code);
        else {
            printf("APPCOMPAT: step %u no-window\n", step);
            TerminateProcess(pi.hProcess, 0xdead);
            WaitForSingleObject(pi.hProcess, 5000);
        }
        goto out;
    }
    Sleep(5000);                                        /* let it finish drawing */
    f.hwnd = 0; f.n = 0;
    EnumWindows(on_window, (LPARAM)&f);
    title[0] = cls[0] = 0;
    memset(&r, 0, sizeof r);
    if (f.hwnd) {
        GetWindowTextW(f.hwnd, wt, 128);
        GetClassNameW(f.hwnd, wc, 64);
        WideCharToMultiByte(CP_UTF8, 0, wt, -1, title, sizeof title, 0, 0);
        WideCharToMultiByte(CP_UTF8, 0, wc, -1, cls, sizeof cls, 0, 0);
        GetWindowRect(f.hwnd, &r);
    }
    printf("APPCOMPAT: step %u window count=%u class=\"%s\" title=\"%s\" rect=%d,%d,%d,%d\n", step, f.n, cls, title,
           (int)r.left, (int)r.top, (int)r.right, (int)r.bottom);
    printf("APPCOMPAT: step %u shot\n", step);
    Sleep(4000);
    EnumWindows(close_window, (LPARAM)pi.dwProcessId);
    if (WaitForSingleObject(pi.hProcess, 30000) != WAIT_OBJECT_0) {
        printf("APPCOMPAT: step %u close-timeout\n", step);
        TerminateProcess(pi.hProcess, 0xdead);
        WaitForSingleObject(pi.hProcess, 5000);
    } else {
        GetExitCodeProcess(pi.hProcess, &code);
        printf("APPCOMPAT: step %u closed code=%u\n", step, (unsigned)code);
    }
out:
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

static void do_file(const char *path, int show)
{
    static char buf[2049];
    WCHAR w[512];
    HANDLE h;
    DWORD got = 0;
    widen(path, w, 512);
    h = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_EXISTING, 0, 0);
    if (h == INVALID_HANDLE_VALUE) {
        printf("APPCOMPAT: step %u missing %s error=%u\n", step, path, (unsigned)GetLastError());
        return;
    }
    printf("APPCOMPAT: step %u exists %s size=%u\n", step, path, (unsigned)GetFileSize(h, 0));
    if (show && ReadFile(h, buf, 2048, &got, 0)) {
        unsigned i, from = 0;
        for (i = 0; i <= got; ++i)
            if (i == got || buf[i] == '\n') {
                const char c = buf[i];
                buf[i] = 0;
                if (i > from) printf("APPCOMPAT: step %u | %s\n", step, buf + from);
                buf[i] = c;
                from = i + 1;
            }
    }
    CloseHandle(h);
}

int main(int argc, char **argv)
{
    WCHAR w[512];
    HANDLE h;
    DWORD got = 0;
    char *p;
    if (argc < 2) return 2;
    widen(argv[1], w, 512);
    h = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    if (h == INVALID_HANDLE_VALUE || !ReadFile(h, script, sizeof script - 1, &got, 0)) {
        printf("APPCOMPAT: cannot read the script %s error=%u\n", argv[1], (unsigned)GetLastError());
        return 2;
    }
    CloseHandle(h);
    for (p = script; p < script + got;) {
        char *e = p, *arg;
        unsigned seconds = 0;
        while (e < script + got && *e != '\n' && *e != '\r') ++e;
        *e = 0;
        if (*p && *p != '#') {
            for (arg = p; *arg && *arg != ' '; ++arg) {}
            if (*arg) *arg++ = 0;
            ++step;
            if (!strcmp(p, "run") || !strcmp(p, "gui")) {
                while (*arg >= '0' && *arg <= '9') seconds = seconds * 10 + (unsigned)(*arg++ - '0');
                while (*arg == ' ') ++arg;
                printf("APPCOMPAT: step %u start %s %s\n", step, p, arg);
                if (*p == 'r') do_run(seconds, arg);
                else do_gui(seconds, arg);
            } else if (!strcmp(p, "has")) do_file(arg, 0);
            else if (!strcmp(p, "type")) do_file(arg, 1);
            else if (!strcmp(p, "cd")) {
                widen(arg, w, 512);
                if (!SetCurrentDirectoryW(w)) printf("APPCOMPAT: step %u cd-failed %s\n", step, arg);
            } else printf("APPCOMPAT: step %u unknown verb %s\n", step, p);
        }
        p = e + 1;
    }
    printf("APPCOMPAT: done\n");
    return 0;
}
