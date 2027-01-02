/* SPDX-License-Identifier: GPL-2.0-only
 * shutdown.exe: /s power off, /r restart, /l sign out, /t SECONDS delay (30 when not given, as Windows does),
 * /a cancels a pending one. A delayed shutdown is carried out by a second copy of this program that waits on a
 * named event; /a sets the event. /f is accepted and ignored.
 */
#include <windows.h>

#define ABORT_EVENT L"ShzShutdownAbort"

static void say(const WCHAR *s)
{
    char buf[512];
    DWORD w;
    int n = WideCharToMultiByte(CP_UTF8, 0, s, -1, buf, sizeof buf, NULL, NULL);
    if (n > 1) WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), buf, (DWORD)n - 1, &w, NULL);
}

static int next_word(const WCHAR **s, WCHAR *d, int cap)
{
    const WCHAR *p = *s;
    int n = 0, q = 0;
    while (*p == ' ' || *p == '\t') ++p;
    if (!*p) return 0;
    for (; *p && (q || (*p != ' ' && *p != '\t')); ++p) {
        if (*p == '"') { q = !q; continue; }
        if (n + 1 < cap) d[n++] = *p;
    }
    d[n] = 0;
    *s = p;
    return 1;
}

static int run(int action)
{
    const UINT flags = action == 'l' ? EWX_LOGOFF : action == 'r' ? EWX_REBOOT : EWX_POWEROFF;
    if (ExitWindowsEx(flags, 0)) return 0;
    say(L"종료할 수 없습니다.\r\n");
    return 1;
}

static int usage(void)
{
    say(L"사용법: shutdown /s | /r | /l [/t 초]\r\n"
        L"        shutdown /a    (예약한 종료 취소)\r\n");
    return 1;
}

int main(void)
{
    const WCHAR *s = GetCommandLineW();
    WCHAR a[260];
    int action = 0, abort_it = 0, waiter = 0;
    long delay = -1;
    next_word(&s, a, 260);                          /* program name */
    while (next_word(&s, a, 260)) {
        const WCHAR c = a[0] == '/' || a[0] == '-' ? (WCHAR)(a[1] | 32) : 0;
        if (!lstrcmpW(a, L"--wait")) { waiter = 1; continue; }
        if (!c || (a[2] && !waiter)) return usage();
        if (c == 's' || c == 'r' || c == 'l') action = c;
        else if (c == 'a') abort_it = 1;
        else if (c == 'f') continue;
        else if (c == 't') {
            const WCHAR *d;
            if (!next_word(&s, a, 260)) return usage();
            for (delay = 0, d = a; *d >= '0' && *d <= '9' && delay < 100000000; ++d) delay = delay * 10 + (*d - '0');
            if (*d || delay > 315360000) return usage();
        } else
            return usage();
    }
    if (abort_it) {
        HANDLE e = OpenEventW(EVENT_MODIFY_STATE, FALSE, ABORT_EVENT);
        if (!e) { say(L"예약된 종료가 없습니다.\r\n"); return 1; }
        SetEvent(e);
        CloseHandle(e);
        say(L"예약한 종료를 취소했습니다.\r\n");
        return 0;
    }
    if (!action) return usage();
    if (action == 'l') return run('l');             /* Windows signs out at once */
    if (delay < 0) delay = 30;
    if (waiter) {
        HANDLE e = CreateEventW(NULL, TRUE, FALSE, ABORT_EVENT);
        if (!e || GetLastError() == ERROR_ALREADY_EXISTS) return 1;
        while (delay > 0) {
            const DWORD step = delay > 3600 ? 3600 : (DWORD)delay;
            if (WaitForSingleObject(e, step * 1000) == WAIT_OBJECT_0) return 0;
            delay -= (long)step;
        }
        return run(action);
    }
    if (!delay) return run(action);
    {
        HANDLE e = OpenEventW(SYNCHRONIZE, FALSE, ABORT_EVENT);
        WCHAR self[MAX_PATH], cmd[MAX_PATH + 64];
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        if (e) {
            CloseHandle(e);
            say(L"이미 예약된 종료가 있습니다. 취소하려면 shutdown /a\r\n");
            return 1;
        }
        if (!GetModuleFileNameW(NULL, self, MAX_PATH)) return 1;
        wsprintfW(cmd, L"\"%s\" --wait /%c /t %ld", self, action, delay);
        ZeroMemory(&si, sizeof si);
        si.cb = sizeof si;
        if (!CreateProcessW(self, cmd, NULL, NULL, FALSE, DETACHED_PROCESS, NULL, NULL, &si, &pi)) {
            say(L"예약할 수 없습니다.\r\n");
            return 1;
        }
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        wsprintfW(a, L"%ld초 뒤에 %s합니다. 취소하려면 shutdown /a\r\n", delay, action == 'r' ? L"다시 시작" : L"종료");
        say(a);
    }
    return 0;
}
