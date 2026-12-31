/* SPDX-License-Identifier: GPL-2.0-only
 * Guest helper of run_k64_media_apps.py, built by it and put on the test disk: there is no command shell to run a batch
 * file, and some checks need two programs in one boot. Reads D:\SEQ.TXT, one step per line:
 *   run <command line>        start the program and wait for it
 *   start <command line>      start the program and go on
 *   copy <pattern> <folder>   copy matching files
 *   echo <text>               print a line
 * Environment variables (%USERPROFILE%) are expanded. */
#include <windows.h>

static void say(const WCHAR *s)
{
    char out[1100];
    DWORD put;
    int n = WideCharToMultiByte(CP_UTF8, 0, s, -1, out, sizeof out - 2, NULL, NULL);
    if (n <= 0) return;
    out[n - 1] = '\n';
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), out, (DWORD)n, &put, NULL);
}

static void copy(WCHAR *arg)
{
    WIN32_FIND_DATAW fd;
    WCHAR from[MAX_PATH], to[MAX_PATH], *folder = arg;
    HANDLE h;
    int slash, copied = 0;
    while (*folder && *folder != L' ') ++folder;
    if (!*folder) return;
    *folder++ = 0;
    CreateDirectoryW(folder, NULL);
    for (slash = lstrlenW(arg); slash > 0 && arg[slash - 1] != L'\\'; --slash) {}
    h = FindFirstFileW(arg, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (slash + lstrlenW(fd.cFileName) >= MAX_PATH || lstrlenW(folder) + lstrlenW(fd.cFileName) + 2 >= MAX_PATH) continue;
        lstrcpynW(from, arg, slash + 1);
        lstrcatW(from, fd.cFileName);
        lstrcpyW(to, folder);
        lstrcatW(to, L"\\");
        lstrcatW(to, fd.cFileName);
        if (CopyFileW(from, to, FALSE)) ++copied;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    if (copied) say(L"SEQ COPIED");
}

void start(void)
{
    static char raw[4096];
    static WCHAR line[1024], full[1024];
    HANDLE f = CreateFileW(L"D:\\SEQ.TXT", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    DWORD got = 0, i, from = 0;
    if (f == INVALID_HANDLE_VALUE || !ReadFile(f, raw, sizeof raw - 1, &got, NULL)) ExitProcess(2);
    CloseHandle(f);
    for (i = 0; i <= got; ++i) {
        int n;
        if (i < got && raw[i] != '\n') continue;
        n = (int)(i - from);
        if (n && raw[from + n - 1] == '\r') --n;
        n = n > 0 ? MultiByteToWideChar(CP_UTF8, 0, raw + from, n, line, 1023) : 0;
        line[n > 0 ? n : 0] = 0;
        from = i + 1;
        if (!n) continue;
        if (!ExpandEnvironmentStringsW(line, full, 1024)) continue;
        if (!lstrcmpW(line, L"")) continue;
        if ((full[0] == L'r' && full[1] == L'u' && full[2] == L'n' && full[3] == L' ') ||
            (full[0] == L's' && full[1] == L't' && full[2] == L'a' && full[3] == L'r' && full[4] == L't' && full[5] == L' ')) {
            const int wait = full[0] == L'r';
            STARTUPINFOW si;
            PROCESS_INFORMATION pi;
            SecureZeroMemory(&si, sizeof si);
            si.cb = sizeof si;
            if (CreateProcessW(NULL, full + (wait ? 4 : 6), NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
                if (wait) WaitForSingleObject(pi.hProcess, INFINITE);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            } else
                say(L"SEQ RUN-FAILED");
        } else if (full[0] == L'c' && full[1] == L'o' && full[2] == L'p' && full[3] == L'y' && full[4] == L' ')
            copy(full + 5);
        else if (full[0] == L'e' && full[1] == L'c' && full[2] == L'h' && full[3] == L'o' && full[4] == L' ')
            say(full + 5);
    }
    ExitProcess(0);
}
