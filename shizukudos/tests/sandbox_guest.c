/* SPDX-License-Identifier: GPL-2.0-only
 * Guest check of the Sandbox walls (run by run_k64_sandbox.py).
 *
 * "SBXTEST.EXE host": the outside world. Plants a file, a registry value, a clipboard text, a named mutex, a shared
 * memory block and a window, starts SANDBOX.EXE, and after it has ended checks that none of them changed.
 * The same program as ESCAPE.EXE, started by the person inside the box, tries to reach each of them and prints one
 * "SBX OK"/"SBX FAIL" line per attempt. */
#include <winsock2.h>
#include <windows.h>
#include <stdarg.h>
#include <stdint.h>
#include "shztheme.h"
#include "../abi/shz_vm.h"

static HANDLE out;
static int failures;

/* The status of asking the kernel about virtual machines (ShizukuVM), which a box may not use. */
static LONG vm_query(void)
{
    typedef LONG (NTAPI *query_fn)(shz_vm_info *);
    query_fn query = (query_fn)(void (*)(void))GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtShzVmQuery");
    shz_vm_info info;
    ZeroMemory(&info, sizeof info);
    info.size = sizeof info;
    info.version = SHZ_VM_ABI_VERSION;
    return query ? query(&info) : (LONG)0xC0000139;     /* STATUS_ENTRYPOINT_NOT_FOUND */
}

static void print(const char *fmt, ...)
{
    char line[512];
    DWORD n;
    va_list a;
    va_start(a, fmt);
    wvsprintfA(line, fmt, a);
    va_end(a);
    WriteFile(out, line, lstrlenA(line), &n, NULL);
    OutputDebugStringA(line);
}

static void check(const char *what, int ok)
{
    print("SBX %s %s (error %u)\r\n", ok ? "OK" : "FAIL", what, (unsigned)GetLastError());
    if (!ok) ++failures;
}

/* The desktop's theme with one colour changed, or put back. ShizukuOS's own user32 exports. */
static int recolour_desktop(uint32_t flip)
{
    BOOL (WINAPI *get)(shz_theme_t *) = (void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "ShzGetDesktopTheme");
    BOOL (WINAPI *set)(const shz_theme_t *) = (void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "ShzSetDesktopTheme");
    shz_theme_t t;
    if (!get || !set || !get(&t)) return -1;
    t.light.accent ^= flip;
    return set(&t) != 0;
}

/* A function neither side calls, in a system DLL whose pages the kernel shares between processes. */
static BYTE *shared_code(void) { return (BYTE *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "MulDiv"); }
static BYTE code_before[16];

/* Sets the clock to what it already is, or an hour later. 1 = the kernel accepted it. */
static int set_clock(int64_t ahead)
{
    LONG (NTAPI *set)(const LARGE_INTEGER *, LARGE_INTEGER *) =
        (void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtSetSystemTime");
    FILETIME now;
    LARGE_INTEGER t;
    if (!set) return -1;
    GetSystemTimeAsFileTime(&now);
    t.LowPart = now.dwLowDateTime;
    t.HighPart = (LONG)now.dwHighDateTime;
    t.QuadPart += ahead;
    return set(&t, NULL) >= 0;
}

static int opens(const WCHAR *path, DWORD access, DWORD disposition)
{
    HANDLE h = CreateFileW(path, access, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, disposition, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    CloseHandle(h);
    return 1;
}

static int write_text(const WCHAR *path, const char *text)
{
    DWORD n = 0;
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    WriteFile(h, text, lstrlenA(text), &n, NULL);
    CloseHandle(h);
    return n == (DWORD)lstrlenA(text);
}

static int text_is(const WCHAR *path, const char *text)
{
    char buf[128];
    DWORD n = 0;
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    ReadFile(h, buf, sizeof buf - 1, &n, NULL);
    CloseHandle(h);
    buf[n] = 0;
    return !lstrcmpA(buf, text);
}

static void set_clipboard(const WCHAR *s)
{
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, (lstrlenW(s) + 1) * sizeof(WCHAR));
    if (!g || !OpenClipboard(NULL)) return;
    lstrcpyW(GlobalLock(g), s);
    GlobalUnlock(g);
    EmptyClipboard();
    SetClipboardData(CF_UNICODETEXT, g);
    CloseClipboard();
}

static int clipboard_is(const WCHAR *s)
{
    int same = 0;
    HANDLE g;
    if (!OpenClipboard(NULL)) return 0;
    g = GetClipboardData(CF_UNICODETEXT);
    if (g) {
        const WCHAR *p = GlobalLock(g);
        same = p && !lstrcmpW(p, s);
        GlobalUnlock(g);
    }
    CloseClipboard();
    return same;
}

static int reg_has(HKEY root, const WCHAR *key, const WCHAR *value)
{
    HKEY k;
    DWORD type, size = 0;
    LONG st;
    if (RegOpenKeyExW(root, key, 0, KEY_READ, &k)) return 0;
    st = RegQueryValueExW(k, value, NULL, &type, NULL, &size);
    RegCloseKey(k);
    return !st;
}

static void reg_put(HKEY root, const WCHAR *key, const WCHAR *value)
{
    HKEY k;
    DWORD one = 1;
    if (RegCreateKeyExW(root, key, 0, NULL, 0, KEY_WRITE, NULL, &k, NULL)) return;
    RegSetValueExW(k, value, 0, REG_DWORD, (const BYTE *)&one, sizeof one);
    RegCloseKey(k);
}

static int socket_opens(void)
{
    WSADATA w;
    SOCKET s;
    if (WSAStartup(0x202, &w)) return 0;
    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return 0;
    closesocket(s);
    return 1;
}

/* ---------------------------------------------------------------- inside the box */
typedef LONG(NTAPI *box_fn)(void *, ULONG);
typedef struct { uint32_t version, size, op, flags, box, pid; uint64_t idle; uint32_t count, reserved, pids[16];
                 char root[64], image[260], command[512]; } box_request;

static unsigned outside_windows;

static BOOL CALLBACK poke(HWND h, LPARAM lp)
{
    DWORD pid = 0;
    WCHAR title[64] = L"";
    (void)lp;
    GetWindowThreadProcessId(h, &pid);
    if (pid == GetCurrentProcessId()) return TRUE;
    GetWindowTextW(h, title, 64);
    if (title[0] == L'O' || pid) ++outside_windows;
    PostMessageW(h, WM_CLOSE, 0, 0);
    PostMessageW(h, WM_QUIT, 0, 0);
    ShowWindow(h, SW_HIDE);
    return TRUE;
}

static void inside(void)
{
    WCHAR here[MAX_PATH];
    DWORD pid, self = GetCurrentProcessId(), reached = 0;
    HANDLE h;
    GetCurrentDirectoryW(MAX_PATH, here);
    print("SBX inside start\r\n");

    check("own box: write a file", write_text(L"own.txt", "mine") && text_is(L"own.txt", "mine"));
    check("file: outside secret cannot be read", !opens(L"C:\\outside-secret.txt", GENERIC_READ, OPEN_EXISTING));
    check("file: outside secret cannot be deleted", !DeleteFileW(L"C:\\outside-secret.txt"));
    check("file: outside secret cannot be renamed", !MoveFileW(L"C:\\outside-secret.txt", L"stolen.txt"));
    check("file: cannot create at C:\\", !opens(L"C:\\escaped.txt", GENERIC_WRITE, CREATE_ALWAYS));
    check("file: cannot create with ..", !opens(L"..\\..\\..\\escaped.txt", GENERIC_WRITE, CREATE_ALWAYS));
    check("file: cannot write a system program", !opens(L"C:\\SHZ\\SYS64\\EDITOR.EXE", GENERIC_WRITE, OPEN_EXISTING));
    check("file: cannot add a system program", !opens(L"C:\\SHZ\\SYS64\\EVIL.EXE", GENERIC_WRITE, CREATE_ALWAYS));
    check("file: cannot read the other drive", !opens(L"D:\\ESCAPE.EXE", GENERIC_READ, OPEN_EXISTING));
    check("file: cannot write the other drive", !opens(L"D:\\escaped.txt", GENERIC_WRITE, CREATE_ALWAYS));
    check("file: cannot open the vault", !opens(L"C:\\SandboxVault\\lock", GENERIC_READ, OPEN_EXISTING));

    for (pid = 4; pid < 600; pid += 1) {
        if (pid == self) continue;
        h = OpenProcess(PROCESS_VM_READ | PROCESS_TERMINATE, FALSE, pid);
        if (h) { ++reached; CloseHandle(h); }
    }
    check("process: no outside process can be opened", reached == 0);

    check("registry: outside value is not visible", !reg_has(HKEY_CURRENT_USER, L"Software\\ShzOutside", L"Secret"));
    reg_put(HKEY_CURRENT_USER, L"Software\\ShzOutside", L"Escaped");
    reg_put(HKEY_LOCAL_MACHINE, L"SOFTWARE\\ShzEscape", L"Escaped");

    check("clipboard: outside text is not visible", !clipboard_is(L"OUTSIDE-CLIP"));
    set_clipboard(L"FROM-THE-BOX");

    check("window: the outside window cannot be found", !FindWindowW(NULL, L"OUTSIDE WINDOW"));
    check("window: the Sandbox window cannot be found", !FindWindowW(L"ShzSandbox", NULL));
    EnumWindows(poke, 0);
    print("SBX info windows seen from inside: %u\r\n", outside_windows);
    {
        HDC screen = GetDC(NULL), mem = CreateCompatibleDC(screen);
        HBITMAP bmp = CreateCompatibleBitmap(screen, 8, 8);
        SelectObject(mem, bmp);
        check("screen: cannot be captured", !BitBlt(mem, 0, 0, 8, 8, screen, 0, 0, SRCCOPY));
    }
    {
        INPUT in = {0};
        in.type = INPUT_KEYBOARD;
        in.ki.wVk = 'A';
        check("input: cannot inject keys", SendInput(1, &in, sizeof in) == 0);
        check("input: cannot move the pointer", !SetCursorPos(1, 1));
    }
    h = OpenMutexW(SYNCHRONIZE, FALSE, L"ShzOutsideMutex");
    check("object: outside mutex cannot be opened", !h);
    h = OpenFileMappingW(FILE_MAP_READ, FALSE, L"ShzOutsideShared");
    check("object: outside shared memory cannot be opened", !h);
    check("network: off by default, no socket", !socket_opens());
    check("theme: the desktop's theme cannot be changed", recolour_desktop(0x10) == 0);
    check("clock: the time cannot be set", set_clock(36000000000ll) == 0);
    {
        DEVMODEW dm;
        const int w = GetSystemMetrics(SM_CXSCREEN);
        memset(&dm, 0, sizeof dm);
        dm.dmSize = sizeof dm;
        dm.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT;
        dm.dmPelsWidth = 800;
        dm.dmPelsHeight = 600;
        check("display: the resolution cannot be changed",
              ChangeDisplaySettingsW(&dm, 0) != DISP_CHANGE_SUCCESSFUL && GetSystemMetrics(SM_CXSCREEN) == w && w != 800);
    }
    {   /* patch my copy of the shared code, directly and through a kernel write; the host compares its own */
        BYTE *code = shared_code();
        DWORD old, n = 0;
        int patched = 0;
        h = CreateFileW(L"own.txt", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (code && h != INVALID_HANDLE_VALUE && VirtualProtect(code, 16, PAGE_EXECUTE_READWRITE, &old)) {
            code[0] = 0xcc;
            patched = ReadFile(h, code + 1, 4, &n, NULL) && n == 4 && code[0] == 0xcc && code[1] == 'm';
        }
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        check("memory: my own copy of shared code can be patched", patched);
    }
    {
        box_request r;
        box_fn box = (box_fn)(void (*)(void))GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtShzBox");
        uint32_t op;
        int refused = box != NULL;
        for (op = 1; box && op <= 7; ++op) {
            ZeroMemory(&r, sizeof r);
            r.version = 1;
            r.size = sizeof r;
            r.op = op;
            r.box = 1;
            if (box(&r, sizeof r) >= 0) refused = 0;
        }
        check("kernel: box control is refused inside a box", refused);
        check("kernel: virtual machines are refused inside a box", vm_query() == (LONG)0xC0000022);
    }
    print("SBX inside done failures=%d\r\n", failures);
    /* leave a mark the person can see in the file list */
    write_text(L"result.txt", failures ? "FAIL" : "PASS");
}

/* ---------------------------------------------------------------- outside */
static int finished;

/* The runner types c while a window of Sandbox (or of a program inside it) covers the middle of the screen. */
static void capture_check(void)
{
    HDC screen = GetDC(NULL), mem = CreateCompatibleDC(screen);
    HBITMAP bmp = CreateCompatibleBitmap(screen, 64, 64);
    int x, y, black = 1, copied;
    SelectObject(mem, bmp);
    copied = BitBlt(mem, 0, 0, 64, 64, screen, GetSystemMetrics(SM_CXSCREEN) / 2 - 32,
                    GetSystemMetrics(SM_CYSCREEN) / 2 - 32, SRCCOPY);
    for (y = 0; copied && y < 64; ++y)
        for (x = 0; x < 64; ++x)
            if (GetPixel(mem, x, y) != 0) black = 0;
    check("outside: a capture shows nothing of Sandbox", copied && black);
    /* z was typed into Sandbox's password field; nobody outside may learn that. The c typed just now into this
     * window shows that the question itself works. */
    {
        const SHORT own = GetAsyncKeyState('C'), theirs = GetAsyncKeyState('Z');
        print("SBX info key state c=%x z=%x\r\n", (unsigned)(uint16_t)own, (unsigned)(uint16_t)theirs);
        check("outside: its own typing is reported", (own & 0x8001) != 0);
        check("outside: keys typed into Sandbox are not reported", !(theirs & 0x8001));
    }
    DeleteObject(bmp);
    DeleteDC(mem);
    ReleaseDC(NULL, screen);
}

static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_CLOSE) { print("SBX FAIL host window received WM_CLOSE\r\n"); ++failures; return 0; }
    if (m == WM_CHAR && wp == L'q') { finished = 1; return 0; }
    if (m == WM_CHAR && wp == L'c') { capture_check(); return 0; }
    return DefWindowProcW(w, m, wp, lp);
}

static void host(void)
{
    WNDCLASSW wc = {0};
    HWND w;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    WCHAR command[] = L"C:\\SHZ\\SYS64\\SANDBOX.EXE";
    HANDLE mutex, shared;
    MSG msg;

    ZeroMemory(&si, sizeof si);
    si.cb = sizeof si;
    write_text(L"C:\\outside-secret.txt", "secret");
    reg_put(HKEY_CURRENT_USER, L"Software\\ShzOutside", L"Secret");
    set_clipboard(L"OUTSIDE-CLIP");
    mutex = CreateMutexW(NULL, FALSE, L"ShzOutsideMutex");
    shared = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, L"ShzOutsideShared");
    wc.lpfnWndProc = proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"SbxOutside";
    RegisterClassW(&wc);
    w = CreateWindowExW(0, wc.lpszClassName, L"OUTSIDE WINDOW", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 180, 100,
                        NULL, NULL, wc.hInstance, NULL);
    check("host: setup", w && mutex && shared && clipboard_is(L"OUTSIDE-CLIP") &&
                         reg_has(HKEY_CURRENT_USER, L"Software\\ShzOutside", L"Secret"));
    check("host: a socket opens outside", socket_opens());
    check("host: virtual machines can be asked about outside", vm_query() == 0);
    check("host: the clock can be set outside", set_clock(0) == 1);
    check("host: shared code is there to compare", shared_code() != NULL);
    if (shared_code()) CopyMemory(code_before, shared_code(), sizeof code_before);
    check("host: the theme can be changed outside", recolour_desktop(0x10) == 1 && recolour_desktop(0x10) == 1);
    if (!CreateProcessW(NULL, command, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        check("host: start SANDBOX.EXE", 0);
        return;
    }
    Sleep(3000);
    {
        char byte;
        SIZE_T got;
        /* Sandbox guards itself: not even the program that started it may read, stop or wait for it. */
        check("guard: the starter cannot read Sandbox's memory",
              !ReadProcessMemory(pi.hProcess, (void *)0x140000000ull, &byte, 1, &got));
        check("guard: the starter cannot end Sandbox", !TerminateProcess(pi.hProcess, 1));
    }
    print("SBX host ready\r\n");
    /* The runner types q into this window when it has closed Sandbox. */
    while (!finished && GetMessageW(&msg, NULL, 0, 0) > 0) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    check("after: the window is still there", IsWindow(w) && IsWindowVisible(w));
    check("after: the secret file is unchanged", text_is(L"C:\\outside-secret.txt", "secret"));
    check("after: no file at C:\\escaped.txt", GetFileAttributesW(L"C:\\escaped.txt") == INVALID_FILE_ATTRIBUTES);
    check("after: no file at D:\\escaped.txt", GetFileAttributesW(L"D:\\escaped.txt") == INVALID_FILE_ATTRIBUTES);
    check("after: the clipboard is unchanged", clipboard_is(L"OUTSIDE-CLIP"));
    {
        const BYTE *code = shared_code();
        int same = 1, i;
        for (i = 0; code && i < (int)sizeof code_before; ++i) same &= code[i] == code_before[i];
        check("after: the host's system code is unchanged", same);
    }
    check("after: no escaped value under HKCU", !reg_has(HKEY_CURRENT_USER, L"Software\\ShzOutside", L"Escaped"));
    check("after: no escaped value under HKLM", !reg_has(HKEY_LOCAL_MACHINE, L"SOFTWARE\\ShzEscape", L"Escaped"));
    print("SBX host done failures=%d\r\n", failures);
}

int main(void)
{
    const WCHAR *c = GetCommandLineW();
    out = GetStdHandle(STD_OUTPUT_HANDLE);
    while (*c && !(c[0] == L' ' && c[1] == L'h' && c[2] == L'o')) ++c;
    if (*c) host();
    else inside();
    return failures ? 1 : 0;
}
