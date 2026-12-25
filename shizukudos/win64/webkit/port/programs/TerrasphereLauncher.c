/* SPDX-License-Identifier: GPL-2.0-only
 * \SHZ\SYS64\TERRASPHERE.EXE: the browser travels compressed (TERRASPHERE.PAK beside this program, about a quarter
 * of its size) so that the boot archive stays within what the boot loader and the installer media hold. The first
 * start unpacks it into %TEMP%\Terrasphere; every start then runs it from there with the same arguments and returns
 * its exit code. On an installed system %TEMP% is on the disk and outlives reboots and system updates, so the "ready"
 * marker records which package was unpacked and the size of every file; a different package is unpacked again.
 *
 * TERRASPHERE.PAK is a Brotli stream (win64/build.py writes it) of: header { "SHZPAK1\0", u32 count, u32 0 },
 * count entries { char name[48]; u64 size }, then the file contents in the same order. */
#include <windows.h>
#include <brotli/decode.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define PAK_MAX_FILES 8
#define PAK_MAX_FILE (512ull << 20)

typedef struct { char magic[8]; uint32_t count, reserved; } pak_header_t;
typedef struct { char name[48]; uint64_t size; } pak_entry_t;

typedef struct {
    HANDLE pak;
    BrotliDecoderState *brotli;
    const uint8_t *next_in;
    size_t avail_in;
    uint8_t in[65536];
} stream_t;

static void pump(void)
{
    MSG message;
    while (PeekMessageW(&message, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }
}

/* Exactly `size` decompressed bytes, or 0. */
static int stream_read(stream_t *s, void *out, size_t size)
{
    uint8_t *next_out = (uint8_t *)out;
    size_t avail_out = size;
    while (avail_out) {
        const BrotliDecoderResult result = BrotliDecoderDecompressStream(s->brotli, &s->avail_in, &s->next_in,
                                                                         &avail_out, &next_out, NULL);
        if (result == BROTLI_DECODER_RESULT_ERROR || (result == BROTLI_DECODER_RESULT_SUCCESS && avail_out))
            return 0;
        if (result == BROTLI_DECODER_RESULT_NEEDS_MORE_INPUT) {
            DWORD got = 0;
            if (!ReadFile(s->pak, s->in, sizeof s->in, &got, NULL) || !got)
                return 0;
            s->next_in = s->in;
            s->avail_in = got;
        }
    }
    return 1;
}

static int plain_name(const char *name)
{
    size_t i;
    for (i = 0; i < 48 && name[i]; ++i) {
        const char c = name[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '+' || c == '_' || c == '-'))
            return 0;
    }
    return i && i < 48 && name[0] != '.';
}

static int failed(const char *step)
{
    printf("TERRASPHERE-LAUNCHER could not %s: error %lu\n", step, (unsigned long)GetLastError());
    fflush(stdout);
    return 0;
}

/* Names the package (not a security check: whoever can replace the package can replace this program too). */
static uint64_t package_identity(const wchar_t *pak)
{
    static uint64_t words[8192];
    uint64_t hash = 0xcbf29ce484222325ull, total = 0;
    DWORD got = 0, i;
    const HANDLE file = CreateFileW(pak, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return 0;
    for (;;) {
        memset(words, 0, sizeof words);
        if (!ReadFile(file, words, sizeof words, &got, NULL)) {
            total = 0;
            break;
        }
        if (!got)
            break;
        total += got;
        for (i = 0; i < (got + 7) / 8; ++i)
            hash = (hash ^ words[i]) * 0x100000001b3ull;
    }
    CloseHandle(file);
    return total ? (hash ^ total) | 1 : 0;
}

/* The marker is the package identity on the first line, then "size name" for every unpacked file. */
static int unpacked_already(const wchar_t *ready, const wchar_t *directory, uint64_t identity)
{
    static char text[1024];
    wchar_t path[MAX_PATH];
    WIN32_FILE_ATTRIBUTE_DATA data;
    unsigned long long size, found;
    char name[48], *line;
    DWORD got = 0;
    int files = 0;
    const HANDLE file = CreateFileW(ready, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return 0;
    if (!ReadFile(file, text, sizeof text - 1, &got, NULL))
        got = 0;
    CloseHandle(file);
    text[got] = 0;
    if (!identity || strtoull(text, &line, 16) != identity || *line != '\n')
        return 0;
    while (*++line) {
        if (sscanf(line, "%llu %47s", &size, name) != 2 || !plain_name(name))
            return 0;
        _snwprintf(path, MAX_PATH - 1, L"%ls\\%hs", directory, name);
        path[MAX_PATH - 1] = 0;
        if (!GetFileAttributesExW(path, GetFileExInfoStandard, &data))
            return 0;
        found = ((unsigned long long)data.nFileSizeHigh << 32) | data.nFileSizeLow;
        if (found != size)
            return 0;
        ++files;
        if (!(line = strchr(line, '\n')))
            return 0;
    }
    return files > 0;
}

static void mark_unpacked(const wchar_t *ready, uint64_t identity, const char *files)
{
    static char text[1024];
    DWORD written = 0;
    const int length = snprintf(text, sizeof text, "%016llx\n%s", (unsigned long long)identity, files);
    const HANDLE file = CreateFileW(ready, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return;
    if (length > 0 && length < (int)sizeof text)
        WriteFile(file, text, (DWORD)length, &written, NULL);
    CloseHandle(file);
}

/* `files` receives the marker's "size name" lines. */
static int unpack(const wchar_t *pak, const wchar_t *directory, char *files, size_t files_size)
{
    static stream_t s;
    static uint8_t block[1 << 18];
    pak_header_t header;
    pak_entry_t entries[PAK_MAX_FILES];
    wchar_t path[MAX_PATH];
    uint32_t i;
    size_t listed = 0;
    int ok = 0;

    s.pak = CreateFileW(pak, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (s.pak == INVALID_HANDLE_VALUE)
        return failed("open the package");
    s.brotli = BrotliDecoderCreateInstance(NULL, NULL, NULL);
    if (!s.brotli || !stream_read(&s, &header, sizeof header) || memcmp(header.magic, "SHZPAK1", 8)
        || !header.count || header.count > PAK_MAX_FILES || !stream_read(&s, entries, header.count * sizeof entries[0])) {
        failed("read the package header");
        goto done;
    }
    for (i = 0; i < header.count; ++i) {
        uint64_t left = entries[i].size;
        HANDLE file;
        if (!plain_name(entries[i].name) || left > PAK_MAX_FILE
            || _snwprintf(path, MAX_PATH, L"%ls\\%hs", directory, entries[i].name) < 0) {
            failed("name a file");
            goto done;
        }
        path[MAX_PATH - 1] = 0;
        file = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (file == INVALID_HANDLE_VALUE) {
            failed("create a file");
            goto done;
        }
        {   /* allocate the whole size at once; a RAM volume would otherwise grow it by doubling */
            LARGE_INTEGER end, start = { 0 };
            end.QuadPart = (LONGLONG)left;
            if (SetFilePointerEx(file, end, NULL, FILE_BEGIN))
                SetEndOfFile(file);
            SetFilePointerEx(file, start, NULL, FILE_BEGIN);
        }
        while (left) {
            const DWORD part = left < sizeof block ? (DWORD)left : (DWORD)sizeof block;
            DWORD written = 0;
            if (!stream_read(&s, block, part) || !WriteFile(file, block, part, &written, NULL) || written != part) {
                failed("unpack or write a file");
                CloseHandle(file);
                goto done;
            }
            left -= part;
            pump();
        }
        CloseHandle(file);
        {
            const int n = snprintf(files + listed, files_size - listed, "%llu %.47s\n",
                                   (unsigned long long)entries[i].size, entries[i].name);
            if (n < 0 || (size_t)n >= files_size - listed) {
                failed("list the files");
                goto done;
            }
            listed += (size_t)n;
        }
    }
    ok = 1;
done:
    if (s.brotli)
        BrotliDecoderDestroyInstance(s.brotli);
    CloseHandle(s.pak);
    return ok;
}

/* ------------------------------------------------------------------ the "preparing" window */
static LRESULT CALLBACK notice_proc(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
{
    if (message == WM_PAINT) {
        static const wchar_t text[] = L"Terrasphere를 준비하는 중입니다…";
        PAINTSTRUCT paint;
        RECT client;
        HDC dc = BeginPaint(window, &paint);
        GetClientRect(window, &client);
        FillRect(dc, &client, (HBRUSH)GetStockObject(WHITE_BRUSH));
        SetBkMode(dc, TRANSPARENT);
        DrawTextW(dc, text, -1, &client, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        EndPaint(window, &paint);
        return 0;
    }
    return DefWindowProcW(window, message, wParam, lParam);
}

static HWND show_notice(HINSTANCE instance)
{
    WNDCLASSW cls = { 0 };
    HWND window;
    cls.lpfnWndProc = notice_proc;
    cls.hInstance = instance;
    cls.hCursor = LoadCursorW(NULL, (LPCWSTR)IDC_WAIT);
    cls.lpszClassName = L"ShizukuTerrasphereNotice";
    RegisterClassW(&cls);
    window = CreateWindowExW(0, cls.lpszClassName, L"Terrasphere", WS_OVERLAPPED | WS_CAPTION,
                             (GetSystemMetrics(SM_CXSCREEN) - 420) / 2, (GetSystemMetrics(SM_CYSCREEN) - 140) / 2,
                             420, 140, NULL, NULL, instance, NULL);
    if (window) {
        ShowWindow(window, SW_SHOW);
        UpdateWindow(window);
        pump();
    }
    return window;
}

/* The command line after the program name. */
static const wchar_t *arguments(void)
{
    const wchar_t *p = GetCommandLineW();
    if (*p == L'"') {
        for (++p; *p && *p != L'"'; ++p) { }
        if (*p)
            ++p;
    } else {
        while (*p && *p != L' ' && *p != L'\t')
            ++p;
    }
    while (*p == L' ' || *p == L'\t')
        ++p;
    return p;
}

int wmain(void)
{
    static wchar_t self[MAX_PATH], pak[MAX_PATH], temp[MAX_PATH], directory[MAX_PATH], program[MAX_PATH],
        ready[MAX_PATH], command[32768];
    STARTUPINFOW startup = { 0 };
    PROCESS_INFORMATION process;
    wchar_t *slash;
    HANDLE mutex;
    DWORD length, code = 1;
    uint64_t identity;

    startup.cb = sizeof startup;
    length = GetModuleFileNameW(NULL, self, MAX_PATH);
    if (!length || length >= MAX_PATH || !(slash = wcsrchr(self, L'\\')))
        return 2;
    *slash = 0;
    length = GetEnvironmentVariableW(L"TEMP", temp, MAX_PATH);
    if (!length || length >= MAX_PATH - 64)
        wcscpy(temp, L"C:\\TEMP");
    CreateDirectoryW(temp, NULL);
    _snwprintf(pak, MAX_PATH - 1, L"%ls\\TERRASPHERE.PAK", self);
    _snwprintf(directory, MAX_PATH - 1, L"%ls\\Terrasphere", temp);
    _snwprintf(program, MAX_PATH - 1, L"%ls\\Terrasphere.exe", directory);
    _snwprintf(ready, MAX_PATH - 1, L"%ls\\ready", directory);

    mutex = CreateMutexW(NULL, FALSE, L"ShizukuTerrasphereUnpack");
    if (mutex)
        WaitForSingleObject(mutex, INFINITE);        /* a second click waits for the first one's unpacking */
    identity = package_identity(pak);
    if (!unpacked_already(ready, directory, identity)) {
        const HWND notice = show_notice(GetModuleHandleW(NULL));
        static char files[768];
        int ok;
        CreateDirectoryW(directory, NULL);
        DeleteFileW(ready);
        ok = unpack(pak, directory, files, sizeof files);
        if (ok)
            mark_unpacked(ready, identity, files);
        if (notice)
            DestroyWindow(notice);
        if (!ok) {
            MessageBoxW(NULL, L"브라우저를 풀지 못했습니다. 남은 메모리를 확인하세요.", L"Terrasphere", MB_ICONERROR);
            if (mutex)
                ReleaseMutex(mutex);
            return 3;
        }
    }
    if (mutex)
        ReleaseMutex(mutex);

    _snwprintf(command, 32767, L"\"%ls\" %ls", program, arguments());
    startup.wShowWindow = SW_SHOWNORMAL;
    if (!CreateProcessW(program, command, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &process)) {
        MessageBoxW(NULL, L"브라우저를 시작하지 못했습니다.", L"Terrasphere", MB_ICONERROR);
        return 4;
    }
    CloseHandle(process.hThread);
    WaitForSingleObject(process.hProcess, INFINITE);
    GetExitCodeProcess(process.hProcess, &code);
    CloseHandle(process.hProcess);
    return (int)code;
}
