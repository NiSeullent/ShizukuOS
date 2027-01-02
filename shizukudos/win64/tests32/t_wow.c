/* SPDX-License-Identifier: GPL-2.0-only
 * A 32-bit program on Kernel64: loading, console, heap, memory, files, threads, waits, exceptions, completion ports and
 * a child process, each checked against what Windows documents. Exit code = number of failed checks.
 *
 *   t_wow32.exe          all checks (it starts itself again as "t_wow32.exe child")
 * Files are written to the current directory. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "shzcrt.h"

static int checks, failures;
#define CHECK(x) do { ++checks; if (!(x)) { ++failures; printf("FAIL line %d: %s (error %u)\n", __LINE__, #x, (unsigned)GetLastError()); } } while (0)

static CRITICAL_SECTION lock;
static volatile LONG counter;
static DWORD tls_slot;

static DWORD WINAPI worker(LPVOID arg)
{
    int i;
    TlsSetValue(tls_slot, arg);
    for (i = 0; i < 2000; ++i) {
        EnterCriticalSection(&lock);
        counter = counter + 1;
        LeaveCriticalSection(&lock);
        if (!(i & 255)) Sleep(1);
    }
    return TlsGetValue(tls_slot) == arg ? 100 + (DWORD)(ULONG_PTR)arg : 0;
}

static volatile LONG veh_hits;
static LONG WINAPI veh(PEXCEPTION_POINTERS info)
{
    if (info->ExceptionRecord->ExceptionCode != 0xE0001234u) return EXCEPTION_CONTINUE_SEARCH;
    veh_hits = veh_hits + 1;
    return info->ExceptionRecord->NumberParameters == 1 && info->ExceptionRecord->ExceptionInformation[0] == 77
               ? EXCEPTION_CONTINUE_EXECUTION : EXCEPTION_CONTINUE_SEARCH;
}

typedef struct frame { struct frame *next; void *handler; } frame_t;
static volatile LONG frame_hits;
static EXCEPTION_DISPOSITION __cdecl frame_handler(EXCEPTION_RECORD *rec, void *frame, CONTEXT *ctx, void *dispatcher)
{
    (void)frame; (void)ctx; (void)dispatcher;
    if (rec->ExceptionCode != 0xE0005678u) return ExceptionContinueSearch;
    frame_hits = frame_hits + 1;
    return ExceptionContinueExecution;
}

static void raise_through_frame(void)
{
    frame_t f;
    __asm__ volatile("movl %%fs:0, %0" : "=r"(f.next));
    f.handler = (void *)frame_handler;
    __asm__ volatile("movl %0, %%fs:0" : : "r"(&f) : "memory");
    RaiseException(0xE0005678u, 0, 0, 0);
    __asm__ volatile("movl %0, %%fs:0" : : "r"(f.next) : "memory");
}

static VOID CALLBACK fiber_main(PVOID back)
{
    for (;;) {
        counter = counter + 1000;
        SwitchToFiber(back);
    }
}

static void files(void)
{
    static const char text[] = "32-bit write and read\r\n";
    char buf[64] = { 0 };
    DWORD n = 0;
    WIN32_FIND_DATAW fd;
    LARGE_INTEGER size;
    OVERLAPPED ov;
    HANDLE f, h;
    DeleteFileW(L"wow_a.txt");
    DeleteFileW(L"wow_b.txt");
    f = CreateFileW(L"wow_a.txt", GENERIC_READ | GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
    CHECK(f != INVALID_HANDLE_VALUE);
    CHECK(WriteFile(f, text, sizeof text - 1, &n, 0) && n == sizeof text - 1);
    CHECK(GetFileSizeEx(f, &size) && size.QuadPart == sizeof text - 1);
    CHECK(SetFilePointer(f, 7, 0, FILE_BEGIN) == 7);
    CHECK(ReadFile(f, buf, 5, &n, 0) && n == 5 && !memcmp(buf, "write", 5));
    memset(&ov, 0, sizeof ov);
    ov.hEvent = CreateEventW(0, TRUE, FALSE, 0);
    n = 0;
    CHECK(ReadFile(f, buf, 6, &n, &ov) || GetLastError() == ERROR_IO_PENDING);
    CHECK(GetOverlappedResult(f, &ov, &n, TRUE) && n == 6 && !memcmp(buf, "32-bit", 6));
    CloseHandle(ov.hEvent);
    CHECK(CloseHandle(f));
    CHECK(MoveFileW(L"wow_a.txt", L"wow_b.txt"));
    h = FindFirstFileW(L"wow_?.txt", &fd);
    CHECK(h != INVALID_HANDLE_VALUE && fd.nFileSizeLow == sizeof text - 1 && !lstrcmpiW(fd.cFileName, L"wow_b.txt"));
    if (h != INVALID_HANDLE_VALUE) FindClose(h);
    CHECK(GetFileAttributesW(L"wow_a.txt") == INVALID_FILE_ATTRIBUTES);
    CHECK(DeleteFileW(L"wow_b.txt"));
}

int main(int argc, char **argv)
{
    HANDLE threads[4], port, event;
    MEMORY_BASIC_INFORMATION mbi;
    SYSTEM_INFO si;
    BOOL wow = FALSE;
    char env[32], path[MAX_PATH], cmd[MAX_PATH + 16];
    DWORD code = 0, n = 0, old = 0, i;
    unsigned char *mem, *heap;
    ULONG_PTR key = 0;
    LPOVERLAPPED pov = 0;
    STARTUPINFOA start;
    PROCESS_INFORMATION child;

    if (argc > 1 && !strcmp(argv[1], "child")) {
        printf("t_wow32 child: %d-bit\n", (int)sizeof(void *) * 8);
        return 23;
    }
    printf("t_wow32: %d-bit, argc=%d\n", (int)sizeof(void *) * 8, argc);
    CHECK(sizeof(void *) == 4);
    CHECK(GetEnvironmentVariableA("PROCESSOR_ARCHITECTURE", env, sizeof env) && !strcmp(env, "x86"));
    CHECK(IsWow64Process(GetCurrentProcess(), &wow) && wow);
    GetSystemInfo(&si);
    CHECK(si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_INTEL && (ULONG_PTR)si.lpMaximumApplicationAddress < 0x80000000u);
    GetNativeSystemInfo(&si);
    CHECK(si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64);
    CHECK((ULONG_PTR)GetModuleHandleA(0) == 0x400000u || GetModuleHandleA(0) != 0);
    CHECK(GetProcAddress(GetModuleHandleA("kernel32.dll"), "CreateFileW") != 0);
    CHECK(GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtClose") != 0);
    CHECK(GetModuleFileNameA(0, path, sizeof path) > 0);

    heap = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 100000);
    CHECK(heap && !heap[99999]);
    if (heap) memset(heap, 0x5a, 100000);
    heap = HeapReAlloc(GetProcessHeap(), 0, heap, 900000);
    CHECK(heap && heap[99999] == 0x5a);
    CHECK(HeapFree(GetProcessHeap(), 0, heap));

    mem = VirtualAlloc(0, 0x30000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(mem != 0);
    if (mem) {
        mem[0x2ffff] = 1;
        CHECK(VirtualQuery(mem + 0x1000, &mbi, sizeof mbi) == sizeof mbi && mbi.AllocationBase == mem &&
              mbi.State == MEM_COMMIT && mbi.Protect == PAGE_READWRITE);
        CHECK(VirtualProtect(mem, 0x1000, PAGE_READONLY, &old) && old == PAGE_READWRITE);
        CHECK(VirtualFree(mem, 0, MEM_RELEASE));
    }

    files();

    InitializeCriticalSection(&lock);
    tls_slot = TlsAlloc();
    for (i = 0; i < 4; ++i) {
        threads[i] = CreateThread(0, 0, worker, (LPVOID)(ULONG_PTR)(i + 1), 0, 0);
        CHECK(threads[i] != 0);
    }
    CHECK(WaitForMultipleObjects(4, threads, TRUE, 20000) == WAIT_OBJECT_0);
    for (i = 0; i < 4; ++i) {
        CHECK(GetExitCodeThread(threads[i], &code) && code == 101 + i);
        CloseHandle(threads[i]);
    }
    CHECK(counter == 8000);

    event = CreateEventW(0, FALSE, FALSE, 0);
    CHECK(WaitForSingleObject(event, 20) == WAIT_TIMEOUT);
    CHECK(SetEvent(event) && WaitForSingleObject(event, 0) == WAIT_OBJECT_0);
    CloseHandle(event);

    port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, 0, 0, 0);
    CHECK(port != 0);
    CHECK(PostQueuedCompletionStatus(port, 5, 9, (LPOVERLAPPED)(ULONG_PTR)0x1234));
    CHECK(GetQueuedCompletionStatus(port, &n, &key, &pov, 1000) && n == 5 && key == 9 && (ULONG_PTR)pov == 0x1234);
    CloseHandle(port);

    AddVectoredExceptionHandler(1, veh);
    {
        const ULONG_PTR arg = 77;
        RaiseException(0xE0001234u, 0, 1, &arg);
    }
    CHECK(veh_hits == 1);
    raise_through_frame();
    CHECK(frame_hits == 1);

    {
        LPVOID self = ConvertThreadToFiber(0), other;
        CHECK(self != 0);
        counter = 0;
        other = CreateFiber(0, fiber_main, self);
        CHECK(other != 0);
        if (self && other) {
            SwitchToFiber(other);
            SwitchToFiber(other);
            CHECK(counter == 2000);
            DeleteFiber(other);
            CHECK(ConvertFiberToThread());
        }
    }

    memset(&start, 0, sizeof start);
    start.cb = sizeof start;
    snprintf(cmd, sizeof cmd, "\"%s\" child", path);
    CHECK(CreateProcessA(path, cmd, 0, 0, TRUE, 0, 0, 0, &start, &child));
    if (failures == 0 || child.hProcess) {
        CHECK(WaitForSingleObject(child.hProcess, 20000) == WAIT_OBJECT_0);
        CHECK(GetExitCodeProcess(child.hProcess, &code) && code == 23);
        CloseHandle(child.hThread);
        CloseHandle(child.hProcess);
    }

    printf("t_wow32: %d checks, %d failures\n", checks, failures);
    return failures;
}
