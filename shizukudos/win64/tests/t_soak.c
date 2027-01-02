/* SPDX-License-Identifier: GPL-2.0-only
 * Load test: threads that work the heap, the address space, files, synchronization and the processor at once, checking
 * every result, while child processes come and go and a ballast larger than free memory is re-verified page by page.
 *   T_SOAK.EXE [seconds [threads [ballast MiB]]]     default 3 seconds, so the ordinary suite stays short
 * A long run: an autorun file with "cmdline=T_SOAK.EXE 3600 4 0" (ballast 0 = free memory plus 64 MiB). */
#include "k32test.h"

#define MAX_WORKERS 8

static volatile LONG stop_flag, errors;
static volatile LONG rounds[MAX_WORKERS + 2];
static volatile LONG64 shared_counter, expected_counter;
static CRITICAL_SECTION section;
static HANDLE tokens;                              /* semaphore handed around by the workers */

#define BAD(...) do { if (InterlockedIncrement(&errors) <= 20) { printf("FAIL: T_SOAK " __VA_ARGS__); printf("\n"); } } while (0)

static ULONG next(ULONG *x) { *x ^= *x << 13; *x ^= *x >> 17; *x ^= *x << 5; return *x; }

static void fill(BYTE *p, SIZE_T n, ULONG seed) { for (SIZE_T i = 0; i < n; ++i) p[i] = (BYTE)(seed * 31u + i * 7u + (i >> 9)); }
static int same(const BYTE *p, SIZE_T n, ULONG seed)
{
    for (SIZE_T i = 0; i < n; ++i)
        if (p[i] != (BYTE)(seed * 31u + i * 7u + (i >> 9))) return 0;
    return 1;
}

static void heap_work(ULONG *x)
{
    BYTE *p[32];
    SIZE_T n[32];
    ULONG seed[32], i;
    for (i = 0; i < 32; ++i) {
        n[i] = 1 + next(x) % ((i & 7) ? 512 : 70000);
        seed[i] = next(x);
        p[i] = HeapAlloc(GetProcessHeap(), 0, n[i]);
        if (!p[i]) { BAD("HeapAlloc %u bytes", (unsigned)n[i]); n[i] = 0; continue; }
        fill(p[i], n[i], seed[i]);
    }
    for (i = 0; i < 32; i += 3) {                  /* grow every third block; the old bytes must survive */
        if (!p[i]) continue;
        BYTE *q = HeapReAlloc(GetProcessHeap(), 0, p[i], n[i] + 4096);
        if (!q) { BAD("HeapReAlloc"); continue; }
        p[i] = q;
    }
    for (i = 0; i < 32; ++i) {
        if (!p[i]) continue;
        if (!same(p[i], n[i], seed[i])) BAD("heap block of %u bytes changed", (unsigned)n[i]);
        HeapFree(GetProcessHeap(), 0, p[i]);
    }
}

static void memory_work(ULONG *x)
{
    const SIZE_T n = (1 + next(x) % 64) * 4096u;
    const ULONG seed = next(x);
    DWORD old;
    BYTE *p = VirtualAlloc(0, n, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) { BAD("VirtualAlloc %u", (unsigned)n); return; }
    for (SIZE_T i = 0; i < n; i += 4096)
        if (p[i] || p[i + 4095]) { BAD("new memory is not zero"); break; }
    fill(p, n, seed);
    if (!VirtualProtect(p, n, PAGE_READONLY, &old)) BAD("VirtualProtect");
    if (!same(p, n, seed)) BAD("memory changed under PAGE_READONLY");
    if (!VirtualProtect(p, n, PAGE_NOACCESS, &old) || !VirtualProtect(p, n, PAGE_READWRITE, &old)) BAD("NOACCESS and back");
    if (!same(p, n, seed)) BAD("memory lost after PAGE_NOACCESS");
    if (!VirtualFree(p, 4096, MEM_DECOMMIT) || !VirtualAlloc(p, 4096, MEM_COMMIT, PAGE_READWRITE)) BAD("recommit");
    else if (p[0] || p[4095]) BAD("a decommitted page kept its content");
    if (!VirtualFree(p, 0, MEM_RELEASE)) BAD("VirtualFree");
}

static void file_work(ULONG *x, int id)
{
    char name[64];
    BYTE buf[9000], back[9000];
    DWORD n = 1 + next(x) % sizeof buf, done = 0;
    const ULONG seed = next(x);
    HANDLE h;
    snprintf(name, sizeof name, "C:\\SHZ\\soak%d_%u.bin", id, (unsigned)(seed % 7));
    fill(buf, n, seed);
    h = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) { BAD("create %s error %u", name, (unsigned)GetLastError()); return; }
    if (!WriteFile(h, buf, n, &done, 0) || done != n) BAD("write %s", name);
    SetFilePointer(h, 0, 0, FILE_BEGIN);
    done = 0;
    if (!ReadFile(h, back, n, &done, 0) || done != n || memcmp(buf, back, n)) BAD("%s reads back differently", name);
    CloseHandle(h);
    if (next(x) & 1 && !DeleteFileA(name)) BAD("delete %s", name);
}

static void sync_work(ULONG *x)
{
    for (unsigned i = 0; i < 200; ++i) {
        EnterCriticalSection(&section);
        ++shared_counter;                          /* not atomic on purpose: the lock must make it so */
        LeaveCriticalSection(&section);
        InterlockedIncrement64(&expected_counter);
    }
    if (next(x) % 4 == 0) {
        if (WaitForSingleObject(tokens, 30000) != WAIT_OBJECT_0) BAD("semaphore wait timed out");
        else {
            if (next(x) % 4 == 0) Sleep(1);
            ReleaseSemaphore(tokens, 1, 0);
        }
    }
}

static void compute_work(ULONG *x)
{
    const ULONG seed = next(x) | 1;
    ULONGLONG a = 0, b = 0;
    ULONG v = seed;
    for (unsigned i = 0; i < 200000; ++i) a += next(&v);
    v = seed;
    for (unsigned i = 0; i < 200000; ++i) b += next(&v);
    if (a != b) BAD("the same computation gave two results");
}

static DWORD WINAPI worker(LPVOID arg)
{
    const int id = (int)(INT_PTR)arg;
    ULONG x = 0x9e3779b9u * (id + 1);
    while (!stop_flag) {
        heap_work(&x);
        memory_work(&x);
        file_work(&x, id);
        sync_work(&x);
        compute_work(&x);
        InterlockedIncrement(&rounds[id]);
    }
    return 0;
}

static BYTE *ballast;
static SIZE_T ballast_pages;

static DWORD WINAPI ballast_worker(LPVOID arg)
{
    ULONG x = 12345;
    (void)arg;
    static ULONG generation[1u << 20];
    while (!stop_flag) {
        for (SIZE_T i = 0; i < ballast_pages && !stop_flag; ++i) {
            ULONG *w = (ULONG *)(ballast + i * 4096);
            const ULONG g = generation[i];
            if (w[0] != (ULONG)i || w[1] != g || w[700] != ((ULONG)i ^ g)) {
                BAD("ballast page %u holds %u %u, expected %u %u", (unsigned)i, (unsigned)w[0],
                    (unsigned)w[1], (unsigned)i, (unsigned)g);
                return 0;
            }
            if (next(&x) % 8 == 0) { generation[i] = g + 1; w[1] = g + 1; w[700] = (ULONG)i ^ (g + 1); }
        }
        InterlockedIncrement(&rounds[MAX_WORKERS]);
    }
    return 0;
}

static unsigned number(const char *s) { unsigned v = 0; while (*s >= '0' && *s <= '9') v = v * 10 + (unsigned)(*s++ - '0'); return v; }

static int child(void)
{
    ULONG x = GetCurrentProcessId() * 2654435761u + 1;
    for (int i = 0; i < 4; ++i) { heap_work(&x); memory_work(&x); }
    return errors ? 1 : 42;
}

int main(int argc, char **argv)
{
    unsigned seconds = 3, threads = 4, i;
    SIZE_T ballast_mib = 16;
    HANDLE h[MAX_WORKERS + 1];
    char self[MAX_PATH], cmd[MAX_PATH + 16];
    MEMORYSTATUSEX mem;
    DWORD start, beat;

    if (argc > 1 && argv[1][0] == 'c') return child();
    if (argc > 1) seconds = number(argv[1]);
    if (argc > 2) threads = number(argv[2]);
    if (threads < 1 || threads > MAX_WORKERS) threads = 4;
    mem.dwLength = sizeof mem;
    CHECK(GlobalMemoryStatusEx(&mem), "memory status");
    if (argc > 3) {
        ballast_mib = number(argv[3]);
        if (!ballast_mib) ballast_mib = (SIZE_T)(mem.ullAvailPhys >> 20) + 64;
    }
    if (ballast_mib > 4095) ballast_mib = 4095;
    InitializeCriticalSection(&section);
    tokens = CreateSemaphoreW(0, 2, 2, 0);
    CHECK(tokens && GetModuleFileNameA(0, self, sizeof self), "set up");
    printf("T_SOAK: %u seconds, %u threads, ballast %u MiB (%u MiB free)\n", seconds, threads, (unsigned)ballast_mib,
           (unsigned)(mem.ullAvailPhys >> 20));

    ballast_pages = ballast_mib * 256;
    ballast = VirtualAlloc(0, ballast_pages * 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ballast != 0, "ballast");
    if (!ballast) return 1;
    for (SIZE_T p = 0; p < ballast_pages; ++p) {
        ULONG *w = (ULONG *)(ballast + p * 4096);
        w[0] = (ULONG)p; w[1] = 0; w[700] = (ULONG)p;
    }
    for (i = 0; i <= threads; ++i) {               /* the workers, then the ballast reader */
        h[i] = i < threads ? CreateThread(0, 0, worker, (LPVOID)(INT_PTR)i, 0, 0) : CreateThread(0, 0, ballast_worker, 0, 0, 0);
        if (!h[i]) BAD("CreateThread %u error %u", i, (unsigned)GetLastError());
    }

    snprintf(cmd, sizeof cmd, "\"%s\" child", self);
    start = beat = GetTickCount();
    while (GetTickCount() - start < seconds * 1000u && !errors) {
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        DWORD code = 0;
        char line[MAX_PATH + 16];
        memset(&si, 0, sizeof si);
        si.cb = sizeof si;
        memcpy(line, cmd, sizeof line);
        if (!CreateProcessA(self, line, 0, 0, FALSE, 0, 0, 0, &si, &pi)) {
            BAD("CreateProcess error %u", (unsigned)GetLastError());
        } else {
            if (WaitForSingleObject(pi.hProcess, 120000) != WAIT_OBJECT_0) BAD("a child process did not end");
            else if (!GetExitCodeProcess(pi.hProcess, &code) || code != 42) BAD("child exit code %x", (unsigned)code);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            InterlockedIncrement(&rounds[MAX_WORKERS + 1]);
        }
        Sleep(200);
        if (GetTickCount() - beat >= 60000) {
            beat = GetTickCount();
            GlobalMemoryStatusEx(&mem);
            printf("T_SOAK: %u s, rounds", (unsigned)((beat - start) / 1000));
            for (i = 0; i < threads; ++i) printf(" %d", (int)rounds[i]);
            printf(", ballast passes %d, children %d, %u MiB free, %d errors\n", (int)rounds[MAX_WORKERS],
                   (int)rounds[MAX_WORKERS + 1], (unsigned)(mem.ullAvailPhys >> 20), (int)errors);
        }
    }
    stop_flag = 1;
    CHECK(WaitForMultipleObjects(threads + 1, h, TRUE, 120000) == WAIT_OBJECT_0, "every thread ended");
    for (i = 0; i < threads; ++i)
        CHECKV(rounds[i] > 0, "worker made progress", "worker %u did no full round", i);
    CHECK(shared_counter == expected_counter, "the critical section kept the counter exact");
    CHECK(!errors, "no wrong result");
    printf("T_SOAK done after %u s: rounds", (unsigned)((GetTickCount() - start) / 1000));
    for (i = 0; i < threads; ++i) printf(" %d", (int)rounds[i]);
    printf(", ballast passes %d, children %d, %d errors\n", (int)rounds[MAX_WORKERS], (int)rounds[MAX_WORKERS + 1],
           (int)errors);
    return errors || k32t_failed ? 1 : 0;
}
