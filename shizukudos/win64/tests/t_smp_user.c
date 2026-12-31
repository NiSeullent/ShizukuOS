/* SPDX-License-Identifier: GPL-2.0-only
 * Program threads on several CPUs (Kernel64 shz.smp=user, tests/run_k64_smp_user.py). Four compute threads mix ring-3
 * work with system calls, demand-zero pages, a handled write fault and a breakpoint, each of which has to reach the boot
 * CPU from wherever the thread runs; a spinning thread is suspended, inspected, resumed and terminated; and the process
 * exits while another one still spins. Passes on one CPU too: the CPUs seen are reported, not checked here. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cpuid.h>
#include "shzcrt.h"

#define THREADS 4
#define CHUNKS 64
#define CHUNK_ITERATIONS 1000000u

static unsigned failures;
#define CHECK(name, ok) do { if (ok) printf("PASS: %s\n", name); else { printf("FAIL: %s\n", name); ++failures; } } while (0)

static volatile LONG cpus_seen, faults_handled, breaks_handled, errors;
static CRITICAL_SECTION lock;
static unsigned long long locked_total;
static unsigned char *guard_page[THREADS];
static volatile unsigned long long spins;
static volatile unsigned long long sums[THREADS];
static volatile LONG floats_wrong;

static unsigned this_cpu(void)
{
    unsigned a, b, c, d;
    __cpuid(1, a, b, c, d);
    return b >> 24;
}

static unsigned long long mix(unsigned long long h, unsigned n)
{
    for (unsigned i = 0; i < n; ++i) h = (h ^ (h >> 29) ^ i) * 0x9e3779b97f4a7c15ull;
    return h;
}

static unsigned long long expected(unsigned seed)
{
    unsigned long long h = seed + 1;
    for (unsigned c = 0; c < CHUNKS; ++c) h = mix(h, CHUNK_ITERATIONS);
    return h;
}

/* SSE and x87 registers follow a thread from CPU to CPU: a running sum kept in them comes out as it did on one CPU. */
static __attribute__((noinline)) void float_work(unsigned seed, double *sse, long double *x87)
{
    double a = seed + 1;
    long double b = seed + 2;
    for (unsigned i = 0; i < 20000000u; ++i) {
        a = a * 0.999999 + (i & 15);
        b = b * 0.999999L + (i & 7);
    }
    *sse = a;
    *x87 = b;
}
static double want_sse[THREADS];
static long double want_x87[THREADS];

static DWORD WINAPI floats(void *arg)
{
    const unsigned seed = (unsigned)(uintptr_t)arg;
    double a;
    long double b;
    float_work(seed, &a, &b);
    if (a != want_sse[seed] || b != want_x87[seed]) InterlockedIncrement(&floats_wrong);
    return 0;
}

static LONG CALLBACK handler(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && e->ExceptionRecord->ExceptionInformation[0] == 1) {
        unsigned char *at = (unsigned char *)e->ExceptionRecord->ExceptionInformation[1];
        for (unsigned t = 0; t < THREADS; ++t)
            if (at >= guard_page[t] && at < guard_page[t] + 4096) {
                DWORD old;
                if (!VirtualProtect(guard_page[t], 4096, PAGE_READWRITE, &old)) break;
                InterlockedIncrement(&faults_handled);
                return EXCEPTION_CONTINUE_EXECUTION;
            }
    }
    if (e->ExceptionRecord->ExceptionCode == EXCEPTION_BREAKPOINT) {
        if (*(unsigned char *)e->ContextRecord->Rip == 0xcc) ++e->ContextRecord->Rip;
        InterlockedIncrement(&breaks_handled);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD WINAPI compute(void *arg)
{
    const unsigned seed = (unsigned)(uintptr_t)arg;
    unsigned long long h = seed + 1;
    DWORD old;
    for (unsigned c = 0; c < CHUNKS; ++c) {
        h = mix(h, CHUNK_ITERATIONS);
        InterlockedOr(&cpus_seen, 1 << (this_cpu() & 31));
        if (c % 8 == 7) {                               /* kernel work between stretches of ring 3 */
            unsigned char *p = VirtualAlloc(0, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (!p) { InterlockedIncrement(&errors); continue; }
            h = mix(h, 0);
            for (unsigned i = 0; i < 65536; i += 4096) {
                if (p[i]) InterlockedIncrement(&errors);  /* demand zero */
                p[i] = (unsigned char)c;
            }
            VirtualFree(p, 0, MEM_RELEASE);
            Sleep(0);
        }
        if (c % 16 == 11) {                             /* a fault after a long stretch of ring 3 */
            const unsigned long long until = GetTickCount64() + 8;
            if (!VirtualProtect(guard_page[seed], 4096, PAGE_READONLY, &old)) InterlockedIncrement(&errors);
            while (GetTickCount64() < until) { }
            guard_page[seed][c] = (unsigned char)c;
            if (guard_page[seed][c] != (unsigned char)c) InterlockedIncrement(&errors);
        }
        if (c == 40) __asm__ volatile("int3");
        EnterCriticalSection(&lock);
        ++locked_total;
        LeaveCriticalSection(&lock);
    }
    *(volatile unsigned long long *)guard_page[seed] = h;
    return 0;
}

static DWORD WINAPI pure(void *arg)                      /* computing only: what more CPUs can speed up */
{
    const unsigned seed = (unsigned)(uintptr_t)arg;
    sums[seed] = expected(seed);
    return 0;
}

static unsigned time_pure(unsigned count)
{
    HANDLE t[THREADS];
    const unsigned long long start = GetTickCount64();
    for (unsigned i = 0; i < count; ++i) t[i] = CreateThread(0, 0, pure, (void *)(uintptr_t)i, 0, 0);
    if (WaitForMultipleObjects(count, t, TRUE, 60000) != WAIT_OBJECT_0) return 0;
    for (unsigned i = 0; i < count; ++i) CloseHandle(t[i]);
    return (unsigned)(GetTickCount64() - start);
}

static DWORD WINAPI spin(void *arg)
{
    (void)arg;
    for (;;) ++spins;
    return 0;
}

static void stop_and_go(void)
{
    const unsigned char *image = (const unsigned char *)GetModuleHandleW(0);
    unsigned stopped = 0, resumed = 0, inside = 0, ended = 0;
    for (unsigned round = 0; round < 5; ++round) {
        HANDLE t = CreateThread(0, 0, spin, 0, 0, 0);
        unsigned long long a, b;
        CONTEXT ctx;
        DWORD code = 0;
        if (!t) break;
        Sleep(60);                                      /* long enough to be moved to another CPU */
        SuspendThread(t);
        a = spins;
        Sleep(30);
        b = spins;
        stopped += a == b && a != 0;
        memset(&ctx, 0, sizeof ctx);
        ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
        inside += GetThreadContext(t, &ctx) && (const unsigned char *)ctx.Rip >= image &&
                  (const unsigned char *)ctx.Rip < image + 0x100000;
        ResumeThread(t);
        Sleep(60);
        resumed += spins > b;
        TerminateThread(t, 5);
        ended += WaitForSingleObject(t, 2000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 5;
        a = spins;
        Sleep(20);
        ended += spins == a;
        CloseHandle(t);
        spins = 0;
    }
    CHECK("a suspended thread makes no progress", stopped == 5);
    CHECK("its context is in this program", inside == 5);
    CHECK("a resumed thread runs on", resumed == 5);
    CHECK("a terminated thread is gone", ended == 10);
}

int main(void)
{
    HANDLE t[THREADS];
    unsigned long long want[THREADS], one_ms, all_ms;
    unsigned right = 0;

    InitializeCriticalSection(&lock);
    AddVectoredExceptionHandler(1, handler);
    one_ms = GetTickCount64();
    for (unsigned i = 0; i < THREADS; ++i) {
        want[i] = expected(i);
        guard_page[i] = VirtualAlloc(0, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!guard_page[i]) return 2;
    }
    one_ms = GetTickCount64() - one_ms;

    all_ms = GetTickCount64();
    for (unsigned i = 0; i < THREADS; ++i) t[i] = CreateThread(0, 0, compute, (void *)(uintptr_t)i, 0, 0);
    CHECK("four compute threads finish", WaitForMultipleObjects(THREADS, t, TRUE, 60000) == WAIT_OBJECT_0);
    all_ms = GetTickCount64() - all_ms;
    for (unsigned i = 0; i < THREADS; ++i) {
        right += *(volatile unsigned long long *)guard_page[i] == want[i];
        CloseHandle(t[i]);
    }
    CHECK("every thread computed the single-thread result", right == THREADS);
    CHECK("memory, faults and system calls between stretches of work", errors == 0);
    CHECK("write faults were handled", faults_handled == THREADS * 4);
    CHECK("breakpoints were handled", breaks_handled == THREADS);
    CHECK("the critical section lost no update", locked_total == (unsigned long long)THREADS * CHUNKS);
    {
        const unsigned one = time_pure(1), four = time_pure(THREADS);
        unsigned same = 0;
        for (unsigned i = 0; i < THREADS; ++i) same += sums[i] == want[i];
        CHECK("four threads that only compute agree with one", one && four && same == THREADS);
        printf("SMPUSER pure_one_thread_ms=%u pure_four_threads_ms=%u\n", one, four);
    }
    {
        unsigned finished = 0;
        for (unsigned i = 0; i < THREADS; ++i) float_work(i, &want_sse[i], &want_x87[i]);
        for (unsigned i = 0; i < THREADS; ++i) t[i] = CreateThread(0, 0, floats, (void *)(uintptr_t)i, 0, 0);
        finished = WaitForMultipleObjects(THREADS, t, TRUE, 60000) == WAIT_OBJECT_0;
        for (unsigned i = 0; i < THREADS; ++i) CloseHandle(t[i]);
        CHECK("floating point registers follow their thread", finished && !floats_wrong);
    }
    stop_and_go();
    printf("SMPUSER cpus_seen=0x%x one_thread_ms=%u four_threads_ms=%u\n", (unsigned)cpus_seen, (unsigned)one_ms,
           (unsigned)all_ms);
    CreateThread(0, 0, spin, 0, 0, 0);                  /* still spinning when the process exits */
    Sleep(60);
    printf("SMPUSER done, %u failed\n", failures);
    ExitProcess(failures ? 1 : 0);
}
