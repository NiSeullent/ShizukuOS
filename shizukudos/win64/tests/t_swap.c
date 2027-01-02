/* SPDX-License-Identifier: GPL-2.0-only
 * Memory pressure: touches more private memory than is free, so the kernel has to compress idle pages (vm_swap.c), then
 * checks every byte came back, a VirtualLock'ed page never left, and the memory is returned on release. */
#include "k32test.h"
#include <psapi.h>

#define CHUNK (4u << 20)
#define MAX_CHUNKS 1024

static BYTE *chunks[MAX_CHUNKS];

/* A page's content depends on its number; most of it is zero, a few words differ, and every 64th page is pseudo-random
 * (it does not compress, so it must simply stay). */
static void fill(BYTE *page, ULONG n)
{
    ULONG *w = (ULONG *)page, i, x = n * 2654435761u + 1;
    if (n % 64 == 63) {
        for (i = 0; i < 1024; ++i) { x ^= x << 13; x ^= x >> 17; x ^= x << 5; w[i] = x; }
        return;
    }
    memset(page, 0, 4096);
    for (i = 0; i < 1024; i += 97) w[i] = n * 31 + i;
}

static int same(const BYTE *page, ULONG n)
{
    static BYTE expect[4096];
    fill(expect, n);
    return !memcmp(page, expect, 4096);
}

static int resident(const void *address)
{
    PSAPI_WORKING_SET_EX_INFORMATION w;
    w.VirtualAddress = (PVOID)address;
    return K32QueryWorkingSetEx(GetCurrentProcess(), &w, sizeof w) && w.VirtualAttributes.Valid;
}

int main(void)
{
    MEMORYSTATUSEX before, after;
    ULONGLONG target;
    ULONG i, j, count, pages = 0, out = 0, bad = 0;
    BYTE *locked, copy[4096];
    SIZE_T got = 0;

    before.dwLength = after.dwLength = sizeof before;
    CHECK(GlobalMemoryStatusEx(&before), "memory status");
    target = before.ullAvailPhys + (96u << 20);      /* enough to run out, without spending the suite's time on more */
    count = (ULONG)(target / CHUNK) + 1;
    if (count > MAX_CHUNKS) count = MAX_CHUNKS;
    printf("T_SWAP: %u MiB free, using %u MiB\n", (unsigned)(before.ullAvailPhys >> 20), (unsigned)count * 4);

    locked = VirtualAlloc(0, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(locked && (fill(locked, 5), VirtualLock(locked, 4096)), "a page locked in memory");

    for (i = 0; i < count; ++i) {
        chunks[i] = VirtualAlloc(0, CHUNK, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!chunks[i]) break;
        for (j = 0; j < CHUNK / 4096; ++j, ++pages)
            fill(chunks[i] + j * 4096, pages);
    }
    CHECKV(i == count, "more memory than was free has been written", "stopped after %u MiB, error %u",
           (unsigned)i * 4, (unsigned)GetLastError());
    count = i;

    for (i = 0; i < count; ++i)
        for (j = 0; j < CHUNK / 4096; j += 16)
            out += !resident(chunks[i] + j * 4096);
    CHECKV(out > 0, "idle pages left physical memory", "all %u sampled pages still resident", (unsigned)(pages / 16));
    CHECK(resident(locked) && same(locked, 5), "the locked page stayed");

    /* a kernel copy out of a page that is (very likely) compressed */
    CHECK(count && ReadProcessMemory(GetCurrentProcess(), chunks[0] + 4096, copy, 4096, &got) && got == 4096 &&
          same(copy, 1), "ReadProcessMemory brings a page back");

    for (i = count; i-- > 0;)                        /* reverse: the oldest pages come back last */
        for (j = CHUNK / 4096; j-- > 0;)
            bad += !same(chunks[i] + j * 4096, i * (CHUNK / 4096) + j);
    CHECKV(!bad, "every page reads back what was written", "%u of %u pages differ", (unsigned)bad,
           (unsigned)pages);
    for (i = 0; i < count; ++i)
        for (j = 0; j < CHUNK / 4096; j += 3)
            fill(chunks[i] + j * 4096, i * (CHUNK / 4096) + j + 1000000);
    for (i = 0, bad = 0; i < count; ++i)
        for (j = 0; j < CHUNK / 4096; ++j)
            bad += !same(chunks[i] + j * 4096, i * (CHUNK / 4096) + j + (j % 3 ? 0 : 1000000));
    CHECKV(!bad, "rewritten pages read back too", "%u pages differ", (unsigned)bad);

    for (i = 0; i < count; ++i)
        VirtualFree(chunks[i], 0, MEM_RELEASE);
    VirtualUnlock(locked, 4096);
    VirtualFree(locked, 0, MEM_RELEASE);
    CHECK(GlobalMemoryStatusEx(&after), "memory status after");
    CHECKV(after.ullAvailPhys + (16u << 20) >= before.ullAvailPhys, "the memory came back", "%u MiB free before, %u after",
           (unsigned)(before.ullAvailPhys >> 20), (unsigned)(after.ullAvailPhys >> 20));
    printf("T_SWAP done, %d checks, %d failed, %u of %u sampled pages were out\n", k32t_checks, k32t_failed,
           (unsigned)out, (unsigned)(pages / 16));
    return k32t_failed ? 1 : 0;
}
