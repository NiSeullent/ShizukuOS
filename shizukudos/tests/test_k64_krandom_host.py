#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Host control for kernel64/krandom.c under concurrent callers (HOST_TESTED only: no guest, no hardware).

The unmodified source is compiled against host stubs. Two threads draw random blocks while a third plays the BSP
interrupt feed. Every 16-byte block must be unique: two callers that advance the generator at the same time would
receive the same keystream.
"""
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SHZ = Path(__file__).resolve().parents[1]

STUB = r"""
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef struct { int unused; } process_t;
struct regs { uint64_t vector, rip; };
#define SYS_NtShzRandom 0xa0
#define STATUS_SUCCESS 0
#define STATUS_INVALID_PARAMETER (-1)
#define STATUS_ACCESS_VIOLATION (-2)
#define STATUS_INVALID_SYSTEM_SERVICE (-3)
#define kprintf(...) ((void)printf(__VA_ARGS__))
static inline uint64_t irq_save(void) { return 0; }
static inline void irq_restore(uint64_t flags) { (void)flags; }
static inline uint64_t shz_time_ns(void) { return 1; }
static inline int copy_to_user(process_t *p, uint64_t to, const void *from, size_t n)
{ (void)p; memcpy((void *)(uintptr_t)to, from, n); return 0; }
"""

MAIN = r"""
#include <pthread.h>
#include <sched.h>
#include <stdlib.h>
#include "kernel64/krandom.c"
#define THREADS 2
#define BLOCKS 20000
static uint8_t out[THREADS][BLOCKS][16];
static volatile int stop;
static void *draw(void *arg)
{
    uint8_t (*mine)[16] = arg;
    for (int i = 0; i < BLOCKS; ++i) krandom_get(mine[i], 16);
    return 0;
}
static void *interrupts(void *arg)
{
    (void)arg;
    while (!stop) { krandom_irq(32, 0x1000); sched_yield(); }
    return 0;
}
static int order(const void *a, const void *b) { return memcmp(a, b, 16); }
int main(void)
{
    pthread_t t[THREADS], irq;
    krandom_init("host", 4);
    if (pthread_create(&irq, 0, interrupts, 0)) return 2;
    for (int i = 0; i < THREADS; ++i) if (pthread_create(&t[i], 0, draw, out[i])) return 2;
    for (int i = 0; i < THREADS; ++i) pthread_join(t[i], 0);
    stop = 1;
    pthread_join(irq, 0);
    qsort(out, THREADS * BLOCKS, 16, order);
    unsigned long long duplicates = 0;
    const uint8_t (*all)[16] = (const void *)out;
    for (long i = 1; i < (long)THREADS * BLOCKS; ++i) duplicates += !memcmp(all[i - 1], all[i], 16);
    printf("krandom host: blocks=%d duplicates=%llu\n", THREADS * BLOCKS, duplicates);
    puts(duplicates ? "FAIL" : "PASS");
    return duplicates != 0;
}
"""


def main():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "kernel64").mkdir()
        (root / "kcommon").mkdir()
        shutil.copy(SHZ / "kernel64" / "krandom.c", root / "kernel64")
        shutil.copy(SHZ / "kcommon" / "pma_sync.h", root / "kcommon")
        (root / "kernel64" / "proc_internal.h").write_text(STUB)
        (root / "main.c").write_text(MAIN)
        subprocess.run(["gcc", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-format", "-pthread",
                        str(root / "main.c"), "-o", str(root / "test")], check=True, timeout=120)
        return subprocess.run([str(root / "test")], timeout=300).returncode


if __name__ == "__main__":
    sys.exit(main())
