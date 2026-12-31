/* SPDX-License-Identifier: GPL-2.0-only
 * libFuzzer harness for the disk tool's readers: the input is a volume image; its boot sector picks the reader.
 *   clang -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all fuzz_readers.c -o fuzz_readers
 * The custom mutator changes bytes inside sectors that hold something: in a mostly empty image, blind
 * mutation almost never reaches the metadata.
 * Seeds: small mkfs.exfat, mkfs.ntfs and mkfs.vfat -F 32 images with a few files (test_disk_readers.py makes them). */
#include <stddef.h>
#include "../../win64/apps/shzdisks/exfat.h"
#include "../../win64/apps/shzdisks/ntfs.h"
#include "../../win64/apps/shzdisks/fatck.h"

typedef struct mem { const uint8_t *p; size_t n; } mem;
static int mem_read(void *ctx, uint64_t off, void *buf, uint32_t len)
{
    const mem *m = ctx;
    if (off > m->n || len > m->n - off) return -1;
    memcpy(buf, m->p + off, len);
    return 0;
}

static exfat_vol ex;
static ntfs_vol nt;
static int is_ntfs;
static unsigned budget;                      /* files and directories visited per input */

typedef struct dirs { fsx_entry d[16]; unsigned n; } dirs;

static int see(void *ctx, const fsx_entry *e)
{
    dirs *q = ctx;
    if (!budget) return 1;
    --budget;
    if (e->flags & FSX_DIR) {
        if (q->n < 16) q->d[q->n++] = *e;
    } else {
        static uint8_t buf[70000];
        uint64_t off = 0;
        unsigned i;
        for (i = 0; i < 4; ++i) {
            uint32_t got = 0;
            if (is_ntfs ? ntfs_read(&nt, e, off, buf, sizeof buf, &got) : exfat_read(&ex, e, off, buf, sizeof buf, &got)) break;
            if (!got) break;
            off += got;
        }
        if (e->size > sizeof buf) {          /* and the end of a large file */
            uint32_t got = 0;
            if (is_ntfs) ntfs_read(&nt, e, e->size - 100, buf, 200, &got);
            else exfat_read(&ex, e, e->size - 100, buf, 200, &got);
        }
    }
    return 0;
}

static void walk(const fsx_entry *dir, int depth)
{
    static dirs level[5];
    dirs *q = &level[depth];
    uint32_t skipped;
    unsigned i;
    q->n = 0;
    if (is_ntfs) ntfs_list(&nt, dir, see, q, &skipped);
    else exfat_list(&ex, dir, see, q, &skipped);
    for (i = 0; depth < 4 && i < q->n; ++i) walk(&q->d[i], depth + 1);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    mem m = {data, size};
    const dv_src src = {&m, mem_read, size};
    if (size < 512) return 0;
    budget = 256;
    if (ntfs_is(data)) {
        is_ntfs = 1;
        if (!ntfs_open(&nt, &src)) { walk(0, 0); ntfs_close(&nt); }
    } else if (exfat_is(data)) {
        is_ntfs = 0;
        if (!exfat_open(&ex, &src)) walk(0, 0);
    } else {
        fatck_report r;
        fatck_run(&src, &r, 0, 0);
    }
    return 0;
}

size_t LLVMFuzzerMutate(uint8_t *data, size_t size, size_t max);

size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t size, size_t max, unsigned int seed)
{
    static uint32_t used[1u << 14];
    uint32_t n = 0, i, rounds;
    (void)max;
    if (size < 4096) return LLVMFuzzerMutate(data, size, max);
    for (i = 0; i < size / 512 && n < sizeof used / sizeof used[0]; ++i) {
        const uint64_t *w = (const uint64_t *)(const void *)(data + (size_t)i * 512);
        unsigned j;
        for (j = 0; j < 64 && !w[j]; ++j) { }
        if (j < 64) used[n++] = i;
    }
    if (!n) return size;
    for (rounds = 1 + seed % 6; rounds; --rounds) {
        uint8_t *sector;
        seed = seed * 1103515245u + 12345u;
        sector = data + (size_t)used[(seed >> 8) % n] * 512;
        seed = seed * 1103515245u + 12345u;
        if (seed & 1) {                                  /* a field: 1, 2 or 4 bytes set to an edge value */
            static const uint32_t edge[] = {0, 1, 2, 0x10, 0x40, 0x7f, 0x80, 0xff, 0x100, 0x400, 0xfff, 0x1000, 0xffff, 0x7fffffff, 0x80000000u, 0xffffffffu};
            const uint32_t at = (seed >> 4) % 508, v = edge[(seed >> 16) & 15], len = 1u << ((seed >> 20) % 3);
            memcpy(sector + at, &v, len);
        } else {
            const uint32_t at = (seed >> 4) % 448;
            LLVMFuzzerMutate(sector + at, 64, 64);
        }
    }
    return size;
}
