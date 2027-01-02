#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Host test of the memory compressor's page format (kernel64/vm_lz.c) under ASan and UBSan.

Round trips pages of many shapes, refuses pages that do not fit, and feeds the decompressor random and damaged streams:
it must fail or succeed without touching memory outside the page.
"""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
KERNEL = HERE.parent / 'kernel64'

HARNESS = r'''
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "vm_lz.h"

static uint64_t seed = 0x9e3779b97f4a7c15ull;
static unsigned rnd(unsigned n) { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; return (unsigned)(seed % n); }

static void fill(uint8_t *p, unsigned kind)
{
    unsigned i;
    memset(p, 0, VM_LZ_PAGE);
    switch (kind) {
    case 0: break;                                                   /* zero */
    case 1: for (i = 0; i < VM_LZ_PAGE; ++i) p[i] = (uint8_t)rnd(256); break;       /* random */
    case 2: for (i = 0; i < VM_LZ_PAGE; ++i) p[i] = (uint8_t)(i / 7); break;
    case 3: for (i = 0; i < VM_LZ_PAGE; i += 8) { uint64_t v = 0xffff800000123000ull + rnd(64) * 16; memcpy(p + i, &v, 8); } break;
    case 4: for (i = rnd(100); i < VM_LZ_PAGE; i += 1 + rnd(300)) p[i] = (uint8_t)rnd(256); break;
    case 5: for (i = 0; i < VM_LZ_PAGE; ++i) p[i] = (uint8_t)("shizuku "[i % 8] + (rnd(97) == 0)); break;
    default: { unsigned n = rnd(VM_LZ_PAGE); for (i = 0; i < n; ++i) p[i] = (uint8_t)rnd(4); } break;
    }
}

int main(void)
{
    static uint16_t hash[VM_LZ_HASH];
    unsigned round, fitted = 0, refused = 0, damaged_ok = 0;
    for (round = 0; round < 40000; ++round) {
        uint8_t *page = malloc(VM_LZ_PAGE), *back = malloc(VM_LZ_PAGE);
        const unsigned kind = round % 7, cap = round % 3 ? 2048 : 16 + rnd(4200);
        uint8_t *out = malloc(cap);
        unsigned n;
        fill(page, kind);
        n = vm_lz_compress(page, out, cap, hash);
        assert(n <= cap);
        if (!n) ++refused;
        else {
            uint8_t *exact = malloc(n);                               /* reads past the stream are caught */
            memcpy(exact, out, n);
            memset(back, 0xa5, VM_LZ_PAGE);
            assert(!vm_lz_decompress(exact, n, back));
            assert(!memcmp(page, back, VM_LZ_PAGE));
            ++fitted;
            /* damaged streams: truncated, flipped, random */
            { unsigned cut = rnd(n); uint8_t *t = malloc(cut ? cut : 1); memcpy(t, exact, cut);
              damaged_ok += !vm_lz_decompress(t, cut, back); free(t); }
            exact[rnd(n)] ^= (uint8_t)(1u << rnd(8));
            damaged_ok += !vm_lz_decompress(exact, n, back);
            free(exact);
        }
        if (kind == 0 && cap >= 64) assert(n && n < 64);
        if (kind == 1 && cap <= 2048) assert(!n);
        free(out); free(page); free(back);
    }
    for (round = 0; round < 200000; ++round) {
        const unsigned n = rnd(64);
        uint8_t *in = malloc(n ? n : 1), *page = malloc(VM_LZ_PAGE);
        unsigned i;
        for (i = 0; i < n; ++i) in[i] = (uint8_t)(rnd(3) ? rnd(256) : 255);
        damaged_ok += !vm_lz_decompress(in, n, page);
        free(in); free(page);
    }
    printf("PASS: %u pages round trip, %u refused, %u damaged streams accepted as pages\n", fitted, refused, damaged_ok);
    return 0;
}
'''


def main():
    cc = shutil.which('clang') or shutil.which('gcc')
    if not cc:
        print('SKIP: no host C compiler')
        return 0
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / 'harness.c'
        src.write_text(HARNESS)
        exe = Path(tmp) / 'harness'
        subprocess.run([cc, '-O2', '-g', '-Wall', '-Wextra', '-Werror', '-fsanitize=address,undefined',
                        '-fno-sanitize-recover=all', '-I', str(KERNEL), str(src), str(KERNEL / 'vm_lz.c'), '-o', str(exe)],
                       check=True)
        return subprocess.run([str(exe)]).returncode


if __name__ == '__main__':
    sys.exit(main())
