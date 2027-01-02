/* SPDX-License-Identifier: GPL-2.0-only
 * Page compressor for the memory compressor (vm_swap.c). Pure functions with no kernel dependencies, so the host test
 * fuzzes them (tests/test_k64_vm_lz.py). The stream is a byte-oriented LZ with the usual token layout: a byte holding the
 * literal count and the match length, extra length bytes of 255, the literals, then a 16-bit match distance. */
#ifndef K64_VM_LZ_H
#define K64_VM_LZ_H
#include <stdint.h>

#define VM_LZ_PAGE 4096u
#define VM_LZ_HASH 2048u

/* Compresses one page into at most `cap` bytes; 0 when it does not fit. `hash` is caller scratch. */
unsigned vm_lz_compress(const uint8_t *page, uint8_t *out, unsigned cap, uint16_t hash[VM_LZ_HASH]);
/* Restores exactly one page from `n` bytes; 0 on success, -1 on a malformed stream (never writes outside `page`). */
int vm_lz_decompress(const uint8_t *in, unsigned n, uint8_t *page);
#endif
