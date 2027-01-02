/* SPDX-License-Identifier: GPL-2.0-only
 * Host side of smb_port.h for the tests: calloc/free, and either /dev/urandom or (fuzzer) a repeatable generator. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../smb_port.h"

static uint64_t det_state;
static int deterministic;

void *smb_alloc(size_t n) { return calloc(1, n ? n : 1); }
void smb_free(void *p) { free(p); }
void *smb_mbed_calloc(size_t a, size_t b) { return calloc(a, b); }
void smb_mbed_free(void *p) { free(p); }
int smb_random(void *p, size_t n)
{
    uint8_t *b = (uint8_t *)p;
    if (deterministic) {
        size_t i;
        for (i = 0; i < n; ++i) { det_state = det_state * 6364136223846793005ull + 1442695040888963407ull; b[i] = (uint8_t)(det_state >> 56); }
        return 0;
    }
    {
        FILE *f = fopen("/dev/urandom", "rb");
        const int ok = f && fread(p, 1, n, f) == n;
        if (f) fclose(f);
        return !ok;
    }
}

static inline uint16_t *u16(const char *s)          /* test strings: ASCII plus BMP through UTF-8 */
{
    size_t n = 0;
    uint16_t *w = (uint16_t *)calloc(strlen(s) + 1, 2);
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        unsigned c = *p++;
        if (c >= 0xe0) { c = (c & 15) << 12; c |= (*p++ & 63u) << 6; c |= *p++ & 63u; }
        else if (c >= 0xc0) { c = (c & 31) << 6; c |= *p++ & 63u; }
        w[n++] = (uint16_t)c;
    }
    return w;
}
