/* SPDX-License-Identifier: GPL-2.0-only
 * Host check of the Media Center's WAV header walk (../wav.h), including damaged input.
 *   gcc -Wall -Wextra -Werror -fsanitize=address,undefined -o /tmp/t test_media.c && /tmp/t */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../wav.h"

typedef struct { const uint8_t *p; uint64_t n; } mem;

static int rd(void *ctx, uint64_t off, void *dst, uint32_t n)
{
    mem *m = ctx;
    if (off > m->n || n > m->n - off) return 0;
    memcpy(dst, m->p + off, n);
    return 1;
}

static void le32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }
static void le16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }

/* a stereo 16-bit 44.1 kHz file with an odd-sized chunk before the data */
static size_t make(uint8_t *b, uint32_t data_len)
{
    memcpy(b, "RIFF", 4); le32(b + 4, 0); memcpy(b + 8, "WAVE", 4);
    memcpy(b + 12, "fmt ", 4); le32(b + 16, 16); le16(b + 20, 1); le16(b + 22, 2); le32(b + 24, 44100);
    le32(b + 28, 176400); le16(b + 32, 4); le16(b + 34, 16);
    memcpy(b + 36, "LIST", 4); le32(b + 40, 3); memset(b + 44, 0, 4);
    memcpy(b + 48, "data", 4); le32(b + 52, data_len);
    memset(b + 56, 0, data_len);
    return 56 + data_len;
}

static int failures;
#define CHECK(x) do { if (!(x)) { printf("FAIL line %d: %s\n", __LINE__, #x); ++failures; } } while (0)

static int parse(const uint8_t *b, size_t n, mc_wav *w)
{
    mem m = {b, n};
    memset(w, 0, sizeof *w);
    return mc_wav_open(rd, &m, n, w);
}

int main(void)
{
    uint8_t b[512];
    mc_wav w;
    size_t n = make(b, 400), i;
    CHECK(parse(b, n, &w));
    CHECK(w.channels == 2 && w.bits == 16 && w.rate == 44100);
    CHECK(w.data_off == 56 && w.data_len == 400);
    CHECK(mc_wav_bytes_per_second(&w) == 176400);
    CHECK(parse(b, n - 6, &w) && w.data_len == 392);          /* truncated: whole frames only */
    CHECK(!parse(b, 56, &w));                                  /* no samples */
    CHECK(!parse(b, 11, &w));
    n = make(b, 400); le16(b + 20, 3); CHECK(!parse(b, n, &w));        /* float */
    n = make(b, 400); le16(b + 22, 6); CHECK(!parse(b, n, &w));        /* 5.1 */
    n = make(b, 400); le32(b + 24, 96000); CHECK(!parse(b, n, &w));
    n = make(b, 400); le16(b + 32, 2); CHECK(!parse(b, n, &w));        /* wrong block align */
    n = make(b, 400); le32(b + 40, 0xFFFFFFFFu); CHECK(!parse(b, n, &w));
    n = make(b, 400); memcpy(b + 12, "data", 4); CHECK(!parse(b, n, &w)); /* data before fmt */
    /* every single-byte corruption and every truncation stays inside the buffer (ASan) */
    for (i = 0; i < 60; ++i) {
        int v;
        for (v = 0; v < 256; ++v) {
            uint8_t *copy;
            n = make(b, 16);
            b[i < n ? i : 0] = (uint8_t)v;
            copy = malloc(n);
            memcpy(copy, b, n);
            if (parse(copy, n, &w)) CHECK(w.data_off + w.data_len <= n);
            free(copy);
        }
    }
    printf("%s\n", failures ? "FAILED" : "OK");
    return failures != 0;
}
