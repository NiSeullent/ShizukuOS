/* SPDX-License-Identifier: GPL-2.0-only */
#include "vm_lz.h"

#define MIN_MATCH 4u

static uint32_t read32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

/* Appends a length that overflowed its 4-bit field; returns 0 when `out` is full. */
static int put_length(uint8_t *out, unsigned cap, unsigned *o, unsigned len)
{
    for (; len >= 255; len -= 255) {
        if (*o >= cap) return 0;
        out[(*o)++] = 255;
    }
    if (*o >= cap) return 0;
    out[(*o)++] = (uint8_t)len;
    return 1;
}

static int put_sequence(uint8_t *out, unsigned cap, unsigned *o, const uint8_t *lit, unsigned nlit, unsigned distance,
                        unsigned match)
{
    const unsigned m = match ? match - MIN_MATCH : 0;
    unsigned i;
    if (*o >= cap) return 0;
    out[(*o)++] = (uint8_t)((nlit < 15 ? nlit : 15) << 4 | (m < 15 ? m : 15));
    if (nlit >= 15 && !put_length(out, cap, o, nlit - 15)) return 0;
    if (nlit > cap - *o) return 0;
    for (i = 0; i < nlit; ++i) out[(*o)++] = lit[i];
    if (!match) return 1;                       /* the last sequence is literals only */
    if (cap - *o < 2) return 0;
    out[(*o)++] = (uint8_t)distance;
    out[(*o)++] = (uint8_t)(distance >> 8);
    return m < 15 || put_length(out, cap, o, m - 15);
}

unsigned vm_lz_compress(const uint8_t *page, uint8_t *out, unsigned cap, uint16_t hash[VM_LZ_HASH])
{
    unsigned i = 0, anchor = 0, o = 0, h;
    for (h = 0; h < VM_LZ_HASH; ++h) hash[h] = 0;       /* position + 1 */
    while (i + MIN_MATCH <= VM_LZ_PAGE) {
        const uint32_t v = read32(page + i);
        unsigned cand, len;
        h = (v * 2654435761u) >> 21;                    /* 11 bits: VM_LZ_HASH entries */
        cand = hash[h];
        hash[h] = (uint16_t)(i + 1);
        if (!cand || read32(page + cand - 1) != v) { ++i; continue; }
        --cand;
        for (len = MIN_MATCH; i + len < VM_LZ_PAGE && page[cand + len] == page[i + len]; ++len) { }
        if (!put_sequence(out, cap, &o, page + anchor, i - anchor, i - cand, len)) return 0;
        i += len;
        anchor = i;
    }
    if (!put_sequence(out, cap, &o, page + anchor, VM_LZ_PAGE - anchor, 0, 0)) return 0;
    return o;
}

static int get_length(const uint8_t *in, unsigned n, unsigned *i, unsigned *len)
{
    uint8_t b;
    do {
        if (*i >= n || *len > VM_LZ_PAGE) return -1;
        b = in[(*i)++];
        *len += b;
    } while (b == 255);
    return 0;
}

int vm_lz_decompress(const uint8_t *in, unsigned n, uint8_t *page)
{
    unsigned i = 0, o = 0;
    while (i < n) {
        const unsigned token = in[i++];
        unsigned nlit = token >> 4, match = (token & 15), distance, k;
        if (nlit == 15 && get_length(in, n, &i, &nlit)) return -1;
        if (nlit > n - i || nlit > VM_LZ_PAGE - o) return -1;
        for (k = 0; k < nlit; ++k) page[o++] = in[i++];
        if (i == n) break;
        if (n - i < 2) return -1;
        distance = in[i] | (unsigned)in[i + 1] << 8;
        i += 2;
        if (match == 15 && get_length(in, n, &i, &match)) return -1;
        match += MIN_MATCH;
        if (!distance || distance > o || match > VM_LZ_PAGE - o) return -1;
        for (k = 0; k < match; ++k, ++o) page[o] = page[o - distance];     /* may overlap: byte by byte */
    }
    return o == VM_LZ_PAGE ? 0 : -1;
}
