/* SPDX-License-Identifier: GPL-2.0-only
 * Byte order and small memory helpers of the WLAN service. Freestanding: only memcpy/memset/memcmp/strlen. */
#ifndef SHZ_WLAN_UTIL_H
#define SHZ_WLAN_UTIL_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static inline uint16_t wl_le16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
static inline uint16_t wl_be16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static inline uint32_t wl_be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static inline uint64_t wl_be64(const uint8_t *p) { return (uint64_t)wl_be32(p) << 32 | wl_be32(p + 4); }
static inline void wl_put_le16(uint8_t *p, unsigned v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static inline void wl_put_be16(uint8_t *p, unsigned v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static inline void wl_put_be32(uint8_t *p, uint32_t v) { wl_put_be16(p, v >> 16); wl_put_be16(p + 2, v & 0xffff); }
static inline void wl_put_be64(uint8_t *p, uint64_t v) { wl_put_be32(p, (uint32_t)(v >> 32)); wl_put_be32(p + 4, (uint32_t)v); }

/* Wipe key material: the volatile pointer keeps the compiler from dropping the writes. */
static inline void wl_wipe(void *p, size_t n)
{
    volatile uint8_t *v = p;
    while (n--) *v++ = 0;
}

/* Constant-time comparison (MICs, confirms, key identity): the run time depends on n only. */
static inline int wl_ct_equal(const void *a, const void *b, size_t n)
{
    const volatile uint8_t *x = a, *y = b;
    unsigned d = 0;
    while (n--) d |= (unsigned)(*x++ ^ *y++);
    return d == 0;
}

/* Bounded copy of a C string; returns 0 when it did not fit (dst is then empty). */
static inline int wl_copy_str(char *dst, size_t cap, const char *src)
{
    const size_t n = strlen(src);
    if (n >= cap) { if (cap) dst[0] = 0; return 0; }
    memcpy(dst, src, n + 1);
    return 1;
}
#endif
