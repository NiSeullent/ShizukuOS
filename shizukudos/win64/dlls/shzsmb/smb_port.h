/* SPDX-License-Identifier: GPL-2.0-only
 * Shared helpers of the SMB2/3 client core. The core (smb_crypto.c, ntlm.c, smb2.c, srvsvc.c) is portable C: the DLL builds
 * it for ShizukuOS, host_tests/ builds the same files natively. Everything that comes from the server is read through the
 * bounds-checked helpers below; nothing casts a wire pointer to a structure.
 */
#ifndef SMB_PORT_H
#define SMB_PORT_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>

void *smb_alloc(size_t n);                  /* zeroed; 0 on failure (provided by the platform layer) */
void smb_free(void *p);
int smb_random(void *p, size_t n);          /* 0 on success; there is no fallback source */

static inline uint16_t smb_le16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
static inline uint32_t smb_le32(const uint8_t *p) { return (uint32_t)smb_le16(p) | (uint32_t)smb_le16(p + 2) << 16; }
static inline uint64_t smb_le64(const uint8_t *p) { return (uint64_t)smb_le32(p) | (uint64_t)smb_le32(p + 4) << 32; }
static inline void smb_p16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static inline void smb_p32(uint8_t *p, uint32_t v) { smb_p16(p, (uint16_t)v); smb_p16(p + 2, (uint16_t)(v >> 16)); }
static inline void smb_p64(uint8_t *p, uint64_t v) { smb_p32(p, (uint32_t)v); smb_p32(p + 4, (uint32_t)(v >> 32)); }

/* 1 if [off, off+len) lies inside a buffer of n bytes; no overflow for any input. */
static inline int smb_in(size_t n, size_t off, size_t len) { return off <= n && len <= n - off; }

static inline void smb_wipe(void *p, size_t n)
{
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

/* constant time: 0 when equal */
static inline int smb_diff(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t d = 0;
    size_t i;
    for (i = 0; i < n; ++i) d |= (uint8_t)(a[i] ^ b[i]);
    return d;
}

static inline size_t smb_wlen(const uint16_t *s) { size_t n = 0; while (s[n]) ++n; return n; }
#endif
