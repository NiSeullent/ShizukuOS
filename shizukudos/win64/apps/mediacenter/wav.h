/* SPDX-License-Identifier: GPL-2.0-only
 * RIFF/WAVE PCM header walk for the Media Center player. Pure: the caller supplies a positioned read, so the same code
 * streams a file of any size and is checked on the host (tests/test_media.c). Accepts exactly what waveOutOpen accepts
 * here: PCM 8/16 bit, 1/2 channels, 11025/22050/44100/48000 Hz. */
#ifndef MC_WAV_H
#define MC_WAV_H
#include <stdint.h>

typedef struct mc_wav {
    uint16_t channels, bits;
    uint32_t rate;
    uint64_t data_off, data_len;   /* data_len is clipped to the file and to whole frames */
} mc_wav;

/* reads n bytes at off; returns 1 only when all n bytes were read */
typedef int (*mc_read_at)(void *ctx, uint64_t off, void *dst, uint32_t n);

static inline uint32_t mc_le32(const uint8_t *p) { return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static inline uint16_t mc_le16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
static inline int mc_tag(const uint8_t *p, const char *t) { return p[0] == t[0] && p[1] == t[1] && p[2] == t[2] && p[3] == t[3]; }

static inline int mc_wav_open(mc_read_at rd, void *ctx, uint64_t size, mc_wav *w)
{
    uint8_t h[16];
    uint64_t pos = 12;
    int fmt = 0, chunks;
    if (size < 12 || !rd(ctx, 0, h, 12) || !mc_tag(h, "RIFF") || !mc_tag(h + 8, "WAVE")) return 0;
    for (chunks = 0; chunks < 64 && pos + 8 <= size; ++chunks) {
        uint64_t len, body = pos + 8;
        if (!rd(ctx, pos, h, 8)) return 0;
        len = mc_le32(h + 4);
        if (mc_tag(h, "fmt ")) {
            if (len < 16 || body + 16 > size || !rd(ctx, body, h, 16)) return 0;
            w->channels = mc_le16(h + 2);
            w->rate = mc_le32(h + 4);
            w->bits = mc_le16(h + 14);
            if (mc_le16(h) != 1 || w->channels < 1 || w->channels > 2 || (w->bits != 8 && w->bits != 16)) return 0;
            if (w->rate != 11025 && w->rate != 22050 && w->rate != 44100 && w->rate != 48000) return 0;
            if (mc_le16(h + 12) != w->channels * (w->bits / 8)) return 0;
            fmt = 1;
        } else if (mc_tag(h, "data")) {
            if (!fmt) return 0;
            if (len > size - body) len = size - body;           /* a truncated file plays what it has */
            w->data_off = body;
            w->data_len = len - len % (w->channels * (w->bits / 8));
            return w->data_len != 0;
        }
        pos = body + len + (len & 1);
    }
    return 0;
}

static inline uint32_t mc_wav_bytes_per_second(const mc_wav *w) { return w->rate * w->channels * (w->bits / 8u); }
#endif
