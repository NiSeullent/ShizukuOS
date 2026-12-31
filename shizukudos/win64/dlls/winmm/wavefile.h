/* SPDX-License-Identifier: GPL-2.0-only
 * Bounded RIFF/WAVE parser used by winmm PlaySound. Pure function: no allocation, no OS calls, never reads outside
 * [buf, buf+len). Accepts PCM (8/16/24/32 bit) and 32-bit float, plain or WAVE_FORMAT_EXTENSIBLE, 1..8 channels,
 * 8000..192000 Hz. Input and data are capped at SHZ_WAV_MAX bytes. */
#ifndef SHZ_WAVEFILE_H
#define SHZ_WAVEFILE_H
#include <stdint.h>
#define SHZ_WAV_MAX (32u * 1024u * 1024u)
enum { SHZ_WAV_OK = 0, SHZ_WAV_E_PARAM, SHZ_WAV_E_TOOBIG, SHZ_WAV_E_RIFF, SHZ_WAV_E_CHUNK, SHZ_WAV_E_NOFMT, SHZ_WAV_E_FORMAT,
       SHZ_WAV_E_NODATA };
typedef struct {
    uint16_t channels, bits;
    uint32_t rate;
    uint32_t data_off, data_len;     /* data_len is a whole number of frames, > 0 */
    uint32_t format;                 /* SHZA_FMT_* (../../audio/shza_proto.h) */
} shz_wav_info;
int shz_wav_parse(const uint8_t *buf, uint32_t len, shz_wav_info *out);
#endif
