/* SPDX-License-Identifier: GPL-2.0-only
 * SBC encoder for A2DP, from the codec description in the A2DP specification (appendix B). One configuration only:
 * 48 kHz, joint stereo, 16 blocks, 8 subbands, loudness allocation -- what the mixer delivers and every A2DP sink
 * must be able to play. */
#ifndef SHZ_BT_SBC_H
#define SHZ_BT_SBC_H
#include <stdint.h>

#define BT_SBC_SAMPLES 128                   /* per channel and frame */
#define BT_SBC_BITPOOL_MAX 53                /* "high quality": 328 kbit/s */
#define BT_SBC_FRAME_MAX 119

struct bt_sbc {
    float x[2][80];
};
/* Bytes of a frame at this bitpool. */
uint32_t bt_sbc_frame_length(uint32_t bitpool);
/* pcm: BT_SBC_SAMPLES interleaved stereo frames. Writes bt_sbc_frame_length(bitpool) bytes; bitpool 2..53. */
uint32_t bt_sbc_encode(struct bt_sbc *, const int16_t *pcm, uint32_t bitpool, uint8_t *out);
#endif
