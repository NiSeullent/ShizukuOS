/* SPDX-License-Identifier: GPL-2.0-only
 * Portable DSP of the audio mixer: sample conversion, channel downmix, windowed-sinc resampling, gain ramps and a peak
 * limiter. No operating system calls and no libm, so it is tested on the build host (tests/h_u_audio_mix.c).
 * All mixing is interleaved stereo float, full scale 1.0. */
#ifndef SHZA_MIX_H
#define SHZA_MIX_H
#include <stdint.h>

#define SHZA_TAPS 32u                       /* filter length in input frames */
#define SHZA_PHASES 256u

double shza_sin(double x);                  /* |error| < 1e-9 for |x| < 1e6 */

/* frames source frames of `format` (shza_proto.h) with `channels` (1..8, Windows default order) to float with `out_ch`
 * channels: 2 for mono and stereo sources, 8 (FL FR FC LFE BL BR SL SR) to keep the places of multichannel ones. */
void shza_convert(float *dst, uint32_t out_ch, const void *src, uint32_t format, uint32_t channels, uint32_t frames);

typedef struct {
    double step;                            /* step the table was built for */
    float table[SHZA_PHASES + 1u][SHZA_TAPS];
} shza_filter;

void shza_filter_build(shza_filter *f, double step);

/* Resamples in[0..in_frames) (ch = 2 or 8 interleaved) into out[], starting at input time *pos (frames; the SHZA_TAPS/2 frames before it
 * must be valid history) and advancing by step per output frame. Without `drain` it stops when the filter would need
 * input that has not arrived; with it, missing future input counts as silence but *pos never passes in_frames.
 * Returns the number of output frames written (<= out_frames). step == 1 at an integral position is a plain copy. */
uint32_t shza_resample(const shza_filter *f, const float *in, uint32_t ch, uint32_t in_frames, double *pos, double step,
                       float *out, uint32_t out_frames, int drain);

/* bus(8 ch) += src(ch = 2 or 8) * gain, the gain moving linearly from (l0,r0) to (l1,r1) over the frames. Left speakers
 * take the left gain, right ones the right gain, centre and LFE their mean. Returns the peak added. */
float shza_add(float *bus, const float *src, uint32_t ch, uint32_t frames, float l0, float r0, float l1, float r1);

/* Keeps the mix inside full scale: the gain drops at once when a block would clip and recovers slowly. Writes s16. */
void shza_limit_s16(int16_t *out, const float *mix, uint32_t frames, float *gain);
#endif
