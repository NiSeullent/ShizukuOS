/* SPDX-License-Identifier: GPL-2.0-only
 * Portable processing of recorded audio: the microphone arrives as 48 kHz stereo signed 16-bit; a recording program
 * asks for its own format and, if it wants, noise suppression. No operating system calls and no libm, so it is tested
 * on the build host (tests/h_u_audio_cap.c). */
#ifndef SHZA_CAP_H
#define SHZA_CAP_H
#include <stdint.h>
#include "shza_mix.h"

#define SHZA_DN_N 512u                      /* analysis window, 10.7 ms at 48 kHz */
#define SHZA_DN_HOP (SHZA_DN_N / 2u)

/* Noise suppression by spectral gain: each bin of the short-time spectrum is turned down towards the floor when it
 * holds no more than the background noise, which is followed continuously. Adds SHZA_DN_N frames of delay. */
typedef struct {
    float window[SHZA_DN_N], tw_re[SHZA_DN_N / 2u], tw_im[SHZA_DN_N / 2u];
    float in[SHZA_DN_N * 2u], out[SHZA_DN_N * 2u];          /* stereo: sliding input, overlap-add output */
    float power[SHZA_DN_N / 2u + 1u], track[SHZA_DN_N / 2u + 1u], noise[SHZA_DN_N / 2u + 1u], gain[SHZA_DN_N / 2u + 1u];
    uint32_t fill, frames;                                  /* new frames in the window, windows processed */
    float ready[SHZA_DN_HOP * 2u];                          /* processed output not yet taken */
    uint32_t ready_pos;
} shza_denoise;

void shza_denoise_init(shza_denoise *d);
/* In place over `frames` interleaved stereo frames (the output lags the input by SHZA_DN_N frames). */
void shza_denoise_run(shza_denoise *d, float *stereo, uint32_t frames);

/* Turns 48 kHz stereo s16 into the format a program asked for. */
#define SHZA_CAPCONV_BLOCK 480u
typedef struct {
    uint32_t format, channels, rate, block_align;
    int denoise;
    double step, pos;                                       /* input frames per output frame; next output time */
    shza_filter filter;
    float hist[(SHZA_CAPCONV_BLOCK + SHZA_TAPS + 4u) * 2u]; /* resampler input */
    uint32_t count;
    shza_denoise dn;
} shza_capconv;

/* 1 when the format can be produced (channels 1..2, rate 8000..192000, SHZA_FMT_*). */
int shza_capconv_init(shza_capconv *c, uint32_t format, uint32_t channels, uint32_t rate, int denoise);
/* Converts up to in_frames input frames into at most out_frames frames at out; *taken gets the input consumed.
 * Returns the frames written. Call again while it returns out_frames. */
uint32_t shza_capconv_run(shza_capconv *c, const int16_t *in, uint32_t in_frames, uint32_t *taken, void *out,
                          uint32_t out_frames);
#endif
