/* SPDX-License-Identifier: GPL-2.0-only
 * Sound processing of the mixer ("Shizuku Sound"): surround rendering (speakers, or headphones with head-related transfer
 * functions), graphic and parametric equaliser, correction filters, bass/treble/dialogue enhancement, loudness levelling,
 * night-mode compression, balance and mono. 48 kHz, portable, no libm; measured by tests/h_u_audio_fx.c. */
#ifndef SHZA_FX_H
#define SHZA_FX_H
#include <stdint.h>
#include "shza_proto.h"                     /* shza_fx_params */

#define SHZA_BUS 8u                         /* FL FR FC LFE BL BR SL SR */
#define SHZA_FX_BLOCK 480u                  /* largest block shza_fx_process takes */
#define SHZA_HRTF_TAPS 128u

typedef struct { double b0, b1, b2, a1, a2, z1[2], z2[2]; } shza_biquad;

typedef struct {
    shza_fx_params p;
    shza_biquad eq[SHZA_EQ_BANDS], peq[SHZA_PEQ_BANDS];
    shza_biquad bass, treble, harm_lo, harm_hi, harm_bp, voice, k1, k2;
    uint32_t peq_count;
    double loud_ms, level_gain, comp_env;
    float hist[SHZA_BUS][SHZA_HRTF_TAPS];  /* FIR history per speaker */
    float delay[512];                       /* surround decorrelation for the stereo upmix */
    uint32_t delay_at;
    uint32_t tail;                          /* frames of HRTF tail still to emit after the last input */
} shza_fx;

void shza_fx_defaults(shza_fx_params *p);
/* 1 when the settings change nothing for stereo material. */
int shza_fx_neutral(const shza_fx_params *p);
/* Takes new settings, keeping filter states so that a running stream does not click more than the change itself. */
void shza_fx_set(shza_fx *fx, const shza_fx_params *p);
/* bus[frames * SHZA_BUS] -> out[frames * 2]. multichannel: the bus carries more than FL/FR. */
void shza_fx_process(shza_fx *fx, const float *bus, float *out, uint32_t frames, int multichannel);
#endif
