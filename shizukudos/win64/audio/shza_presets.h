/* SPDX-License-Identifier: GPL-2.0-only
 * Ready-made sound settings and the import of headphone correction files. Portable (tests/h_u_audio_presets.c). */
#ifndef SHZA_PRESETS_H
#define SHZA_PRESETS_H
#include <stddef.h>
#include "shza_proto.h"

#define SHZA_PRESETS 8u
#define SHZA_CORRECTION_MAX (64u * 1024u)       /* bytes of a correction file */

/* A short stable key ("flat", "music", ...) and the name shown to the user (UTF-16). NULL past the end. */
const char *shza_preset_key(unsigned i);
const uint16_t *shza_preset_name(unsigned i);
/* Sets the tone controls (equaliser, bass, treble, dialogue, levelling, night, preamp) of *p. Output-related choices
 * (spatial mode, correction filters, balance, mono, A/B) are kept. 0 if there is no such preset. */
int shza_preset_apply(unsigned i, shza_fx_params *p);
/* A parametric correction file as AutoEq and Equalizer APO write it ("Preamp: -6 dB", "Filter 1: ON PK Fc 105 Hz
 * Gain 6.5 dB Q 0.70"): replaces the parametric bands and the preamp of *p. Returns the number of bands taken (at most
 * SHZA_PEQ_BANDS), or -1 when the text has none; *p is unchanged then. The text is untrusted. */
int shza_correction_parse(const char *text, size_t length, shza_fx_params *p);
#endif
