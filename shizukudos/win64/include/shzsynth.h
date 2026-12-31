/* SPDX-License-Identifier: GPL-2.0-only
 * shzsynth.dll: the General MIDI SoundFont synthesizer (TinySoundFont) behind winmm's midiOut, midiStream and the MCI
 * sequencer. 32-bit float stereo. One object is one synthesizer with 16 channels; calls on one object must be serialised
 * by the caller. All objects share the loaded SoundFont. */
#ifndef SHZSYNTH_H
#define SHZSYNTH_H
#include <windows.h>
#include <stdint.h>

#define SHZSYNTH_DEFAULT_FONT L"C:\\SHZ\\MEDIA\\gm.sf2"
#define SHZSYNTH_API __declspec(dllimport)
#ifdef BUILDING_SHZSYNTH
#undef SHZSYNTH_API
#define SHZSYNTH_API __declspec(dllexport)
#endif

typedef struct shzsynth shzsynth;

/* NULL when the SoundFont cannot be loaded. */
SHZSYNTH_API shzsynth *WINAPI ShzSynthOpen(const wchar_t *soundfont, uint32_t rate);
SHZSYNTH_API void WINAPI ShzSynthClose(shzsynth *s);
/* A short message as in midiOutShortMsg: status | data1 << 8 | data2 << 16. */
SHZSYNTH_API void WINAPI ShzSynthMessage(shzsynth *s, uint32_t msg);
/* A complete system exclusive message, F0 included: GM and GS reset and master volume are obeyed. */
SHZSYNTH_API void WINAPI ShzSynthSysex(shzsynth *s, const uint8_t *data, uint32_t length);
/* All sound off and every channel back to its General MIDI defaults (channel 10 plays drums). */
SHZSYNTH_API void WINAPI ShzSynthReset(shzsynth *s);
/* Releases every held note (they fade as their instruments do). */
SHZSYNTH_API void WINAPI ShzSynthNotesOff(shzsynth *s);
SHZSYNTH_API void WINAPI ShzSynthRender(shzsynth *s, float *stereo, uint32_t frames);
SHZSYNTH_API uint32_t WINAPI ShzSynthVoices(shzsynth *s);
#endif
