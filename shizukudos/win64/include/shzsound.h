/* SPDX-License-Identifier: GPL-2.0-only
 * shzsound.dll: the sound settings of ShizukuOS for programs such as the Sound Manager (SHZSNDMGR.EXE) and Settings:
 * master volume, microphone level and mute, output device, per-program volumes, sound processing ("Shizuku Sound") and its presets. Volumes are
 * percent (0..100). Every call may be used with Get-/LoadLibrary; none shows a window. */
#ifndef SHZSOUND_H
#define SHZSOUND_H
#include <windows.h>
#include <stdint.h>
#include "../audio/shza_proto.h"            /* shza_fx_params */

#define SHZSOUND_API __declspec(dllimport)
#ifdef BUILDING_SHZSOUND
#undef SHZSOUND_API
#define SHZSOUND_API __declspec(dllexport)
#endif

typedef struct { uint32_t pid, volume, muted, peak; WCHAR name[SHZA_NAME_CHARS]; } shzsound_app;
typedef struct { uint32_t id, selected; WCHAR name[SHZA_NAME_CHARS]; } shzsound_output;

SHZSOUND_API BOOL WINAPI ShzSoundPresent(void);
/* The device's own volume (kept by the kernel for the running system). Setting needs a signed-in user. */
SHZSOUND_API BOOL WINAPI ShzSoundGetMaster(uint32_t *percent, BOOL *muted);
SHZSOUND_API BOOL WINAPI ShzSoundSetMaster(uint32_t percent, BOOL muted);
/* The microphone: level in percent (100 = as recorded, up to 800) and the privacy mute that turns every recording into
 * silence. FALSE when there is no microphone; in_use: a program is recording now. Setting needs a signed-in user. */
SHZSOUND_API BOOL WINAPI ShzSoundGetMic(uint32_t *percent, BOOL *muted, BOOL *in_use);
SHZSOUND_API BOOL WINAPI ShzSoundSetMic(uint32_t percent, BOOL muted);
SHZSOUND_API uint32_t WINAPI ShzSoundApps(shzsound_app *out, uint32_t max);
SHZSOUND_API BOOL WINAPI ShzSoundSetApp(uint32_t pid, uint32_t percent, BOOL muted);
SHZSOUND_API void WINAPI ShzSoundMeter(uint32_t *left, uint32_t *right);
SHZSOUND_API uint32_t WINAPI ShzSoundOutputs(shzsound_output *out, uint32_t max);
SHZSOUND_API BOOL WINAPI ShzSoundSelectOutput(uint32_t id);
/* Sound processing of the output in use; setting also saves it as that output's profile of this user. */
SHZSOUND_API BOOL WINAPI ShzSoundGetEffects(shza_fx_params *p);
SHZSOUND_API BOOL WINAPI ShzSoundSetEffects(const shza_fx_params *p);
SHZSOUND_API uint32_t WINAPI ShzSoundPresetCount(void);
SHZSOUND_API const WCHAR *WINAPI ShzSoundPresetName(uint32_t index);
SHZSOUND_API BOOL WINAPI ShzSoundApplyPreset(uint32_t index);
/* A headphone correction file (AutoEq / Equalizer APO text). Returns the bands taken, -1 when it has none. */
SHZSOUND_API int WINAPI ShzSoundImportCorrection(const WCHAR *path);
SHZSOUND_API BOOL WINAPI ShzSoundClearCorrection(void);
#endif
