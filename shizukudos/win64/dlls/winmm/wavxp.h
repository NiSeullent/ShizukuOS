/* SPDX-License-Identifier: GPL-2.0-only
 * Shared by winmm's sound code: the audio service client (win64/audio/shza_client.h) and the worker-module lifetime. */
#ifndef SHZ_WAVXP_H
#define SHZ_WAVXP_H
#include "nt.h"
#define _WINMM_
#include <mmsystem.h>
#ifndef WAVE_FORMAT_EXTENSIBLE
#define WAVE_FORMAT_EXTENSIBLE 0xFFFE
#endif
#include "../../audio/shza_client.h"

MMRESULT xp_open_error(void);                       /* why shza_open just failed, as an MMRESULT */
/* The WAVEFORMATEX as the service's format (wavout.c); WAVERR_BADFORMAT when it cannot be played or recorded. */
MMRESULT shz_wave_format(const WAVEFORMATEX *f, unsigned *format, unsigned *ch, unsigned *rate);
/* Worker module lifetime. xp_modref takes one real loader reference on this image (GetModuleHandleExW, refcounted, not
 * pinned); a worker thread that runs this DLL's code owns exactly one and must end with xp_modexit(m), which is
 * FreeLibraryAndExitThread: the reference is dropped from kernel32 code, so the image can only be unmapped after the thread
 * has left it. As long as a worker lives the image cannot reach DLL_PROCESS_DETACH, so DllMain never has to wait for a
 * worker (the wait would deadlock with the thread-exit path that takes the loader lock). */
HMODULE xp_modref(void);
void xp_modunref(HMODULE m);                        /* failure path before the thread ran */
void __attribute__((noreturn)) xp_modexit(HMODULE m);
#endif
