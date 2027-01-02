/* SPDX-License-Identifier: GPL-2.0-only
 * The MIDI ports of USB devices (kernel64/midi.c) as winmm devices: all of midiIn*, and the output ports that follow
 * the synthesizer among midiOut's devices (midi.c hands their calls over). */
#ifndef SHZ_WINMM_MIDIPORT_H
#define SHZ_WINMM_MIDIPORT_H
#include <windows.h>
#include <mmsystem.h>
#include <stdint.h>

uint32_t shz_port_out_count(void);
int shz_port_out_is(const void *handle);                /* an open output port */
/* `index` counts output ports only; `handle` non-null asks about an open one instead. */
MMRESULT shz_port_out_caps(uint32_t index, const void *handle, void *out, UINT cb, int wide);
MMRESULT shz_port_out_open(HMIDIOUT *out, uint32_t index, DWORD_PTR cb, DWORD_PTR inst, DWORD cbtype);
MMRESULT shz_port_out_close(HMIDIOUT h);
MMRESULT shz_port_out_short(HMIDIOUT h, DWORD msg);
MMRESULT shz_port_out_long(HMIDIOUT h, LPMIDIHDR hdr, UINT cb);
MMRESULT shz_port_out_reset(HMIDIOUT h);
MMRESULT shz_port_out_index(HMIDIOUT h, uint32_t *index);

void shz_midiport_attach(void);

#endif
