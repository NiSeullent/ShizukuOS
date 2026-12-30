/* SPDX-License-Identifier: GPL-2.0-only
 * Kernel64 game controller slots: the transport-independent table behind NtUserInput SHZ_IN_PADGET/PADRUMBLE (ABI:
 * ../win64/include/shzgfx.h). A transport driver (USB today; Bluetooth uses the same four calls) attaches a controller,
 * publishes states in XInput's layout, polls for rumble changes and detaches it. Driver calls take gfx_lock and are
 * made from thread context without it held.
 */
#ifndef K64_PAD_H
#define K64_PAD_H
#include "gfx.h"
/* Returns the slot (0..SHZ_PADS-1) or -1 when all are taken. */
int k64_pad_attach(uint16_t vendor, uint16_t product, uint8_t type, int can_rumble);
/* Only buttons, triggers and sticks of `state` are read. */
void k64_pad_report(int slot, const shz_pad_t *state);
void k64_pad_detach(int slot);
/* 1 when the wanted motor speeds changed since the previous call. */
int k64_pad_rumble(int slot, uint16_t *low, uint16_t *high);
/* gfx_input.c, gfx_lock held: the two syscall operations. */
int32_t k64_pad_syscall(process_t *cur, shz_input_t *in);
#endif
