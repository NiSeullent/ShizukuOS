/* SPDX-License-Identifier: GPL-2.0-only
 * User-mode side of the game controller slots (NtUserInput SHZ_IN_PADGET / SHZ_IN_PADRUMBLE, kernel64/pad.c) and the one
 * definition of how a controller looks through the older joystick APIs (dinput8.dll, winmm joy*): the layout Windows
 * gives an Xbox pad. X/Y is the left stick, Rx/Ry the right stick (down is positive), both triggers share the Z axis
 * (left raises it, right lowers it), the d-pad is the POV hat and there are ten buttons. */
#ifndef SHZ_PAD_H
#define SHZ_PAD_H
#include <stdint.h>
#include <string.h>
#include "shzgfx.h"

#define SHZ_PAD_BUTTONS 10u
#define SHZ_PAD_POV_CENTERED 0xFFFFFFFFu

static inline int32_t shz_pad_syscall(uint32_t op, unsigned slot, uint32_t b, uint32_t c, void *buf, uint32_t len)
{
    shz_input_t in;
    memset(&in, 0, sizeof in);
    in.op = op;
    in.a = slot; in.b = b; in.c = c;
    in.buf = (uint64_t)(uintptr_t)buf;
    in.buf_len = len;
    return NtUserInput(&in);
}

/* 1: a controller is in `slot` and *pad describes it. 0: none (or no display to own input); *pad is zeroed. */
static inline int shz_pad_read(unsigned slot, shz_pad_t *pad)
{
    memset(pad, 0, sizeof *pad);
    if (slot >= SHZ_PADS || shz_pad_syscall(SHZ_IN_PADGET, slot, 0, 0, pad, sizeof *pad) < 0) {
        memset(pad, 0, sizeof *pad);
        return 0;
    }
    return pad->connected != 0;
}

/* NTSTATUS of the request: STATUS_DEVICE_NOT_CONNECTED on an empty slot, STATUS_ACCESS_DENIED without input rights. */
static inline int32_t shz_pad_motors(unsigned slot, uint16_t low, uint16_t high)
{
    return shz_pad_syscall(SHZ_IN_PADRUMBLE, slot, low, high, 0, 0);
}

/* The axes on 0..65535. */
static inline uint32_t shz_pad_x(const shz_pad_t *p) { return (uint32_t)(p->lx + 32768); }
static inline uint32_t shz_pad_y(const shz_pad_t *p) { return (uint32_t)(32767 - p->ly); }
static inline uint32_t shz_pad_z(const shz_pad_t *p) { return (uint32_t)(32768 + ((int)p->left_trigger - p->right_trigger) * 128); }
static inline uint32_t shz_pad_rx(const shz_pad_t *p) { return (uint32_t)(p->rx + 32768); }
static inline uint32_t shz_pad_ry(const shz_pad_t *p) { return (uint32_t)(32767 - p->ry); }

/* Bit n = button n + 1: A, B, X, Y, left and right shoulder, Back, Start, left and right stick. */
static inline uint32_t shz_pad_buttons(const shz_pad_t *p)
{
    static const uint16_t bit[SHZ_PAD_BUTTONS] = {0x1000, 0x2000, 0x4000, 0x8000, 0x0100, 0x0200, 0x0020, 0x0010, 0x0040, 0x0080};
    uint32_t i, out = 0;
    for (i = 0; i < SHZ_PAD_BUTTONS; ++i)
        if (p->buttons & bit[i]) out |= 1u << i;
    return out;
}

/* The d-pad in hundredths of a degree clockwise from up, or SHZ_PAD_POV_CENTERED. */
static inline uint32_t shz_pad_pov(const shz_pad_t *p)
{
    const int up = (p->buttons & 1) != 0, down = (p->buttons & 2) != 0, left = (p->buttons & 4) != 0, right = (p->buttons & 8) != 0;
    const int x = right - left, y = up - down;
    if (!x && !y) return SHZ_PAD_POV_CENTERED;
    if (!x) return y > 0 ? 0u : 18000u;
    if (!y) return x > 0 ? 9000u : 27000u;
    return x > 0 ? (y > 0 ? 4500u : 13500u) : (y > 0 ? 31500u : 22500u);
}
#endif
