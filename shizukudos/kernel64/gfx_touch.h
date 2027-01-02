/* SPDX-License-Identifier: GPL-2.0-only
 * Kernel64 touch input (gfx_touch.c). */
#ifndef SHZ_GFX_TOUCH_H
#define SHZ_GFX_TOUCH_H
#include "gfx.h"
#include "../win64/include/shzgfx.h"

/* For touch screen drivers (thread context): one contact, in panel pixels (g_fb.phys_w x phys_h; rotation and scaling
 * are undone here); report down = 0 once when it lifts.
 * gin_touch_present tells applications that a touch screen exists (SM_DIGITIZER, SM_MAXIMUMTOUCHES). */
void gin_touch_report(uint32_t contact_id, int32_t x, int32_t y, int down);
/* The finger did not mean it (the screen was unplugged): no click comes of it. */
void gin_touch_cancel(uint32_t contact_id);
void gin_touch_present(int max_contacts);

/* For the rest of the window system (gfx_lock held). */
void gin_touch_tick(void);
void gin_touch_window_gone(uint64_t hwnd);
int gin_keyboard_present(void);                             /* gfx_input.c */
int32_t gin_touch_syscall(process_t *cur, gqueue_t *q, shz_input_t *in);

/* gfx_input.c: mouse input made from a touch (lock held). buttons: bit 0 left, bit 1 right. */
void gin_touch_mouse(int32_t x, int32_t y, uint32_t buttons);
void gin_inject_begin(process_t *who);                      /* gfx_input.c: InjectTouchInput */
void gin_inject_end(void);
#endif
