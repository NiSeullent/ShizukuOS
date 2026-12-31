/* SPDX-License-Identifier: GPL-2.0-only
 * Popion's drawing surface. Every coordinate is in the 960x540 logical playfield; the whole app is scaled to the
 * window (and to the screen in full screen) with even bars around it. gfx.c is the only file that draws pixels. */
#ifndef PG_GFX_H
#define PG_GFX_H
#include <windows.h>
#include <stdint.h>

enum { GX_REGULAR = 0, GX_SEMIBOLD = 1, GX_MEDIUM = 2, GX_BOLD = 3 };
enum { GX_LEFT = 0, GX_CENTER = 1, GX_RIGHT = 2, GX_WRAP = 4 };

int gx_begin(int client_w, int client_h);              /* sizes the canvas; 0 when there is no memory */
void gx_end(HDC dc);                                   /* shows the frame */
void gx_free(void);
void gx_to_logical(int x, int y, float *lx, float *ly);
void gx_shake(float dx, float dy);                     /* offsets everything drawn until the next gx_begin */

void gx_clear(uint32_t rgb);
void gx_rect(float x, float y, float w, float h, float r, uint32_t rgb, float a);
void gx_frame(float x, float y, float w, float h, float r, float width, uint32_t rgb, float a);
void gx_gradient(float x, float y, float w, float h, float r, uint32_t top, uint32_t bottom);
void gx_circle(float x, float y, float r, uint32_t rgb, float a);
void gx_ring(float x, float y, float r, float width, uint32_t rgb, float a);
void gx_line(float x0, float y0, float x1, float y1, float width, uint32_t rgb, float a);
void gx_poly(const float *xy, int points, uint32_t rgb, float a);
void gx_glow(float x, float y, float r, uint32_t rgb, float a);
void gx_dot(float x, float y, float size, uint32_t rgb, float a);        /* cheap, for particles and stars */
void gx_clip(float x, float y, float w, float h);                        /* gx_clip(0,0,0,0) removes it */
void gx_text(float x, float y, float w, float h, const WCHAR *s, int size, int weight, uint32_t rgb, int flags);
void gx_icon(const char *id, float x, float y, float size);

/* The shared file dialog; 1 when a program was chosen. */
int gx_pick_program(HWND owner, WCHAR *path, int cap);

#endif
