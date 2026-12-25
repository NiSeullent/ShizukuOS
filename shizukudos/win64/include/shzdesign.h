/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS design tokens: the one definition of the desktop's colours and depth, shared by the kernel compositor
 * (window frames and shadows), user32 (system colours) and the shell (theme dark variant). Integer constants only, so
 * the freestanding kernel can include it. Colours are 0x00RRGGBB and original to ShizukuOS. */
#ifndef SHZ_DESIGN_H
#define SHZ_DESIGN_H

/* ---- appearance flags: kept by the window manager, set by the desktop shell (NtUserWindowOp) ---- */
#define SHZ_LOOK_DARK    1u             /* dark palette for frames and system colours */
#define SHZ_LOOK_SHADOWS 2u             /* drop shadows under top-level windows and pop-ups */
#define SHZ_LOOK_MASK    (SHZ_LOOK_DARK | SHZ_LOOK_SHADOWS)

/* ---- depth ---- */
#define SHZ_SHADOW_SIZE 20              /* how far the shadow reaches, in pixels */
#define SHZ_SHADOW_DROP 6               /* how far it is shifted down */
#define SHZ_SHADOW_ALPHA_ACTIVE 84u     /* strength next to the edge, of 256 */
#define SHZ_SHADOW_ALPHA_INACTIVE 44u
#define SHZ_POPUP_RADIUS 10             /* corner radius assumed for CS_DROPSHADOW pop-ups */

/* ---- palettes ---- */
#define SHZ_ACCENT        0x000a64d2u
#define SHZ_DARK_ACCENT   0x000a84ffu

#define SHZ_DARK_WINDOW        0x001e1e20u   /* content background */
#define SHZ_DARK_SURFACE       0x002a2a2du   /* bars, panels, dialog face */
#define SHZ_DARK_CONTROL       0x003a3a3eu   /* push buttons */
#define SHZ_DARK_CONTROL_DOWN  0x0048484du
#define SHZ_DARK_BORDER        0x004a4a50u
#define SHZ_DARK_LINE          0x00404045u
#define SHZ_DARK_TEXT          0x00f2f2f4u
#define SHZ_DARK_TEXT_DIM      0x00a1a1a8u
#define SHZ_DARK_TEXT_OFF      0x006e6e75u
#define SHZ_DARK_CAPTION       0x002d2d30u
#define SHZ_DARK_CAPTION_OFF   0x00252528u
#define SHZ_DARK_DOT_OFF       0x004d4d52u

#endif
