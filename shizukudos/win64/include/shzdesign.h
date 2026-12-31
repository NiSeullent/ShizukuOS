/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS design tokens: the one definition of the desktop's colours and depth, shared by the kernel compositor
 * (window frames and shadows), user32 (system colours) and the shell (theme dark variant). Integer constants only, so
 * the freestanding kernel can include it. Colours are 0x00RRGGBB and original to ShizukuOS. */
#ifndef SHZ_DESIGN_H
#define SHZ_DESIGN_H

/* ---- appearance flags: kept by the window manager, set by the desktop shell (NtUserWindowOp) ---- */
#define SHZ_LOOK_DARK    1u             /* dark palette for frames and system colours */
#define SHZ_LOOK_SHADOWS 2u             /* the composed desktop: shadows, rounded glass frames, window animations */
#define SHZ_LOOK_NO_GLASS 4u            /* reduce effects: glass is drawn as a plain tint, nothing is blurred */
#define SHZ_LOOK_NO_ANIM  8u            /* reduce effects: windows open, close and resize at once */
#define SHZ_LOOK_MASK    (SHZ_LOOK_DARK | SHZ_LOOK_SHADOWS | SHZ_LOOK_NO_GLASS | SHZ_LOOK_NO_ANIM)

/* ---- depth ---- */
#define SHZ_SHADOW_SIZE 20              /* how far the shadow reaches, in pixels */
#define SHZ_SHADOW_DROP 6               /* how far it is shifted down */
#define SHZ_SHADOW_ALPHA_ACTIVE 84u     /* strength next to the edge, of 256 */
#define SHZ_SHADOW_ALPHA_INACTIVE 44u
#define SHZ_POPUP_RADIUS 10             /* corner radius assumed for CS_DROPSHADOW pop-ups */

/* ---- palettes ----
 * Every colour has a light (SHZ_) and a dark (SHZ_DARK_) value under the same name. */
#define SHZ_ACCENT             0x000a6cf0u
#define SHZ_ACCENT_HOVER       0x002a80f5u
#define SHZ_ACCENT_DOWN        0x000858c8u
#define SHZ_ON_ACCENT          0x00ffffffu
#define SHZ_WINDOW             0x00ffffffu   /* content background */
#define SHZ_SURFACE            0x00f5f6f9u   /* toolbars, panels, dialog face */
#define SHZ_SIDEBAR            0x00eceef4u
#define SHZ_CARD               0x00ffffffu
#define SHZ_CONTROL            0x00ffffffu   /* push buttons, fields */
#define SHZ_CONTROL_HOVER      0x00f0f2f7u
#define SHZ_CONTROL_DOWN       0x00e2e5edu
#define SHZ_SELECT             0x00dbe9feu   /* soft selection behind text */
#define SHZ_BORDER             0x00d5d8e1u
#define SHZ_LINE               0x00e5e7edu
#define SHZ_TEXT               0x001d1e23u
#define SHZ_TEXT_DIM           0x00636772u
#define SHZ_TEXT_OFF           0x00a5a9b4u
#define SHZ_DANGER             0x00e5484du
#define SHZ_SUCCESS            0x002fa96au
#define SHZ_WARNING            0x00f5a524u

#define SHZ_DARK_ACCENT        0x003b93ffu
#define SHZ_DARK_ACCENT_HOVER  0x0058a5ffu
#define SHZ_DARK_ACCENT_DOWN   0x002479dbu
#define SHZ_DARK_ON_ACCENT     0x00ffffffu
#define SHZ_DARK_WINDOW        0x001e1e20u
#define SHZ_DARK_SURFACE       0x002a2a2du
#define SHZ_DARK_SIDEBAR       0x00252529u
#define SHZ_DARK_CARD          0x002c2c31u
#define SHZ_DARK_CONTROL       0x003a3a3eu
#define SHZ_DARK_CONTROL_HOVER 0x00424247u
#define SHZ_DARK_CONTROL_DOWN  0x0048484du
#define SHZ_DARK_SELECT        0x00213c63u
#define SHZ_DARK_BORDER        0x004a4a50u
#define SHZ_DARK_LINE          0x00404045u
#define SHZ_DARK_TEXT          0x00f2f2f4u
#define SHZ_DARK_TEXT_DIM      0x00a1a1a8u
#define SHZ_DARK_TEXT_OFF      0x006e6e75u
#define SHZ_DARK_DANGER        0x00ff6369u
#define SHZ_DARK_SUCCESS       0x0046c586u
#define SHZ_DARK_WARNING       0x00ffb84du
#define SHZ_DARK_CAPTION       0x002d2d30u
#define SHZ_DARK_CAPTION_OFF   0x00252528u
#define SHZ_DARK_DOT_OFF       0x004d4d52u

/* ---- window buttons ---- */
#define SHZ_DOT_CLOSE          0x00ff5f57u
#define SHZ_DOT_MINIMIZE       0x00febc2eu
#define SHZ_DOT_ZOOM           0x0028c840u

/* ---- liquid glass ----
 * A material is: the backdrop blurred by SHZ_GLASS_BLUR and saturated by SHZ_GLASS_SATURATION percent, then tinted
 * with TINT at ALPHA (of 255), then a 1px rim of white at RIM alpha along the top edge, fading down the sides. */
#define SHZ_GLASS_BLUR             28
#define SHZ_GLASS_SATURATION       180
#define SHZ_GLASS_RIM              170u
#define SHZ_GLASS_MENUBAR          0x00ffffffu
#define SHZ_GLASS_MENUBAR_ALPHA    112u
#define SHZ_GLASS_DOCK             0x00ffffffu
#define SHZ_GLASS_DOCK_ALPHA       84u
#define SHZ_GLASS_PANEL            0x00f4f6fbu      /* menus, popovers, control centre, launcher */
#define SHZ_GLASS_PANEL_ALPHA      168u
#define SHZ_GLASS_SIDEBAR          0x00eef1f8u
#define SHZ_GLASS_SIDEBAR_ALPHA    196u
#define SHZ_GLASS_TILE             0x00ffffffu      /* tiles and pill buttons laid on another material */
#define SHZ_GLASS_TILE_ALPHA       120u

#define SHZ_DARK_GLASS_RIM             64u
#define SHZ_DARK_GLASS_MENUBAR         0x00121216u
#define SHZ_DARK_GLASS_MENUBAR_ALPHA   112u
#define SHZ_DARK_GLASS_DOCK            0x00222229u
#define SHZ_DARK_GLASS_DOCK_ALPHA      104u
#define SHZ_DARK_GLASS_PANEL           0x00232329u
#define SHZ_DARK_GLASS_PANEL_ALPHA     176u
#define SHZ_DARK_GLASS_SIDEBAR         0x00212127u
#define SHZ_DARK_GLASS_SIDEBAR_ALPHA   200u
#define SHZ_DARK_GLASS_TILE            0x00ffffffu
#define SHZ_DARK_GLASS_TILE_ALPHA      30u

/* ---- corner radius (pixels at 96 dpi) ---- */
#define SHZ_RADIUS_DOCK     24
#define SHZ_RADIUS_PANEL    20
#define SHZ_RADIUS_WINDOW   14
#define SHZ_RADIUS_CARD     12
#define SHZ_RADIUS_CONTROL  8
#define SHZ_RADIUS_SMALL    6

/* ---- spacing ---- */
#define SHZ_SPACE_1 4
#define SHZ_SPACE_2 8
#define SHZ_SPACE_3 12
#define SHZ_SPACE_4 16
#define SHZ_SPACE_5 20
#define SHZ_SPACE_6 24
#define SHZ_SPACE_8 32

/* ---- type scale (pixel height; Pretendard) ---- */
#define SHZ_TYPE_CAPTION   11
#define SHZ_TYPE_FOOTNOTE  12
#define SHZ_TYPE_BODY      14
#define SHZ_TYPE_CALLOUT   15
#define SHZ_TYPE_TITLE3    17
#define SHZ_TYPE_TITLE2    21
#define SHZ_TYPE_TITLE1    27
#define SHZ_TYPE_DISPLAY   40

/* ---- sizes ---- */
#define SHZ_MENUBAR_HEIGHT    30
#define SHZ_TOOLBAR_HEIGHT    52
#define SHZ_CONTROL_HEIGHT    32
#define SHZ_ROW_HEIGHT        30
#define SHZ_SIDEBAR_WIDTH     200
#define SHZ_DOCK_ICON         52
#define SHZ_DOCK_ICON_MAX     84
#define SHZ_DESKTOP_ICON      56
#define SHZ_DESKTOP_CELL_W    96
#define SHZ_DESKTOP_CELL_H    100

/* ---- motion (milliseconds; easing is cubic-bezier with these control points, in percent) ---- */
#define SHZ_MOTION_FAST     120
#define SHZ_MOTION_NORMAL   200
#define SHZ_MOTION_SLOW     320
#define SHZ_EASE_X1         20
#define SHZ_EASE_Y1         80
#define SHZ_EASE_X2         20
#define SHZ_EASE_Y2         100
#define SHZ_SPRING_STIFFNESS 320
#define SHZ_SPRING_DAMPING   30

/* ---- assets in the system image ---- */
#define SHZ_ICON_DIR  "C:\\SHZ\\ICONS\\"    /* <id>_<32|64|128|256>.png, straight alpha */
#define SHZ_WALL_DIR  "C:\\SHZ\\WALL\\"     /* <name>-<light|dark>.jpg, 2560x1600; default "drop" */
#define SHZ_FONT_DIR  "C:\\SHZ\\FONTS\\"    /* Pretendard-<Regular|Medium|SemiBold|Bold>.otf */

#endif
