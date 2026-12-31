/* SPDX-License-Identifier: GPL-2.0-only
 * The desktop theme while it runs: what the window manager keeps and hands to user32 and the applications. The desktop
 * shell sets it (NtUserWindowOp, SHZ_WOP_SET_THEME); everyone may read it. It holds numbers only. Theme files are parsed
 * and checked in user space (shell/crates/theme), which turns them into this structure. Freestanding, so the kernel can
 * include it. ShizukuOS's own colours; nothing here comes from another system's assets.
 *
 * ABI: size and version first. A change of layout raises SHZ_THEME_VERSION. shell/crates/theme writes the same bytes. */
#ifndef SHZ_THEME_H
#define SHZ_THEME_H
#include <stdint.h>
#include "shzdesign.h"

#define SHZ_THEME_VERSION 1u

#define SHZ_BTN_LEFT  0u                /* window buttons: close, minimize, zoom from the left edge */
#define SHZ_BTN_RIGHT 1u                /* minimize, zoom, close against the right edge */

#define SHZ_BTN_DOTS  0u                /* coloured dots, glyphs on hover; centred title */
#define SHZ_BTN_FLAT  1u                /* wide flat glyphs, red close on hover; title on the left */
#define SHZ_BTN_ROUND 2u                /* quiet round buttons with their glyphs; centred title */

#define SHZ_WINDOW_RADIUS_MAX 20u

#define SHZ_CURSOR_DARK   0u            /* black with a white edge */
#define SHZ_CURSOR_LIGHT  1u            /* white with a black edge (the default: the cursors as drawn) */
#define SHZ_CURSOR_ACCENT 2u            /* accent with a white edge */
#define SHZ_CURSOR_SIZE_MIN 100u
#define SHZ_CURSOR_SIZE_MAX 200u

/* 0x00RRGGBB, except the glass tints (0xAARRGGBB). */
typedef struct {
    uint32_t window, surface, sidebar, card, control, control_hover, control_down, select, border, line;
    uint32_t text, text_dim, text_off;
    uint32_t accent, accent_hover, accent_down, on_accent;
    uint32_t danger, success, warning;
    uint32_t caption, caption_off, caption_text, caption_text_off, dot_off;
    uint32_t glass_menubar, glass_dock, glass_panel, glass_menu, glass_sidebar, glass_tile, glass_caption, glass_caption_off;
    uint32_t glass_rim;                 /* strength of the lit edge, 0..255 */
} shz_palette_t;

typedef struct {
    uint32_t size, version;             /* sizeof(shz_theme_t), SHZ_THEME_VERSION */
    uint32_t button_side;               /* SHZ_BTN_LEFT / RIGHT */
    uint32_t button_style;              /* SHZ_BTN_DOTS / FLAT / ROUND */
    uint32_t window_radius;             /* 0..SHZ_WINDOW_RADIUS_MAX */
    uint32_t glass;                     /* 0..100: how much shows through; 0 = opaque materials */
    uint32_t cursor_style;              /* SHZ_CURSOR_* */
    uint32_t cursor_size;               /* percent, SHZ_CURSOR_SIZE_MIN..MAX */
    uint32_t reserved[8];               /* 0 */
    shz_palette_t light, dark;
} shz_theme_t;

_Static_assert(sizeof(shz_palette_t) == 34 * 4, "theme palette layout");
_Static_assert(sizeof(shz_theme_t) == 16 * 4 + 2 * 34 * 4, "theme layout");

#define SHZ_PALETTE_LIGHT_INIT {                                                                                    \
    .window = SHZ_WINDOW, .surface = SHZ_SURFACE, .sidebar = SHZ_SIDEBAR, .card = SHZ_CARD, .control = SHZ_CONTROL, \
    .control_hover = SHZ_CONTROL_HOVER, .control_down = SHZ_CONTROL_DOWN, .select = SHZ_SELECT,                     \
    .border = SHZ_BORDER, .line = SHZ_LINE, .text = SHZ_TEXT, .text_dim = SHZ_TEXT_DIM, .text_off = SHZ_TEXT_OFF,   \
    .accent = SHZ_ACCENT, .accent_hover = SHZ_ACCENT_HOVER, .accent_down = SHZ_ACCENT_DOWN,                         \
    .on_accent = SHZ_ON_ACCENT, .danger = SHZ_DANGER, .success = SHZ_SUCCESS, .warning = SHZ_WARNING,               \
    .caption = 0x00ecececu, .caption_off = 0x00f6f6f6u, .caption_text = SHZ_TEXT, .caption_text_off = 0x006e727du,  \
    .dot_off = 0x00d1d3d9u,                                                                                         \
    .glass_menubar = SHZ_GLASS_MENUBAR_ALPHA << 24 | SHZ_GLASS_MENUBAR,                                             \
    .glass_dock = SHZ_GLASS_DOCK_ALPHA << 24 | SHZ_GLASS_DOCK,                                                      \
    .glass_panel = SHZ_GLASS_PANEL_ALPHA << 24 | SHZ_GLASS_PANEL, .glass_menu = 0xd2f4f6fbu,                        \
    .glass_sidebar = SHZ_GLASS_SIDEBAR_ALPHA << 24 | SHZ_GLASS_SIDEBAR,                                             \
    .glass_tile = SHZ_GLASS_TILE_ALPHA << 24 | SHZ_GLASS_TILE, .glass_caption = 0xbcf5f6f9u,                        \
    .glass_caption_off = 0xe8eef0f3u,                                                                               \
    .glass_rim = SHZ_GLASS_RIM }

#define SHZ_PALETTE_DARK_INIT {                                                                                     \
    .window = SHZ_DARK_WINDOW, .surface = SHZ_DARK_SURFACE, .sidebar = SHZ_DARK_SIDEBAR, .card = SHZ_DARK_CARD,     \
    .control = SHZ_DARK_CONTROL, .control_hover = SHZ_DARK_CONTROL_HOVER, .control_down = SHZ_DARK_CONTROL_DOWN,    \
    .select = SHZ_DARK_SELECT, .border = SHZ_DARK_BORDER, .line = SHZ_DARK_LINE, .text = SHZ_DARK_TEXT,             \
    .text_dim = SHZ_DARK_TEXT_DIM, .text_off = SHZ_DARK_TEXT_OFF, .accent = SHZ_DARK_ACCENT,                        \
    .accent_hover = SHZ_DARK_ACCENT_HOVER, .accent_down = SHZ_DARK_ACCENT_DOWN, .on_accent = SHZ_DARK_ON_ACCENT,    \
    .danger = SHZ_DARK_DANGER, .success = SHZ_DARK_SUCCESS, .warning = SHZ_DARK_WARNING,                            \
    .caption = SHZ_DARK_CAPTION, .caption_off = SHZ_DARK_CAPTION_OFF, .caption_text = SHZ_DARK_TEXT,                \
    .caption_text_off = 0x008a8a92u, .dot_off = SHZ_DARK_DOT_OFF,                                                   \
    .glass_menubar = SHZ_DARK_GLASS_MENUBAR_ALPHA << 24 | SHZ_DARK_GLASS_MENUBAR,                                   \
    .glass_dock = SHZ_DARK_GLASS_DOCK_ALPHA << 24 | SHZ_DARK_GLASS_DOCK,                                            \
    .glass_panel = SHZ_DARK_GLASS_PANEL_ALPHA << 24 | SHZ_DARK_GLASS_PANEL, .glass_menu = 0xd0232329u,              \
    .glass_sidebar = SHZ_DARK_GLASS_SIDEBAR_ALPHA << 24 | SHZ_DARK_GLASS_SIDEBAR,                                   \
    .glass_tile = SHZ_DARK_GLASS_TILE_ALPHA << 24 | SHZ_DARK_GLASS_TILE, .glass_caption = 0xb4252529u,              \
    .glass_caption_off = 0xe6222226u,                                                                               \
    .glass_rim = SHZ_DARK_GLASS_RIM }

#define SHZ_THEME_INIT {                                                                                            \
    .size = sizeof(shz_theme_t), .version = SHZ_THEME_VERSION, .button_side = SHZ_BTN_LEFT,                         \
    .button_style = SHZ_BTN_DOTS, .window_radius = SHZ_RADIUS_WINDOW, .glass = 100,                                 \
    .cursor_style = SHZ_CURSOR_LIGHT, .cursor_size = 100,                                                            \
    .light = SHZ_PALETTE_LIGHT_INIT, .dark = SHZ_PALETTE_DARK_INIT }

/* 1 if every field is one the window manager and the libraries accept. */
static inline int shz_theme_valid(const shz_theme_t *t)
{
    unsigned i;
    if (t->size != sizeof *t || t->version != SHZ_THEME_VERSION) return 0;
    if (t->button_side > SHZ_BTN_RIGHT || t->button_style > SHZ_BTN_ROUND) return 0;
    if (t->window_radius > SHZ_WINDOW_RADIUS_MAX || t->glass > 100) return 0;
    if (t->cursor_style > SHZ_CURSOR_ACCENT) return 0;
    if (t->cursor_size < SHZ_CURSOR_SIZE_MIN || t->cursor_size > SHZ_CURSOR_SIZE_MAX) return 0;
    for (i = 0; i < 8; ++i)
        if (t->reserved[i]) return 0;
    if (t->light.glass_rim > 255 || t->dark.glass_rim > 255) return 0;
    return 1;
}

/* A glass tint (0xAARRGGBB) at the theme's strength: 100 keeps its alpha, 0 makes it opaque. */
static inline uint32_t shz_theme_tint(const shz_theme_t *t, uint32_t argb)
{
    const uint32_t a = argb >> 24, eff = 255u - (255u - a) * (t->glass > 100u ? 100u : t->glass) / 100u;
    return eff << 24 | (argb & 0x00ffffffu);
}

#endif
