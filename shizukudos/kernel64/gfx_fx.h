/* SPDX-License-Identifier: GPL-2.0-only
 * The composed desktop (gfx_fx.c): liquid glass regions and their caches, rounded glass window frames, shadows, window
 * animations, live thumbnails and the frame clock. gfx_wm.c keeps the window tree and calls in here.
 *
 * Why this is in the kernel: the compositor is (it moves to a user-space window server with the service split planned
 * after port IPC exists), and glass has to be applied where the pixels below a window are known, which no application
 * may see. The pixel routines themselves (gfx_glass.c) depend on nothing in the kernel and can move with it.
 *
 * Every function expects gfx_lock to be held.
 */
#ifndef K64_GFX_FX_H
#define K64_GFX_FX_H
#include "gfx.h"
#include "gfx_glass.h"

/* ---- provided by gfx_wm.c ---- */
uint32_t wm_look(void);                             /* SHZ_LOOK_* */
const shz_theme_t *wm_theme(void);                  /* gfx_lock; the running theme (shztheme.h), always valid */
int wm_is_active(const gwin_t *w);
int wm_render_ok(const gwin_t *w);                  /* may be shown on this screen (authority) */
void wm_compose(const shz_rect_t *screen);          /* recompose and present now */
void wm_render_alone(gwin_t *w, uint32_t *buf);     /* frame, client and children of w into w->w x w->h pixels */
gl_img_t wm_target(int *is_screen);                 /* where the compositor is drawing */

/* ---- damage and frames ---- */
#define FX_ORIGIN_POINTER ((gwin_t *)(uintptr_t)1)  /* only something above every window changed */
/* `origin`: the top-level window whose content changed (glass above it is redone), 0: anything may have changed */
void fx_damage(const shz_rect_t *screen, gwin_t *origin);
void fx_expand(shz_rect_t *r);                      /* grow r so that glass it touches can be built */
void fx_start(void);                                /* the frame clock thread */
void fx_flush_pending(void);                        /* compose damage still waiting for the next frame */
void fx_reset(void);                                /* drop every cached or captured pixel (authority change) */

/* ---- composing ---- */
int fx_modern(void);                                /* the composed desktop is on (the shell asks for it) */
int fx_radius(const gwin_t *w);                     /* corner radius of a top-level window, 0: square */
int fx_window_hidden(const gwin_t *w);              /* cloaked, or drawn by a running animation instead */
int fx_cloaked(const gwin_t *w);                    /* also takes no input */
int fx_shadow_wanted(const gwin_t *w);
void fx_shadow(const gwin_t *w, const shz_rect_t *clip);
void fx_window_begin(gwin_t *w, const shz_rect_t *clip);   /* before a top-level window is composed */
void fx_window_end(gwin_t *w, const shz_rect_t *clip);     /* after it: corners, thumbnails */
void fx_slot(gwin_t *w, const shz_rect_t *clip);    /* animations at the z position of w (0: below all windows) */
void fx_orphans(const shz_rect_t *clip);            /* animations whose z position is gone: on top */
void fx_frame_chrome(gwin_t *w, int ox, int oy, const shz_rect_t *clip);   /* modern non-client area */
void fx_frame_edges(gwin_t *w, int ox, int oy, const shz_rect_t *clip);    /* side and bottom bands, after the client */
void fx_glass_regions(gwin_t *w, const shz_rect_t *clip);                  /* under a layered window */

/* ---- window events (called before the state change unless noted) ---- */
void fx_will_hide(gwin_t *w);
void fx_will_minimise(gwin_t *w);
void fx_restored(gwin_t *w);                        /* after: it was minimised */
void fx_shown(gwin_t *w);                           /* after: it was hidden */
void fx_morph(gwin_t *w, const shz_rect_t *from);   /* after a maximise, restore or snap */
void fx_presented(gwin_t *w);                       /* the application drew */
void fx_window_gone(gwin_t *w);                     /* free everything kept for w */
void fx_source_changed(gwin_t *top);                /* thumbnails of it are stale */
void fx_pointer(int32_t x, int32_t y);              /* hover state of the caption buttons */
int fx_glass_hit(const gwin_t *w, int wx, int wy);  /* a glass region of a layered window takes input */
void fx_title_art(gwin_t *w, uint8_t *coverage, uint32_t cw, uint32_t ch);   /* takes the kmalloc'ed pixels */
void fx_title_changed(gwin_t *w);                   /* the window text changed: the drawn title is stale */
int32_t fx_winop(process_t *cur, gwin_t *w, shz_winop_t *o, const shz_glass_t *glass);
#endif
