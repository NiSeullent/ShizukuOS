/* SPDX-License-Identifier: GPL-2.0-only
 * The pixel side of the compositor's effects: "liquid glass" material, soft shadows, rounded corners and the scaled
 * blits animations and thumbnails use. Pure functions over 0x00RRGGBB buffers: integer arithmetic only (the kernel is
 * built with -mgeneral-regs-only), no allocation and no kernel services, so tests/test_gfx_glass_host.c runs the same
 * code on the host. Callers hold gfx_lock; the static scratch rows are shared.
 */
#ifndef K64_GFX_GLASS_H
#define K64_GFX_GLASS_H
#include <stdint.h>
#include "../win64/include/shzgfx.h"

#define GL_MAX_DIM 8192

typedef struct {
    uint32_t *px;                       /* 0x00RRGGBB */
    int32_t w, h, stride;               /* stride in pixels */
} gl_img_t;

typedef struct {
    uint32_t tint;                      /* 0xAARRGGBB laid over the blurred backdrop */
    uint16_t bevel;                     /* width of the curved rim, px */
    uint16_t refraction;                /* how far the rim pulls the backdrop from outside the shape, px */
    uint8_t specular, glow;             /* strength of the lit edge and of the lit bevel, 0..255 */
    uint8_t rim_top, rim_bottom;        /* white hairline along the outline, alpha 0..255 */
    uint8_t down, blur;                 /* backdrop is averaged down by `down`, then box blurred with radius `blur` (3 passes) */
    uint16_t saturation;                /* 8.8 fixed, 256 = unchanged */
    uint8_t dark, pad;                  /* the material is a dark one (changes how the tint adapts) */
} gl_style_t;

typedef struct {
    shz_rect_t area;                    /* what was sampled, in image coordinates */
    int32_t down, sw, sh;
    uint32_t *small;                    /* sw * sh blurred pixels */
    uint32_t luma;                      /* mean luminance of the blurred backdrop, 0..255 */
} gl_backdrop_t;

void gl_material(uint32_t material, const shz_theme_t *theme, int dark, uint32_t tint, gl_style_t *st);
/* How far outside a glass shape the backdrop is read: refraction plus blur reach. */
int gl_margin(const gl_style_t *st);
/* Pixels of scratch each of `small` and `tmp` needs for an area of w x h. */
uint64_t gl_backdrop_pixels(int w, int h, int down);
void gl_backdrop_build(gl_backdrop_t *bd, const gl_img_t *src, const shz_rect_t *area, const gl_style_t *st,
                       uint32_t *small, uint32_t *tmp);
/* Draw the glass slab `shape` (corner radius `radius`) into dst inside `clip`. bd == 0: no blur (reduced effects),
 * the shape is filled with a nearly opaque version of the tint and keeps its rim. */
void gl_glass(const gl_img_t *dst, const shz_rect_t *clip, const shz_rect_t *shape, int radius, const gl_style_t *st,
              const gl_backdrop_t *bd);

/* Coverage (0..256) of pixel (x, y) by the rounded rectangle. */
uint32_t gl_coverage(const shz_rect_t *shape, int radius, int x, int y);
/* dst = src over dst with alpha a (0..256) */
uint32_t gl_mix(uint32_t dst, uint32_t src, uint32_t a);

/* Soft two-layer drop shadow around (not under) a rounded rectangle. strength 0..256 scales both layers. */
#define GL_SHADOW_REACH 34              /* furthest a shadow pixel lies from the rectangle */
#define GL_SHADOW_DROP 10               /* furthest it is shifted down */
void gl_shadow(const gl_img_t *dst, const shz_rect_t *clip, const shz_rect_t *rect, int radius, uint32_t strength);

/* Rounded corners: save what lies below the four corner squares before the window is drawn, restore it after outside the
 * curve, and stroke a hairline (0xAARRGGBB) along the outline. radius <= GL_MAX_RADIUS. */
#define GL_MAX_RADIUS 32
typedef struct { uint32_t px[4][GL_MAX_RADIUS * GL_MAX_RADIUS]; } gl_corners_t;
void gl_corners_save(const gl_img_t *dst, const shz_rect_t *clip, const shz_rect_t *rect, int radius, gl_corners_t *save);
void gl_corners_restore(const gl_img_t *dst, const shz_rect_t *clip, const shz_rect_t *rect, int radius,
                        const gl_corners_t *save);
void gl_outline(const gl_img_t *dst, const shz_rect_t *clip, const shz_rect_t *rect, int radius, uint32_t argb);

/* Bilinear scale of the whole of src into rect `to`, clipped to a rounded rectangle, with constant alpha (0..256). */
void gl_blit_scaled(const gl_img_t *dst, const shz_rect_t *clip, const gl_img_t *src, const shz_rect_t *to, int radius,
                    uint32_t alpha);
/* Area-average src (or the part `from` of it) down into out (ow x oh). Used before large reductions (thumbnails). */
void gl_downscale(const gl_img_t *src, const shz_rect_t *from, uint32_t *out, int ow, int oh);
/* The "genie": the window image `src` pours from rect `win` into rect `target` below it as p goes 0..256. */
void gl_genie(const gl_img_t *dst, const shz_rect_t *clip, const gl_img_t *src, const shz_rect_t *win,
              const shz_rect_t *target, uint32_t p);
/* The rectangle gl_genie can touch for any p. */
void gl_genie_bounds(const shz_rect_t *win, const shz_rect_t *target, shz_rect_t *out);
#endif
