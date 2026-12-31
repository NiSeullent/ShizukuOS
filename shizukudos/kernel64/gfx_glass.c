/* SPDX-License-Identifier: GPL-2.0-only
 * Liquid glass and the other pixel effects of the compositor (gfx_glass.h). Original code; the optics follow the usual
 * description of the material: a clear slab that blurs what is behind it, bends it at a curved rim (with a slight colour
 * split), catches a thin highlight on the edges that face the light and is tinted only as much as text needs.
 *
 * Cost. The backdrop is averaged down and box blurred once (running sums, independent of the radius). The flat interior
 * is then one bilinear upsample and one blend per pixel; the signed distance field, the refraction and the highlights
 * are evaluated only in the rim band.
 */
#include "gfx_glass.h"
#include "../win64/include/shzdesign.h"

/* ---------------------------------------------------------------- small helpers */
static int imin(int a, int b) { return a < b ? a : b; }
static int imax(int a, int b) { return a > b ? a : b; }
static int iclamp(int v, int lo, int hi) { return v < lo ? lo : v > hi ? hi : v; }

static int isect(const shz_rect_t *a, const shz_rect_t *b, shz_rect_t *o)
{
    o->left = imax(a->left, b->left); o->top = imax(a->top, b->top);
    o->right = imin(a->right, b->right); o->bottom = imin(a->bottom, b->bottom);
    return o->right > o->left && o->bottom > o->top;
}
static int clip_to(const gl_img_t *d, const shz_rect_t *clip, const shz_rect_t *r, shz_rect_t *o)
{
    const shz_rect_t all = { 0, 0, d->w, d->h };
    shz_rect_t t;
    return isect(clip, &all, &t) && isect(&t, r, o);
}
static uint32_t *at(const gl_img_t *i, int x, int y) { return i->px + (int64_t)y * i->stride + x; }

static uint32_t isqrt32(uint32_t v)
{
    uint32_t r = 0, bit = 1u << 30;
    while (bit > v) bit >>= 2;
    while (bit) {
        if (v >= r + bit) { v -= r + bit; r = (r >> 1) + bit; }
        else r >>= 1;
        bit >>= 2;
    }
    return r;
}

/* dst*(256-a) + src*a, two channels at a time */
static inline uint32_t mix(uint32_t dst, uint32_t src, uint32_t a)
{
    const uint32_t ia = 256u - a;
    return ((((dst & 0x00ff00ffu) * ia + (src & 0x00ff00ffu) * a) >> 8) & 0x00ff00ffu) |
           ((((dst & 0x0000ff00u) * ia + (src & 0x0000ff00u) * a) >> 8) & 0x0000ff00u);
}
uint32_t gl_mix(uint32_t dst, uint32_t src, uint32_t a) { return mix(dst, src, a > 256 ? 256 : a); }

static inline uint32_t luma_of(uint32_t c)
{
    return (((c >> 16) & 255) * 54 + ((c >> 8) & 255) * 183 + (c & 255) * 19) >> 8;
}

/* ---------------------------------------------------------------- materials */
void gl_material(uint32_t material, int dark, uint32_t tint, gl_style_t *st)
{
#define ARGB(n) (dark ? (SHZ_DARK_GLASS_##n##_ALPHA << 24 | SHZ_DARK_GLASS_##n) : (SHZ_GLASS_##n##_ALPHA << 24 | SHZ_GLASS_##n))
    st->dark = dark != 0;
    st->pad = 0;
    st->saturation = SHZ_GLASS_SATURATION * 256 / 100;
    st->rim_top = dark ? SHZ_DARK_GLASS_RIM : SHZ_GLASS_RIM;
    st->rim_bottom = st->rim_top / 2;
    st->specular = dark ? 110 : 180;
    st->glow = 20;
    st->down = 4;                                           /* blur radius 5 of 4px cells: close to SHZ_GLASS_BLUR */
    st->blur = 5;
    switch (material) {
    case SHZ_MAT_CLEAR:                                     /* the dock: a thick lens, lightly frosted */
        st->tint = ARGB(DOCK);
        st->down = 2; st->blur = 2; st->bevel = 22; st->refraction = 32; st->glow = 34;
        break;
    case SHZ_MAT_MENU:
        st->tint = dark ? 0xd0232329u : 0xd2f4f6fbu;
        st->bevel = 7; st->refraction = 8;
        break;
    case SHZ_MAT_THIN:                                      /* tiles and overlays */
        st->tint = ARGB(TILE);
        st->blur = 2; st->bevel = 12; st->refraction = 16;
        break;
    case SHZ_MAT_SIDEBAR:
        st->tint = ARGB(SIDEBAR);
        st->bevel = 10; st->refraction = 12;
        break;
    case SHZ_MAT_MENUBAR:
        st->tint = ARGB(MENUBAR);                           /* runs edge to edge: no lit outline, only a soft lower lip */
        st->bevel = 6; st->refraction = 8;
        st->rim_top = st->specular = 0; st->rim_bottom /= 2; st->glow = 0;
        break;
    case SHZ_MAT_CAPTION:
        st->tint = dark ? 0xb4252529u : 0xbcf5f6f9u;
        st->blur = 4; st->bevel = 10; st->refraction = 12;
        break;
    default:                                                /* SHZ_MAT_PANEL: menus, popovers, control centre */
        st->tint = ARGB(PANEL);
        st->bevel = 16; st->refraction = 20;
        break;
    }
    if (tint) st->tint = tint;
#undef ARGB
}

/* Two radii cover all but a sliver of three box passes; the sample area is clamped there. */
int gl_margin(const gl_style_t *st) { return st->refraction + 2 * st->blur * st->down + st->down; }

/* ---------------------------------------------------------------- backdrop */
uint64_t gl_backdrop_pixels(int w, int h, int down)
{
    if (w <= 0 || h <= 0 || down <= 0) return 0;
    return (uint64_t)((w + down - 1) / down) * (uint64_t)((h + down - 1) / down);
}

/* one direction of a box blur over n pixels spaced `step` apart */
static void box_line(const uint32_t *in, uint32_t *out, int n, int step, int rad)
{
    const uint32_t width = (uint32_t)(2 * rad + 1), inv = (65536u + width / 2) / width;
    uint32_t r = 0, g = 0, b = 0;
    int i;
    for (i = -rad; i <= rad; ++i) {
        const uint32_t c = in[iclamp(i, 0, n - 1) * step];
        r += (c >> 16) & 255; g += (c >> 8) & 255; b += c & 255;
    }
    for (i = 0; i < n; ++i) {
        const uint32_t add = in[iclamp(i + rad + 1, 0, n - 1) * step], sub = in[iclamp(i - rad, 0, n - 1) * step];
        const uint32_t or_ = (r * inv + 32768) >> 16, og = (g * inv + 32768) >> 16, ob = (b * inv + 32768) >> 16;
        out[i * step] = (or_ > 255 ? 255 : or_) << 16 | (og > 255 ? 255 : og) << 8 | (ob > 255 ? 255 : ob);
        r += ((add >> 16) & 255) - ((sub >> 16) & 255);
        g += ((add >> 8) & 255) - ((sub >> 8) & 255);
        b += (add & 255) - (sub & 255);
    }
}

void gl_backdrop_build(gl_backdrop_t *bd, const gl_img_t *src, const shz_rect_t *area, const gl_style_t *st,
                       uint32_t *small, uint32_t *tmp)
{
    const shz_rect_t all = { 0, 0, src->w, src->h };
    int d = st->down ? (st->down > 8 ? 8 : st->down) : 1, x, y, pass;
    uint64_t sum = 0;
    bd->small = small;
    bd->down = d;
    bd->sw = bd->sh = 0;
    bd->luma = 128;
    if (!isect(area, &all, &bd->area)) return;
    bd->sw = (bd->area.right - bd->area.left + d - 1) / d;
    bd->sh = (bd->area.bottom - bd->area.top + d - 1) / d;
    for (y = 0; y < bd->sh; ++y) {
        const int y0 = bd->area.top + y * d, y1 = imin(y0 + d, bd->area.bottom);
        for (x = 0; x < bd->sw; ++x) {
            const int x0 = bd->area.left + x * d, x1 = imin(x0 + d, bd->area.right);
            uint32_t rb = 0, g = 0, n = (uint32_t)((x1 - x0) * (y1 - y0));
            int i, j;
            for (j = y0; j < y1; ++j) {
                const uint32_t *p = at(src, x0, j);
                for (i = x0; i < x1; ++i, ++p) { rb += *p & 0x00ff00ffu; g += *p & 0x0000ff00u; }
            }
            small[y * bd->sw + x] = ((rb >> 16) / n) << 16 | ((g >> 8) / n) << 8 | ((rb & 0xffffu) / n);
        }
    }
    if (st->blur)
        for (pass = 0; pass < 3; ++pass) {
            for (y = 0; y < bd->sh; ++y) box_line(small + y * bd->sw, tmp + y * bd->sw, bd->sw, 1, st->blur);
            for (x = 0; x < bd->sw; ++x) box_line(tmp + x, small + x, bd->sh, bd->sw, st->blur);
        }
    for (y = 0; y < bd->sh * bd->sw; ++y) {                  /* vibrancy: push colours away from grey */
        const uint32_t c = small[y];
        const int l = (int)luma_of(c), k = st->saturation;
        const int r = iclamp(l + (((int)((c >> 16) & 255) - l) * k >> 8), 0, 255);
        const int g = iclamp(l + (((int)((c >> 8) & 255) - l) * k >> 8), 0, 255);
        const int b = iclamp(l + (((int)(c & 255) - l) * k >> 8), 0, 255);
        small[y] = (uint32_t)r << 16 | (uint32_t)g << 8 | (uint32_t)b;
        sum += (uint32_t)l;
    }
    bd->luma = (uint32_t)(sum / (uint64_t)(bd->sw * bd->sh));
}

/* bilinear sample at image coordinate (x8, y8) in 1/256 pixels */
static uint32_t sample(const gl_backdrop_t *bd, int x8, int y8)
{
    int u = (x8 - bd->area.left * 256) / bd->down - 128, v = (y8 - bd->area.top * 256) / bd->down - 128;
    int i, j, i1, j1;
    const uint32_t *r0, *r1;
    u = iclamp(u, 0, (bd->sw - 1) * 256);
    v = iclamp(v, 0, (bd->sh - 1) * 256);
    i = u >> 8; j = v >> 8;
    i1 = imin(i + 1, bd->sw - 1); j1 = imin(j + 1, bd->sh - 1);
    r0 = bd->small + j * bd->sw;
    r1 = bd->small + j1 * bd->sw;
    return mix(mix(r0[i], r0[i1], (uint32_t)u & 255), mix(r1[i], r1[i1], (uint32_t)u & 255), (uint32_t)v & 255);
}

/* ---------------------------------------------------------------- rounded rectangle distance */
/* Signed distance of the pixel centre to the outline (negative inside), and the outward normal, all in 1/256. */
static int sdf(const shz_rect_t *s, int rad, int x, int y, int *nx, int *ny)
{
    const int px = x * 256 + 128, py = y * 256 + 128;
    const int l = s->left * 256, t = s->top * 256, r = s->right * 256, b = s->bottom * 256, rr = rad * 256;
    int dx = 0, dy = 0, sx = 1, sy = 1;
    if (px < l + rr) { dx = l + rr - px; sx = -1; } else if (px > r - rr) dx = px - (r - rr);
    if (py < t + rr) { dy = t + rr - py; sy = -1; } else if (py > b - rr) dy = py - (b - rr);
    if (dx && dy) {
        const int len = (int)isqrt32((uint32_t)(dx * dx) + (uint32_t)(dy * dy));
        if (nx) { *nx = len ? sx * dx * 256 / len : 0; *ny = len ? sy * dy * 256 / len : -256; }
        return len - rr;
    } else {
        const int el = px - l, er = r - px, et = py - t, eb = b - py;
        int m = el, mx = -256, my = 0;
        if (er < m) { m = er; mx = 256; my = 0; }
        if (et < m) { m = et; mx = 0; my = -256; }
        if (eb < m) { m = eb; mx = 0; my = 256; }
        if (nx) { *nx = mx; *ny = my; }
        return -m;
    }
}

static int fit_radius(const shz_rect_t *s, int radius)
{
    return imax(0, imin(radius, imin((s->right - s->left) / 2, (s->bottom - s->top) / 2)));
}

uint32_t gl_coverage(const shz_rect_t *shape, int radius, int x, int y)
{
    return (uint32_t)iclamp(128 - sdf(shape, fit_radius(shape, radius), x, y, 0, 0), 0, 256);
}

/* ---------------------------------------------------------------- glass */
/* the colour of one rim pixel (distance d, normal nx/ny) */
static uint32_t rim_pixel(const gl_style_t *st, const gl_backdrop_t *bd, uint32_t flat, uint32_t tint, uint32_t ta,
                          int x, int y, int d, int nx, int ny)
{
    const int bevel = st->bevel ? st->bevel * 256 : 256;
    const int depth = d < 0 ? -d : 0;
    const int t = depth < bevel ? 256 - depth * 256 / bevel : 0;
    uint32_t c;
    int spec;
    if (bd) {
        const int bend = st->refraction * 256 * ((t * t) >> 8) / 256;          /* a convex rim: bends most at the edge */
        const int px = x * 256 + 128, py = y * 256 + 128;
        if (bend > 96) {
            /* red bends a little more than blue: the colour split real glass shows at its edge */
            const int ox = nx * bend / 256, oy = ny * bend / 256;
            const uint32_t cr = sample(bd, px + ox + ox / 8, py + oy + oy / 8);
            const uint32_t cg = sample(bd, px + ox, py + oy);
            const uint32_t cb = sample(bd, px + ox - ox / 8, py + oy - oy / 8);
            c = (cr & 0x00ff0000u) | (cg & 0x0000ff00u) | (cb & 0x000000ffu);
        } else {
            c = sample(bd, px, py);
        }
        c = mix(c, tint, ta);
    } else {
        c = flat;
    }
    spec = st->glow * ((t * t) >> 8) * t >> 16;
    if (depth < 640) {                                                        /* lit edge: light from the upper left */
        const int facing = (nx * -128 + ny * -222) / 256;
        const int dir = facing > 0 ? facing : -facing * 150 / 256;
        const int w = depth <= 256 ? 256 : (640 - depth) * 256 / 384;
        spec += st->specular * ((dir * dir) >> 8) / 256 * w / 256;
    }
    if (depth < 384) {                                                        /* hairline around the outline */
        const int w = depth <= 128 ? 256 : 384 - depth;
        spec += (ny < 0 ? st->rim_top : st->rim_bottom) * w / 256;
    }
    if (spec > 0) c = mix(c, 0x00ffffffu, (uint32_t)(spec > 232 ? 232 : spec));
    return c;
}

void gl_glass(const gl_img_t *dst, const shz_rect_t *clip, const shz_rect_t *shape, int radius, const gl_style_t *st,
              const gl_backdrop_t *bd)
{
    static uint32_t row[GL_MAX_DIM + 2];                    /* one vertically interpolated line of the small image */
    const uint32_t tint = st->tint & 0x00ffffffu;
    uint32_t ta = ((st->tint >> 24) * 256u + 127) / 255, flat;
    const int rad = fit_radius(shape, radius), bevel = st->bevel ? st->bevel : 1;
    shz_rect_t o;
    int x, y;
    if (!clip_to(dst, clip, shape, &o)) return;
    if (bd && (!bd->sw || !bd->sh)) bd = 0;
    if (bd) {                                               /* keep text readable over a bright or a very dark backdrop */
        if (st->dark && bd->luma > 110) ta += (bd->luma - 110) / 2;
        if (!st->dark && bd->luma < 120) ta += (120 - bd->luma) / 2;
        if (ta > 244) ta = 244;
    }
    flat = mix(st->dark ? 0x002a2a2eu : 0x00ececeeu, tint, ta);
    for (y = o.top; y < o.bottom; ++y) {
        uint32_t *p = at(dst, o.left, y);
        /* the run of this row that lies deeper than the rim: [in0, in1) */
        int in0 = o.right, in1 = o.right, m;
        if (y >= shape->top + bevel && y < shape->bottom - bevel) {
            m = bevel + 1;
            if ((y < shape->top + rad || y >= shape->bottom - rad) && rad > m) m = rad;
            in0 = iclamp(shape->left + m, o.left, o.right);
            in1 = iclamp(shape->right - m, in0, o.right);
        }
        if (bd && in1 > in0) {
            int v = ((2 * (y - bd->area.top) + 1) * 128) / bd->down - 128, j, j1, i0, i1;
            const uint32_t *r0, *r1;
            v = iclamp(v, 0, (bd->sh - 1) * 256);
            j = v >> 8;
            j1 = imin(j + 1, bd->sh - 1);
            r0 = bd->small + j * bd->sw;
            r1 = bd->small + j1 * bd->sw;
            i0 = imax(0, (in0 - bd->area.left) / bd->down - 1);
            i1 = imin(bd->sw - 1, (in1 - bd->area.left) / bd->down + 2);
            for (x = i0; x <= i1; ++x) row[x] = mix(mix(r0[x], r1[x], (uint32_t)v & 255), tint, ta);
            row[i1 + 1] = row[i1];
        }
        for (x = o.left; x < o.right; ++x, ++p) {
            int d, nx, ny;
            uint32_t cov;
            if (x == in0 && in1 > in0) {
                if (bd) {
                    const int step = 256 * 256 / bd->down;          /* 16.16 per screen pixel, shifted to 24.8 below */
                    const int u_max = (bd->sw - 1) * 256;
                    int u16 = (((2 * (in0 - bd->area.left) + 1) * 128) / bd->down - 128) * 256;
                    for (; x < in1; ++x, ++p, u16 += step) {
                        const int u = iclamp(u16 >> 8, 0, u_max), i = u >> 8;
                        *p = mix(row[i], row[i + 1], (uint32_t)u & 255);
                    }
                } else {
                    for (; x < in1; ++x, ++p) *p = flat;
                }
                --x; --p;
                continue;
            }
            d = sdf(shape, rad, x, y, &nx, &ny);
            cov = (uint32_t)iclamp(128 - d, 0, 256);
            if (cov) *p = mix(*p, rim_pixel(st, bd, flat, tint, ta, x, y, d, nx, ny), cov);
        }
    }
}

/* ---------------------------------------------------------------- shadow */
void gl_shadow(const gl_img_t *dst, const shz_rect_t *clip, const shz_rect_t *rect, int radius, uint32_t strength)
{
    /* two layers: a tight one that separates the window from what it covers and a wide one that lifts it */
    static const struct { int size, drop, peak; } layer[2] = { { 10, 2, 30 }, { GL_SHADOW_REACH, GL_SHADOW_DROP, 54 } };
    const int rad = fit_radius(rect, radius);
    shz_rect_t outer = { rect->left - GL_SHADOW_REACH, rect->top - GL_SHADOW_REACH + GL_SHADOW_DROP,
                         rect->right + GL_SHADOW_REACH, rect->bottom + GL_SHADOW_REACH + GL_SHADOW_DROP }, o;
    int x, y, i;
    if (rect->top - 14 < outer.top) outer.top = rect->top - 14;
    if (!strength || !clip_to(dst, clip, &outer, &o)) return;
    for (y = o.top; y < o.bottom; ++y) {
        const int body = y >= rect->top && y < rect->bottom;
        const int corner = body && (y < rect->top + rad || y >= rect->bottom - rad);
        for (x = o.left; x < o.right; ++x) {
            uint32_t a = 0, cover = 0, *p;
            if (body && x >= rect->left + (corner ? rad : 0) && x < rect->right - (corner ? rad : 0)) {
                x = rect->right - (corner ? rad : 0) - 1;           /* under the window: no shadow (glass must stay clear) */
                continue;
            }
            if (corner) {
                cover = gl_coverage(rect, rad, x, y);
                if (cover >= 256) continue;
            }
            for (i = 0; i < 2; ++i) {
                const int size = layer[i].size, t = rect->top + layer[i].drop, b = rect->bottom + layer[i].drop;
                const int dx = x < rect->left + rad ? rect->left + rad - x : x >= rect->right - rad ? x - (rect->right - rad - 1) : 0;
                const int dy = y < t + rad ? t + rad - y : y >= b - rad ? y - (b - rad - 1) : 0;
                int d;
                uint32_t k, la;
                if (dx - rad >= size || dy - rad >= size) continue;
                d = (dx && dy ? (int)isqrt32((uint32_t)(dx * dx + dy * dy)) : dx + dy) - rad;
                if (d < 0) d = 0;
                if (d >= size) continue;
                k = (uint32_t)(size - d);
                la = (uint32_t)layer[i].peak * k * k / (uint32_t)(size * size);
                a = a + la - ((a * la) >> 8);
            }
            a = (a * strength) >> 8;
            a = (a * (256 - cover)) >> 8;
            if (!a) continue;
            p = at(dst, x, y);
            *p = mix(*p, 0, a);
        }
    }
}

/* ---------------------------------------------------------------- rounded corners */
static void corner_origin(const shz_rect_t *r, int rad, int n, int *x, int *y)
{
    *x = (n & 1) ? r->right - rad : r->left;
    *y = (n & 2) ? r->bottom - rad : r->top;
}

void gl_corners_save(const gl_img_t *dst, const shz_rect_t *clip, const shz_rect_t *rect, int radius, gl_corners_t *save)
{
    const int rad = imin(fit_radius(rect, radius), GL_MAX_RADIUS);
    int n, x, y;
    for (n = 0; n < 4; ++n) {
        int cx, cy;
        shz_rect_t q, o;
        corner_origin(rect, rad, n, &cx, &cy);
        q.left = cx; q.top = cy; q.right = cx + rad; q.bottom = cy + rad;
        if (!rad || !clip_to(dst, clip, &q, &o)) continue;
        for (y = o.top; y < o.bottom; ++y)
            for (x = o.left; x < o.right; ++x) save->px[n][(y - cy) * rad + (x - cx)] = *at(dst, x, y);
    }
}

void gl_corners_restore(const gl_img_t *dst, const shz_rect_t *clip, const shz_rect_t *rect, int radius,
                        const gl_corners_t *save)
{
    const int rad = imin(fit_radius(rect, radius), GL_MAX_RADIUS);
    int n, x, y;
    for (n = 0; n < 4; ++n) {
        int cx, cy;
        shz_rect_t q, o;
        corner_origin(rect, rad, n, &cx, &cy);
        q.left = cx; q.top = cy; q.right = cx + rad; q.bottom = cy + rad;
        if (!rad || !clip_to(dst, clip, &q, &o)) continue;
        for (y = o.top; y < o.bottom; ++y)
            for (x = o.left; x < o.right; ++x) {
                const uint32_t cov = gl_coverage(rect, rad, x, y);
                uint32_t *p = at(dst, x, y);
                if (cov < 256) *p = mix(save->px[n][(y - cy) * rad + (x - cx)], *p, cov);
            }
    }
}

void gl_outline(const gl_img_t *dst, const shz_rect_t *clip, const shz_rect_t *rect, int radius, uint32_t argb)
{
    const int rad = fit_radius(rect, radius);
    const uint32_t a = ((argb >> 24) * 256u + 127) / 255, c = argb & 0x00ffffffu;
    const shz_rect_t inner = { rect->left + 1, rect->top + 1, rect->right - 1, rect->bottom - 1 };
    const int edge = rad > 1 ? rad : 1;
    shz_rect_t o;
    int x, y;
    if (!a || !clip_to(dst, clip, rect, &o)) return;
    for (y = o.top; y < o.bottom; ++y) {
        const int in_edge_row = y < rect->top + edge || y >= rect->bottom - edge;
        for (x = o.left; x < o.right; ++x) {
            uint32_t out, in, ring;
            uint32_t *p;
            if (!in_edge_row && x == rect->left + 1 && x < rect->right - 1) { x = rect->right - 2; continue; }
            out = gl_coverage(rect, rad, x, y);
            in = gl_coverage(&inner, rad > 0 ? rad - 1 : 0, x, y);
            ring = out > in ? out - in : 0;
            if (!ring) continue;
            p = at(dst, x, y);
            *p = mix(*p, c, (a * ring) >> 8);
        }
    }
}

/* ---------------------------------------------------------------- scaling */
static inline uint32_t bilinear(const gl_img_t *s, int u, int v)          /* 1/256 pixels, clamped */
{
    const int i = u >> 8, j = v >> 8, i1 = i + 1 < s->w ? i + 1 : i, j1 = j + 1 < s->h ? j + 1 : j;
    const uint32_t *r0 = at(s, 0, j), *r1 = at(s, 0, j1);
    return mix(mix(r0[i], r0[i1], (uint32_t)u & 255), mix(r1[i], r1[i1], (uint32_t)u & 255), (uint32_t)v & 255);
}

void gl_blit_scaled(const gl_img_t *dst, const shz_rect_t *clip, const gl_img_t *src, const shz_rect_t *to, int radius,
                    uint32_t alpha)
{
    const int tw = to->right - to->left, th = to->bottom - to->top, rad = fit_radius(to, radius);
    shz_rect_t o;
    int x, y;
    int64_t sx, sy;
    if (tw <= 0 || th <= 0 || src->w <= 0 || src->h <= 0 || !alpha || !clip_to(dst, clip, to, &o)) return;
    sx = ((int64_t)src->w << 16) / tw;
    sy = ((int64_t)src->h << 16) / th;
    for (y = o.top; y < o.bottom; ++y) {
        const int corner = y < to->top + rad || y >= to->bottom - rad;
        const int v = iclamp((int)(((int64_t)(y - to->top) * sy + sy / 2) >> 8) - 128, 0, (src->h - 1) * 256);
        int64_t u16 = (int64_t)(o.left - to->left) * sx + sx / 2 - 32768;
        uint32_t *p = at(dst, o.left, y);
        for (x = o.left; x < o.right; ++x, ++p, u16 += sx) {
            const int u = iclamp((int)(u16 >> 8), 0, (src->w - 1) * 256);
            uint32_t a = alpha > 256 ? 256 : alpha;
            if (corner && (x < to->left + rad || x >= to->right - rad)) a = (a * gl_coverage(to, rad, x, y)) >> 8;
            if (a) *p = mix(*p, bilinear(src, u, v), a);
        }
    }
}

void gl_downscale(const gl_img_t *src, const shz_rect_t *from, uint32_t *out, int ow, int oh)
{
    const shz_rect_t all = { 0, 0, src->w, src->h };
    shz_rect_t f;
    int x, y, fw, fh;
    if (ow <= 0 || oh <= 0) return;
    if (!isect(from, &all, &f)) {
        for (x = 0; x < ow * oh; ++x) out[x] = 0;
        return;
    }
    fw = f.right - f.left;
    fh = f.bottom - f.top;
    for (y = 0; y < oh; ++y) {
        const int y0 = f.top + (int)((int64_t)y * fh / oh);
        const int y1 = imax(y0 + 1, f.top + (int)((int64_t)(y + 1) * fh / oh));
        for (x = 0; x < ow; ++x) {
            const int x0 = f.left + (int)((int64_t)x * fw / ow);
            const int x1 = imax(x0 + 1, f.left + (int)((int64_t)(x + 1) * fw / ow));
            uint64_t r = 0, g = 0, b = 0;
            const uint32_t n = (uint32_t)((x1 - x0) * (y1 - y0));
            int i, j;
            for (j = y0; j < y1; ++j) {
                const uint32_t *p = at(src, x0, j);
                for (i = x0; i < x1; ++i, ++p) { r += (*p >> 16) & 255; g += (*p >> 8) & 255; b += *p & 255; }
            }
            out[y * ow + x] = (uint32_t)(r / n) << 16 | (uint32_t)(g / n) << 8 | (uint32_t)(b / n);
        }
    }
}

/* ---------------------------------------------------------------- genie */
static int smooth(int t) { t = iclamp(t, 0, 256); return (t * t >> 8) * (768 - 2 * t) >> 8; }       /* smoothstep */
static int lerp(int a, int b, int t) { return a + (int)((int64_t)(b - a) * t / 256); }

void gl_genie_bounds(const shz_rect_t *win, const shz_rect_t *target, shz_rect_t *out)
{
    out->left = imin(win->left, target->left); out->top = imin(win->top, target->top);
    out->right = imax(win->right, target->right); out->bottom = imax(win->bottom, target->bottom);
}

void gl_genie(const gl_img_t *dst, const shz_rect_t *clip, const gl_img_t *src, const shz_rect_t *win,
              const shz_rect_t *target, uint32_t p)
{
    const int bend = smooth((int)p * 256 / 128);                        /* the sides bend during the first half */
    const int slide = smooth(((int)p - 64) * 256 / 192);                /* then the window drops into the target */
    const int top = lerp(win->top, target->top, slide), bottom = lerp(win->bottom, target->bottom, bend);
    const int reach = target->top - win->top;
    shz_rect_t o, bounds;
    int x, y;
    if (src->w <= 0 || src->h <= 0 || p >= 256 || bottom <= top) return;
    if (reach <= 0) {                                                  /* target above the window: a plain shrink */
        shz_rect_t r = { lerp(win->left, target->left, (int)p), lerp(win->top, target->top, (int)p),
                         lerp(win->right, target->right, (int)p), lerp(win->bottom, target->bottom, (int)p) };
        gl_blit_scaled(dst, clip, src, &r, 10, 256 - p / 2);
        return;
    }
    gl_genie_bounds(win, target, &bounds);
    if (!clip_to(dst, clip, &bounds, &o)) return;
    for (y = imax(o.top, top); y < imin(o.bottom, bottom); ++y) {
        const int k = smooth((y - win->top) * 256 / reach);
        const int q = k * bend >> 8;
        const int left8 = win->left * 256 + (target->left - win->left) * q;       /* 1/256 px */
        const int right8 = win->right * 256 + (target->right - win->right) * q;
        const int w8 = right8 - left8;
        const int v = iclamp((int)((int64_t)(y - top) * src->h * 256 / (bottom - top)), 0, (src->h - 1) * 256);
        int x0, x1;
        if (w8 < 256) continue;
        x0 = imax(o.left, left8 >> 8);
        x1 = imin(o.right, (right8 + 255) >> 8);
        for (x = x0; x < x1; ++x) {
            const int cov = imin((x + 1) * 256, right8) - imax(x * 256, left8);
            const int u = iclamp((int)((int64_t)(x * 256 + 128 - left8) * src->w * 256 / w8) - 128, 0, (src->w - 1) * 256);
            uint32_t *d;
            if (cov <= 0) continue;
            d = at(dst, x, y);
            *d = mix(*d, bilinear(src, u, v), (uint32_t)imin(cov, 256));
        }
    }
}
