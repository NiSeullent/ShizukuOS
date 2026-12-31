/* SPDX-License-Identifier: GPL-2.0-only
 * The composed desktop (gfx_fx.h). gfx_wm.c owns windows and composes them bottom to top; this file adds what is drawn
 * with them and when.
 *
 * GLASS. A glass item is the caption of a top-level window or a region a layered window declared (NtUserWindowOp
 * SET_GLASS). Its backdrop is whatever has been composed below it, so it is live: moving windows show through. Building
 * it needs the pixels below to be fresh over a margin around the item, and costs a blur, so the finished slab is cached
 * per item. Damage that may change what lies below an item drops its cache and grows the composed rectangle to cover the
 * margin (fx_damage, fx_expand); damage from the window itself, from above it or from the pointer reuses the cache.
 *
 * ANIMATIONS run on time, not frame counts, so a slow machine skips frames instead of running in slow motion. A window
 * that is opening, restoring or resizing is rendered alone every frame and drawn scaled at its z position; one that
 * closed or minimised is drawn from a picture taken just before.
 *
 * FRAMES. While the composed desktop is on, damage is collected and presented at most every FRAME_MS by the first
 * caller or by the frame clock thread. Otherwise every damage is composed at once, as before.
 *
 * Reduce effects: SHZ_LOOK_NO_GLASS (tint only, nothing sampled) and SHZ_LOOK_NO_ANIM. `shz.gfxstats` on the kernel
 * command line prints frame and glass times.
 */
#include "gfx_fx.h"
#include "gfx_capture.h"
#include "gfx_fb.h"
#include "gfx_auth.h"
#include "../win64/include/shzdesign.h"

#define FRAME_MS 16u
#define FX_ANIMS 8
#define FX_THUMBS 32
#define FX_ITEMS (SHZ_GLASS_MAX + 1)        /* item 0: the caption; 1..: declared regions */
#define FX_PENDING 8
#define WS_EX_LAYERED_ 0x00080000u
#define WS_EX_TRANSPARENT_ 0x00000020u
#define CS_DROPSHADOW_ 0x00020000u
#define COLOR_DEFAULT 0xffffffffu
#define COLOR_NONE 0xfffffffeu

typedef struct {
    uint8_t valid, reduced;
    int radius;
    shz_rect_t box, shape;
    gl_style_t style;
    uint32_t *px;                           /* box pixels: the slab over its backdrop */
    uint64_t bytes;
} fx_cache_t;

typedef struct {                            /* what the effects keep for one window, allocated on first need */
    uint32_t nglass;
    shz_glass_t glass[SHZ_GLASS_MAX];
    fx_cache_t cache[FX_ITEMS];
    uint8_t corner, dark, backdrop, cloak, no_anim, has_min_rect;
    uint32_t caption_color, text_color, border_color;
    shz_rect_t min_rect;
    uint8_t *title_art;                             /* the caption text as coverage, drawn by user32 */
    uint16_t art_w, art_h;
} fxwin_t;

typedef struct {
    shz_rect_t box, shape, sample;
    int radius, reduced;
    gl_style_t style;
} fx_item_t;

enum { AN_NONE = 0, AN_OPEN, AN_CLOSE, AN_MINIMIZE, AN_RESTORE, AN_MORPH };
typedef struct {
    int type, started, radius, popup;
    uint64_t hwnd;                          /* the window (0 once it is only a picture of a closed one) */
    uint64_t anchor;                        /* z position of a closed window: the window that was directly below */
    uint64_t start, born;
    uint32_t dur, rendered;
    shz_rect_t from, to, drawn;
    uint32_t *px;
    int pw, ph;
    uint64_t bytes;
} anim_t;

typedef struct {
    uint32_t id;                            /* 0: free */
    uint64_t dst, src;
    shz_rect_t rd, rs;                      /* destination (dst client), source (src window coordinates) */
    uint8_t has_rs, visible, client_only, opacity, dirty;
    uint32_t *px;
    int pw, ph;
} thumb_t;

static fxwin_t *g_fx[GFX_MAX_WINDOWS];
static anim_t g_anim[FX_ANIMS];
static thumb_t g_thumb[FX_THUMBS];
static uint32_t g_thumb_serial;
static uint32_t *g_small, *g_tmp;           /* backdrop scratch */
static uint64_t g_scratch_pixels;
static shz_rect_t g_pend[FX_PENDING];
static unsigned g_npend;
static uint64_t g_last_frame;
static uint32_t g_frame;
static uint64_t g_hover;                    /* window whose caption buttons the pointer is on */
static int g_hover_button;                   /* SHZ_CAPBTN_* under the pointer, 0: between them */
static ksem_t g_kick;
static int g_kicked, g_stats;
static struct { uint32_t frames, builds; uint64_t ms, worst, since; } g_stat;

/* ---------------------------------------------------------------- small helpers */
static int imin(int a, int b) { return a < b ? a : b; }
static int imax(int a, int b) { return a > b ? a : b; }
static int isect(const shz_rect_t *a, const shz_rect_t *b, shz_rect_t *o)
{
    const shz_rect_t r = { imax(a->left, b->left), imax(a->top, b->top), imin(a->right, b->right), imin(a->bottom, b->bottom) };
    *o = r;
    return r.right > r.left && r.bottom > r.top;
}
static int touches(const shz_rect_t *a, const shz_rect_t *b) { shz_rect_t o; return isect(a, b, &o); }
static int contains(const shz_rect_t *a, const shz_rect_t *b)
{
    return b->left >= a->left && b->top >= a->top && b->right <= a->right && b->bottom <= a->bottom;
}
static void unite(shz_rect_t *a, const shz_rect_t *b) { rc_union(a, b); }
static int64_t area(const shz_rect_t *r) { return rc_empty(r) ? 0 : (int64_t)(r->right - r->left) * (r->bottom - r->top); }
static shz_rect_t screen_rc(void) { const shz_rect_t r = { 0, 0, (int32_t)g_fb.width, (int32_t)g_fb.height }; return r; }
static shz_rect_t win_rc(const gwin_t *w) { const shz_rect_t r = { w->x, w->y, w->x + w->w, w->y + w->h }; return r; }
static shz_rect_t inflate(shz_rect_t r, int l, int t, int rr, int b)
{
    r.left -= l; r.top -= t; r.right += rr; r.bottom += b;
    return r;
}
static shz_rect_t shadow_extent(shz_rect_t r)
{
    return inflate(r, GL_SHADOW_REACH, GL_SHADOW_REACH, GL_SHADOW_REACH, GL_SHADOW_REACH + GL_SHADOW_DROP);
}

static int is_top(const gwin_t *w) { return w->parent == wm_desktop() && !w->msgonly; }
static int is_captioned(const gwin_t *w) { return (w->style & SHZ_WS_CAPTION) == SHZ_WS_CAPTION; }
static int is_layered(const gwin_t *w) { return (w->exstyle & WS_EX_LAYERED_) && is_top(w); }
static int is_dropshadow(const gwin_t *w) { return w->cls && (w->cls->style & CS_DROPSHADOW_); }
static int shown(const gwin_t *w) { return (w->style & SHZ_WS_VISIBLE) && !(w->style & SHZ_WS_MINIMIZE); }
static int slot_of(const gwin_t *w) { return (int)(w - g_win); }
static fxwin_t *fx_of(const gwin_t *w) { return g_fx[slot_of(w)]; }
static fxwin_t *fx_make(const gwin_t *w)
{
    fxwin_t *x = g_fx[slot_of(w)];
    if (!x) {
        x = kzalloc(sizeof *x);
        if (!x) return 0;
        x->caption_color = x->text_color = x->border_color = COLOR_DEFAULT;
        g_fx[slot_of(w)] = x;
    }
    return x;
}
static void cache_drop(fx_cache_t *c)
{
    if (c->px) gfx_pages_free(c->px, c->bytes);
    memset(c, 0, sizeof *c);
}

int fx_modern(void) { return (wm_look() & SHZ_LOOK_SHADOWS) != 0; }
static int anims_on(void) { return fx_modern() && !(wm_look() & SHZ_LOOK_NO_ANIM) && g_fb.ready; }
static int anims_running(void)
{
    unsigned i;
    for (i = 0; i < FX_ANIMS; ++i)
        if (g_anim[i].type) return 1;
    return 0;
}

static int frame_dark(const gwin_t *w)
{
    const fxwin_t *x = fx_of(w);
    if (x && x->dark) return x->dark == 1;
    return (wm_look() & SHZ_LOOK_DARK) != 0;
}

/* ---------------------------------------------------------------- shape */
int fx_radius(const gwin_t *w)
{
    const fxwin_t *x;
    if (!fx_modern() || !is_top(w) || (w->style & (SHZ_WS_MAXIMIZE | SHZ_WS_CHILD))) return 0;
    x = fx_of(w);
    if (x && x->corner == SHZ_CORNER_PREF_SQUARE) return 0;
    if (x && x->corner == SHZ_CORNER_PREF_ROUND) return (int)wm_theme()->window_radius;
    if (x && x->corner == SHZ_CORNER_PREF_SMALL)
        return imin((int)wm_theme()->window_radius, SHZ_RADIUS_SMALL);
    if (is_layered(w)) return 0;                        /* the application draws its own shape */
    if (is_captioned(w)) return (int)wm_theme()->window_radius;
    return is_dropshadow(w) ? SHZ_POPUP_RADIUS : 0;
}

int fx_cloaked(const gwin_t *w)
{
    const fxwin_t *x = fx_of(w);
    return x && x->cloak;
}

int fx_window_hidden(const gwin_t *w)
{
    const fxwin_t *x = fx_of(w);
    unsigned i;
    if (x && x->cloak) return 1;
    for (i = 0; i < FX_ANIMS; ++i)
        if (g_anim[i].type && g_anim[i].hwnd == w->handle) return 1;
    return 0;
}

int fx_shadow_wanted(const gwin_t *w) { return fx_radius(w) > 0 && !(is_layered(w) && !w->lmode); }

static uint32_t shadow_strength(const gwin_t *w)
{
    if (!is_captioned(w)) return 190;
    return wm_is_active(w) ? 256 : 150;
}

void fx_shadow(const gwin_t *w, const shz_rect_t *clip)
{
    int screen;
    const gl_img_t img = wm_target(&screen);
    const shz_rect_t r = win_rc(w);
    if (screen) gl_shadow(&img, clip, &r, fx_radius(w), shadow_strength(w));
}

/* ---------------------------------------------------------------- glass */
static uint32_t caption_tint(const gwin_t *w, int dark)
{
    const fxwin_t *x = fx_of(w);
    const int active = wm_is_active(w);
    if (x && x->caption_color != COLOR_DEFAULT && x->caption_color != COLOR_NONE)
        return 0xf0000000u | (x->caption_color & 0x00ffffffu);
    {
        const shz_theme_t *t = wm_theme();
        const shz_palette_t *p = dark ? &t->dark : &t->light;
        return shz_theme_tint(t, active ? p->glass_caption : p->glass_caption_off);
    }
}

static int fx_item(const gwin_t *w, int k, fx_item_t *it)
{
    const fxwin_t *x = fx_of(w);
    const shz_rect_t wr = win_rc(w), scr = screen_rc();
    shz_rect_t box;
    uint32_t flags = 0;
    int m;
    if (!is_top(w) || !shown(w) || (x && x->cloak) || !wm_render_ok(w)) return 0;
    memset(it, 0, sizeof *it);
    if (k == 0) {
        const int dark = frame_dark(w);
        if (!fx_modern() || !is_captioned(w) || is_layered(w) || !w->nct) return 0;
        it->shape = wr;
        it->radius = fx_radius(w);
        box = wr;
        box.bottom = imin(wr.bottom, wr.top + w->nct);
        gl_material(SHZ_MAT_CAPTION, wm_theme(), dark, caption_tint(w, dark), &it->style);
    } else {
        uint32_t material = SHZ_MAT_PANEL, tint = 0;
        const uint32_t n = x ? x->nglass : 0;
        int dark;
        if (!is_layered(w) || !w->lmode || !x) return 0;
        if ((uint32_t)k <= n) {
            const shz_glass_t *g = &x->glass[k - 1];
            it->shape.left = wr.left + g->x; it->shape.top = wr.top + g->y;
            it->shape.right = it->shape.left + g->w; it->shape.bottom = it->shape.top + g->h;
            it->radius = (int)g->radius;
            material = g->material;
            tint = g->tint;
            flags = g->flags;
        } else if (k == 1 && !n && x->backdrop) {
            it->shape = wr;
            it->radius = fx_radius(w);
        } else {
            return 0;
        }
        dark = flags & SHZ_GLASSF_DARK ? 1 : flags & SHZ_GLASSF_LIGHT ? 0 : (wm_look() & SHZ_LOOK_DARK) != 0;
        gl_material(material, wm_theme(), dark, tint, &it->style);
        if (flags & SHZ_GLASSF_NO_RIM) {
            it->style.specular = it->style.glow = it->style.rim_top = it->style.rim_bottom = 0;
            it->style.refraction = 0;
        }
        if (!isect(&it->shape, &wr, &box)) return 0;
    }
    if (!isect(&box, &scr, &it->box)) return 0;
    it->reduced = (wm_look() & SHZ_LOOK_NO_GLASS) != 0;
    m = it->reduced ? 0 : gl_margin(&it->style);
    {
        const shz_rect_t grown = inflate(it->box, m, m, m, m);
        isect(&grown, &scr, &it->sample);
    }
    return 1;
}

static int cache_current(const fx_cache_t *c, const fx_item_t *it)
{
    return c->valid && c->radius == it->radius && c->reduced == it->reduced && !memcmp(&c->box, &it->box, sizeof c->box) &&
           !memcmp(&c->shape, &it->shape, sizeof c->shape) && !memcmp(&c->style, &it->style, sizeof c->style);
}

static int scratch_ready(void)
{
    const uint64_t n = (uint64_t)(g_fb.width / 2 + 2) * (g_fb.height / 2 + 2);
    if (g_small && g_tmp && g_scratch_pixels >= n) return 1;
    if (g_small) gfx_pages_free(g_small, g_scratch_pixels * 4);
    if (g_tmp) gfx_pages_free(g_tmp, g_scratch_pixels * 4);
    g_small = gfx_pages_alloc(n * 4);
    g_tmp = gfx_pages_alloc(n * 4);
    g_scratch_pixels = n;
    if (g_small && g_tmp) return 1;
    if (g_small) gfx_pages_free(g_small, n * 4);
    if (g_tmp) gfx_pages_free(g_tmp, n * 4);
    g_small = g_tmp = 0;
    g_scratch_pixels = 0;
    return 0;
}

/* glass item k of w on the screen */
static void draw_item(const gwin_t *w, int k, const shz_rect_t *clip)
{
    fx_item_t it;
    fxwin_t *x;
    fx_cache_t *c;
    gl_backdrop_t bd;
    shz_rect_t o;
    int screen, have = 0, y;
    const gl_img_t img = wm_target(&screen);
    if (!screen || !fx_item(w, k, &it) || !isect(clip, &it.box, &o) || !(x = fx_make(w))) return;
    c = &x->cache[k];
    if (cache_current(c, &it)) {
        const int bw = c->box.right - c->box.left;
        for (y = o.top; y < o.bottom; ++y)
            memcpy(img.px + (uint64_t)y * (uint32_t)img.stride + (uint32_t)o.left,
                   c->px + (uint64_t)(y - c->box.top) * (uint32_t)bw + (uint32_t)(o.left - c->box.left),
                   (size_t)(o.right - o.left) * 4);
        return;
    }
    if (!it.reduced && scratch_ready() && it.style.down >= 2) {
        gl_backdrop_build(&bd, &img, &it.sample, &it.style, g_small, g_tmp);
        have = 1;
    }
    gl_glass(&img, &o, &it.shape, it.radius, &it.style, have ? &bd : 0);
    ++g_stat.builds;
    c->valid = 0;
    if (contains(clip, &it.box) && contains(clip, &it.sample)) {
        const int bw = it.box.right - it.box.left, bh = it.box.bottom - it.box.top;
        const uint64_t bytes = (uint64_t)bw * (uint64_t)bh * 4;
        if (c->bytes != bytes) {
            if (c->px) gfx_pages_free(c->px, c->bytes);
            c->px = gfx_pages_alloc(bytes);
            c->bytes = c->px ? bytes : 0;
        }
        if (!c->px) return;
        for (y = 0; y < bh; ++y)
            memcpy(c->px + (uint64_t)y * (uint32_t)bw,
                   img.px + (uint64_t)(y + it.box.top) * (uint32_t)img.stride + (uint32_t)it.box.left, (size_t)bw * 4);
        c->box = it.box; c->shape = it.shape; c->style = it.style; c->radius = it.radius; c->reduced = (uint8_t)it.reduced;
        c->valid = 1;
    }
}

void fx_glass_regions(gwin_t *w, const shz_rect_t *clip)
{
    const fxwin_t *x = fx_of(w);
    uint32_t k, n;
    if (!x) return;
    n = x->nglass ? x->nglass : x->backdrop ? 1 : 0;
    for (k = 1; k <= n; ++k) draw_item(w, (int)k, clip);
}

int fx_glass_hit(const gwin_t *w, int wx, int wy)
{
    const fxwin_t *x = fx_of(w);
    uint32_t i;
    if (!x) return 0;
    if (!x->nglass) return x->backdrop;
    for (i = 0; i < x->nglass; ++i) {
        const shz_glass_t *g = &x->glass[i];
        const shz_rect_t r = { g->x, g->y, g->x + g->w, g->y + g->h };
        if (wx >= r.left && wx < r.right && wy >= r.top && wy < r.bottom && gl_coverage(&r, (int)g->radius, wx, wy) >= 128)
            return 1;
    }
    return 0;
}

/* ---------------------------------------------------------------- damage, frames */
static gwin_t *bottom_window(void)
{
    gwin_t *w = wm_desktop()->child;
    while (w && w->next) w = w->next;
    return w;
}

/* what lies below some glass may have changed inside c: drop those caches; c grows over the slabs that will change */
static void invalidate(shz_rect_t *c, const gwin_t *origin)
{
    gwin_t *w;
    int above = !origin || origin == wm_desktop(), k;
    for (w = bottom_window(); w; w = w->prev) {
        fxwin_t *x;
        if (w == origin) { above = 1; continue; }
        x = fx_of(w);
        if (!x) continue;
        for (k = 0; k < FX_ITEMS; ++k) {
            fx_cache_t *cc = &x->cache[k];
            fx_item_t it;
            if (!cc->valid) continue;
            if (!shown(w)) { cc->valid = 0; continue; }         /* hidden: rebuilt whenever it comes back */
            if (!above || !fx_item(w, k, &it)) continue;
            if (touches(c, &it.sample)) { cc->valid = 0; unite(c, &it.box); }
        }
    }
}

void fx_expand(shz_rect_t *r)
{
    gwin_t *w;
    int grew, k, pass = 0;
    const int modern = fx_modern();
    do {
        grew = 0;
        for (w = bottom_window(); w; w = w->prev) {
            const fxwin_t *x = fx_of(w);
            int n = 0;
            if (x) n = (int)(x->nglass ? x->nglass : x->backdrop ? 1 : 0);
            if ((!modern && !n) || !shown(w) || fx_window_hidden(w)) continue;
            for (k = 0; k <= n; ++k) {
                fx_item_t it;
                if (!fx_item(w, k, &it) || contains(r, &it.sample) || !touches(r, &it.box)) continue;
                if (x && cache_current(&x->cache[k], &it)) continue;
                unite(r, &it.sample);
                grew = 1;
            }
        }
    } while (grew && ++pass < 8);
}

static void pend_add(const shz_rect_t *r)
{
    shz_rect_t a = *r;
    unsigned i;
    for (i = 0; i < g_npend; ) {
        shz_rect_t u = g_pend[i];
        unite(&u, &a);
        if (area(&u) <= area(&g_pend[i]) + area(&a) + 4096) {       /* close enough to compose as one */
            a = u;
            g_pend[i] = g_pend[--g_npend];
            i = 0;
            continue;
        }
        ++i;
    }
    if (g_npend == FX_PENDING) { unite(&a, &g_pend[0]); g_pend[0] = a; return; }
    g_pend[g_npend++] = a;
}

static void flush(void)
{
    shz_rect_t list[FX_PENDING];
    const unsigned n = g_npend;
    const uint64_t t0 = ticks_now();
    uint64_t took;
    unsigned i;
    if (!n) return;
    memcpy(list, g_pend, n * sizeof list[0]);
    g_npend = 0;
    ++g_frame;
    for (i = 0; i < n; ++i) {
        fx_expand(&list[i]);
        wm_compose(&list[i]);
    }
    g_last_frame = ticks_now();
    if (!g_stats) return;
    took = g_last_frame - t0;
    ++g_stat.frames;
    g_stat.ms += took;
    if (took > g_stat.worst) g_stat.worst = took;
    if (g_last_frame - g_stat.since >= 5000) {
        kprintf("K64 gfx: %u frames, mean %llu ms, worst %llu ms, %u glass slabs built\n", g_stat.frames,
                g_stat.ms / g_stat.frames, g_stat.worst, g_stat.builds);
        memset(&g_stat, 0, sizeof g_stat);
        g_stat.since = g_last_frame;
    }
}

void fx_flush_pending(void) { flush(); }

static void kick(void)
{
    if (!g_kicked) { g_kicked = 1; sem_post(&g_kick); }
}

void fx_damage(const shz_rect_t *screen, gwin_t *origin)
{
    const shz_rect_t scr = screen_rc();
    shz_rect_t c;
    if (!g_fb.ready || !isect(screen, &scr, &c)) return;
    if (origin != FX_ORIGIN_POINTER) invalidate(&c, origin);
    if (!fx_modern() && !anims_running()) {
        fx_expand(&c);
        ++g_frame;
        wm_compose(&c);
        return;
    }
    pend_add(&c);
    if (ticks_now() - g_last_frame >= FRAME_MS) flush();
    else kick();
}

/* ---------------------------------------------------------------- animations */
static int bez(int s, int p1, int p2)                   /* one coordinate of the cubic, s and result in 0..4096 */
{
    const int64_t u = 4096 - s;
    return (int)((3 * u * u * s * p1 + 3 * u * s * (int64_t)s * p2 + (int64_t)s * s * s * 100) / (100ll * 4096 * 4096));
}
static int ease(int t)                                  /* SHZ_EASE_*: 0..256 -> 0..256 */
{
    int lo = 0, hi = 4096, i;
    if (t <= 0) return 0;
    if (t >= 256) return 256;
    for (i = 0; i < 12; ++i) {
        const int m = (lo + hi) / 2;
        if (bez(m, SHZ_EASE_X1, SHZ_EASE_X2) < t * 16) lo = m; else hi = m;
    }
    return bez(lo, SHZ_EASE_Y1, SHZ_EASE_Y2) / 16;
}
static int in_out(int t) { return t <= 0 ? 0 : t >= 256 ? 256 : (t * t >> 8) * (768 - 2 * t) >> 8; }
static int lerp(int a, int b, int t) { return a + (int)((int64_t)(b - a) * t / 256); }

static void anim_free(anim_t *a)
{
    if (a->px) gfx_pages_free(a->px, a->bytes);
    memset(a, 0, sizeof *a);
}

static int anim_buffer(anim_t *a, const gwin_t *w)
{
    const uint64_t bytes = (uint64_t)w->w * (uint64_t)w->h * 4;
    if (w->w <= 0 || w->h <= 0 || bytes > (uint64_t)g_fb.width * g_fb.height * 8) return 0;
    if (a->bytes != bytes) {
        if (a->px) gfx_pages_free(a->px, a->bytes);
        a->px = gfx_pages_alloc(bytes);
        a->bytes = a->px ? bytes : 0;
        a->rendered = 0;
    }
    a->pw = w->w;
    a->ph = w->h;
    return a->px != 0;
}

/* a free slot, or the one already animating w (which is replaced) */
static anim_t *anim_new(const gwin_t *w, int type)
{
    anim_t *a = 0;
    unsigned i;
    for (i = 0; i < FX_ANIMS; ++i)
        if (g_anim[i].type && g_anim[i].hwnd == w->handle) anim_free(&g_anim[i]);
    for (i = 0; i < FX_ANIMS && !a; ++i)
        if (!g_anim[i].type) a = &g_anim[i];
    if (!a) return 0;                                   /* too many at once: the change just happens */
    a->type = type;
    a->hwnd = w->handle;
    a->started = 1;
    a->start = a->born = ticks_now();
    a->radius = fx_radius(w);
    a->from = a->drawn = win_rc(w);
    a->popup = !is_captioned(w);
    g_last_frame = 0;
    kick();
    return a;
}

static int anim_t256(const anim_t *a)
{
    const uint64_t now = ticks_now();
    if (!a->started || !a->dur) return 0;
    return now - a->start >= a->dur ? 256 : (int)((now - a->start) * 256 / a->dur);
}

/* where and how the animation is now: its rectangle (or the genie's bounds) and alpha or genie progress */
static void anim_state(const anim_t *a, const gwin_t *w, shz_rect_t *r, int *value)
{
    const int t = anim_t256(a), e = ease(t);
    switch (a->type) {
    case AN_OPEN:
    case AN_CLOSE: {
        const shz_rect_t base = a->type == AN_OPEN && w ? win_rc(w) : a->from;
        const int s = a->type == AN_OPEN ? 236 + (20 * e >> 8) : 256 - (14 * e >> 8);
        const int bw = base.right - base.left, bh = base.bottom - base.top;
        const int nw = bw * s >> 8, nh = bh * s >> 8;
        r->left = base.left + (bw - nw) / 2;
        r->top = base.top + (bh - nh) / 2;
        r->right = r->left + nw;
        r->bottom = r->top + nh;
        *value = a->type == AN_OPEN ? e : 256 - e;
        break;
    }
    case AN_MORPH: {
        const shz_rect_t to = w ? win_rc(w) : a->from;
        r->left = lerp(a->from.left, to.left, e); r->top = lerp(a->from.top, to.top, e);
        r->right = lerp(a->from.right, to.right, e); r->bottom = lerp(a->from.bottom, to.bottom, e);
        *value = 256;
        break;
    }
    default: {                                          /* AN_MINIMIZE, AN_RESTORE: the genie */
        const shz_rect_t win = a->type == AN_RESTORE && w ? win_rc(w) : a->from;
        gl_genie_bounds(&win, &a->to, r);
        *value = a->type == AN_MINIMIZE ? in_out(t) : 256 - in_out(t);
        break;
    }
    }
}

static void anim_draw(anim_t *a, const shz_rect_t *clip)
{
    int screen, value;
    const gl_img_t img = wm_target(&screen);
    gwin_t *w = a->hwnd ? wm_lookup(a->hwnd) : 0;
    shz_rect_t r;
    gl_img_t src;
    if (!screen || !a->started) return;
    if (a->type == AN_OPEN || a->type == AN_MORPH || a->type == AN_RESTORE) {       /* live: picture of this frame */
        if (!w || !wm_render_ok(w) || !anim_buffer(a, w)) return;
        if (a->rendered != g_frame) {
            wm_render_alone(w, a->px);
            a->rendered = g_frame;
        }
    }
    if (!a->px) return;
    src.px = a->px; src.w = a->pw; src.h = a->ph; src.stride = a->pw;
    anim_state(a, w, &r, &value);
    if (a->type == AN_MINIMIZE || a->type == AN_RESTORE) {
        const shz_rect_t win = a->type == AN_RESTORE && w ? win_rc(w) : a->from;
        if (value < 256) gl_genie(&img, clip, &src, &win, &a->to, (uint32_t)value);
        return;
    }
    {
        const int rad = a->pw ? a->radius * (r.right - r.left) / a->pw : 0;
        gl_shadow(&img, clip, &r, rad, (uint32_t)(value * (a->popup ? 190 : 230) >> 8));
        gl_blit_scaled(&img, clip, &src, &r, rad, (uint32_t)value);
        gl_outline(&img, clip, &r, rad, (uint32_t)(value * 0x2c >> 8) << 24);
    }
}

void fx_slot(gwin_t *w, const shz_rect_t *clip)
{
    const uint64_t h = w ? w->handle : 0;
    unsigned i;
    for (i = 0; i < FX_ANIMS; ++i) {
        anim_t *a = &g_anim[i];
        if (!a->type) continue;
        if (a->hwnd ? a->hwnd == h : a->anchor == h) anim_draw(a, clip);
    }
}

void fx_orphans(const shz_rect_t *clip)
{
    unsigned i;
    for (i = 0; i < FX_ANIMS; ++i) {
        anim_t *a = &g_anim[i];
        if (a->type && !a->hwnd && a->anchor && !wm_lookup(a->anchor)) anim_draw(a, clip);
    }
}

/* advance every animation and damage what it covered and covers */
static void anim_step(void)
{
    unsigned i;
    for (i = 0; i < FX_ANIMS; ++i) {
        anim_t *a = &g_anim[i];
        gwin_t *w;
        shz_rect_t r, d;
        const shz_rect_t scr = screen_rc();
        int value, done;
        if (!a->type) continue;
        w = a->hwnd ? wm_lookup(a->hwnd) : 0;
        if (!a->started) {
            if (ticks_now() - a->born < 90) continue;            /* give the application a moment to draw */
            a->started = 1;
            a->start = ticks_now();
        }
        done = anim_t256(a) >= 256 || (a->hwnd && !w) || !anims_on();
        anim_state(a, w, &r, &value);
        r = shadow_extent(r);
        d = a->drawn;
        unite(&d, &r);
        a->drawn = r;
        if (done) {
            if (w) { const shz_rect_t wr = shadow_extent(win_rc(w)); unite(&d, &wr); }
            anim_free(a);
        }
        if (isect(&d, &scr, &d)) {
            invalidate(&d, 0);
            pend_add(&d);
        }
    }
}

/* ---------------------------------------------------------------- window events */
static int animates(const gwin_t *w)
{
    const fxwin_t *x;
    if (!anims_on() || !is_top(w) || is_layered(w) || !wm_render_ok(w)) return 0;
    x = fx_of(w);
    if (x && (x->cloak || x->no_anim)) return 0;
    return is_captioned(w) || is_dropshadow(w);
}

static void minimise_target(const gwin_t *w, shz_rect_t *r)
{
    const fxwin_t *x = fx_of(w);
    if (x && x->has_min_rect) { *r = x->min_rect; return; }
    r->left = (int32_t)g_fb.width / 2 - 28;                     /* the middle of the dock */
    r->right = r->left + 56;
    r->top = (int32_t)g_fb.height - 12;
    r->bottom = (int32_t)g_fb.height;
}

void fx_will_hide(gwin_t *w)
{
    anim_t *a;
    unsigned i;
    if (!shown(w)) return;
    for (i = 0; i < FX_ANIMS; ++i)
        if (g_anim[i].type && g_anim[i].hwnd == w->handle) anim_free(&g_anim[i]);
    if (!animates(w) || !is_captioned(w)) return;               /* menus and tooltips go at once */
    a = anim_new(w, AN_CLOSE);
    if (!a) return;
    if (!anim_buffer(a, w)) { anim_free(a); return; }
    wm_render_alone(w, a->px);
    a->hwnd = 0;                                                /* from now on only a picture */
    a->anchor = w->next ? w->next->handle : 0;
    a->dur = SHZ_MOTION_FAST + 30;
}

void fx_will_minimise(gwin_t *w)
{
    anim_t *a;
    if (!shown(w) || !is_captioned(w) || !animates(w)) return;
    a = anim_new(w, AN_MINIMIZE);
    if (!a) return;
    if (!anim_buffer(a, w)) { anim_free(a); return; }
    wm_render_alone(w, a->px);
    minimise_target(w, &a->to);
    a->dur = SHZ_MOTION_SLOW + 80;
}

void fx_restored(gwin_t *w)
{
    anim_t *a;
    if (!shown(w) || !is_captioned(w) || !animates(w)) return;
    a = anim_new(w, AN_RESTORE);
    if (!a) return;
    minimise_target(w, &a->to);
    a->dur = SHZ_MOTION_SLOW + 80;
}

void fx_shown(gwin_t *w)
{
    anim_t *a;
    if (!shown(w) || !animates(w)) return;
    a = anim_new(w, AN_OPEN);
    if (!a) return;
    a->dur = a->popup ? SHZ_MOTION_FAST : SHZ_MOTION_NORMAL + 20;
    a->started = a->popup;                                      /* a window waits for its first picture */
}

void fx_presented(gwin_t *w)
{
    unsigned i;
    for (i = 0; i < FX_ANIMS; ++i) {
        anim_t *a = &g_anim[i];
        if (a->type == AN_OPEN && !a->started && a->hwnd == w->handle) {
            a->started = 1;
            a->start = ticks_now();
            kick();
        }
    }
}

void fx_morph(gwin_t *w, const shz_rect_t *from)
{
    const shz_rect_t now = win_rc(w);
    anim_t *a;
    unsigned i;
    if (!shown(w) || !is_captioned(w) || !animates(w) || !memcmp(from, &now, sizeof now)) return;
    for (i = 0; i < FX_ANIMS; ++i)
        if (g_anim[i].type == AN_OPEN && g_anim[i].hwnd == w->handle) return;
    a = anim_new(w, AN_MORPH);
    if (!a) return;
    a->from = a->drawn = *from;
    a->dur = SHZ_MOTION_NORMAL + 60;
}

/* ---------------------------------------------------------------- thumbnails */
static int thumb_rect(const thumb_t *t, gwin_t **dst, shz_rect_t *r)
{
    gwin_t *w = wm_lookup(t->dst);
    int32_t cx, cy;
    if (!w || !wm_is_visible(w)) return 0;
    wm_client_origin(w, &cx, &cy);
    r->left = cx + t->rd.left; r->top = cy + t->rd.top; r->right = cx + t->rd.right; r->bottom = cy + t->rd.bottom;
    if (dst) *dst = w;
    return !rc_empty(r);
}

static void thumb_damage(const thumb_t *t)
{
    gwin_t *w;
    shz_rect_t r;
    if (thumb_rect(t, &w, &r)) fx_damage(&r, wm_toplevel(w));
}

static void thumb_free_pixels(thumb_t *t)
{
    if (t->px) gfx_pages_free(t->px, (uint64_t)t->pw * (uint64_t)t->ph * 4);
    t->px = 0;
    t->pw = t->ph = 0;
}

static int thumb_render(thumb_t *t, int tw, int th)
{
    gwin_t *s = wm_lookup(t->src);
    gl_img_t full;
    shz_rect_t from;
    uint32_t *buf;
    uint64_t bytes;
    if (!s || !wm_render_ok(s) || s->w <= 0 || s->h <= 0 || tw <= 0 || th <= 0 || tw > (int)g_fb.width || th > (int)g_fb.height)
        return 0;
    bytes = (uint64_t)s->w * (uint64_t)s->h * 4;
    if (bytes > (uint64_t)g_fb.width * g_fb.height * 8) return 0;
    if (t->pw != tw || t->ph != th) {
        thumb_free_pixels(t);
        t->px = gfx_pages_alloc((uint64_t)tw * (uint64_t)th * 4);
        if (!t->px) return 0;
        t->pw = tw;
        t->ph = th;
    }
    buf = gfx_pages_alloc(bytes);
    if (!buf) return 0;
    wm_render_alone(s, buf);
    full.px = buf; full.w = s->w; full.h = s->h; full.stride = s->w;
    if (t->has_rs) from = t->rs;
    else {
        from.left = from.top = 0; from.right = s->w; from.bottom = s->h;
        if (t->client_only) {
            from.left = s->ncl; from.top = s->nct; from.right = s->w - s->ncr; from.bottom = s->h - s->ncb;
        }
    }
    gl_downscale(&full, &from, t->px, tw, th);
    gfx_pages_free(buf, bytes);
    t->dirty = 0;
    return 1;
}

static void thumbs_draw(const gwin_t *w, const shz_rect_t *clip)
{
    int screen;
    const gl_img_t img = wm_target(&screen);
    const shz_rect_t wr = win_rc(w);
    shz_rect_t c;
    unsigned i;
    if (!screen || !isect(clip, &wr, &c)) return;
    for (i = 0; i < FX_THUMBS; ++i) {
        thumb_t *t = &g_thumb[i];
        gwin_t *d;
        shz_rect_t r, o;
        gl_img_t src;
        if (!t->id || !t->visible || !t->opacity || !thumb_rect(t, &d, &r) || wm_toplevel(d) != w || !isect(&r, &c, &o))
            continue;
        {
            const gwin_t *source = wm_lookup(t->src);
            if (!source || cap_window_private(source)) continue;    /* a protected window has no previews */
        }
        if ((t->dirty || !t->px || t->pw != r.right - r.left || t->ph != r.bottom - r.top) &&
            !thumb_render(t, r.right - r.left, r.bottom - r.top))
            continue;
        src.px = t->px; src.w = t->pw; src.h = t->ph; src.stride = t->pw;
        gl_blit_scaled(&img, &c, &src, &r, 0, ((uint32_t)t->opacity * 256u + 127) / 255);
    }
}

void fx_source_changed(gwin_t *top)
{
    unsigned i;
    for (i = 0; i < FX_THUMBS; ++i)
        if (g_thumb[i].id && g_thumb[i].src == top->handle) {
            g_thumb[i].dirty = 1;
            if (g_thumb[i].visible) thumb_damage(&g_thumb[i]);
        }
}

/* ---------------------------------------------------------------- composing */
static gl_corners_t g_corners;                  /* top-level windows are composed one at a time */

void fx_window_begin(gwin_t *w, const shz_rect_t *clip)
{
    int screen;
    const gl_img_t img = wm_target(&screen);
    const shz_rect_t wr = win_rc(w);
    const int rad = fx_radius(w);
    if (screen && rad && !is_layered(w) && shown(w)) gl_corners_save(&img, clip, &wr, rad, &g_corners);
}

void fx_window_end(gwin_t *w, const shz_rect_t *clip)
{
    int screen;
    const gl_img_t img = wm_target(&screen);
    const shz_rect_t wr = win_rc(w);
    const int rad = fx_radius(w);
    if (!screen || !shown(w)) return;
    thumbs_draw(w, clip);
    if (rad && !is_layered(w)) {
        const fxwin_t *x = fx_of(w);
        uint32_t line = frame_dark(w) ? 0x34ffffffu : 0x30000000u;
        if (x && x->border_color == COLOR_NONE) line = 0;
        else if (x && x->border_color != COLOR_DEFAULT) line = 0xff000000u | (x->border_color & 0x00ffffffu);
        gl_corners_restore(&img, clip, &wr, rad, &g_corners);
        gl_outline(&img, clip, &wr, rad, line);
    }
}

/* ---------------------------------------------------------------- window frames */
static void fill(const gl_img_t *img, const shz_rect_t *clip, int l, int t, int r, int b, uint32_t c)
{
    const shz_rect_t q = { l, t, r, b }, all = { 0, 0, img->w, img->h };
    shz_rect_t o, o2;
    int x, y;
    if (!isect(&q, clip, &o) || !isect(&o, &all, &o2)) return;
    for (y = o2.top; y < o2.bottom; ++y) {
        uint32_t *p = img->px + (uint64_t)y * (uint32_t)img->stride + (uint32_t)o2.left;
        for (x = o2.left; x < o2.right; ++x) *p++ = c;
    }
}

static void glyph_px(const gl_img_t *img, const shz_rect_t *clip, int x, int y, uint32_t colour)
{
    if (x >= 0 && y >= 0 && x < img->w && y < img->h && x >= clip->left && x < clip->right && y >= clip->top &&
        y < clip->bottom)
        img->px[(uint64_t)y * (uint32_t)img->stride + (uint32_t)x] = colour;
}

/* The close, minimize or zoom mark around (cx, cy), half pixels wide on each side. */
static void mark(const gl_img_t *img, const shz_rect_t *clip, int cx, int cy, int half, int which, int maximized,
                 uint32_t colour)
{
    int i;
    for (i = -half; i < half; ++i) {
        if (which == SHZ_CAPBTN_CLOSE) {
            glyph_px(img, clip, cx + i, cy + i, colour);
            glyph_px(img, clip, cx + i, cy - 1 - i, colour);
        } else if (which == SHZ_CAPBTN_MINIMIZE) {
            glyph_px(img, clip, cx + i, cy, colour);
        } else {                                            /* an outlined square; two when the window can restore */
            const int s = maximized ? half - 1 : half;
            if (i < -s || i >= s) continue;
            glyph_px(img, clip, cx + i, cy - s, colour);
            glyph_px(img, clip, cx + i, cy + s - 1, colour);
            glyph_px(img, clip, cx - s, cy + i, colour);
            glyph_px(img, clip, cx + s - 1, cy + i, colour);
            if (maximized) {
                glyph_px(img, clip, cx + i + 2, cy - s - 2, colour);
                glyph_px(img, clip, cx + s + 1, cy + i - 2, colour);
            }
        }
    }
}

static void disc(const gl_img_t *img, const shz_rect_t *clip, int cx, int cy, int r, uint32_t rgb, int ring)
{
    const shz_rect_t q = { cx - r, cy - r, cx + r, cy + r }, all = { 0, 0, img->w, img->h };
    const shz_rect_t in = { q.left + 1, q.top + 1, q.right - 1, q.bottom - 1 };
    shz_rect_t o, o2;
    int x, y;
    if (!isect(&q, clip, &o) || !isect(&o, &all, &o2)) return;
    for (y = o2.top; y < o2.bottom; ++y)
        for (x = o2.left; x < o2.right; ++x) {
            const uint32_t cov = gl_coverage(&q, r, x, y);
            uint32_t *p = img->px + (uint64_t)y * (uint32_t)img->stride + (uint32_t)x, c = rgb;
            if (!cov) continue;
            if (ring) c = gl_mix(gl_mix(rgb, 0, 40), rgb, gl_coverage(&in, r - 1, x, y));   /* a slightly darker ring */
            *p = gl_mix(*p, c, cov);
        }
}

/* One caption button in the theme's style. `top` is the caption's first row. */
static void button(const gl_img_t *img, const shz_rect_t *clip, const gwin_t *w, int n, int cx, int top, int dark,
                   int active, int enabled)
{
    const shz_theme_t *t = wm_theme();
    const shz_palette_t *p = dark ? &t->dark : &t->light;
    const shz_capgeom_t g = shz_capbtn_geom(t->button_style);
    const int cy = top + SHZ_CAPTION_H / 2, hover = g_hover == w->handle, maxed = (w->style & SHZ_WS_MAXIMIZE) != 0;
    const uint32_t ink = !enabled ? p->text_off : active || hover ? p->caption_text : p->caption_text_off;
    if (t->button_style == SHZ_BTN_DOTS) {
        static const uint32_t dot[3] = { SHZ_DOT_CLOSE, SHZ_DOT_MINIMIZE, SHZ_DOT_ZOOM };
        const uint32_t rgb = enabled && (active || hover) ? dot[n - 1] : p->dot_off;
        disc(img, clip, cx, cy, g.d / 2, rgb, 1);
        if (enabled && hover) mark(img, clip, cx, cy, 3, n, 0, gl_mix(rgb, 0, 140));
    } else if (t->button_style == SHZ_BTN_ROUND) {
        disc(img, clip, cx, cy, g.d / 2, p->control_down, 0);
        mark(img, clip, cx, cy, 4, n, maxed, ink);
    } else {
        const int red = hover && g_hover_button == n && n == SHZ_CAPBTN_CLOSE && enabled;
        if (hover && g_hover_button == n && enabled)
            fill(img, clip, cx - g.d / 2, top, cx + g.d / 2, top + SHZ_CAPTION_H,
                 red ? p->danger : p->control_hover);
        mark(img, clip, cx, cy, 5, n, maxed, red ? 0x00ffffffu : ink);
    }
}

void fx_frame_chrome(gwin_t *w, int ox, int oy, const shz_rect_t *clip)
{
    int screen;
    const gl_img_t img = wm_target(&screen);
    const int dark = frame_dark(w), active = wm_is_active(w);
    const int frame = shz_frame_w(w->style, w->exstyle);
    const fxwin_t *x = fx_of(w);
    const shz_theme_t *t = wm_theme();
    const shz_palette_t *p = dark ? &t->dark : &t->light;
    const shz_capgeom_t g = shz_capbtn_geom(t->button_style);
    int left, right, n;
    if (!(w->ncl | w->nct | w->ncr | w->ncb)) return;
    if (!is_captioned(w)) {
        fill(&img, clip, ox, oy, ox + w->w, oy + w->nct, p->surface);
        return;
    }
    if (screen) draw_item(w, 0, clip);
    else {                                                      /* a picture of the window alone: no backdrop */
        const uint32_t tint = caption_tint(w, dark);
        fill(&img, clip, ox, oy, ox + w->w, oy + w->nct,
             gl_mix(p->window, tint & 0x00ffffffu, (tint >> 24) + 1));
    }
    {
        const int ct = oy + frame, cl = ox + frame, cr = ox + w->w - frame;
        left = cl + 10;
        right = cr - 10;
        if (w->style & SHZ_WS_SYSMENU) {
            for (n = SHZ_CAPBTN_CLOSE; n <= SHZ_CAPBTN_ZOOM; ++n) {
                const int bx = ox + shz_capbtn_cx(n, w->style, w->exstyle, w->w, t->button_side, t->button_style);
                if ((w->exstyle & SHZ_WS_EX_TOOLWINDOW) && n != SHZ_CAPBTN_CLOSE) continue;
                button(&img, clip, w, n, bx, ct, dark, active, shz_capbtn_enabled(w->style, w->exstyle, n));
                if (t->button_side == SHZ_BTN_RIGHT) right = imin(right, bx - g.step / 2 - 8);
                else left = imax(left, bx + g.step / 2 + 8);
            }
        }
        if (w->title_len) {
            const int art = x && x->title_art;
            const int tw = art ? x->art_w : gfx_text_width(w->title, w->title_len), th = art ? x->art_h : GFX_FONT_H;
            const int ty = ct + (SHZ_CAPTION_H - th) / 2;
            /* centred, clear of the buttons; flat buttons put the title on the left */
            int tx = t->button_style == SHZ_BTN_FLAT ? left : (cl + cr - tw) / 2;
            shz_rect_t cap, o;
            uint32_t colour = active ? p->caption_text : p->caption_text_off;
            if (x && x->text_color != COLOR_DEFAULT && x->text_color != COLOR_NONE) colour = x->text_color & 0x00ffffffu;
            if (tx + tw > right) tx = right - tw;
            if (tx < left) tx = left;
            cap.left = tx; cap.top = ty; cap.right = right; cap.bottom = ty + th;
            if (tx + tw < cap.right) cap.right = tx + tw;
            if (!isect(&cap, clip, &o)) return;
            if (!art) {
                gfx_text(img.px, img.stride, img.w, img.h, tx, ty, w->title, w->title_len, colour,
                         o.left, o.top, o.right, o.bottom);
            } else {
                int px, py;
                for (py = o.top; py < o.bottom; ++py) {
                    const uint8_t *cov = x->title_art + (size_t)(py - ty) * x->art_w;
                    uint32_t *row = img.px + (size_t)py * (size_t)img.stride;
                    for (px = o.left; px < o.right; ++px)
                        if (cov[px - tx]) row[px] = gl_mix(row[px], colour, cov[px - tx] + (cov[px - tx] >> 7));
                }
            }
        }
    }
}

/* The sizing frame is kept (hit testing and client sizes stay as they were) but painted as a continuation of the client:
 * each band repeats the client's edge pixels, so a window has no visible border. */
void fx_frame_edges(gwin_t *w, int ox, int oy, const shz_rect_t *clip)
{
    int screen;
    const gl_img_t img = wm_target(&screen);
    const int cw = w->w - w->ncl - w->ncr, ch = w->h - w->nct - w->ncb, cx = ox + w->ncl, cy = oy + w->nct;
    const int clear = (w->exstyle & (WS_EX_TRANSPARENT_ | WS_EX_LAYERED_)) == WS_EX_TRANSPARENT_;
    const uint32_t face = frame_dark(w) ? wm_theme()->dark.surface : wm_theme()->light.surface;
    const int have = !clear && w->surf && cw > 0 && ch > 0 && w->sw >= cw && w->sh >= ch;
    const shz_rect_t bands[3] = { { ox, cy, cx, cy + (ch > 0 ? ch : 0) },
                                  { cx + (cw > 0 ? cw : 0), cy, ox + w->w, cy + (ch > 0 ? ch : 0) },
                                  { ox, cy + (ch > 0 ? ch : 0), ox + w->w, oy + w->h } };
    const shz_rect_t all = { 0, 0, img.w, img.h };
    int i, x, y;
    if (!(w->ncl | w->ncr | w->ncb)) return;
    for (i = 0; i < 3; ++i) {
        shz_rect_t o, o2;
        if (!isect(&bands[i], clip, &o) || !isect(&o, &all, &o2)) continue;
        for (y = o2.top; y < o2.bottom; ++y) {
            uint32_t *p = img.px + (uint64_t)y * (uint32_t)img.stride + (uint32_t)o2.left;
            for (x = o2.left; x < o2.right; ++x) {
                const int sx = imax(0, imin(x - cx, cw - 1)), sy = imax(0, imin(y - cy, ch - 1));
                *p++ = have ? w->surf[(uint64_t)sy * (uint32_t)w->sw + (uint32_t)sx] : face;
            }
        }
    }
}

/* ---------------------------------------------------------------- pointer */
/* The part of the caption that holds the buttons, in screen coordinates. */
static shz_rect_t button_strip(const gwin_t *w)
{
    const shz_theme_t *t = wm_theme();
    const shz_capgeom_t g = shz_capbtn_geom(t->button_style);
    const int f = shz_frame_w(w->style, w->exstyle);
    const int a = shz_capbtn_cx(SHZ_CAPBTN_CLOSE, w->style, w->exstyle, w->w, t->button_side, t->button_style);
    const int b = shz_capbtn_cx(t->button_side == SHZ_BTN_RIGHT ? SHZ_CAPBTN_MINIMIZE : SHZ_CAPBTN_ZOOM, w->style,
                                w->exstyle, w->w, t->button_side, t->button_style);
    const shz_rect_t r = { w->x + imin(a, b) - g.step / 2 - 2, w->y + f, w->x + imax(a, b) + g.step / 2 + 2,
                           w->y + f + SHZ_CAPTION_H };
    return r;
}

static void button_damage(uint64_t h)
{
    gwin_t *w = h ? wm_lookup(h) : 0;
    shz_rect_t r;
    if (!w || !shown(w)) return;
    r = button_strip(w);
    r.left = imax(r.left, w->x);
    r.right = imin(r.right, w->x + w->w);
    r.top = w->y;
    r.bottom = imin(w->y + w->h, w->y + w->nct);
    fx_damage(&r, w);
}

void fx_pointer(int32_t px, int32_t py)
{
    uint64_t now = 0, before = g_hover;
    int button = 0;
    const int button_before = g_hover_button;
    if (fx_modern()) {
        gwin_t *w = wm_input_hit(px, py);
        if (w) w = wm_toplevel(w);
        if (w && is_captioned(w)) {
            const shz_rect_t r = button_strip(w);
            if (px >= r.left && px < r.right && py >= r.top && py < r.bottom) {
                const shz_theme_t *t = wm_theme();
                now = w->handle;
                button = shz_capbtn_at(w->style, w->exstyle, px - w->x, py - w->y, w->w, t->button_side, t->button_style);
            }
        }
    }
    if (now == before && button == button_before) return;
    g_hover = now;
    g_hover_button = button;
    button_damage(before);
    button_damage(now);
}

/* ---------------------------------------------------------------- lifetime */
static void title_repaint(gwin_t *w)
{
    if (fx_modern() && wm_is_visible(w)) {
        const shz_rect_t r = win_rc(w);
        fx_damage(&r, 0);
    }
}

void fx_title_art(gwin_t *w, uint8_t *coverage, uint32_t cw, uint32_t ch)
{
    fxwin_t *x = coverage ? fx_make(w) : fx_of(w);
    if (!x) { kfree(coverage); return; }
    kfree(x->title_art);
    x->title_art = coverage;
    x->art_w = (uint16_t)(coverage ? cw : 0);
    x->art_h = (uint16_t)(coverage ? ch : 0);
    title_repaint(w);
}

void fx_title_changed(gwin_t *w)
{
    fxwin_t *x = fx_of(w);
    if (!x || !x->title_art) return;
    kfree(x->title_art);
    x->title_art = 0;
    x->art_w = x->art_h = 0;
}

void fx_window_gone(gwin_t *w)
{
    fxwin_t *x = fx_of(w);
    unsigned i;
    for (i = 0; i < FX_ANIMS; ++i)
        if (g_anim[i].type && g_anim[i].hwnd == w->handle) anim_free(&g_anim[i]);
    for (i = 0; i < FX_THUMBS; ++i) {
        thumb_t *t = &g_thumb[i];
        if (!t->id || (t->src != w->handle && t->dst != w->handle)) continue;
        thumb_free_pixels(t);
        if (t->dst != w->handle) {
            const thumb_t old = *t;
            memset(t, 0, sizeof *t);
            thumb_damage(&old);
        } else memset(t, 0, sizeof *t);
    }
    if (g_hover == w->handle) g_hover = 0;
    if (!x) return;
    for (i = 0; i < FX_ITEMS; ++i) cache_drop(&x->cache[i]);
    kfree(x->title_art);
    g_fx[slot_of(w)] = 0;
    kfree(x);
}

void fx_reset(void)
{
    unsigned i, k;
    for (i = 0; i < FX_ANIMS; ++i)
        if (g_anim[i].type) anim_free(&g_anim[i]);
    for (i = 0; i < FX_THUMBS; ++i)
        if (g_thumb[i].id) { thumb_free_pixels(&g_thumb[i]); g_thumb[i].dirty = 1; }
    for (i = 0; i < GFX_MAX_WINDOWS; ++i)
        if (g_fx[i])
            for (k = 0; k < FX_ITEMS; ++k) cache_drop(&g_fx[i]->cache[k]);
    if (g_small) memset(g_small, 0, (size_t)g_scratch_pixels * 4);
    if (g_tmp) memset(g_tmp, 0, (size_t)g_scratch_pixels * 4);
}

/* ---------------------------------------------------------------- NtUserWindowOp */
static thumb_t *thumb_find(uint32_t id, const gwin_t *dst)
{
    thumb_t *t = &g_thumb[(id & 0xff) % FX_THUMBS];
    return id && t->id == id && t->dst == dst->handle ? t : 0;
}

static void window_changed(gwin_t *w)
{
    shz_rect_t r = shadow_extent(win_rc(w));
    fx_damage(&r, 0);
}

int32_t fx_winop(process_t *cur, gwin_t *w, shz_winop_t *o, const shz_glass_t *glass)
{
    fxwin_t *x;
    unsigned i;
    switch (o->op) {
    case SHZ_WOP_SET_GLASS: {
        if (!is_top(w) || !(w->exstyle & WS_EX_LAYERED_)) return STATUS_INVALID_PARAMETER;
        if (!(x = fx_make(w))) return STATUS_NO_MEMORY;
        x->nglass = o->count;
        if (o->count) memcpy(x->glass, glass, o->count * sizeof *glass);
        for (i = 0; i < FX_ITEMS; ++i) x->cache[i].valid = 0;
        window_changed(w);
        break;
    }
    case SHZ_WOP_SET_ATTR: {
        if (!is_top(w)) return STATUS_INVALID_PARAMETER;
        if (!(x = fx_make(w))) return STATUS_NO_MEMORY;
        switch (o->key) {
        case SHZ_ATTR_CORNER:
            if (o->alpha > SHZ_CORNER_PREF_SMALL) return STATUS_INVALID_PARAMETER;
            x->corner = (uint8_t)o->alpha;
            break;
        case SHZ_ATTR_DARK:
            if (o->alpha > 2) return STATUS_INVALID_PARAMETER;
            x->dark = (uint8_t)o->alpha;
            break;
        case SHZ_ATTR_BACKDROP: x->backdrop = o->alpha != 0; break;
        case SHZ_ATTR_CLOAK: x->cloak = o->alpha != 0; break;
        case SHZ_ATTR_NO_TRANSITIONS: x->no_anim = o->alpha != 0; break;
        case SHZ_ATTR_CAPTION_COLOR: x->caption_color = o->alpha; break;
        case SHZ_ATTR_TEXT_COLOR: x->text_color = o->alpha; break;
        case SHZ_ATTR_BORDER_COLOR: x->border_color = o->alpha; break;
        case SHZ_ATTR_MINIMIZE_RECT:
            x->has_min_rect = o->w > 0 && o->h > 0 && o->w < 4096 && o->h < 4096 && o->x > -8192 && o->x < 8192 &&
                              o->y > -8192 && o->y < 8192;
            x->min_rect.left = o->x; x->min_rect.top = o->y;
            x->min_rect.right = o->x + (x->has_min_rect ? o->w : 0); x->min_rect.bottom = o->y + (x->has_min_rect ? o->h : 0);
            return STATUS_SUCCESS;                              /* nothing on screen changes */
        default: return STATUS_INVALID_PARAMETER;
        }
        if (wm_is_visible(w)) window_changed(w);
        break;
    }
    case SHZ_WOP_GET_ATTR:
        x = fx_of(w);
        switch (o->key) {
        case SHZ_ATTR_CORNER: o->alpha = x ? x->corner : 0; break;
        case SHZ_ATTR_DARK: o->alpha = x ? x->dark : 0; break;
        case SHZ_ATTR_BACKDROP: o->alpha = x ? x->backdrop : 0; break;
        case SHZ_ATTR_CLOAK: o->alpha = x ? x->cloak : 0; break;
        case SHZ_ATTR_BOUNDS: o->x = w->x; o->y = w->y; o->w = w->w; o->h = w->h; break;
        default: return STATUS_INVALID_PARAMETER;
        }
        break;
    case SHZ_WOP_THUMB_REGISTER: {
        gwin_t *s = wm_lookup(o->bits);
        if (!s || !is_top(s) || !is_top(w) || s == w) return STATUS_INVALID_PARAMETER;
        if (!gfx_auth_window(cur, s)) return STATUS_ACCESS_DENIED;
        for (i = 0; i < FX_THUMBS && g_thumb[i].id; ++i) { }
        if (i == FX_THUMBS) return STATUS_NO_MEMORY;
        memset(&g_thumb[i], 0, sizeof g_thumb[i]);
        if (!++g_thumb_serial) g_thumb_serial = 1;
        g_thumb[i].id = (g_thumb_serial << 8) | i;
        g_thumb[i].dst = w->handle;
        g_thumb[i].src = s->handle;
        g_thumb[i].opacity = 255;
        o->count = g_thumb[i].id;
        break;
    }
    case SHZ_WOP_THUMB_UPDATE: {
        thumb_t *t = thumb_find(o->count, w);
        thumb_t old;
        const shz_rect_t r = { o->x, o->y, o->x + o->w, o->y + o->h };
        if (!t) return STATUS_INVALID_PARAMETER;
        if (((o->flags & SHZ_THUMB_RECTDEST) && (o->w < 0 || o->h < 0 || o->w > 8192 || o->h > 8192 || o->x < -16384 ||
             o->x > 16384 || o->y < -16384 || o->y > 16384)) ||
            ((o->flags & SHZ_THUMB_RECTSOURCE) && (o->dirty.left < 0 || o->dirty.top < 0 || o->dirty.right > 16384 ||
             o->dirty.bottom > 16384 || rc_empty(&o->dirty))))
            return STATUS_INVALID_PARAMETER;
        old = *t;
        if (o->flags & SHZ_THUMB_RECTDEST) t->rd = r;
        if (o->flags & SHZ_THUMB_RECTSOURCE) { t->rs = o->dirty; t->has_rs = 1; }
        if (o->flags & SHZ_THUMB_OPACITY) t->opacity = (uint8_t)(o->alpha > 255 ? 255 : o->alpha);
        if (o->flags & SHZ_THUMB_VISIBLE) t->visible = (o->flags & SHZ_THUMB_IS_VISIBLE) != 0;
        if (o->flags & SHZ_THUMB_CLIENTONLY) t->client_only = (o->flags & SHZ_THUMB_IS_CLIENTONLY) != 0;
        if (o->flags & (SHZ_THUMB_RECTSOURCE | SHZ_THUMB_CLIENTONLY)) t->dirty = 1;
        if (old.visible) thumb_damage(&old);
        if (t->visible) thumb_damage(t);
        break;
    }
    case SHZ_WOP_THUMB_UNREGISTER: {
        thumb_t *t = thumb_find(o->count, w);
        thumb_t old;
        if (!t) return STATUS_INVALID_PARAMETER;
        thumb_free_pixels(t);
        old = *t;
        memset(t, 0, sizeof *t);
        if (old.visible) thumb_damage(&old);
        break;
    }
    case SHZ_WOP_THUMB_QUERY:
        if (!gfx_auth_window(cur, w)) return STATUS_ACCESS_DENIED;
        o->w = w->w;
        o->h = w->h;
        break;
    default: return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

/* ---------------------------------------------------------------- the frame clock */
static void fx_main(void *arg)
{
    int busy = 0;
    (void)arg;
    for (;;) {
        sem_wait_timeout(&g_kick, busy ? 4 : 250);
        mutex_lock(&gfx_lock);
        g_kicked = 0;
        if ((g_npend || anims_running()) && ticks_now() - g_last_frame >= FRAME_MS) {
            anim_step();
            flush();
        }
        busy = g_npend || anims_running();
        mutex_unlock(&gfx_lock);
    }
}

void fx_start(void)
{
    sem_init(&g_kick, 0);
    g_stats = k64_cmdline_has("shz.gfxstats");
    if (!thread_create("gfxframe", fx_main, 0)) kprintf("K64 gfx: no frame clock thread; animations are off\n");
}
