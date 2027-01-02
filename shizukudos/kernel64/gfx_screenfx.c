/* SPDX-License-Identifier: GPL-2.0-only
 * Screen effects: the magnifier and colour filters (inverted colours, grayscale, night light).
 *
 * They change only what reaches the display. While one is on, gfx_fb_present() comes here: the composed pixels are
 * saved, the filtered picture is written into the back buffer for the backend to show, and the composed pixels are
 * put back. So screen captures, the pointer sprite and every backend (including virtio-gpu, whose scanout memory is
 * the back buffer) need no knowledge of the effects. All of it runs under gfx_lock. */
#include "gfx.h"
#include "gfx_fb.h"

static struct {
    uint32_t zoom;                              /* 16.16 */
    int32_t focus_x, focus_y;
    int32_t color[3][4];
    int color_on, diagonal;
    uint8_t lut[3][256];                        /* diagonal matrices: one table a channel */
} g_sfx = { 0x10000u, SHZ_SFX_FOLLOW, SHZ_SFX_FOLLOW, { { 0x10000, 0, 0, 0 }, { 0, 0x10000, 0, 0 }, { 0, 0, 0x10000, 0 } },
            0, 1, { { 0 } } };
static uint32_t *g_save;                        /* width*height, allocated when the first effect is turned on */
static uint64_t g_save_bytes;
static int g_refresh;

/* The saved copy follows the screen size, which can change while an effect is on. */
static int save_fits(void)
{
    const uint64_t bytes = (uint64_t)g_fb.width * g_fb.height * 4u;
    if (g_save && g_save_bytes == bytes) return 1;
    if (g_save) gfx_pages_free(g_save, g_save_bytes);
    g_save = gfx_pages_alloc(bytes);
    g_save_bytes = g_save ? bytes : 0;
    return g_save != 0;
}

static uint32_t clamp8(int32_t v) { return v < 0 ? 0u : v > 255 ? 255u : (uint32_t)v; }

static uint32_t filter_pixel(uint32_t p)
{
    const int32_t r = (int32_t)((p >> 16) & 255u), g = (int32_t)((p >> 8) & 255u), b = (int32_t)(p & 255u);
    uint32_t out = 0;
    unsigned i;
    if (g_sfx.diagonal)
        return (uint32_t)g_sfx.lut[0][r] << 16 | (uint32_t)g_sfx.lut[1][g] << 8 | g_sfx.lut[2][b];
    for (i = 0; i < 3; ++i) {
        const int64_t v = (int64_t)g_sfx.color[i][0] * r + (int64_t)g_sfx.color[i][1] * g + (int64_t)g_sfx.color[i][2] * b;
        out = out << 8 | clamp8((int32_t)(v / 65536) + g_sfx.color[i][3]);
    }
    return out;
}

/* The magnified view of an axis: where source sampling starts. Following the pointer, p*(z-1)/z keeps the content
 * under the pointer under it on screen, so clicks land where they appear to. */
static uint32_t origin(int32_t focus, int32_t pointer, uint32_t size)
{
    const int64_t span = (int64_t)(((uint64_t)size << 16) / g_sfx.zoom), limit = (int64_t)size - span;
    int64_t at = focus == SHZ_SFX_FOLLOW ? (int64_t)pointer - (int64_t)(((uint64_t)(uint32_t)pointer << 16) / g_sfx.zoom) : focus;
    if (at > limit) at = limit;
    return at < 0 ? 0u : (uint32_t)at;
}

static void present(int x, int y, int w, int h)
{
    const uint32_t W = g_fb.width, H = g_fb.height;
    const int zoomed = g_sfx.zoom > 0x10000u;
    uint32_t ox = 0, oy = 0, row, col;
    if (!save_fits()) {                                 /* out of memory after a mode change: show unfiltered */
        gfx_fb_show(x, y, w, h);
        return;
    }
    if (zoomed) {
        x = y = 0;
        w = (int)W;
        h = (int)H;
        ox = origin(g_sfx.focus_x, g_ptr_x < 0 ? 0 : g_ptr_x, W);
        oy = origin(g_sfx.focus_y, g_ptr_y < 0 ? 0 : g_ptr_y, H);
    }
    for (row = (uint32_t)y; row < (uint32_t)(y + h); ++row)
        memcpy(g_save + (uint64_t)row * W + x, g_fb.back + (uint64_t)row * W + x, (size_t)w * 4u);
    for (row = (uint32_t)y; row < (uint32_t)(y + h); ++row) {
        uint32_t *d = g_fb.back + (uint64_t)row * W;
        const uint32_t sy = zoomed ? oy + (uint32_t)(((uint64_t)row << 16) / g_sfx.zoom) : row;
        const uint32_t *s = g_save + (uint64_t)(sy < H ? sy : H - 1u) * W;
        for (col = (uint32_t)x; col < (uint32_t)(x + w); ++col) {
            const uint32_t sx = zoomed ? ox + (uint32_t)(((uint64_t)col << 16) / g_sfx.zoom) : col;
            const uint32_t p = s[sx < W ? sx : W - 1u];
            d[col] = g_sfx.color_on ? filter_pixel(p) : p;
        }
    }
    gfx_fb_show(x, y, w, h);                            /* rotation and scaling come after the filter */
    for (row = (uint32_t)y; row < (uint32_t)(y + h); ++row)
        memcpy(g_fb.back + (uint64_t)row * W + x, g_save + (uint64_t)row * W + x, (size_t)w * 4u);
}

static void update_hook(void)
{
    const int on = g_sfx.zoom > 0x10000u || g_sfx.color_on;
    g_fb.present_filtered = on && g_fb.ready && save_fits() ? present : 0;
    g_refresh = 1;
}

void gfx_screenfx_get(shz_screenfx_t *out)
{
    out->zoom = g_sfx.zoom;
    out->focus_x = g_sfx.focus_x;
    out->focus_y = g_sfx.focus_y;
    memcpy(out->color, g_sfx.color, sizeof out->color);
}

void gfx_screenfx_apply_zoom(uint32_t zoom, int32_t focus_x, int32_t focus_y)
{
    g_sfx.zoom = zoom < 0x10000u ? 0x10000u : zoom > 0x100000u ? 0x100000u : zoom;
    g_sfx.focus_x = focus_x;
    g_sfx.focus_y = focus_y;
    update_hook();
}

/* 0, or -1 for coefficients outside +-4.0 / offsets outside +-1020 */
int gfx_screenfx_apply_color(const int32_t color[3][4])
{
    unsigned i, j, v;
    int identity = 1, diagonal = 1;
    for (i = 0; i < 3; ++i) {
        for (j = 0; j < 3; ++j) {
            if (color[i][j] < -0x40000 || color[i][j] > 0x40000) return -1;
            if (color[i][j] != (i == j ? 0x10000 : 0)) identity = 0;
            if (i != j && color[i][j]) diagonal = 0;
        }
        if (color[i][3] < -1020 || color[i][3] > 1020) return -1;
        if (color[i][3]) identity = 0;
    }
    memcpy(g_sfx.color, color, sizeof g_sfx.color);
    g_sfx.color_on = !identity;
    g_sfx.diagonal = diagonal;
    if (diagonal)
        for (i = 0; i < 3; ++i)
            for (v = 0; v < 256; ++v)
                g_sfx.lut[i][v] = (uint8_t)clamp8((int32_t)((int64_t)color[i][i] * (int32_t)v / 65536) + color[i][3]);
    update_hook();
    return 0;
}

int gfx_screenfx_refresh_needed(void)
{
    const int r = g_refresh;
    g_refresh = 0;
    return r;
}
