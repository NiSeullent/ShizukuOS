/* SPDX-License-Identifier: GPL-2.0-only
 * The drawing of gfx.h: PlutoVG for shapes, appkit's FreeType text, and direct pixel loops for glows and particles,
 * which are drawn by the hundred and must stay cheap on a machine without a graphics driver. */
#include "appkit.h"
#include "gfx.h"
#include "pg_core.h"

static ak_canvas cv;
static float scale = 1, off_x, off_y, shake_x, shake_y;
static int clip_x0, clip_y0, clip_x1, clip_y1;

static float X(float x) { return off_x + (x + shake_x) * scale; }
static float Y(float y) { return off_y + (y + shake_y) * scale; }

static void clip_reset(void)
{
    clip_x0 = (int)off_x;
    clip_y0 = (int)off_y;
    clip_x1 = (int)(off_x + PG_W * scale + 0.5f);
    clip_y1 = (int)(off_y + PG_H * scale + 0.5f);
    if (clip_x0 < 0) clip_x0 = 0;
    if (clip_y0 < 0) clip_y0 = 0;
    if (clip_x1 > cv.w) clip_x1 = cv.w;
    if (clip_y1 > cv.h) clip_y1 = cv.h;
}

static void vg_clip(void)
{
    plutovg_canvas_clip_rect(cv.vg, (float)clip_x0, (float)clip_y0, (float)(clip_x1 - clip_x0),
                             (float)(clip_y1 - clip_y0));
}

int gx_begin(int client_w, int client_h)
{
    float sx, sy;
    int fresh = !cv.px || cv.w != client_w || cv.h != client_h;
    if (!ak_canvas_size(&cv, client_w, client_h)) return 0;
    sx = (float)cv.w / PG_W;
    sy = (float)cv.h / PG_H;
    scale = sx < sy ? sx : sy;
    off_x = (float)(int)((cv.w - PG_W * scale) / 2);
    off_y = (float)(int)((cv.h - PG_H * scale) / 2);
    shake_x = shake_y = 0;
    if (fresh) ak_clear(&cv, 0x000000);
    clip_reset();
    plutovg_canvas_reset_matrix(cv.vg);
    return 1;
}

void gx_end(HDC dc)
{
    GdiFlush();
    ak_present(&cv, dc);
}

void gx_free(void) { ak_canvas_free(&cv); }

void gx_to_logical(int x, int y, float *lx, float *ly)
{
    *lx = ((float)x - off_x) / scale;
    *ly = ((float)y - off_y) / scale;
}

void gx_shake(float dx, float dy)
{
    shake_x = dx;
    shake_y = dy;
}

void gx_clip(float x, float y, float w, float h)
{
    clip_reset();
    if (w <= 0 || h <= 0) return;
    if ((int)X(x) > clip_x0) clip_x0 = (int)X(x);
    if ((int)Y(y) > clip_y0) clip_y0 = (int)Y(y);
    if ((int)X(x + w) < clip_x1) clip_x1 = (int)X(x + w);
    if ((int)Y(y + h) < clip_y1) clip_y1 = (int)Y(y + h);
    if (clip_x1 < clip_x0) clip_x1 = clip_x0;
    if (clip_y1 < clip_y0) clip_y1 = clip_y0;
}

static void paint_color(uint32_t rgb, float a)
{
    ak_color(&cv, rgb, a < 0 ? 0 : a > 1 ? 1 : a);
}

/* Every path is drawn inside the playfield (and the current clip). */
static void begin_path(void)
{
    plutovg_canvas_save(cv.vg);
    vg_clip();
    plutovg_canvas_new_path(cv.vg);
}

static void finish_fill(void)
{
    plutovg_canvas_fill(cv.vg);
    plutovg_canvas_restore(cv.vg);
}

static void finish_stroke(float width)
{
    plutovg_canvas_set_line_width(cv.vg, width * scale);
    plutovg_canvas_set_line_cap(cv.vg, PLUTOVG_LINE_CAP_ROUND);
    plutovg_canvas_set_line_join(cv.vg, PLUTOVG_LINE_JOIN_ROUND);
    plutovg_canvas_stroke(cv.vg);
    plutovg_canvas_restore(cv.vg);
}

static void rect_path(float x, float y, float w, float h, float r)
{
    if (r > w / 2) r = w / 2;
    if (r > h / 2) r = h / 2;
    if (r > 0)
        plutovg_canvas_round_rect(cv.vg, X(x), Y(y), w * scale, h * scale, r * scale, r * scale);
    else
        plutovg_canvas_rect(cv.vg, X(x), Y(y), w * scale, h * scale);
}

void gx_clear(uint32_t rgb)
{
    int x, y;
    for (y = clip_y0; y < clip_y1; ++y) {
        uint32_t *row = cv.px + (size_t)y * cv.w;
        for (x = clip_x0; x < clip_x1; ++x) row[x] = 0xFF000000u | rgb;
    }
}

/* alpha 0..256 over one pixel */
static inline void blend(uint32_t *p, uint32_t rgb, unsigned a)
{
    uint32_t d = *p, rb, g;
    rb = ((rgb & 0xFF00FFu) * a + (d & 0xFF00FFu) * (256 - a)) >> 8;
    g = ((rgb & 0x00FF00u) * a + (d & 0x00FF00u) * (256 - a)) >> 8;
    *p = 0xFF000000u | (rb & 0xFF00FFu) | (g & 0x00FF00u);
}

void gx_dot(float x, float y, float size, uint32_t rgb, float a)
{
    int x0 = (int)X(x - size / 2), y0 = (int)Y(y - size / 2), n = (int)(size * scale + 0.5f), px, py, x1, y1;
    unsigned al = a <= 0 ? 0 : a >= 1 ? 256 : (unsigned)(a * 256);
    if (!al) return;
    if (n < 1) n = 1;
    x1 = x0 + n;
    y1 = y0 + n;
    if (x0 < clip_x0) x0 = clip_x0;
    if (y0 < clip_y0) y0 = clip_y0;
    if (x1 > clip_x1) x1 = clip_x1;
    if (y1 > clip_y1) y1 = clip_y1;
    for (py = y0; py < y1; ++py)
        for (px = x0; px < x1; ++px) blend(cv.px + (size_t)py * cv.w + px, rgb, al);
}

void gx_glow(float x, float y, float r, uint32_t rgb, float a)
{
    float cx = X(x), cy = Y(y), rr = r * scale, inv;
    int x0 = (int)(cx - rr), y0 = (int)(cy - rr), x1 = (int)(cx + rr) + 1, y1 = (int)(cy + rr) + 1, px, py;
    float top = a <= 0 ? 0 : a >= 1 ? 256 : a * 256;
    if (rr < 1 || top <= 0) return;
    inv = 1.0f / (rr * rr);
    if (x0 < clip_x0) x0 = clip_x0;
    if (y0 < clip_y0) y0 = clip_y0;
    if (x1 > clip_x1) x1 = clip_x1;
    if (y1 > clip_y1) y1 = clip_y1;
    for (py = y0; py < y1; ++py) {
        uint32_t *row = cv.px + (size_t)py * cv.w;
        float dy = py + 0.5f - cy;
        for (px = x0; px < x1; ++px) {
            float dx = px + 0.5f - cx, t = 1.0f - (dx * dx + dy * dy) * inv;
            if (t > 0) blend(row + px, rgb, (unsigned)(top * t * t));
        }
    }
}

void gx_rect(float x, float y, float w, float h, float r, uint32_t rgb, float a)
{
    if (w <= 0 || h <= 0 || a <= 0) return;
    begin_path();
    paint_color(rgb, a);
    rect_path(x, y, w, h, r);
    finish_fill();
}

void gx_frame(float x, float y, float w, float h, float r, float width, uint32_t rgb, float a)
{
    if (w <= 0 || h <= 0 || a <= 0) return;
    begin_path();
    paint_color(rgb, a);
    rect_path(x, y, w, h, r);
    finish_stroke(width);
}

void gx_gradient(float x, float y, float w, float h, float r, uint32_t top, uint32_t bottom)
{
    plutovg_gradient_stop_t stops[2];
    uint32_t col[2] = {top, bottom};
    int i;
    if (w <= 0 || h <= 0) return;
    for (i = 0; i < 2; ++i) {
        stops[i].offset = (float)i;
        stops[i].color.r = ((col[i] >> 16) & 255) / 255.0f;
        stops[i].color.g = ((col[i] >> 8) & 255) / 255.0f;
        stops[i].color.b = (col[i] & 255) / 255.0f;
        stops[i].color.a = 1.0f;
    }
    begin_path();
    plutovg_canvas_set_linear_gradient(cv.vg, X(x), Y(y), X(x), Y(y + h), PLUTOVG_SPREAD_METHOD_PAD, stops, 2, NULL);
    rect_path(x, y, w, h, r);
    finish_fill();
}

void gx_circle(float x, float y, float r, uint32_t rgb, float a)
{
    if (r <= 0 || a <= 0) return;
    begin_path();
    paint_color(rgb, a);
    plutovg_canvas_circle(cv.vg, X(x), Y(y), r * scale);
    finish_fill();
}

void gx_ring(float x, float y, float r, float width, uint32_t rgb, float a)
{
    if (r <= 0 || a <= 0) return;
    begin_path();
    paint_color(rgb, a);
    plutovg_canvas_circle(cv.vg, X(x), Y(y), r * scale);
    finish_stroke(width);
}

void gx_line(float x0, float y0, float x1, float y1, float width, uint32_t rgb, float a)
{
    if (a <= 0) return;
    begin_path();
    paint_color(rgb, a);
    plutovg_canvas_move_to(cv.vg, X(x0), Y(y0));
    plutovg_canvas_line_to(cv.vg, X(x1), Y(y1));
    finish_stroke(width);
}

void gx_poly(const float *xy, int points, uint32_t rgb, float a)
{
    int i;
    if (points < 3 || a <= 0) return;
    begin_path();
    paint_color(rgb, a);
    plutovg_canvas_move_to(cv.vg, X(xy[0]), Y(xy[1]));
    for (i = 1; i < points; ++i) plutovg_canvas_line_to(cv.vg, X(xy[i * 2]), Y(xy[i * 2 + 1]));
    plutovg_canvas_close_path(cv.vg);
    finish_fill();
}

void gx_text(float x, float y, float w, float h, const WCHAR *s, int size, int weight, uint32_t rgb, int flags)
{
    static const int ak_weight[4] = {AK_REGULAR, AK_SEMIBOLD, AK_MEDIUM, AK_BOLD};
    int px = (int)(size * scale + 0.5f);
    UINT dt = (flags & 3) == GX_CENTER ? DT_CENTER : (flags & 3) == GX_RIGHT ? DT_RIGHT : DT_LEFT;
    if (!s || !s[0]) return;
    if (px < 8) px = 8;
    dt |= (flags & GX_WRAP) ? DT_WORDBREAK : DT_END_ELLIPSIS;
    ak_text(&cv, (int)X(x), (int)Y(y), (int)(w * scale), (int)(h * scale), s, px, ak_weight[weight & 3], rgb, dt);
}

void gx_icon(const char *id, float x, float y, float size)
{
    ak_app_icon(&cv, id, (int)X(x), (int)Y(y), (int)(size * scale));
}

int gx_pick_program(HWND owner, WCHAR *path, int cap)
{
    return ak_pick_file(owner, L"게임 프로그램 선택", L";.exe;", 0, L"", path, cap);
}
