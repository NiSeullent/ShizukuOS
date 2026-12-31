/* SPDX-License-Identifier: GPL-2.0-only
 * How the six games look. All artwork is drawn here from shapes; nothing is loaded from a file. */
#include <windows.h>
#include "views.h"
#include "gfx.h"
#include "core_prism.h"
#include "core_star.h"
#include "core_orbit.h"
#include "core_jelly.h"
#include "core_neon.h"
#include "core_beat.h"

static int cur;
static union { pr_game prism; st_game star; or_game orbit; jl_game jelly; ne_game neon; bt_game beat; } G;
static pg_status empty_status;
static float shake_t;

/* ---------------------------------------------------------------- particles */

typedef struct particle { float x, y, vx, vy, life, max, size; uint32_t color; } particle;
#define PARTICLES 420
static particle parts[PARTICLES];
static int part_next;
static pg_rng fx_rng = {0x51F1AB1Eu};

static void burst(float x, float y, uint32_t color, int n, float speed, float life)
{
    int i;
    for (i = 0; i < n; ++i) {
        particle *p = &parts[part_next++ % PARTICLES];
        float a = pg_frand(&fx_rng, 0, 2 * PG_PI), v = pg_frand(&fx_rng, speed * 0.25f, speed);
        p->x = x;
        p->y = y;
        p->vx = pg_cos(a) * v;
        p->vy = pg_sin(a) * v;
        p->life = p->max = pg_frand(&fx_rng, life * 0.5f, life);
        p->size = pg_frand(&fx_rng, 2.0f, 5.5f);
        p->color = color;
    }
}

static void particles_step(float dt)
{
    int i;
    for (i = 0; i < PARTICLES; ++i) {
        particle *p = &parts[i];
        if (p->life <= 0) continue;
        p->life -= dt;
        p->x += p->vx * dt;
        p->y += p->vy * dt;
        p->vx *= 0.97f;
        p->vy = p->vy * 0.97f + 260.0f * dt;
    }
}

static void particles_draw(float dy)
{
    int i;
    for (i = 0; i < PARTICLES; ++i) {
        const particle *p = &parts[i];
        if (p->life > 0) gx_dot(p->x, p->y + dy, p->size, p->color, p->life / p->max);
    }
}

/* ---------------------------------------------------------------- small text helpers */

static void number(WCHAR *out, int v)
{
    WCHAR t[16];
    int n = 0, i = 0;
    unsigned u = v < 0 ? 0u : (unsigned)v;
    do { t[n++] = (WCHAR)(L'0' + u % 10); u /= 10; } while (u && n < 15);
    while (n) out[i++] = t[--n];
    out[i] = 0;
}

static void labelled(WCHAR *out, const WCHAR *label, int v)
{
    int n = 0;
    while (label[n]) { out[n] = label[n]; ++n; }
    number(out + n, v);
}

static void banner(float alpha, const WCHAR *text, uint32_t color)
{
    if (alpha <= 0) return;
    gx_rect(PG_W / 2 - 190, PG_H / 2 + 26, 380, 46, 23, 0x0B0F1E, 0.72f * pg_min(1, alpha));
    gx_text(PG_W / 2 - 190, PG_H / 2 + 26, 380, 46, text, 22, GX_BOLD, color, GX_CENTER);
}

/* Score on the left, stage in the middle, lives on the right. */
static void hud(const WCHAR *stage, const WCHAR *right_label, int right_value)
{
    WCHAR t[48];
    gx_rect(0, 0, PG_W, 44, 0, 0x0B0F1E, 0.55f);
    labelled(t, L"점수 ", vw_status()->score);
    gx_text(18, 4, 260, 36, t, 20, GX_BOLD, 0xFFFFFF, GX_LEFT);
    if (stage) gx_text(PG_W / 2 - 160, 4, 320, 36, stage, 17, GX_SEMIBOLD, 0xC7D2FE, GX_CENTER);
    if (right_label) {
        labelled(t, right_label, right_value);
        gx_text(PG_W - 278, 4, 260, 36, t, 18, GX_SEMIBOLD, 0xFCA5A5, GX_RIGHT);
    }
}

static void stars(int count, float scroll, uint32_t color, float alpha)
{
    pg_rng r;
    int i;
    pg_seed(&r, 0xC0FFEEu);
    for (i = 0; i < count; ++i) {
        float x = pg_frand(&r, 0, PG_W), y = pg_frand(&r, 0, PG_H), depth = pg_frand(&r, 0.3f, 1.0f);
        y += scroll * depth;
        while (y >= PG_H) y -= PG_H;
        while (y < 0) y += PG_H;
        gx_dot(x, y, 1.0f + depth * 2.0f, color, alpha * depth);
    }
}

/* ---------------------------------------------------------------- 프리즘 브레이커 */

static void draw_prism(float seconds)
{
    static const uint32_t top[3] = {0x67E8F9, 0xC4B5FD, 0xF9A8D4}, bottom[3] = {0x0E7490, 0x5B21B6, 0x9D174D};
    const pr_game *g = &G.prism;
    WCHAR t[32];
    int r, c, i;
    gx_gradient(0, 0, PG_W, PG_H, 0, 0x151A3A, 0x05060F);
    stars(70, seconds * 6, 0xFFFFFF, 0.35f);
    for (r = 0; r < PR_ROWS; ++r)
        for (c = 0; c < PR_COLS; ++c) {
            float x, y;
            int hp = g->brick[r][c];
            if (!hp) continue;
            pr_brick_rect(r, c, &x, &y);
            if (hp == PR_STEEL) {
                gx_gradient(x, y, PR_BW, PR_BH, 5, 0x94A3B8, 0x475569);
                gx_line(x + 8, y + 5, x + PR_BW - 8, y + 5, 2, 0xE2E8F0, 0.6f);
            } else {
                gx_gradient(x, y, PR_BW, PR_BH, 6, top[hp - 1], bottom[hp - 1]);
                gx_rect(x + 5, y + 3, PR_BW - 10, 5, 2, 0xFFFFFF, 0.38f);
            }
        }
    for (i = 0; i < PR_MAX_DROPS; ++i) {
        static const uint32_t tint[6] = {0, 0x22D3EE, 0xA78BFA, 0x4ADE80, 0xFB923C, 0xF87171};
        static const WCHAR *const mark[6] = {L"", L"넓게", L"셋", L"느림", L"관통", L"+1"};
        const pr_drop *d = &g->drop[i];
        if (!d->kind) continue;
        gx_glow(d->x, d->y, 24, tint[d->kind], 0.5f);
        gx_rect(d->x - 21, d->y - 11, 42, 22, 11, tint[d->kind], 1);
        gx_text(d->x - 21, d->y - 11, 42, 22, mark[d->kind], 12, GX_BOLD, 0x0B0F1E, GX_CENTER);
    }
    gx_glow(g->paddle_x, PR_PADDLE_Y + 8, g->paddle_w * 0.7f, 0x22D3EE, 0.25f);
    gx_gradient(g->paddle_x - g->paddle_w / 2, PR_PADDLE_Y, g->paddle_w, PR_PADDLE_H, 7, 0xE0F2FE, 0x0EA5E9);
    for (i = 0; i < PR_MAX_BALLS; ++i) {
        const pr_ball *b = &g->ball[i];
        uint32_t tone = g->fire_t > 0 ? 0xFB923C : 0xE0F2FE;
        if (!b->live) continue;
        gx_glow(b->x, b->y, 26, g->fire_t > 0 ? 0xF97316 : 0x7DD3FC, 0.55f);
        gx_circle(b->x, b->y, PR_BALL_R, tone, 1);
        gx_circle(b->x - 2.5f, b->y - 2.5f, 2.5f, 0xFFFFFF, 1);
    }
    particles_draw(0);
    labelled(t, L"스테이지 ", g->st.level);
    hud(t, L"남은 공 ", g->st.lives);
    banner(g->banner_t, t, 0x67E8F9);
    if (g->ball[0].live && g->ball[0].stuck && g->banner_t <= 0)
        gx_text(0, 400, PG_W, 30, L"클릭하거나 스페이스로 공을 쏘세요", 15, GX_MEDIUM, 0x94A3B8, GX_CENTER);
}

/* ---------------------------------------------------------------- 별무리 수비대 */

static void ship(float x, float y, float blink)
{
    float hull[10] = {x, y - 20, x + 16, y + 12, x + 6, y + 8, x - 6, y + 8, x - 16, y + 12};
    float cabin[6] = {x, y - 9, x + 5, y + 3, x - 5, y + 3};
    gx_glow(x, y + 14, 14 + blink * 4, 0x38BDF8, 0.8f);
    gx_poly(hull, 5, 0xE2E8F0, 1);
    gx_poly(cabin, 3, 0x2563EB, 1);
}

static void foe(const st_foe *f)
{
    float x = f->x, y = f->y;
    uint32_t hit = f->flash ? 0xFFFFFF : 0;
    switch (f->kind) {
    case ST_DRIFTER:
        gx_circle(x, y, 15, hit ? hit : 0x7DD3FC, 1);
        gx_circle(x, y, 7, 0x0C4A6E, 1);
        gx_line(x - 22, y - 4, x + 22, y - 4, 3, hit ? hit : 0x38BDF8, 1);
        break;
    case ST_WEAVER: {
        float p[8] = {x, y - 16, x + 18, y, x, y + 16, x - 18, y};
        gx_poly(p, 4, hit ? hit : 0xC4B5FD, 1);
        gx_circle(x, y, 5, 0x4C1D95, 1);
        break;
    }
    case ST_GUNNER: {
        float p[12] = {x - 12, y - 18, x + 12, y - 18, x + 22, y, x + 10, y + 18, x - 10, y + 18, x - 22, y};
        gx_poly(p, 6, hit ? hit : 0xFDBA74, 1);
        gx_rect(x - 4, y + 4, 8, 18, 3, 0x7C2D12, 1);
        break;
    }
    case ST_DIVER: {
        float p[6] = {x, y + 20, x - 15, y - 14, x + 15, y - 14};
        gx_poly(p, 3, hit ? hit : 0xFDA4AF, 1);
        gx_circle(x, y - 6, 4, 0x881337, 1);
        break;
    }
    case ST_BOSS: {
        float p[16] = {x - 70, y - 14, x - 30, y - 44, x + 30, y - 44, x + 70, y - 14,
                       x + 48, y + 28, x + 16, y + 44, x - 16, y + 44, x - 48, y + 28};
        gx_glow(x, y, 100, 0xEF4444, 0.35f);
        gx_poly(p, 8, hit ? hit : 0x9F1239, 1);
        gx_circle(x, y, 22, 0xFECDD3, 1);
        gx_circle(x, y, 11, 0x450A0A, 1);
        gx_circle(x - 46, y - 6, 8, 0xFB7185, 1);
        gx_circle(x + 46, y - 6, 8, 0xFB7185, 1);
        gx_rect(PG_W / 2 - 200, 52, 400, 8, 4, 0x1F2937, 1);
        gx_rect(PG_W / 2 - 200, 52, 400.0f * pg_clamp((float)f->hp / f->max_hp, 0, 1), 8, 4, 0xF43F5E, 1);
        break;
    }
    default: break;
    }
}

static void draw_star(float seconds)
{
    const st_game *g = &G.star;
    WCHAR t[40];
    int i;
    gx_gradient(0, 0, PG_W, PG_H, 0, 0x090B1E, 0x1A1140);
    stars(130, seconds * 110, 0xFFFFFF, 0.7f);
    for (i = 0; i < ST_MAX_SHOTS; ++i)
        if (g->shot[i].live) {
            gx_dot(g->shot[i].x, g->shot[i].y, 5, 0x7DD3FC, 1);
            gx_dot(g->shot[i].x, g->shot[i].y + 6, 4, 0x2563EB, 0.8f);
        }
    for (i = 0; i < ST_MAX_FOES; ++i)
        if (g->foe[i].kind) foe(&g->foe[i]);
    for (i = 0; i < ST_MAX_ITEMS; ++i) {
        const st_item *it = &g->item[i];
        static const uint32_t tint[4] = {0, 0xFACC15, 0x4ADE80, 0xF472B6};
        static const WCHAR *const mark[4] = {L"", L"화력", L"방어", L"폭탄"};
        if (!it->kind) continue;
        gx_glow(it->x, it->y, 28, tint[it->kind], 0.6f);
        gx_circle(it->x, it->y, 16, tint[it->kind], 1);
        gx_text(it->x - 16, it->y - 16, 32, 32, mark[it->kind], 11, GX_BOLD, 0x111827, GX_CENTER);
    }
    for (i = 0; i < ST_MAX_ENEMY_SHOTS; ++i)
        if (g->foe_shot[i].live) {
            gx_glow(g->foe_shot[i].x, g->foe_shot[i].y, 11, 0xFB7185, 0.8f);
            gx_dot(g->foe_shot[i].x, g->foe_shot[i].y, 6, 0xFFF1F2, 1);
        }
    if (g->st.lives > 0 && (g->safe_t <= 0 || ((int)(seconds * 12) & 1)))
        ship(g->x, g->y, (float)((int)(seconds * 20) & 1));
    particles_draw(0);
    if (g->bomb_flash > 0) gx_rect(0, 0, PG_W, PG_H, 0, 0xFFFFFF, g->bomb_flash);
    labelled(t, L"웨이브 ", g->st.level);
    hud(t, L"방어막 ", g->st.lives);
    labelled(t, L"폭탄 ", g->bombs);
    gx_text(18, PG_H - 34, 200, 24, t, 14, GX_SEMIBOLD, 0xF9A8D4, GX_LEFT);
    banner(g->banner_t, g->spawn_kind == ST_BOSS ? L"거대 반응 접근!" : t, 0xFDA4AF);
    if (g->banner_t > 0 && g->spawn_kind != ST_BOSS) {
        labelled(t, L"웨이브 ", g->st.level);
        banner(g->banner_t, t, 0x7DD3FC);
    }
}

/* ---------------------------------------------------------------- 궤도 도약 */

static void draw_orbit(float seconds)
{
    static const uint32_t body[5] = {0xF97316, 0x22C55E, 0x3B82F6, 0xA855F7, 0xEC4899};
    static const uint32_t shade[5] = {0x7C2D12, 0x14532D, 0x1E3A8A, 0x581C87, 0x831843};
    const or_game *g = &G.orbit;
    WCHAR t[32];
    int i, k;
    float tide_y;
    gx_gradient(0, 0, PG_W, PG_H, 0, 0x1B1145, 0x0A2540);
    stars(110, -g->camera * 0.25f, 0xE0E7FF, 0.6f);
    for (i = g->made - OR_PLANETS > 0 ? g->made - OR_PLANETS : 0; i < g->made; ++i) {
        const or_planet *p = &g->p[i % OR_PLANETS];
        float y = p->y - g->camera;
        if (y < -90 || y > PG_H + 90) continue;
        for (k = 0; k < 28; ++k) {
            float a = (float)k / 28.0f * 2 * PG_PI + seconds * 0.3f;
            gx_dot(p->x + pg_cos(a) * p->orbit, y + pg_sin(a) * p->orbit, 2.5f,
                   i == g->at && !g->flying ? 0xFFFFFF : 0x818CF8, i == g->at ? 0.9f : 0.5f);
        }
        gx_glow(p->x, y, p->r * 2.2f, body[i % 5], 0.35f);
        gx_gradient(p->x - p->r, y - p->r, p->r * 2, p->r * 2, p->r, body[i % 5], shade[i % 5]);
        gx_circle(p->x - p->r * 0.35f, y - p->r * 0.35f, p->r * 0.18f, 0xFFFFFF, 0.55f);
        if (i % 3 == 1) gx_line(p->x - p->r * 1.35f, y + p->r * 0.35f, p->x + p->r * 1.35f, y - p->r * 0.35f, 3, 0xE0E7FF, 0.55f);
        if (p->star) {
            float s = 7 + pg_sin(seconds * 6) * 1.5f;
            float star[16] = {p->x, y - s * 1.6f, p->x + s * 0.4f, y - s * 0.4f, p->x + s * 1.6f, y, p->x + s * 0.4f, y + s * 0.4f,
                              p->x, y + s * 1.6f, p->x - s * 0.4f, y + s * 0.4f, p->x - s * 1.6f, y, p->x - s * 0.4f, y - s * 0.4f};
            gx_poly(star, 8, 0xFDE047, 1);
        }
    }
    {
        float y = g->y - g->camera, len = pg_sqrt(g->vx * g->vx + g->vy * g->vy);
        if (g->flying && len > 0)
            for (k = 1; k < 9; ++k)
                gx_dot(g->x - g->vx / len * k * 7, y - g->vy / len * k * 7, 7.0f - k * 0.6f, 0x7DD3FC, 1.0f - k * 0.11f);
        gx_glow(g->x, y, 22, 0x7DD3FC, 0.8f);
        gx_circle(g->x, y, 8, 0xF8FAFC, 1);
        gx_circle(g->x, y, 3.5f, 0x0EA5E9, 1);
    }
    tide_y = g->tide - g->camera;
    if (tide_y < PG_H) {
        gx_rect(0, tide_y, PG_W, PG_H - tide_y, 0, 0x020617, 0.86f);
        for (k = 0; k < 33; ++k)
            gx_glow(k * 30.0f, tide_y + pg_sin(seconds * 2 + k * 0.7f) * 6, 26, 0x7C3AED, 0.6f);
    }
    particles_draw(-g->camera);
    labelled(t, L"구역 ", g->st.level);
    hud(t, L"연속 ", g->st.combo);
    if (!g->flying && g->at == 0)
        gx_text(0, 505, PG_W, 28, L"클릭하거나 스페이스: 궤도에서 뛰어오르기", 15, GX_MEDIUM, 0xC7D2FE, GX_CENTER);
}

/* ---------------------------------------------------------------- 젤리 연쇄 */

static void jelly_shape(int kind, int special, float x, float y, float r, float alpha)
{
    uint32_t col = jl_color(kind);
    if (kind == JL_RAINBOW) {
        int k;
        gx_circle(x, y, r, 0x1F2937, alpha);
        for (k = 0; k < 6; ++k) {
            float a = k * PG_PI / 3;
            gx_circle(x + pg_cos(a) * r * 0.58f, y + pg_sin(a) * r * 0.58f, r * 0.27f, jl_color(k + 1), alpha);
        }
        gx_circle(x, y, r * 0.24f, 0xFFFFFF, alpha);
        return;
    }
    switch (kind) {                                       /* a shape per colour, so colour is not the only clue */
    case 1: gx_circle(x, y, r, col, alpha); break;
    case 2: gx_rect(x - r * 0.9f, y - r * 0.9f, r * 1.8f, r * 1.8f, r * 0.45f, col, alpha); break;
    case 3: {
        float p[8] = {x, y - r * 1.12f, x + r * 1.05f, y, x, y + r * 1.12f, x - r * 1.05f, y};
        gx_poly(p, 4, col, alpha);
        break;
    }
    case 4: {
        float p[6] = {x, y - r * 1.05f, x + r * 1.08f, y + r * 0.82f, x - r * 1.08f, y + r * 0.82f};
        gx_poly(p, 3, col, alpha);
        break;
    }
    case 5: {
        float p[6] = {x, y - r * 1.15f, x + r * 0.78f, y - r * 0.1f, x - r * 0.78f, y - r * 0.1f};
        gx_poly(p, 3, col, alpha);
        gx_circle(x, y + r * 0.18f, r * 0.82f, col, alpha);
        break;
    }
    default: {
        float p[12] = {x - r * 0.55f, y - r * 0.95f, x + r * 0.55f, y - r * 0.95f, x + r * 1.1f, y,
                       x + r * 0.55f, y + r * 0.95f, x - r * 0.55f, y + r * 0.95f, x - r * 1.1f, y};
        gx_poly(p, 6, col, alpha);
        break;
    }
    }
    gx_circle(x - r * 0.3f, y - r * 0.38f, r * 0.17f, 0xFFFFFF, 0.6f * alpha);
    gx_circle(x - r * 0.28f, y + r * 0.08f, r * 0.11f, 0x1F2937, alpha);
    gx_circle(x + r * 0.28f, y + r * 0.08f, r * 0.11f, 0x1F2937, alpha);
    gx_line(x - r * 0.14f, y + r * 0.36f, x + r * 0.14f, y + r * 0.36f, 2, 0x1F2937, alpha);
    if (special == JL_CROSS) {
        gx_line(x - r, y, x + r, y, 4, 0xFFFFFF, 0.9f * alpha);
        gx_line(x, y - r, x, y + r, 4, 0xFFFFFF, 0.9f * alpha);
    }
}

static void draw_jelly(float seconds)
{
    const jl_game *g = &G.jelly;
    WCHAR t[48];
    int r, c, hr1 = -1, hc1 = -1, hr2 = -1, hc2 = -1;
    gx_gradient(0, 0, PG_W, PG_H, 0, 0x3B1D60, 0x132347);
    gx_rect(JL_X - 10, JL_Y - 10, JL_N * JL_CELL + 20, JL_N * JL_CELL + 20, 18, 0x0B0F1E, 0.55f);
    for (r = 0; r < JL_N; ++r)
        for (c = 0; c < JL_N; ++c)
            if ((r + c) & 1) gx_rect(JL_X + c * JL_CELL, JL_Y + r * JL_CELL, JL_CELL, JL_CELL, 8, 0xFFFFFF, 0.05f);
    if (g->phase == JL_IDLE && g->hint_t > 6 && g->sel_r < 0) jl_find_move((jl_game *)g, &hr1, &hc1, &hr2, &hc2);
    gx_clip(JL_X - 10, JL_Y - 10, JL_N * JL_CELL + 20, JL_N * JL_CELL + 20);
    for (r = 0; r < JL_N; ++r)
        for (c = 0; c < JL_N; ++c) {
            float x, y, size = JL_CELL * 0.38f, alpha = 1;
            const jl_cell *cell = &g->c[r][c];
            if (!cell->kind) continue;
            jl_center(r, c, &x, &y);
            y -= cell->fall * JL_CELL;
            if ((g->phase == JL_SWAPPING || g->phase == JL_RETURNING) &&
                ((r == g->a_r && c == g->a_c) || (r == g->b_r && c == g->b_c))) {
                int or_r = r == g->a_r && c == g->a_c ? g->b_r : g->a_r;
                int or_c = r == g->a_r && c == g->a_c ? g->b_c : g->a_c;
                float left = 1 - pg_min(1, g->t);
                x += (or_c - c) * JL_CELL * left;
                y += (or_r - r) * JL_CELL * left;
            }
            if (g->phase == JL_CLEARING && g->doomed[r][c]) {
                size *= 1 + g->t * 0.35f;
                alpha = 1 - g->t;
            }
            if (g->sel_r == r && g->sel_c == c) size *= 1.08f + pg_sin(seconds * 10) * 0.05f;
            if ((r == hr1 && c == hc1) || (r == hr2 && c == hc2)) size *= 1 + pg_abs(pg_sin(seconds * 5)) * 0.14f;
            jelly_shape(cell->kind, cell->special, x, y, size, alpha);
        }
    gx_clip(0, 0, 0, 0);
    if (g->sel_r >= 0) gx_frame(JL_X + g->sel_c * JL_CELL + 2, JL_Y + g->sel_r * JL_CELL + 2, JL_CELL - 4, JL_CELL - 4, 10, 3, 0xFFFFFF, 0.95f);
    gx_frame(JL_X + g->cur_c * JL_CELL + 1, JL_Y + g->cur_r * JL_CELL + 1, JL_CELL - 2, JL_CELL - 2, 11, 1.5f, 0xFDE047, 0.7f);
    particles_draw(0);

    gx_rect(28, 110, 196, 250, 18, 0x0B0F1E, 0.5f);
    gx_text(28, 124, 196, 24, L"점수", 14, GX_SEMIBOLD, 0xA5B4FC, GX_CENTER);
    number(t, g->st.score);
    gx_text(28, 148, 196, 42, t, 32, GX_BOLD, 0xFFFFFF, GX_CENTER);
    labelled(t, L"목표 ", g->target);
    gx_text(28, 192, 196, 24, t, 14, GX_MEDIUM, 0xFDE047, GX_CENTER);
    gx_text(28, 240, 196, 24, L"남은 이동", 14, GX_SEMIBOLD, 0xA5B4FC, GX_CENTER);
    number(t, g->st.lives);
    gx_text(28, 264, 196, 48, t, 40, GX_BOLD, g->st.lives <= 5 ? 0xFCA5A5 : 0xFFFFFF, GX_CENTER);
    labelled(t, L"스테이지 ", g->st.level);
    gx_text(28, 318, 196, 28, t, 16, GX_SEMIBOLD, 0xC7D2FE, GX_CENTER);
    if (g->chain > 1 && g->phase != JL_IDLE) {
        labelled(t, L"연쇄 x", g->chain);
        gx_text(PG_W - 224, 180, 196, 48, t, 30, GX_BOLD, 0xFDE047, GX_CENTER);
    }
    gx_text(PG_W - 224, 240, 196, 90, L"끌거나 두 젤리를 차례로 누르세요. 넷을 이으면 십자 폭발, 다섯이면 무지개.",
            14, GX_MEDIUM, 0xC7D2FE, GX_CENTER | GX_WRAP);
}

/* ---------------------------------------------------------------- 네온 러너 */

static void skyline(float scroll, float base, float low, float high, float width, uint32_t color, uint32_t window)
{
    int first = (int)(scroll / width), i, k;
    for (i = 0; i < (int)(PG_W / width) + 2; ++i) {
        pg_rng r;
        float x = i * width - (scroll - first * width), h;
        pg_seed(&r, (uint32_t)(first + i) * 2654435761u + (uint32_t)width);
        pg_rand(&r);
        h = pg_frand(&r, low, high);
        gx_rect(x + 3, base - h, width - 6, h + 130, 4, color, 1);
        for (k = 0; k < 9; ++k) {
            float wx = x + 10 + pg_frand(&r, 0, width - 24), wy = base - h + 10 + pg_frand(&r, 0, h - 16);
            gx_dot(wx, wy, 4, window, 0.8f);
        }
    }
}

static void draw_neon(float seconds)
{
    const ne_game *g = &G.neon;
    WCHAR t[40];
    int i;
    float x = 0, body = g->sliding ? NE_SLIDE_H : NE_H, run = g->distance * 0.045f;
    gx_gradient(0, 0, PG_W, PG_H, 0, 0x140B34, 0x3B1453);
    stars(60, 0, 0xFFFFFF, 0.5f);
    gx_glow(760, 110, 110, 0xF0ABFC, 0.45f);
    gx_circle(760, 110, 44, 0xFDF4FF, 1);
    skyline(g->distance * 0.15f, 350, 80, 190, 96, 0x21134A, 0x7C6FD6);
    skyline(g->distance * 0.4f, NE_GROUND, 50, 130, 128, 0x120A2C, 0xF472B6);

    /* ground, broken where the gaps are */
    gx_rect(0, NE_GROUND, PG_W, PG_H - NE_GROUND, 0, 0x0A0618, 1);
    for (i = 0; i < NE_THINGS; ++i)
        if (g->t[i].kind == NE_GAP) {
            gx_rect(g->t[i].x, NE_GROUND, g->t[i].w, PG_H - NE_GROUND, 0, 0x2A0A3A, 1);
            gx_line(g->t[i].x, NE_GROUND, g->t[i].x, PG_H, 3, 0xF43F5E, 1);
            gx_line(g->t[i].x + g->t[i].w, NE_GROUND, g->t[i].x + g->t[i].w, PG_H, 3, 0xF43F5E, 1);
        }
    while (x < PG_W) {                                    /* the neon edge */
        float end = PG_W;
        int gap = 0;
        for (i = 0; i < NE_THINGS; ++i) {
            const ne_thing *o = &g->t[i];
            if (o->kind != NE_GAP || o->x + o->w <= x) continue;
            if (o->x <= x) { x = o->x + o->w; gap = 1; break; }
            if (o->x < end) end = o->x;
        }
        if (gap) continue;
        gx_line(x, NE_GROUND, end, NE_GROUND, 4, 0x22D3EE, 1);
        x = end + 0.5f;
    }
    for (i = -1; i < 17; ++i) {
        float lx = i * 64.0f - (g->distance - (int)(g->distance / 64.0f) * 64.0f);
        gx_line(lx + 64, NE_GROUND + 40, lx + 32, NE_GROUND + 80, 2, 0x7C3AED, 0.6f);
    }
    for (i = 0; i < NE_THINGS; ++i) {
        const ne_thing *o = &g->t[i];
        if (o->kind == NE_BARRIER) {
            gx_glow(o->x + o->w / 2, o->y + o->h / 2, o->h, 0xF43F5E, 0.35f);
            gx_gradient(o->x, o->y, o->w, o->h, 6, 0xFB7185, 0x9F1239);
            gx_line(o->x + 5, o->y + 10, o->x + o->w - 5, o->y + 22, 3, 0xFFF1F2, 0.8f);
        } else if (o->kind == NE_DRONE) {
            gx_glow(o->x + o->w / 2, o->y + o->h / 2, 40, 0xFACC15, 0.35f);
            gx_rect(o->x, o->y + 6, o->w, o->h - 8, 9, 0xFACC15, 1);
            gx_line(o->x - 6, o->y + 4, o->x + 14, o->y + 4, 3, 0xFEF9C3, 1);
            gx_line(o->x + o->w - 14, o->y + 4, o->x + o->w + 6, o->y + 4, 3, 0xFEF9C3, 1);
            gx_circle(o->x + 12, o->y + o->h / 2 + 2, 5, 0x111827, 1);
        } else if (o->kind == NE_COIN) {
            float w = 3 + pg_abs(pg_sin(seconds * 5 + i)) * 6;
            gx_glow(o->x + 8, o->y + 8, 18, 0xFDE047, 0.5f);
            gx_rect(o->x + 8 - w, o->y, w * 2, 16, w, 0xFDE047, 1);
        }
    }
    if (g->st.lives > 0) {                                /* the runner */
        float top = g->y - body, swing = g->on_ground ? pg_sin(run) * 10 : 8;
        gx_glow(NE_X + NE_W / 2, g->y - body / 2, 46, 0x22D3EE, 0.3f);
        if (g->sliding) {
            gx_rect(NE_X - 8, top + 4, NE_W + 18, body - 6, 10, 0xE0F2FE, 1);
            gx_rect(NE_X + 30, top + 9, 9, 6, 3, 0x0EA5E9, 1);
        } else {
            gx_line(NE_X + 11, g->y - 18, NE_X + 11 - swing, g->y - 3, 6, 0x38BDF8, 1);
            gx_line(NE_X + 19, g->y - 18, NE_X + 19 + swing, g->y - 3, 6, 0x0EA5E9, 1);
            gx_rect(NE_X + 3, top + 16, NE_W - 6, 22, 8, 0xE0F2FE, 1);
            gx_rect(NE_X + 1, top - 2, NE_W - 2, 20, 9, 0xF8FAFC, 1);
            gx_rect(NE_X + 13, top + 4, 17, 8, 4, 0x0F172A, 1);
            gx_dot(NE_X + 25, top + 8, 4, 0x22D3EE, 1);
            gx_line(NE_X + 4, top + 22, NE_X - 14 - pg_sin(seconds * 9) * 5, top + 18, 5, 0xF472B6, 1);
        }
    }
    particles_draw(0);
    labelled(t, L"속도 ", g->st.level);
    hud(t, L"목숨 ", g->st.lives);
    labelled(t, L"코인 ", g->coins);
    gx_text(PG_W - 210, 48, 192, 28, t, 15, GX_SEMIBOLD, 0xFDE047, GX_RIGHT);
    if (g->distance < 700)
        gx_text(0, 462, PG_W, 28, L"위·스페이스·클릭: 점프(두 번)   아래·화면 아래쪽 누르기: 슬라이드", 15, GX_MEDIUM, 0xC7D2FE, GX_CENTER);
}

/* ---------------------------------------------------------------- 비트 레인 */

static void draw_beat(float seconds)
{
    static const uint32_t tint[4] = {0x38BDF8, 0xF472B6, 0xFACC15, 0x4ADE80};
    static const WCHAR *const key[4] = {L"D", L"F", L"J", L"K"};
    static const WCHAR *const titles[3] = {L"Window Light", L"Comet Drive", L"Night Express"};
    const bt_game *g = &G.beat;
    const sy_song *song = sy_song_get(g->song);
    WCHAR t[48];
    int i;
    float beat = g->now_ms > 0 ? (float)(g->now_ms % (60000 / song->bpm)) / (60000.0f / song->bpm) : 1;
    gx_gradient(0, 0, PG_W, PG_H, 0, 0x0B1026, 0x241046);
    gx_glow(PG_W / 2, BT_LINE, 420, 0x7C3AED, 0.28f * (1 - beat));
    for (i = 0; i < 4; ++i) {
        float x = BT_X + i * BT_LANE_W;
        gx_rect(x + 2, 44, BT_LANE_W - 4, PG_H - 44, 0, 0xFFFFFF, g->flash[i] > 0 ? 0.14f : 0.045f);
        gx_rect(x + 10, BT_LINE - 12, BT_LANE_W - 20, 24, 12, tint[i], g->flash[i] > 0 ? 0.75f : 0.22f);
        gx_frame(x + 10, BT_LINE - 12, BT_LANE_W - 20, 24, 12, 2, tint[i], 0.9f);
        gx_text(x, BT_LINE + 26, BT_LANE_W, 34, key[i], 22, GX_BOLD, tint[i], GX_CENTER);
    }
    gx_clip(BT_X, 44, 4 * BT_LANE_W, PG_H - 44);
    for (i = g->next > 8 ? g->next - 8 : 0; i < g->count; ++i) {
        const bt_note *n = &g->note[i];
        float y = bt_note_y(g, n), x = BT_X + n->lane * BT_LANE_W;
        if (y < 20) break;
        if (n->state == 1 || y > PG_H) continue;
        gx_glow(x + BT_LANE_W / 2, y, 36, tint[n->lane], n->state ? 0.1f : 0.45f);
        gx_rect(x + 12, y - 9, BT_LANE_W - 24, 18, 9, n->state ? 0x475569 : tint[n->lane], 1);
        gx_rect(x + 20, y - 6, BT_LANE_W - 40, 4, 2, 0xFFFFFF, 0.6f);
    }
    gx_clip(0, 0, 0, 0);
    particles_draw(0);
    gx_text(40, 70, 210, 24, L"곡", 13, GX_SEMIBOLD, 0xA5B4FC, GX_LEFT);
    gx_text(40, 94, 210, 32, titles[g->difficulty], 21, GX_BOLD, 0xFFFFFF, GX_LEFT);
    gx_text(40, 140, 210, 24, L"정확도", 13, GX_SEMIBOLD, 0xA5B4FC, GX_LEFT);
    labelled(t, L"", bt_accuracy(g));
    { int n = 0; while (t[n]) ++n; t[n++] = L'%'; t[n] = 0; }
    gx_text(40, 164, 210, 36, t, 28, GX_BOLD, 0xFFFFFF, GX_LEFT);
    gx_text(PG_W - 250, 70, 210, 24, L"게이지", 13, GX_SEMIBOLD, 0xA5B4FC, GX_RIGHT);
    gx_rect(PG_W - 250, 100, 210, 12, 6, 0x1F2937, 1);
    gx_rect(PG_W - 250, 100, 2.1f * g->st.lives, 12, 6, g->st.lives < 30 ? 0xF43F5E : 0x4ADE80, 1);
    if (g->st.combo > 1) {
        number(t, g->st.combo);
        gx_text(PG_W - 250, 170, 210, 60, t, 46, GX_BOLD, 0xFDE047, GX_CENTER);
        gx_text(PG_W - 250, 230, 210, 24, L"콤보", 14, GX_SEMIBOLD, 0xFDE047, GX_CENTER);
    }
    if (g->judge_t > 0)
        gx_text(BT_X, 340, 4 * BT_LANE_W, 44, g->judge == PG_EV_PERFECT ? L"완벽!" : g->judge == PG_EV_GOOD ? L"좋아" : L"놓침",
                28, GX_BOLD, g->judge == PG_EV_PERFECT ? 0x67E8F9 : g->judge == PG_EV_GOOD ? 0x86EFAC : 0xFCA5A5, GX_CENTER);
    gx_rect(0, 0, PG_W, 44, 0, 0x0B0F1E, 0.8f);
    labelled(t, L"점수 ", g->st.score);
    gx_text(18, 4, 260, 36, t, 20, GX_BOLD, 0xFFFFFF, GX_LEFT);
    gx_rect(PG_W / 2 - 180, 19, 360, 6, 3, 0x1F2937, 1);
    gx_rect(PG_W / 2 - 180, 19, 360.0f * pg_clamp((float)g->now_ms / (float)g->length_ms, 0, 1), 6, 3, 0xA78BFA, 1);
    if (g->now_ms < 0) {
        number(t, 1 + (-g->now_ms) / 600);
        gx_text(0, 200, PG_W, 80, t, 64, GX_BOLD, 0xFFFFFF, GX_CENTER);
    }
    (void)seconds;
}

/* ---------------------------------------------------------------- the interface */

void vw_start(int game, uint32_t seed, int difficulty)
{
    cur = game;
    ZeroMemory(parts, sizeof parts);
    shake_t = 0;
    switch (game) {
    case PG_PRISM: pr_start(&G.prism, seed, difficulty); break;
    case PG_STAR: st_start(&G.star, seed, difficulty); break;
    case PG_ORBIT: or_start(&G.orbit, seed, difficulty); break;
    case PG_JELLY: jl_start(&G.jelly, seed, difficulty); break;
    case PG_NEON: ne_start(&G.neon, seed, difficulty); break;
    case PG_BEAT: bt_start(&G.beat, difficulty); break;
    default: break;
    }
}

void vw_step(const pg_input *in, float dt, pg_events *ev)
{
    int i;
    ev->n = 0;
    switch (cur) {
    case PG_PRISM: pr_step(&G.prism, in, dt, ev); break;
    case PG_STAR: st_step(&G.star, in, dt, ev); break;
    case PG_ORBIT: or_step(&G.orbit, in, dt, ev); break;
    case PG_JELLY: jl_step(&G.jelly, in, dt, ev); break;
    case PG_NEON: ne_step(&G.neon, in, dt, ev); break;
    case PG_BEAT: bt_step(&G.beat, in, dt, ev); break;
    default: break;
    }
    particles_step(dt);
    if (shake_t > 0) shake_t -= dt;
    for (i = 0; i < ev->n; ++i) {
        const pg_event *e = &ev->e[i];
        float y = cur == PG_ORBIT ? e->y + G.orbit.camera : e->y;   /* orbit particles live in the world */
        switch (e->type) {
        case PG_EV_BREAK: burst(e->x, y, e->color, 10, 190, 0.6f); break;
        case PG_EV_EXPLODE: burst(e->x, y, e->color, e->value ? 90 : 18, e->value ? 420 : 230, 0.8f);
                            if (e->value) shake_t = 0.35f;
                            break;
        case PG_EV_HURT:
        case PG_EV_OVER: burst(e->x, y, e->color, 30, 260, 0.9f); shake_t = 0.4f; break;
        case PG_EV_POWERUP:
        case PG_EV_CAPTURE:
        case PG_EV_COIN:
        case PG_EV_PERFECT: burst(e->x, y, e->color, 12, 160, 0.5f); break;
        case PG_EV_GOOD: burst(e->x, y, e->color, 6, 120, 0.35f); break;
        case PG_EV_JUMP: if (cur == PG_NEON) burst(e->x + 14, y, e->color, 6, 90, 0.3f); break;
        case PG_EV_LEVEL: burst(PG_W / 2, cur == PG_ORBIT ? y : PG_H / 3, e->color, 60, 360, 1.1f); break;
        default: break;
        }
    }
}

const pg_status *vw_status(void)
{
    switch (cur) {
    case PG_PRISM: return &G.prism.st;
    case PG_STAR: return &G.star.st;
    case PG_ORBIT: return &G.orbit.st;
    case PG_JELLY: return &G.jelly.st;
    case PG_NEON: return &G.neon.st;
    case PG_BEAT: return &G.beat.st;
    default: return &empty_status;
    }
}

int vw_accuracy(void) { return cur == PG_BEAT ? bt_accuracy(&G.beat) : 100; }

int vw_song(int game, int difficulty)
{
    if (game == PG_BEAT) return bt_song_for(difficulty);
    return game == PG_JELLY || game == PG_ORBIT ? SY_SONG_CALM : SY_SONG_DRIVE;
}

void vw_draw(float seconds, int shake)
{
    if (shake && shake_t > 0) gx_shake(pg_sin(seconds * 91) * shake_t * 14, pg_cos(seconds * 77) * shake_t * 14);
    switch (cur) {
    case PG_PRISM: draw_prism(seconds); break;
    case PG_STAR: draw_star(seconds); break;
    case PG_ORBIT: draw_orbit(seconds); break;
    case PG_JELLY: draw_jelly(seconds); break;
    case PG_NEON: draw_neon(seconds); break;
    case PG_BEAT: draw_beat(seconds); break;
    default: break;
    }
    gx_shake(0, 0);
}

void vw_cover(int game, float x, float y, float w, float h, float seconds)
{
    float cx = x + w / 2, cy = y + h / 2, u = h / 100.0f;
    int i;
    gx_clip(x, y, w, h);
    switch (game) {
    case PG_PRISM:
        gx_gradient(x, y, w, h, 12, 0x312E81, 0x0F172A);
        for (i = 0; i < 15; ++i)
            gx_gradient(cx - 82 * u + (i % 5) * 34 * u, y + (10 + (i / 5) * 15) * u, 30 * u, 11 * u, 3 * u,
                        i / 5 == 0 ? 0xF9A8D4 : i / 5 == 1 ? 0xC4B5FD : 0x67E8F9, i / 5 == 0 ? 0xBE185D : i / 5 == 1 ? 0x6D28D9 : 0x0E7490);
        gx_glow(cx + 14 * u, y + 66 * u, 20 * u, 0x7DD3FC, 0.9f);
        gx_circle(cx + 14 * u, y + 66 * u, 6 * u, 0xFFFFFF, 1);
        gx_line(cx - 6 * u, y + 82 * u, cx + 40 * u, y + 82 * u, 7 * u, 0x38BDF8, 1);
        break;
    case PG_STAR:
        gx_gradient(x, y, w, h, 12, 0x172554, 0x3B0764);
        for (i = 0; i < 28; ++i)
            gx_dot(x + (float)((i * 97) % 100) / 100.0f * w, y + (float)((i * 57 + (int)(seconds * 8)) % 100) * u, 2.5f, 0xFFFFFF, 0.8f);
        {
            float hull[10] = {cx, cy - 4 * u, cx + 20 * u, cy + 34 * u, cx + 7 * u, cy + 28 * u, cx - 7 * u, cy + 28 * u, cx - 20 * u, cy + 34 * u};
            float a[8] = {cx - 46 * u, cy - 40 * u, cx - 32 * u, cy - 26 * u, cx - 46 * u, cy - 12 * u, cx - 60 * u, cy - 26 * u};
            float b[6] = {cx + 44 * u, cy - 8 * u, cx + 30 * u, cy - 34 * u, cx + 58 * u, cy - 34 * u};
            gx_poly(a, 4, 0xC4B5FD, 1);
            gx_poly(b, 3, 0xFDA4AF, 1);
            gx_glow(cx, cy + 36 * u, 18 * u, 0x38BDF8, 0.9f);
            gx_poly(hull, 5, 0xF1F5F9, 1);
            gx_line(cx, cy - 16 * u, cx, cy - 32 * u, 4 * u, 0x7DD3FC, 1);
        }
        break;
    case PG_ORBIT:
        gx_gradient(x, y, w, h, 12, 0x1E1B4B, 0x0E4A6B);
        gx_ring(cx - 34 * u, cy + 14 * u, 34 * u, 1.5f, 0xA5B4FC, 0.7f);
        gx_gradient(cx - 54 * u, cy - 6 * u, 40 * u, 40 * u, 20 * u, 0xFB923C, 0x9A3412);
        gx_ring(cx + 46 * u, cy - 20 * u, 27 * u, 1.5f, 0xA5B4FC, 0.7f);
        gx_gradient(cx + 32 * u, cy - 34 * u, 28 * u, 28 * u, 14 * u, 0x4ADE80, 0x166534);
        for (i = 0; i < 6; ++i)
            gx_dot(cx - 8 * u + i * 7 * u, cy - 4 * u - i * 3.5f * u, (2 + i * 0.7f) * u, 0x7DD3FC, 0.3f + i * 0.12f);
        gx_circle(cx + 36 * u, cy - 26 * u, 6 * u, 0xFFFFFF, 1);
        break;
    case PG_JELLY:
        gx_gradient(x, y, w, h, 12, 0x581C87, 0x1E3A8A);
        jelly_shape(1, 0, cx - 46 * u, cy - 14 * u, 19 * u, 1);
        jelly_shape(5, 0, cx, cy - 20 * u, 19 * u, 1);
        jelly_shape(4, 0, cx + 46 * u, cy - 12 * u, 19 * u, 1);
        jelly_shape(3, 0, cx - 24 * u, cy + 25 * u, 19 * u, 1);
        jelly_shape(JL_RAINBOW, 0, cx + 24 * u, cy + 25 * u, 19 * u, 1);
        break;
    case PG_NEON:
        gx_gradient(x, y, w, h, 12, 0x1E0B40, 0x701A75);
        gx_circle(cx + 50 * u, y + 24 * u, 13 * u, 0xFDF4FF, 1);
        for (i = 0; i < 7; ++i)
            gx_rect(x + i * w / 7 + 2, y + (44 + (i * 37) % 26) * u, w / 7 - 4, 60 * u, 3 * u, 0x1A0E36, 1);
        gx_line(x, y + 82 * u, x + w, y + 82 * u, 3 * u, 0x22D3EE, 1);
        gx_rect(cx + 24 * u, y + 62 * u, 10 * u, 20 * u, 3 * u, 0xF43F5E, 1);
        gx_rect(cx - 30 * u, y + 36 * u, 20 * u, 16 * u, 7 * u, 0xF8FAFC, 1);
        gx_rect(cx - 28 * u, y + 52 * u, 15 * u, 15 * u, 5 * u, 0xE0F2FE, 1);
        gx_line(cx - 24 * u, y + 66 * u, cx - 34 * u, y + 76 * u, 5 * u, 0x38BDF8, 1);
        gx_line(cx - 18 * u, y + 66 * u, cx - 8 * u, y + 72 * u, 5 * u, 0x0EA5E9, 1);
        gx_line(cx - 30 * u, y + 52 * u, cx - 52 * u, y + 49 * u, 4 * u, 0xF472B6, 1);
        break;
    default:
        gx_gradient(x, y, w, h, 12, 0x111827, 0x4C1D95);
        for (i = 0; i < 4; ++i) {
            static const uint32_t tint[4] = {0x38BDF8, 0xF472B6, 0xFACC15, 0x4ADE80};
            float lx = cx - 56 * u + i * 38 * u;
            float ny = (float)(((int)(seconds * 40) + i * 31) % 70);
            gx_rect(lx - 14 * u, y + (6 + ny) * u, 28 * u, 9 * u, 4 * u, tint[i], 1);
            gx_frame(lx - 14 * u, y + 82 * u, 28 * u, 10 * u, 5 * u, 1.5f * u, tint[i], 1);
        }
        break;
    }
    gx_clip(0, 0, 0, 0);
}
