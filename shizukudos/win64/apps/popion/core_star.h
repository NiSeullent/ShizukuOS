/* SPDX-License-Identifier: GPL-2.0-only
 * 별무리 수비대: a vertical shooter. The ship fires by itself, so it can be played with a pointer or a finger alone;
 * a bomb clears the sky a limited number of times. Every fifth wave is a boss. */
#ifndef PG_CORE_STAR_H
#define PG_CORE_STAR_H
#include "pg_core.h"

#define ST_MAX_SHOTS 96
#define ST_MAX_FOES 40
#define ST_MAX_ENEMY_SHOTS 160
#define ST_MAX_ITEMS 6
#define ST_SHIP_R 14.0f

enum { ST_DRIFTER = 1, ST_WEAVER, ST_GUNNER, ST_DIVER, ST_BOSS };
enum { ST_ITEM_POWER = 1, ST_ITEM_SHIELD, ST_ITEM_BOMB };

typedef struct st_shot { float x, y, vx, vy; int live; } st_shot;
typedef struct st_foe { float x, y, vx, vy, base_x, t, fire_t; int kind, hp, max_hp, flash; } st_foe;
typedef struct st_item { float x, y; int kind; } st_item;

typedef struct st_game {
    pg_status st;                         /* lives: shield points */
    pg_rng rng;
    int difficulty;
    float x, y, fire_t, safe_t, wave_t, banner_t, bomb_flash;
    int power, bombs, wave, to_spawn, spawn_kind, spawned;
    float spawn_t;
    st_shot shot[ST_MAX_SHOTS], foe_shot[ST_MAX_ENEMY_SHOTS];
    st_foe foe[ST_MAX_FOES];
    st_item item[ST_MAX_ITEMS];
} st_game;

static inline void st_next_wave(st_game *g, pg_events *ev)
{
    ++g->wave;
    g->st.level = g->wave;
    g->banner_t = 1.8f;
    g->spawned = 0;
    g->spawn_t = 1.0f;
    if (g->wave % 5 == 0) {
        g->spawn_kind = ST_BOSS;
        g->to_spawn = 1;
        pg_emit(ev, PG_EV_BOSS, PG_W / 2, 80, 0xFF5A5F, g->wave);
    } else {
        g->spawn_kind = 1 + (g->wave - 1) % 4;
        g->to_spawn = 6 + g->wave + (g->difficulty == PG_HARD ? 4 : 0);
        if (g->wave > 1) pg_emit(ev, PG_EV_LEVEL, PG_W / 2, 80, 0x7CFFB2, g->wave);
    }
}

static inline void st_start(st_game *g, uint32_t seed, int difficulty)
{
    __builtin_memset(g, 0, sizeof *g);
    pg_seed(&g->rng, seed);
    g->difficulty = difficulty;
    g->x = PG_W / 2;
    g->y = PG_H - 60;
    g->power = 1;
    g->bombs = 2;
    g->st.lives = difficulty == PG_EASY ? 5 : difficulty == PG_HARD ? 3 : 4;
    st_next_wave(g, 0);
}

static inline void st_spawn(st_game *g)
{
    int i, kind = g->spawn_kind;
    for (i = 0; i < ST_MAX_FOES; ++i) {
        st_foe *f = &g->foe[i];
        if (f->kind) continue;
        __builtin_memset(f, 0, sizeof *f);
        /* later waves mix the families */
        if (kind != ST_BOSS && g->wave > 5 && pg_range(&g->rng, 3) == 0) kind = 1 + pg_range(&g->rng, 4);
        f->kind = kind;
        f->base_x = f->x = 80.0f + pg_frand(&g->rng, 0, PG_W - 160);
        f->y = -30;
        f->vy = 70.0f + g->wave * 4.0f;
        if (f->vy > 160) f->vy = 160;
        f->hp = kind == ST_GUNNER ? 4 : kind == ST_WEAVER ? 2 : kind == ST_DIVER ? 2 : 1;
        f->fire_t = pg_frand(&g->rng, 0.8f, 2.4f);
        if (kind == ST_BOSS) {
            f->x = f->base_x = PG_W / 2;
            f->y = -80;
            f->hp = 90 + (g->wave / 5) * 60 + (g->difficulty == PG_HARD ? 60 : 0) - (g->difficulty == PG_EASY ? 30 : 0);
        }
        f->max_hp = f->hp;
        return;
    }
}

static inline void st_fire(st_shot *pool, int n, float x, float y, float vx, float vy)
{
    int i;
    for (i = 0; i < n; ++i)
        if (!pool[i].live) {
            pool[i].live = 1;
            pool[i].x = x;
            pool[i].y = y;
            pool[i].vx = vx;
            pool[i].vy = vy;
            return;
        }
}

static inline float st_foe_radius(int kind) { return kind == ST_BOSS ? 58.0f : kind == ST_GUNNER ? 20.0f : 16.0f; }

static inline void st_kill(st_game *g, st_foe *f, pg_events *ev)
{
    static const uint32_t tint[6] = {0, 0x7DD3FC, 0xC4B5FD, 0xFDBA74, 0xFDA4AF, 0xFF5A5F};
    int kind = f->kind, i, roll;
    f->kind = 0;
    ++g->st.combo;
    if (g->st.combo > g->st.best_combo) g->st.best_combo = g->st.combo;
    g->st.score += (kind == ST_BOSS ? 2000 : kind == ST_GUNNER ? 60 : kind == ST_DIVER ? 40 : kind == ST_WEAVER ? 30 : 20) *
                   (1 + g->st.combo / 10);
    pg_emit(ev, PG_EV_EXPLODE, f->x, f->y, tint[kind], kind == ST_BOSS);
    roll = pg_range(&g->rng, 100);
    if (kind == ST_BOSS || roll < 9)
        for (i = 0; i < ST_MAX_ITEMS; ++i)
            if (!g->item[i].kind) {
                roll = pg_range(&g->rng, 10);
                g->item[i].kind = roll < 5 ? ST_ITEM_POWER : roll < 8 ? ST_ITEM_SHIELD : ST_ITEM_BOMB;
                g->item[i].x = f->x;
                g->item[i].y = f->y;
                break;
            }
}

static inline void st_hurt(st_game *g, pg_events *ev)
{
    if (g->safe_t > 0 || g->st.over) return;
    g->safe_t = 1.6f;
    g->st.combo = 0;
    if (g->power > 1) --g->power;
    --g->st.lives;
    pg_emit(ev, PG_EV_HURT, g->x, g->y, 0xFF5A5F, g->st.lives);
    if (g->st.lives <= 0) {
        g->st.lives = 0;
        g->st.over = 1;
        pg_emit(ev, PG_EV_OVER, g->x, g->y, 0xFF5A5F, 0);
    }
}

static inline void st_bomb(st_game *g, pg_events *ev)
{
    int i;
    if (g->bombs <= 0) return;
    --g->bombs;
    g->bomb_flash = 0.5f;
    for (i = 0; i < ST_MAX_ENEMY_SHOTS; ++i) g->foe_shot[i].live = 0;
    for (i = 0; i < ST_MAX_FOES; ++i) {
        st_foe *f = &g->foe[i];
        if (!f->kind) continue;
        f->hp -= f->kind == ST_BOSS ? 25 : 100;
        if (f->hp <= 0) st_kill(g, f, ev);
    }
    pg_emit(ev, PG_EV_EXPLODE, PG_W / 2, PG_H / 2, 0xFFFFFF, 1);
}

static inline void st_foe_step(st_game *g, st_foe *f, float dt)
{
    float aim_x = g->x - f->x, aim_y = g->y - f->y, d = pg_sqrt(aim_x * aim_x + aim_y * aim_y);
    float bullet = (g->difficulty == PG_EASY ? 150.0f : g->difficulty == PG_HARD ? 260.0f : 200.0f);
    f->t += dt;
    if (f->flash > 0) --f->flash;
    if (d < 1) d = 1;
    switch (f->kind) {
    case ST_DRIFTER: f->y += f->vy * dt; break;
    case ST_WEAVER:
        f->y += f->vy * 0.85f * dt;
        f->x = f->base_x + pg_sin(f->t * 2.4f) * 90.0f;
        break;
    case ST_GUNNER:
        if (f->y < 90.0f + (float)((int)f->base_x % 90)) f->y += f->vy * dt;
        else f->x = f->base_x + pg_sin(f->t * 0.9f) * 60.0f;
        break;
    case ST_DIVER:
        if (f->t < 1.1f) f->y += f->vy * dt;
        else {
            if (f->vx == 0 && f->t < 1.15f + dt) f->vx = aim_x / d * 280.0f;
            f->x += f->vx * dt;
            f->y += 260.0f * dt;
        }
        break;
    case ST_BOSS:
        if (f->y < 110) f->y += 60.0f * dt;
        f->x = PG_W / 2 + pg_sin(f->t * 0.6f) * 300.0f;
        break;
    default: break;
    }
    f->fire_t -= dt;
    if (f->fire_t <= 0 && f->y > 0 && f->y < PG_H * 0.6f) {
        if (f->kind == ST_GUNNER) {
            st_fire(g->foe_shot, ST_MAX_ENEMY_SHOTS, f->x, f->y + 14, aim_x / d * bullet, aim_y / d * bullet);
            f->fire_t = g->difficulty == PG_HARD ? 1.2f : 1.9f;
        } else if (f->kind == ST_BOSS) {
            int k, n = 9 + (g->difficulty == PG_HARD ? 4 : 0);
            float spin = pg_sin(f->t * 1.7f) * 0.25f;
            for (k = 0; k < n; ++k) {
                float a = -1.1f + 2.2f * (float)k / (float)(n - 1) + spin;
                st_fire(g->foe_shot, ST_MAX_ENEMY_SHOTS, f->x, f->y + 40, pg_sin(a) * bullet, pg_cos(a) * bullet);
            }
            f->fire_t = 1.25f;
        } else if (g->wave > 3 || g->difficulty == PG_HARD) {
            st_fire(g->foe_shot, ST_MAX_ENEMY_SHOTS, f->x, f->y + 10, 0, bullet);
            f->fire_t = pg_frand(&g->rng, 2.0f, 4.0f);
        }
    }
}

static inline void st_step(st_game *g, const pg_input *in, float dt, pg_events *ev)
{
    int i, j, alive = 0;
    if (g->st.over) return;
    if (g->safe_t > 0) g->safe_t -= dt;
    if (g->banner_t > 0) g->banner_t -= dt;
    if (g->bomb_flash > 0) g->bomb_flash -= dt;

    if (in->pointer_down || in->pointer_moved) {           /* the ship glides to the pointer, a finger above it */
        float tx = in->px, ty = in->py - 36.0f, dx = tx - g->x, dy = ty - g->y, d = pg_sqrt(dx * dx + dy * dy);
        float most = 900.0f * dt;
        if (d > most) { dx *= most / d; dy *= most / d; }
        g->x += dx;
        g->y += dy;
    }
    if (in->left) g->x -= 360.0f * dt;
    if (in->right) g->x += 360.0f * dt;
    if (in->up) g->y -= 300.0f * dt;
    if (in->down) g->y += 300.0f * dt;
    g->x = pg_clamp(g->x, 18, PG_W - 18);
    g->y = pg_clamp(g->y, PG_H * 0.35f, PG_H - 22);
    if (in->p_alt || in->p_action) st_bomb(g, ev);

    g->fire_t -= dt;
    if (g->fire_t <= 0) {
        g->fire_t = 0.17f;
        st_fire(g->shot, ST_MAX_SHOTS, g->x, g->y - 18, 0, -640);
        if (g->power >= 2) {
            st_fire(g->shot, ST_MAX_SHOTS, g->x - 12, g->y - 8, -90, -620);
            st_fire(g->shot, ST_MAX_SHOTS, g->x + 12, g->y - 8, 90, -620);
        }
        if (g->power >= 3) {
            st_fire(g->shot, ST_MAX_SHOTS, g->x - 18, g->y, -200, -580);
            st_fire(g->shot, ST_MAX_SHOTS, g->x + 18, g->y, 200, -580);
        }
        pg_emit(ev, PG_EV_SHOOT, g->x, g->y - 18, 0x7DD3FC, 0);
    }

    if (g->to_spawn > g->spawned) {
        g->spawn_t -= dt;
        if (g->spawn_t <= 0) {
            st_spawn(g);
            ++g->spawned;
            g->spawn_t = pg_max(0.28f, 0.75f - g->wave * 0.025f);
        }
    }

    for (i = 0; i < ST_MAX_SHOTS; ++i) {
        st_shot *s = &g->shot[i];
        if (!s->live) continue;
        s->x += s->vx * dt;
        s->y += s->vy * dt;
        if (s->y < -20 || s->x < -20 || s->x > PG_W + 20) { s->live = 0; continue; }
        for (j = 0; j < ST_MAX_FOES; ++j) {
            st_foe *f = &g->foe[j];
            float r, dx, dy;
            if (!f->kind) continue;
            r = st_foe_radius(f->kind) + 4;
            dx = s->x - f->x;
            dy = s->y - f->y;
            if (dx * dx + dy * dy > r * r) continue;
            s->live = 0;
            f->flash = 5;
            if (--f->hp <= 0) st_kill(g, f, ev);
            break;
        }
    }
    for (i = 0; i < ST_MAX_FOES; ++i) {
        st_foe *f = &g->foe[i];
        float r, dx, dy;
        if (!f->kind) continue;
        st_foe_step(g, f, dt);
        if (f->y > PG_H + 40 || f->x < -80 || f->x > PG_W + 80) { f->kind = 0; g->st.combo = 0; continue; }
        r = st_foe_radius(f->kind) + ST_SHIP_R - 4;
        dx = f->x - g->x;
        dy = f->y - g->y;
        if (dx * dx + dy * dy <= r * r) {
            st_hurt(g, ev);
            if (f->kind != ST_BOSS) st_kill(g, f, ev);
        }
        if (f->kind) ++alive;
    }
    for (i = 0; i < ST_MAX_ENEMY_SHOTS; ++i) {
        st_shot *s = &g->foe_shot[i];
        float dx, dy;
        if (!s->live) continue;
        s->x += s->vx * dt;
        s->y += s->vy * dt;
        if (s->y > PG_H + 20 || s->y < -20 || s->x < -20 || s->x > PG_W + 20) { s->live = 0; continue; }
        dx = s->x - g->x;
        dy = s->y - g->y;
        if (dx * dx + dy * dy <= 11.0f * 11.0f) { s->live = 0; st_hurt(g, ev); }   /* a small, fair hit box */
    }
    for (i = 0; i < ST_MAX_ITEMS; ++i) {
        st_item *it = &g->item[i];
        if (!it->kind) continue;
        it->y += 90.0f * dt;
        if (pg_abs(it->x - g->x) < 28 && pg_abs(it->y - g->y) < 28) {
            if (it->kind == ST_ITEM_POWER) { if (g->power < 3) ++g->power; else g->st.score += 300; }
            else if (it->kind == ST_ITEM_SHIELD) { if (g->st.lives < 6) ++g->st.lives; }
            else if (g->bombs < 4) ++g->bombs;
            pg_emit(ev, PG_EV_POWERUP, it->x, it->y, 0xFFE066, it->kind);
            it->kind = 0;
        } else if (it->y > PG_H + 20)
            it->kind = 0;
    }
    if (!g->st.over && g->spawned >= g->to_spawn && !alive) {
        g->st.score += 100 * g->wave;
        st_next_wave(g, ev);
    }
}

#endif
