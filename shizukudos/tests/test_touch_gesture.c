/* SPDX-License-Identifier: GPL-2.0-only
 * Host test of kernel64/touch_gesture.c (built with ASan and UBSan by test_touch_gesture.py). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../kernel64/touch_gesture.h"
#include "../win64/include/shztouch.h"

static int failures, checks;
#define CHECK(c) do { ++checks; if (!(c)) { ++failures; printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)

static tg_config_t cfg;
static tg_filter_t fl;
static tg_legacy_t lg;
static tg_actions_t acts;

#define LOG_MAX 4096
static tg_action_t logv[LOG_MAX];
static int logn;

static void flush(void)
{
    int i;
    CHECK(!acts.dropped);
    for (i = 0; i < acts.n && logn < LOG_MAX; ++i) logv[logn++] = acts.a[i];
    tg_actions_reset(&acts);
}
static void reset(void)
{
    tg_config_default(&cfg, 1280, 800, 96);
    tg_filter_init(&fl, &cfg);
    tg_legacy_init(&lg, &cfg);
    tg_actions_reset(&acts);
    logn = 0;
}
static int count_type(int type) { int i, n = 0; for (i = 0; i < logn; ++i) n += logv[i].type == type; return n; }
static int count_gid(uint32_t gid) { int i, n = 0; for (i = 0; i < logn; ++i) n += logv[i].type == TG_A_GESTURE && logv[i].id == gid; return n; }
static const tg_action_t *first_type(int type) { int i; for (i = 0; i < logn; ++i) if (logv[i].type == type) return &logv[i]; return 0; }
static const tg_action_t *last_gid(uint32_t gid) { int i; for (i = logn - 1; i >= 0; --i) if (logv[i].type == TG_A_GESTURE && logv[i].id == gid) return &logv[i]; return 0; }

#define LD(id, x, y, t, f) do { tg_legacy_down(&lg, id, x, y, t, f, &acts); flush(); } while (0)
#define LM(id, x, y, t) do { tg_legacy_move(&lg, id, x, y, t, &acts); flush(); } while (0)
#define LU(id, x, y, t) do { tg_legacy_up(&lg, id, x, y, t, &acts); flush(); } while (0)
#define LT(t) do { tg_legacy_tick(&lg, t, &acts); flush(); } while (0)
#define FD(id, x, y, t) do { tg_filter_down(&fl, id, x, y, t, &acts); flush(); } while (0)
#define FM(id, x, y, t) do { tg_filter_move(&fl, id, x, y, t, &acts); flush(); } while (0)
#define FU(id, x, y, t) do { tg_filter_up(&fl, id, x, y, t, &acts); flush(); } while (0)
#define FT(t) do { tg_filter_tick(&fl, t, &acts); flush(); } while (0)

static void test_math(void)
{
    CHECK(tg_isqrt(0) == 0 && tg_isqrt(1) == 1 && tg_isqrt(100) == 10 && tg_isqrt((int64_t)4096 * 4096) == 4096);
    CHECK(abs(tg_atan2_mrad(0, 10)) <= 4);
    CHECK(abs(tg_atan2_mrad(10, 0) - 1571) <= 4);
    CHECK(abs(tg_atan2_mrad(10, 10) - 785) <= 5);
    CHECK(abs(tg_atan2_mrad(0, -10) - 3142) <= 4);
    CHECK(abs(tg_atan2_mrad(-10, 0) + 1571) <= 4);
}

static void test_tap_hold_drag(void)
{
    const tg_action_t *a;
    reset();
    LD(1, 100, 100, 1000, 0);
    LM(1, 103, 102, 1020);
    LU(1, 103, 102, 1080);
    CHECK(count_type(TG_A_LDOWN) == 1 && count_type(TG_A_LUP) == 1 && !count_type(TG_A_GESTURE) && !count_type(TG_A_RDOWN));
    a = first_type(TG_A_LDOWN);
    CHECK(a && a->x == 100 && a->y == 100);                   /* the click is where the finger landed */

    reset();
    LD(1, 100, 100, 1000, 0);
    LT(1400);
    CHECK(!count_type(TG_A_HOLD));
    LT(1500);
    CHECK(count_type(TG_A_HOLD) == 1);
    LU(1, 100, 100, 1900);
    CHECK(count_type(TG_A_RDOWN) == 1 && count_type(TG_A_RUP) == 1 && !count_type(TG_A_LDOWN));

    reset();                                                   /* press, hold, then move: drag and drop */
    LD(1, 100, 100, 1000, 0);
    LT(1600);
    LM(1, 200, 100, 1700);
    LU(1, 220, 100, 1800);
    CHECK(count_type(TG_A_LDOWN) == 1 && count_type(TG_A_LUP) == 1 && count_type(TG_A_MOVE) == 1 && !count_type(TG_A_RDOWN));
    CHECK(!count_type(TG_A_GESTURE));

    reset();                                                   /* a window frame: movement drags at once */
    LD(1, 100, 10, 1000, TG_F_DRAG);
    LM(1, 100, 60, 1030);
    LM(1, 100, 90, 1050);
    LU(1, 100, 90, 1060);
    CHECK(count_type(TG_A_LDOWN) == 1 && count_type(TG_A_MOVE) == 2 && count_type(TG_A_LUP) == 1 && !count_type(TG_A_GESTURE));
}

static void test_pan_inertia(void)
{
    const tg_action_t *a;
    uint32_t t;
    int i, moved;
    reset();
    LD(1, 400, 600, 1000, 0);
    for (i = 1; i <= 8; ++i) LM(1, 400, 600 - i * 25, 1000 + i * 10);
    CHECK(count_gid(SHZ_GID_BEGIN) == 1 && count_gid(SHZ_GID_PAN) >= 8 && !count_type(TG_A_LDOWN));
    LU(1, 400, 400, 1085);
    CHECK(lg.state == TG_L_INERTIA);
    for (t = 1100; t < 6000; t += 20) LT(t);
    CHECK(lg.state == TG_L_IDLE && count_gid(SHZ_GID_END) == 1);
    a = last_gid(SHZ_GID_PAN);
    CHECK(a && (a->flags & SHZ_GF_END) && (a->flags & SHZ_GF_INERTIA));
    CHECK(a && a->y < 300);                                   /* it kept going the same way */
    moved = a ? 400 - a->y : 0;
    CHECK(moved > 100 && moved < 1500);

    reset();                                                   /* a finger that stops before lifting does not fling */
    LD(1, 400, 600, 1000, 0);
    LM(1, 400, 500, 1020);
    LM(1, 400, 500, 1200);
    LU(1, 400, 500, 1400);
    CHECK(lg.state == TG_L_IDLE && count_gid(SHZ_GID_END) == 1);

    reset();                                                   /* the touch that stops a scroll does not click */
    LD(1, 400, 600, 1000, 0);
    for (i = 1; i <= 6; ++i) LM(1, 400, 600 - i * 30, 1000 + i * 10);
    LU(1, 400, 420, 1065);
    LT(1100);
    LD(2, 400, 400, 1150, 0);
    LU(2, 400, 400, 1200);
    CHECK(!count_type(TG_A_LDOWN) && count_gid(SHZ_GID_END) == 1 && lg.state == TG_L_IDLE);
    LD(3, 400, 400, 1400, 0);                                  /* the next tap clicks again */
    LU(3, 400, 400, 1450);
    CHECK(count_type(TG_A_LDOWN) == 1);
}

static void test_two_fingers(void)
{
    const tg_action_t *a;
    int i;
    reset();                                                   /* two-finger tap */
    LD(1, 100, 100, 1000, 0);
    LD(2, 160, 100, 1020, 0);
    LU(2, 160, 100, 1100);
    LU(1, 100, 100, 1110);
    CHECK(count_gid(SHZ_GID_TWOFINGERTAP) == 1 && !count_type(TG_A_LDOWN) && lg.state == TG_L_IDLE);

    reset();                                                   /* pinch out */
    LD(1, 300, 300, 1000, 0);
    LD(2, 400, 300, 1010, 0);
    for (i = 1; i <= 5; ++i) { LM(1, 300 - i * 20, 300, 1010 + i * 10); LM(2, 400 + i * 20, 300, 1012 + i * 10); }
    LU(1, 200, 300, 1100);
    LU(2, 500, 300, 1110);
    CHECK(count_gid(SHZ_GID_ZOOM) > 3 && count_gid(SHZ_GID_BEGIN) == 1 && count_gid(SHZ_GID_END) == 1 && !count_type(TG_A_LDOWN));
    a = last_gid(SHZ_GID_ZOOM);
    CHECK(a && a->arg == 300 && (a->flags & SHZ_GF_END));

    reset();                                                   /* rotate a quarter turn */
    LD(1, 400, 300, 1000, 0);
    LD(2, 600, 300, 1010, 0);
    LM(1, 410, 250, 1020); LM(2, 590, 350, 1022);
    LM(1, 450, 220, 1030); LM(2, 550, 380, 1032);
    LM(1, 500, 200, 1040); LM(2, 500, 400, 1042);
    LU(1, 500, 200, 1100);
    LU(2, 500, 400, 1110);
    CHECK(count_gid(SHZ_GID_ROTATE) >= 2 && !count_gid(SHZ_GID_ZOOM));
    a = last_gid(SHZ_GID_ROTATE);                            /* clockwise on screen: a negative angle */
    if (a) {
        const double angle = (double)a->arg / 65535.0 * 4.0 * 3.14159265 - 2.0 * 3.14159265;
        CHECK(angle < -1.4 && angle > -1.75);
    }

    reset();                                                   /* two-finger scroll, also on a window that drags */
    LD(1, 300, 500, 1000, TG_F_DRAG);
    LD(2, 360, 500, 1005, TG_F_DRAG);
    for (i = 1; i <= 5; ++i) { LM(1, 300, 500 - i * 20, 1005 + i * 10); LM(2, 360, 500 - i * 20, 1007 + i * 10); }
    CHECK(count_gid(SHZ_GID_PAN) >= 4 && !count_type(TG_A_LDOWN));
    LU(1, 300, 400, 1100);
    LU(2, 360, 400, 1101);
    CHECK(count_gid(SHZ_GID_END) == 1 && lg.state == TG_L_IDLE);

    reset();                                                   /* press and tap */
    LD(1, 100, 100, 1000, 0);
    LT(1600);
    LD(2, 180, 100, 1700, 0);
    LU(2, 180, 100, 1780);
    LU(1, 100, 100, 1900);
    CHECK(count_gid(SHZ_GID_PRESSANDTAP) == 1 && !count_type(TG_A_RDOWN) && !count_type(TG_A_LDOWN) && lg.state == TG_L_IDLE);
}

static void test_filter(void)
{
    const tg_action_t *a;
    reset();                                                   /* in the middle of the screen: straight to the app */
    FD(1, 600, 400, 1000);
    CHECK(count_type(TG_A_DOWN) == 1);
    FM(1, 620, 400, 1010);
    FU(1, 620, 400, 1020);
    CHECK(count_type(TG_A_UPDATE) == 1 && count_type(TG_A_UP) == 1 && !count_type(TG_A_SYSTEM));

    reset();                                                   /* swipe in from the right edge */
    FD(1, 1278, 400, 1000);
    CHECK(!logn);
    FM(1, 1240, 402, 1020);
    FM(1, 1200, 405, 1040);
    FU(1, 1190, 405, 1050);
    a = first_type(TG_A_SYSTEM);
    CHECK(a && a->id == SHZ_SYSG_EDGE_RIGHT && !count_type(TG_A_DOWN) && !count_type(TG_A_UP));

    reset();                                                   /* from the bottom */
    FD(1, 640, 798, 1000);
    FM(1, 640, 700, 1030);
    FU(1, 640, 700, 1040);
    a = first_type(TG_A_SYSTEM);
    CHECK(a && a->id == SHZ_SYSG_EDGE_BOTTOM);

    reset();                                                   /* a tap on the Dock or a corner button still works */
    FD(1, 1275, 5, 1000);
    FU(1, 1275, 5, 1080);
    CHECK(count_type(TG_A_DOWN) == 1 && count_type(TG_A_UP) == 1 && !count_type(TG_A_SYSTEM));

    reset();                                                   /* sliding along the edge belongs to the app */
    FD(1, 300, 795, 1000);
    FM(1, 340, 795, 1020);
    CHECK(count_type(TG_A_DOWN) == 1 && count_type(TG_A_UPDATE) == 1);
    a = first_type(TG_A_DOWN);
    CHECK(a && a->x == 300);

    reset();                                                   /* resting in the edge band */
    FD(1, 300, 795, 1000);
    FT(1100);
    CHECK(!logn);
    FT(1260);
    CHECK(count_type(TG_A_DOWN) == 1);

    reset();                                                   /* three fingers up: the app's contacts are taken back */
    FD(1, 500, 500, 1000);
    FD(2, 600, 500, 1010);
    FD(3, 700, 500, 1020);
    CHECK(count_type(TG_A_DOWN) == 2 && count_type(TG_A_CANCEL) == 2);
    FM(1, 500, 380, 1040); FM(2, 600, 380, 1041); FM(3, 700, 380, 1042);
    a = first_type(TG_A_SYSTEM);
    CHECK(a && a->id == SHZ_SYSG_SWIPE_UP && a->arg == 3);
    FU(1, 500, 380, 1100); FU(2, 600, 380, 1101); FU(3, 700, 380, 1102);
    CHECK(count_type(TG_A_SYSTEM) == 1 && !count_type(TG_A_UP));

    reset();                                                   /* three finger tap */
    FD(1, 500, 500, 1000); FD(2, 600, 500, 1005); FD(3, 700, 500, 1010);
    FU(1, 500, 500, 1090); FU(2, 600, 500, 1091); FU(3, 700, 500, 1092);
    a = first_type(TG_A_SYSTEM);
    CHECK(a && a->id == SHZ_SYSG_TAP);

    reset();                                                   /* five finger pinch */
    FD(1, 400, 300, 1000); FD(2, 800, 300, 1001); FD(3, 600, 100, 1002); FD(4, 400, 600, 1003); FD(5, 800, 600, 1004);
    FM(1, 560, 380, 1040); FM(2, 640, 380, 1041); FM(3, 600, 340, 1042); FM(4, 560, 440, 1043); FM(5, 640, 440, 1044);
    a = first_type(TG_A_SYSTEM);
    CHECK(a && a->id == SHZ_SYSG_PINCH && a->arg == 5);
}

/* Random contact streams: nothing may overflow, buttons and gestures stay paired. */
static void test_fuzz(void)
{
    unsigned seed, step;
    for (seed = 0; seed < 400; ++seed) {
        int down[6] = { 0 }, x[6] = { 0 }, y[6] = { 0 };
        int left = 0, right = 0, gest = 0, i;
        uint32_t t = 1000;
        srand(seed);
        reset();
        for (step = 0; step < 300; ++step) {
            const int c = rand() % (seed % 2 ? 6 : 2), op = rand() % 10;
            t += (uint32_t)(rand() % 40);
            logn = 0;
            if (!down[c]) {
                x[c] = rand() % 1400 - 40; y[c] = rand() % 900 - 40;
                down[c] = 1;
                FD((uint32_t)c + 1, x[c], y[c], t);
                LD((uint32_t)c + 1, x[c], y[c], t, (uint32_t)rand() & 15u);
            } else if (op < 7) {
                x[c] += rand() % 81 - 40; y[c] += rand() % 81 - 40;
                FM((uint32_t)c + 1, x[c], y[c], t);
                LM((uint32_t)c + 1, x[c], y[c], t);
            } else if (op < 9) {
                down[c] = 0;
                FU((uint32_t)c + 1, x[c], y[c], t);
                LU((uint32_t)c + 1, x[c], y[c], t);
            } else {
                t += 600;
                FT(t);
                LT(t);
            }
            for (i = 0; i < logn; ++i) {
                if (logv[i].type == TG_A_LDOWN) { CHECK(!left); left = 1; }
                if (logv[i].type == TG_A_LUP) { CHECK(left); left = 0; }
                if (logv[i].type == TG_A_RDOWN) { CHECK(!right); right = 1; }
                if (logv[i].type == TG_A_RUP) { CHECK(right); right = 0; }
                if (logv[i].type == TG_A_GESTURE && logv[i].id == SHZ_GID_BEGIN) { CHECK(!gest); gest = 1; }
                if (logv[i].type == TG_A_GESTURE && logv[i].id == SHZ_GID_END) { CHECK(gest); gest = 0; }
            }
            if (failures) { printf("seed %u step %u\n", seed, step); return; }
        }
        for (i = 0; i < 6; ++i)
            if (down[i]) { FU((uint32_t)i + 1, x[i], y[i], t); LU((uint32_t)i + 1, x[i], y[i], t); }
        for (i = 0; i < 500; ++i) { t += 20; LT(t); }
        CHECK(lg.state == TG_L_IDLE);
        logn = 0;
        LD(99, 600, 400, t + 1000, 0);                        /* and it still works afterwards */
        LU(99, 600, 400, t + 1050);
        CHECK(count_type(TG_A_LDOWN) == 1 && count_type(TG_A_LUP) == 1);
        if (failures) { printf("seed %u (end)\n", seed); return; }
    }
}

int main(void)
{
    test_math();
    test_tap_hold_drag();
    test_pan_inertia();
    test_two_fingers();
    test_filter();
    test_fuzz();
    printf("touch gesture: %d checks, %d failures\n", checks, failures);
    return failures != 0;
}
