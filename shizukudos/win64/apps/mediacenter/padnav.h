/* SPDX-License-Identifier: GPL-2.0-only
 * Media Center controller navigation, free of Windows headers so it can be tested on the host: one controller's state in,
 * the presses to act on out. Directions and volume repeat while held; the left stick counts as the d-pad, on its dominant
 * axis, with hysteresis. Nothing already held when a controller appears, or while the window is not in front, acts until
 * it has been released. */
#ifndef MC_PADNAV_H
#define MC_PADNAV_H
#include <stdint.h>

enum {
    MCP_UP = 1 << 0, MCP_DOWN = 1 << 1, MCP_LEFT = 1 << 2, MCP_RIGHT = 1 << 3,
    MCP_A = 1 << 4, MCP_B = 1 << 5, MCP_X = 1 << 6, MCP_Y = 1 << 7,
    MCP_LB = 1 << 8, MCP_RB = 1 << 9, MCP_LT = 1 << 10, MCP_RT = 1 << 11,
    MCP_START = 1 << 12, MCP_BACK = 1 << 13, MCP_GUIDE = 1 << 14
};
#define MCP_DIRECTIONS (MCP_UP | MCP_DOWN | MCP_LEFT | MCP_RIGHT)
#define MCP_REPEATING (MCP_DIRECTIONS | MCP_LT | MCP_RT)
#define MCP_REPEAT_DELAY_MS 400u
#define MCP_REPEAT_MS 110u
#define MCP_STICK_ON 16000
#define MCP_STICK_OFF 11000
#define MCP_TRIGGER_ON 96
#define MCP_TRIGGER_OFF 48

/* `buttons` are XINPUT_GAMEPAD_* bits (0x0400: guide) */
typedef struct { uint16_t buttons; uint8_t left_trigger, right_trigger; int16_t lx, ly; } mcp_pad;

typedef struct { uint32_t held, blocked, stick, repeat, due; int present; } mcp_nav;

/* the direction the stick points, given the one it was reporting: it takes more to start than to keep */
static inline uint32_t mcp_stick(int x, int y, uint32_t was)
{
    const int ax = x < 0 ? -x : x, ay = y < 0 ? -y : y;
    const uint32_t dir = ax > ay ? (x < 0 ? MCP_LEFT : MCP_RIGHT) : (y < 0 ? MCP_DOWN : MCP_UP);
    const int most = ax > ay ? ax : ay;
    return most >= (was == dir ? MCP_STICK_OFF : MCP_STICK_ON) ? dir : 0;
}

static inline uint32_t mcp_mask(const mcp_pad *p, uint32_t held, uint32_t stick)
{
    static const struct { uint16_t bit; uint32_t act; } map[] = {
        {0x0001, MCP_UP}, {0x0002, MCP_DOWN}, {0x0004, MCP_LEFT}, {0x0008, MCP_RIGHT},
        {0x1000, MCP_A}, {0x2000, MCP_B}, {0x4000, MCP_X}, {0x8000, MCP_Y},
        {0x0100, MCP_LB}, {0x0200, MCP_RB}, {0x0010, MCP_START}, {0x0020, MCP_BACK}, {0x0400, MCP_GUIDE}};
    uint32_t m = stick;
    unsigned i;
    for (i = 0; i < sizeof map / sizeof map[0]; ++i)
        if (p->buttons & map[i].bit) m |= map[i].act;
    if (p->left_trigger >= ((held & MCP_LT) ? MCP_TRIGGER_OFF : MCP_TRIGGER_ON)) m |= MCP_LT;
    if (p->right_trigger >= ((held & MCP_RT) ? MCP_TRIGGER_OFF : MCP_TRIGGER_ON)) m |= MCP_RT;
    return m;
}

/* p = NULL: no controller in this slot. Returns the MCP_* to act on now. */
static inline uint32_t mcp_step(mcp_nav *n, const mcp_pad *p, int active, uint32_t now_ms)
{
    uint32_t mask, pressed, fresh;
    if (!p) {
        n->held = n->blocked = n->stick = n->repeat = 0;
        n->present = 0;
        return 0;
    }
    n->stick = mcp_stick(p->lx, p->ly, n->stick);
    mask = mcp_mask(p, n->held, n->stick);
    if (!active || !n->present) {
        n->present = 1;
        n->held = n->blocked = mask;
        n->repeat = 0;
        return 0;
    }
    n->blocked &= mask;
    fresh = mask & ~n->held & ~n->blocked;
    n->held = mask;
    pressed = fresh;
    if (fresh & MCP_REPEATING) {
        n->repeat = fresh & MCP_REPEATING;
        n->repeat &= 0u - n->repeat;
        n->due = now_ms + MCP_REPEAT_DELAY_MS;
    } else if (!(mask & n->repeat))
        n->repeat = 0;
    else if ((int32_t)(now_ms - n->due) >= 0) {
        pressed |= n->repeat;
        n->due = now_ms + MCP_REPEAT_MS;
    }
    return pressed;
}
#endif
