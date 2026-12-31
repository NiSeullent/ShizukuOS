/* SPDX-License-Identifier: GPL-2.0-only
 * Game controller slots (see pad.h). */
#include "proc_internal.h"
#include "gfx_auth.h"
#include "pad.h"
#ifndef STATUS_DEVICE_NOT_CONNECTED
#define STATUS_DEVICE_NOT_CONNECTED ((int32_t)0xC000009D)
#endif

static struct pad_slot {
    shz_pad_t s;
    uint16_t low, high;
    uint32_t owner_pid;                 /* who started the motors: its exit stops them */
    uint8_t rumble_changed;
} g_pad[SHZ_PADS];

int k64_pad_attach(uint16_t vendor, uint16_t product, uint8_t type, int can_rumble)
{
    int i, slot = -1;
    mutex_lock(&gfx_lock);
    for (i = 0; i < (int)SHZ_PADS && slot < 0; ++i)
        if (!g_pad[i].s.connected) slot = i;
    if (slot >= 0) {
        struct pad_slot *p = &g_pad[slot];
        const uint32_t packet = p->s.packet + 1u;
        memset(p, 0, sizeof *p);
        p->s.connected = 1; p->s.packet = packet;
        p->s.vendor = vendor; p->s.product = product; p->s.type = type; p->s.rumble = can_rumble != 0;
    }
    mutex_unlock(&gfx_lock);
    return slot;
}

void k64_pad_report(int slot, const shz_pad_t *in)
{
    struct pad_slot *p;
    if (slot < 0 || slot >= (int)SHZ_PADS) return;
    mutex_lock(&gfx_lock);
    p = &g_pad[slot];
    if (p->s.connected &&
        (p->s.buttons != in->buttons || p->s.left_trigger != in->left_trigger || p->s.right_trigger != in->right_trigger ||
         p->s.lx != in->lx || p->s.ly != in->ly || p->s.rx != in->rx || p->s.ry != in->ry)) {
        /* A press or a trigger counts as user activity; a resting stick that jitters does not. */
        const int active = (in->buttons & ~p->s.buttons) || (in->left_trigger > 64 && p->s.left_trigger <= 64) ||
                           (in->right_trigger > 64 && p->s.right_trigger <= 64);
        p->s.buttons = in->buttons; p->s.left_trigger = in->left_trigger; p->s.right_trigger = in->right_trigger;
        p->s.lx = in->lx; p->s.ly = in->ly; p->s.rx = in->rx; p->s.ry = in->ry;
        ++p->s.packet;
        if (active) gin_note_input();
    }
    mutex_unlock(&gfx_lock);
}

void k64_pad_detach(int slot)
{
    if (slot < 0 || slot >= (int)SHZ_PADS) return;
    mutex_lock(&gfx_lock);
    {
        struct pad_slot *p = &g_pad[slot];
        const uint32_t packet = p->s.packet + 1u;
        memset(p, 0, sizeof *p);
        p->s.packet = packet;
    }
    mutex_unlock(&gfx_lock);
}

int k64_pad_rumble(int slot, uint16_t *low, uint16_t *high)
{
    int changed = 0;
    if (slot < 0 || slot >= (int)SHZ_PADS) return 0;
    mutex_lock(&gfx_lock);
    if (g_pad[slot].rumble_changed) {
        g_pad[slot].rumble_changed = 0;
        *low = g_pad[slot].low; *high = g_pad[slot].high;
        changed = 1;
    }
    mutex_unlock(&gfx_lock);
    return changed;
}

static void set_rumble(struct pad_slot *p, uint16_t low, uint16_t high)
{
    if (p->low == low && p->high == high) return;
    p->low = low; p->high = high;
    p->rumble_changed = 1;
}

int32_t k64_pad_syscall(process_t *cur, shz_input_t *in)
{
    struct pad_slot *p;
    if (in->a < 0 || in->a >= (int64_t)SHZ_PADS) return STATUS_INVALID_PARAMETER;
    if (!gfx_auth_desktop(cur, 0)) return STATUS_ACCESS_DENIED;
    p = &g_pad[in->a];
    if (in->op == SHZ_IN_PADGET) {
        shz_pad_t s = p->s;
        if (!gfx_auth_desktop(cur, 1)) {                    /* not an input recipient: the controller at rest */
            s.buttons = 0; s.left_trigger = s.right_trigger = 0; s.lx = s.ly = s.rx = s.ry = 0;
        }
        if (in->buf_len < sizeof s || copy_to_user(cur, in->buf, &s, sizeof s)) return STATUS_ACCESS_VIOLATION;
        return STATUS_SUCCESS;
    }
    if (in->b < 0 || in->b > 0xffff || in->c < 0 || in->c > 0xffff) return STATUS_INVALID_PARAMETER;
    if (!p->s.connected) return STATUS_DEVICE_NOT_CONNECTED;
    if (!gfx_auth_desktop(cur, 1)) return STATUS_ACCESS_DENIED;
    p->owner_pid = (uint32_t)cur->pid;
    set_rumble(p, (uint16_t)in->b, (uint16_t)in->c);
    return STATUS_SUCCESS;
}

/* proc.c, at process teardown: a game that exits or crashes must not leave the motors running. */
void pad_process_teardown(process_t *cur)
{
    unsigned i;
    mutex_lock(&gfx_lock);
    for (i = 0; i < SHZ_PADS; ++i)
        if (g_pad[i].owner_pid == (uint32_t)cur->pid) { g_pad[i].owner_pid = 0; set_rumble(&g_pad[i], 0, 0); }
    mutex_unlock(&gfx_lock);
}
