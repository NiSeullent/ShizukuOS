/* SPDX-License-Identifier: GPL-2.0-only
 * The 8042 keyboard controller with a PS/2 keyboard (scan code set 1 output, as with translation on) and a PS/2 mouse
 * with the wheel extension. Keyboard interrupt is IRQ 1, mouse IRQ 12. */
#include "vmm.h"

#define S (dev.ps2)

static void push(ps2_queue *q, uint8_t v)
{
    if (q->count < sizeof q->data) q->data[(q->head + q->count++) % sizeof q->data] = v;
}

static uint8_t pop(ps2_queue *q)
{
    const uint8_t v = q->data[q->head];
    q->head = (q->head + 1) % sizeof q->data;
    --q->count;
    return v;
}

static void clear(ps2_queue *q) { q->head = q->count = 0; }

/* moves the next byte into the output buffer and raises its interrupt */
static void present(void)
{
    if (S.out_full) return;
    if (S.ctl.count) { S.out = pop(&S.ctl); S.out_aux = 0; S.out_full = 1; }
    else if (S.kbd.count && !(S.config & 0x10)) { S.out = pop(&S.kbd); S.out_aux = 0; S.out_full = 1; }
    else if (S.aux.count && !(S.config & 0x20)) { S.out = pop(&S.aux); S.out_aux = 1; S.out_full = 1; }
    else return;
    if (S.out_aux) { if (S.config & 2) irq_edge(12); }
    else if (S.config & 1) irq_edge(1);
}

static void mouse_defaults(void)
{
    S.aux_stream = 0;
    S.aux_rate = 100;
    S.aux_res = 2;
    S.aux_scaling = 0;
    S.aux_wrap = 0;
    S.dx = S.dy = S.dz = 0;
    S.mouse_dirty = 0;
}

void ps2_reset(void)
{
    clear(&S.kbd); clear(&S.aux); clear(&S.ctl);
    S.out_full = 0;
    S.command = 0;
    S.config = 0x47;                                            /* interrupts, system flag, translation */
    S.output_port = 0xcf;
    S.kbd_disabled = 0;
    S.kbd_pending_cmd = S.aux_pending_cmd = 0;
    S.aux_id = 0;
    S.aux_magic = 0;
    mouse_defaults();
}

void ps2_key(unsigned scancode, int extended, int down)
{
    if (S.kbd_disabled || S.kbd.count > sizeof S.kbd.data - 4) return;
    if (extended) push(&S.kbd, 0xe0);
    push(&S.kbd, (uint8_t)((scancode & 0x7f) | (down ? 0 : 0x80)));
    present();
}

static int clamp(int v, int lo, int hi) { return v < lo ? lo : v > hi ? hi : v; }

static void mouse_packet(void)
{
    const int dx = clamp(S.dx, -255, 255), dy = clamp(S.dy, -255, 255), dz = clamp(S.dz, -8, 7);
    uint8_t b = (uint8_t)(8 | (S.aux_buttons & 7) | (dx < 0 ? 0x10 : 0) | (dy < 0 ? 0x20 : 0));
    push(&S.aux, b);
    push(&S.aux, (uint8_t)dx);
    push(&S.aux, (uint8_t)dy);
    if (S.aux_id == 3) push(&S.aux, (uint8_t)dz);
    S.dx -= dx; S.dy -= dy; S.dz = 0;
    S.mouse_dirty = S.dx || S.dy;
}

void ps2_mouse(int dx, int dy, int wheel, unsigned buttons)
{
    S.dx = clamp(S.dx + dx, -2000, 2000);
    S.dy = clamp(S.dy - dy, -2000, 2000);                       /* PS/2 counts upwards */
    S.dz = clamp(S.dz - wheel, -8, 7);                          /* positive device value scrolls down */
    S.aux_buttons = (uint8_t)buttons;
    S.mouse_dirty = 1;
}

void ps2_run(void)
{
    if (S.mouse_dirty && S.aux_stream && S.aux.count < 8) mouse_packet();
    present();
}

static void kbd_command(uint8_t v)
{
    if (S.kbd_pending_cmd) {
        const uint8_t cmd = S.kbd_pending_cmd;
        S.kbd_pending_cmd = 0;
        push(&S.kbd, 0xfa);
        if (cmd == 0xf0 && v == 0) push(&S.kbd, 0x41);
        return;
    }
    switch (v) {
    case 0xff: clear(&S.kbd); push(&S.kbd, 0xfa); push(&S.kbd, 0xaa); S.kbd_disabled = 0; break;
    case 0xf2: push(&S.kbd, 0xfa); push(&S.kbd, 0xab); push(&S.kbd, 0x41); break;
    case 0xed: case 0xf0: case 0xf3: S.kbd_pending_cmd = v; push(&S.kbd, 0xfa); break;
    case 0xee: push(&S.kbd, 0xee); break;
    case 0xf4: S.kbd_disabled = 0; push(&S.kbd, 0xfa); break;
    case 0xf5: case 0xf6: S.kbd_disabled = v == 0xf5; push(&S.kbd, 0xfa); break;
    default: push(&S.kbd, 0xfa); break;
    }
}

static void aux_command(uint8_t v)
{
    if (S.aux_pending_cmd) {
        const uint8_t cmd = S.aux_pending_cmd;
        S.aux_pending_cmd = 0;
        if (cmd == 0xf3) {                                      /* sample rate; 200,100,80 turns on the wheel */
            static const uint8_t knock[3] = { 200, 100, 80 };
            S.aux_rate = v;
            if (v == knock[S.aux_magic]) { if (++S.aux_magic == 3) { S.aux_id = 3; S.aux_magic = 0; } }
            else S.aux_magic = v == 200;
        } else if (cmd == 0xe8)
            S.aux_res = v & 3;
        push(&S.aux, 0xfa);
        return;
    }
    if (S.aux_wrap && v != 0xec && v != 0xff) { push(&S.aux, v); return; }
    switch (v) {
    case 0xff: clear(&S.aux); mouse_defaults(); S.aux_id = 0; push(&S.aux, 0xfa); push(&S.aux, 0xaa); push(&S.aux, 0); break;
    case 0xf6: mouse_defaults(); push(&S.aux, 0xfa); break;
    case 0xf5: S.aux_stream = 0; push(&S.aux, 0xfa); break;
    case 0xf4: S.aux_stream = 1; S.dx = S.dy = S.dz = 0; S.mouse_dirty = 0; push(&S.aux, 0xfa); break;
    case 0xf2: push(&S.aux, 0xfa); push(&S.aux, S.aux_id); break;
    case 0xf3: case 0xe8: S.aux_pending_cmd = v; push(&S.aux, 0xfa); break;
    case 0xe6: S.aux_scaling = 0; push(&S.aux, 0xfa); break;
    case 0xe7: S.aux_scaling = 1; push(&S.aux, 0xfa); break;
    case 0xea: case 0xf0: push(&S.aux, 0xfa); break;
    case 0xee: S.aux_wrap = 1; push(&S.aux, 0xfa); break;
    case 0xec: S.aux_wrap = 0; push(&S.aux, 0xfa); break;
    case 0xeb: push(&S.aux, 0xfa); mouse_packet(); break;
    case 0xe9:
        push(&S.aux, 0xfa);
        push(&S.aux, (uint8_t)((S.aux_stream << 5) | (S.aux_scaling << 4) | (S.aux_buttons & 1 ? 4 : 0) |
                               (S.aux_buttons & 2 ? 1 : 0) | (S.aux_buttons & 4 ? 2 : 0)));
        push(&S.aux, S.aux_res);
        push(&S.aux, S.aux_rate);
        break;
    default: push(&S.aux, 0xfa); break;
    }
}

uint32_t ps2_in(uint16_t port)
{
    if (port == 0x64)
        return (uint32_t)(0x14 | (S.out_full ? 1 : 0) | (S.out_full && S.out_aux ? 0x20 : 0));
    const uint8_t v = S.out;
    if (S.out_full) {
        S.out_full = 0;
        present();                                              /* the next byte raises a new edge */
    }
    return v;
}

void ps2_out(uint16_t port, uint32_t v)
{
    const uint8_t b = (uint8_t)v;
    if (port == 0x64) {
        S.command = 0;
        switch (b) {
        case 0x20: push(&S.ctl, S.config); break;
        case 0x60: case 0xd1: case 0xd2: case 0xd3: case 0xd4: S.command = b; break;
        case 0xa7: S.config |= 0x20; break;
        case 0xa8: S.config &= (uint8_t)~0x20; break;
        case 0xa9: push(&S.ctl, 0); break;
        case 0xaa: clear(&S.ctl); push(&S.ctl, 0x55); break;
        case 0xab: push(&S.ctl, 0); break;
        case 0xad: S.config |= 0x10; break;
        case 0xae: S.config &= (uint8_t)~0x10; break;
        case 0xc0: push(&S.ctl, 0x80); break;
        case 0xd0: push(&S.ctl, S.output_port); break;
        case 0xfe: machine_request_reset(); break;
        default: break;
        }
    } else {
        const uint8_t cmd = S.command;
        S.command = 0;
        switch (cmd) {
        case 0x60: S.config = b; break;
        case 0xd1: S.output_port = b; if (!(b & 1)) machine_request_reset(); break;
        case 0xd2: push(&S.kbd, b); break;
        case 0xd3: push(&S.aux, b); break;
        case 0xd4: S.config &= (uint8_t)~0x20; aux_command(b); break;
        default: S.config &= (uint8_t)~0x10; kbd_command(b); break;
        }
    }
    present();
}
