/* SPDX-License-Identifier: GPL-2.0-only
 * The ISA part of the emulated PC: two 8259 interrupt controllers, the 8254 timer, port 61h, CMOS with the real-time
 * clock and memory sizes, and a 16550 serial port. Behaviour follows the Intel and Motorola datasheets as far as PC
 * firmware and Linux use it. */
#include "vmm.h"

#define C (dev.chipset)

/* ---------------------------------------------------------------- 8259 */
static int top_bit(const pic_chip *p, uint8_t set)
{
    for (unsigned i = 0; i < 8; ++i) {
        const unsigned line = (p->lowest + 1 + i) & 7;
        if (set & (1u << line)) return (int)line;
    }
    return -1;
}

static int priority_of(const pic_chip *p, int line) { return (line - p->lowest - 1) & 7; }

/* the line this chip would signal now, or -1 */
static int pic_output(const pic_chip *p)
{
    const int req = top_bit(p, p->irr & (uint8_t)~p->imr);
    if (req < 0) return -1;
    const int busy = top_bit(p, p->special_mask ? p->isr & (uint8_t)~p->imr : p->isr);
    if (busy >= 0 && priority_of(p, busy) <= priority_of(p, req)) return -1;
    return req;
}

static void cascade(void)
{
    if (pic_output(&C.pic[1]) >= 0) C.pic[0].irr |= 4;
    else C.pic[0].irr &= (uint8_t)~4;
}

static void refresh(unsigned line)
{
    pic_chip *p = &C.pic[line >> 3];
    const unsigned bit = 1u << (line & 7);
    if (C.elcr[line >> 3] & bit) {
        if (C.level[line]) p->irr |= bit;
        else p->irr &= (uint8_t)~bit;
    } else if (C.level[line]) {
        p->irr |= bit;                          /* level source on a line the firmware left edge triggered */
    }
    cascade();
}

void irq_level(unsigned line, unsigned source, int on)
{
    if (line >= 16 || line == 2) return;
    if (on) C.level[line] |= 1u << source;
    else C.level[line] &= ~(1u << source);
    refresh(line);
}

void irq_edge(unsigned line)
{
    if (line >= 16 || line == 2) return;
    C.pic[line >> 3].irr |= 1u << (line & 7);
    cascade();
}

int pic_pending(void) { cascade(); return pic_output(&C.pic[0]) >= 0; }

static void acknowledge(pic_chip *p, int line, unsigned global)
{
    const unsigned bit = 1u << line;
    if (!(C.elcr[global >> 3] & bit) || !C.level[global]) p->irr &= (uint8_t)~bit;
    if (p->auto_eoi) {
        if (p->rotate_auto) p->lowest = (uint8_t)line;
    } else
        p->isr |= bit;
}

int pic_peek(void)
{
    cascade();
    const int line = pic_output(&C.pic[0]);
    if (line < 0) return C.pic[0].base + 7;
    if (line != 2) return C.pic[0].base + line;
    const int slave = pic_output(&C.pic[1]);
    return C.pic[1].base + (slave < 0 ? 7 : slave);
}

int pic_vector(void)
{
    cascade();
    const int line = pic_output(&C.pic[0]);
    if (line < 0) return C.pic[0].base + 7;                     /* spurious */
    if (line != 2) {
        acknowledge(&C.pic[0], line, (unsigned)line);
        return C.pic[0].base + line;
    }
    int slave = pic_output(&C.pic[1]);
    if (slave < 0) slave = 7;
    else acknowledge(&C.pic[1], slave, (unsigned)slave + 8);
    acknowledge(&C.pic[0], 2, 2);
    cascade();
    return C.pic[1].base + slave;
}

static void pic_eoi(pic_chip *p, int line, int rotate)
{
    if (line < 0) line = top_bit(p, p->isr);
    if (line < 0) return;
    p->isr &= (uint8_t)~(1u << line);
    if (rotate) p->lowest = (uint8_t)line;
}

static void pic_write(unsigned chip, unsigned a, uint8_t v)
{
    pic_chip *p = &C.pic[chip];
    if (!a) {
        if (v & 0x10) {                                         /* ICW1 */
            const uint8_t base = p->base;
            p->imr = p->isr = p->irr = 0;
            p->base = base;
            p->init_step = 1;
            p->need_icw4 = v & 1;
            p->auto_eoi = p->read_isr = p->poll = p->special_mask = 0;
            p->lowest = 7;
            for (unsigned i = 0; i < 8; ++i)
                if (C.level[chip * 8 + i]) p->irr |= 1u << i;
        } else if (v & 0x08) {                                  /* OCW3 */
            if (v & 4) p->poll = 1;
            if (v & 2) p->read_isr = v & 1;
            if (v & 0x40) p->special_mask = (v >> 5) & 1;
        } else {                                                /* OCW2 */
            const int line = v & 7;
            switch (v >> 5) {
            case 1: pic_eoi(p, -1, 0); break;
            case 3: pic_eoi(p, line, 0); break;
            case 5: pic_eoi(p, -1, 1); break;
            case 7: pic_eoi(p, line, 1); break;
            case 4: p->rotate_auto = 1; break;
            case 0: p->rotate_auto = 0; break;
            case 6: p->lowest = (uint8_t)line; break;
            default: break;
            }
        }
    } else {
        switch (p->init_step) {
        case 1: p->base = v & 0xf8; p->init_step = 2; break;
        case 2: p->init_step = p->need_icw4 ? 3 : 0; break;
        case 3: p->auto_eoi = (v >> 1) & 1; p->init_step = 0; break;
        default: p->imr = v; break;
        }
    }
    cascade();
}

static uint8_t pic_read(unsigned chip, unsigned a)
{
    pic_chip *p = &C.pic[chip];
    if (p->poll) {
        p->poll = 0;
        const int line = pic_output(p);
        if (line < 0) return 0;
        acknowledge(p, line, chip * 8 + (unsigned)line);
        cascade();
        return (uint8_t)(0x80 | line);
    }
    if (a) return p->imr;
    return p->read_isr ? p->isr : p->irr;
}

/* ---------------------------------------------------------------- 8254 */
static uint64_t ticks_since(const pit_channel *c, uint64_t now)
{
    const uint64_t ns = now - c->loaded_ns;
    return ns / 1000000000ull * PIT_HZ + ns % 1000000000ull * PIT_HZ / 1000000000ull;
}

static uint16_t pit_count(const pit_channel *c, uint64_t now)
{
    if (c->null_count) return (uint16_t)c->reload;
    const uint64_t t = ticks_since(c, now);
    switch (c->mode) {
    case 2: return (uint16_t)(c->reload - t % c->reload);
    case 3: return (uint16_t)(c->reload - 2 * t % c->reload);
    default: return (uint16_t)(c->reload - t);
    }
}

static int pit_out(const pit_channel *c, uint64_t now)
{
    if (c->null_count) return c->mode == 0 ? 0 : 1;
    const uint64_t t = ticks_since(c, now);
    switch (c->mode) {
    case 0: case 1: return t >= c->reload;
    case 2: return t % c->reload != c->reload - 1;
    case 3: return t % c->reload < (c->reload + 1) / 2;
    default: return t != c->reload;
    }
}

static void pit_load(pit_channel *c, uint16_t value)
{
    c->reload = value ? value : 0x10000u;
    c->loaded_ns = plat_ns();
    c->periods = 0;
    c->irq_done = 0;
    c->null_count = 0;
}

static void pit_control(uint8_t v)
{
    const unsigned sel = v >> 6;
    const uint64_t now = plat_ns();
    if (sel == 3) {                                             /* read-back */
        for (unsigned i = 0; i < 3; ++i) {
            pit_channel *c = &C.pit[i];
            if (!(v & (2u << i))) continue;
            if (!(v & 0x20) && !c->latched) { c->latch = pit_count(c, now); c->latched = 1; c->read_hi = 0; }
            if (!(v & 0x10) && !c->status_latched) {
                c->status = (uint8_t)((pit_out(c, now) << 7) | (c->null_count << 6) | (c->access << 4) |
                                      (c->mode << 1) | c->bcd);
                c->status_latched = 1;
            }
        }
        return;
    }
    pit_channel *c = &C.pit[sel];
    if (!(v & 0x30)) {                                          /* latch */
        if (!c->latched) { c->latch = pit_count(c, now); c->latched = 1; c->read_hi = 0; }
        return;
    }
    c->access = (v >> 4) & 3;
    c->mode = (v >> 1) & 7;
    if (c->mode > 5) c->mode -= 4;
    c->bcd = v & 1;                                             /* BCD counting is not modelled; no PC software uses it */
    c->write_hi = c->read_hi = c->latched = c->status_latched = 0;
    c->null_count = 1;
}

static void pit_write(unsigned n, uint8_t v)
{
    pit_channel *c = &C.pit[n];
    switch (c->access) {
    case 1: pit_load(c, v); break;
    case 2: pit_load(c, (uint16_t)(v << 8)); break;
    default:
        if (!c->write_hi) { c->write_lo = v; c->write_hi = 1; }
        else { c->write_hi = 0; pit_load(c, (uint16_t)(c->write_lo | v << 8)); }
        break;
    }
}

static uint8_t pit_read(unsigned n)
{
    pit_channel *c = &C.pit[n];
    if (c->status_latched) { c->status_latched = 0; return c->status; }
    const uint16_t value = c->latched ? c->latch : pit_count(c, plat_ns());
    switch (c->access) {
    case 1: c->latched = 0; return (uint8_t)value;
    case 2: c->latched = 0; return (uint8_t)(value >> 8);
    default:
        if (!c->read_hi) { c->read_hi = 1; return (uint8_t)value; }
        c->read_hi = 0;
        c->latched = 0;
        return (uint8_t)(value >> 8);
    }
}

void pit_run(void)
{
    pit_channel *c = &C.pit[0];
    if (c->null_count) return;
    const uint64_t t = ticks_since(c, plat_ns());
    if (c->mode == 2 || c->mode == 3) {
        const uint64_t expired = t / c->reload;
        if (expired > c->periods) {
            /* missed periods are dropped, not replayed: a guest that fell behind must not take an interrupt storm */
            c->periods = expired;
            irq_edge(0);
        }
    } else if (!c->irq_done && t >= c->reload) {
        c->irq_done = 1;
        irq_edge(0);
    }
}

uint64_t pit_next_ns(void)
{
    const pit_channel *c = &C.pit[0];
    if (c->null_count) return 0;
    uint64_t ticks;
    if (c->mode == 2 || c->mode == 3) ticks = (c->periods + 1) * c->reload;
    else if (!c->irq_done) ticks = c->reload;
    else return 0;
    return c->loaded_ns + ticks / PIT_HZ * 1000000000ull + (ticks % PIT_HZ) * 1000000000ull / PIT_HZ;
}

/* ---------------------------------------------------------------- CMOS and real-time clock */
static uint8_t bcd(int v) { return (uint8_t)((v / 10) << 4 | (v % 10)); }

static uint8_t cmos_read(void)
{
    const unsigned r = C.cmos_index & 0x7f;
    int t[7];
    if (r <= 9 || r == 0x32) {
        plat_wall_clock(t);
        const int binary = C.cmos[0x0b] & 4;
        int v;
        switch (r) {
        case 0: v = t[5]; break;
        case 2: v = t[4]; break;
        case 4: v = t[3]; break;
        case 6: v = t[6] + 1; break;
        case 7: v = t[2]; break;
        case 8: v = t[1]; break;
        case 9: v = t[0] % 100; break;
        case 0x32: v = t[0] / 100; break;
        default: return C.cmos[r];                              /* alarms */
        }
        return binary ? (uint8_t)v : bcd(v);
    }
    switch (r) {
    case 0x0a: return (uint8_t)((C.cmos[0x0a] & 0x7f) | ((plat_ns() % 1000000000ull) > 999000000ull ? 0x80 : 0));
    case 0x0c: { const uint8_t v = C.cmos[0x0c]; C.cmos[0x0c] = 0; irq_level(8, 0, 0); return v; }
    case 0x0d: return 0x80;                                     /* battery good */
    default: return C.cmos[r];
    }
}

/* ---------------------------------------------------------------- serial port (output goes to the machine's log) */
#define U (dev.uart)
static char serial_line[200];
static unsigned serial_fill;

uint32_t uart_in(uint16_t port)
{
    const int dlab = U.lcr & 0x80;
    switch (port & 7) {
    case 0: return dlab ? U.dll : 0;
    case 1: return dlab ? U.dlm : U.ier;
    case 2: {
        uint8_t v = 1;
        if ((U.ier & 2) && U.thre_pending) { v = 2; U.thre_pending = 0; irq_level(4, 0, 0); }
        return v | ((U.fcr & 1) ? 0xc0 : 0);
    }
    case 3: return U.lcr;
    case 4: return U.mcr;
    case 5: return 0x60;                                        /* transmitter always empty, nothing received */
    case 6: return 0xb0;
    default: return U.scr;
    }
}

void uart_out(uint16_t port, uint32_t v)
{
    const int dlab = U.lcr & 0x80;
    switch (port & 7) {
    case 0:
        if (dlab) { U.dll = (uint8_t)v; break; }
        if ((uint8_t)v == '\n' || serial_fill == sizeof serial_line - 1) {
            serial_line[serial_fill] = 0;
            plat_log("guest serial: %s", serial_line);
            serial_fill = 0;
        }
        if ((uint8_t)v >= 0x20 && (uint8_t)v < 0x7f) serial_line[serial_fill++] = (char)v;
        if (U.ier & 2) { U.thre_pending = 1; irq_level(4, 0, 1); }
        break;
    case 1:
        if (dlab) { U.dlm = (uint8_t)v; break; }
        U.ier = (uint8_t)v & 0x0f;
        if (U.ier & 2) { U.thre_pending = 1; irq_level(4, 0, 1); }
        else irq_level(4, 0, 0);
        break;
    case 2: U.fcr = (uint8_t)v; break;
    case 3: U.lcr = (uint8_t)v; break;
    case 4: U.mcr = (uint8_t)v & 0x1f; break;
    case 7: U.scr = (uint8_t)v; break;
    default: break;
    }
}

/* ---------------------------------------------------------------- ports */
void chipset_init(void)
{
    for (unsigned i = 0; i < 2; ++i) C.pic[i].lowest = 7;
    C.pic[0].base = 8;
    C.pic[1].base = 0x70;
    for (unsigned i = 0; i < 3; ++i) { C.pit[i].null_count = 1; C.pit[i].access = 3; C.pit[i].reload = 0x10000; }
    C.cmos[0x0a] = 0x26;
    C.cmos[0x0b] = 0x02;                                        /* 24-hour, BCD */
    const uint64_t mem = (uint64_t)machine_memory_mb << 20;
    const uint32_t ext_kb = machine_memory_mb > 64 ? 63u * 1024 : (machine_memory_mb - 1) * 1024;
    const uint32_t above16 = mem > (16u << 20) ? (uint32_t)((mem - (16u << 20)) >> 16) : 0;
    C.cmos[0x15] = 0x80; C.cmos[0x16] = 0x02;                   /* 640 KiB conventional */
    C.cmos[0x17] = C.cmos[0x30] = (uint8_t)ext_kb;
    C.cmos[0x18] = C.cmos[0x31] = (uint8_t)(ext_kb >> 8);
    C.cmos[0x34] = (uint8_t)above16;
    C.cmos[0x35] = (uint8_t)(above16 >> 8);
    C.cmos[0x0f] = 0;
}

uint32_t chipset_in(uint16_t port, unsigned size)
{
    (void)size;
    switch (port) {
    case 0x20: case 0x21: return pic_read(0, port & 1);
    case 0xa0: case 0xa1: return pic_read(1, port & 1);
    case 0x4d0: case 0x4d1: return C.elcr[port & 1];
    case 0x40: case 0x41: case 0x42: return pit_read(port - 0x40);
    case 0x61: {
        const uint64_t now = plat_ns();
        const unsigned refresh_toggle = (unsigned)(now / 15085) & 1;
        return (C.port61 & 0x0f) | (refresh_toggle << 4) | (pit_out(&C.pit[2], now) << 5);
    }
    case 0x71: return cmos_read();
    case 0x92: return C.a20_port92;
    default: return 0xff;
    }
}

void chipset_out(uint16_t port, uint32_t v, unsigned size)
{
    (void)size;
    switch (port) {
    case 0x20: case 0x21: pic_write(0, port & 1, (uint8_t)v); break;
    case 0xa0: case 0xa1: pic_write(1, port & 1, (uint8_t)v); break;
    case 0x4d0: C.elcr[0] = (uint8_t)v & 0xf8; break;
    case 0x4d1: C.elcr[1] = (uint8_t)v & 0xde; break;
    case 0x40: case 0x41: case 0x42: pit_write(port - 0x40, (uint8_t)v); break;
    case 0x43: pit_control((uint8_t)v); break;
    case 0x61: {
        const int was = C.port61 & 1;
        C.port61 = (uint8_t)v & 0x0f;
        if (!was && (v & 1) && !C.pit[2].null_count) {          /* a rising gate restarts the count */
            C.pit[2].loaded_ns = plat_ns();
            C.pit[2].periods = 0;
        }
        break;
    }
    case 0x70: C.cmos_index = (uint8_t)v; break;
    case 0x71: C.cmos[C.cmos_index & 0x7f] = (uint8_t)v; break;
    case 0x92:
        C.a20_port92 = (uint8_t)v & 2;
        if (v & 1) machine_request_reset();
        break;
    default: break;
    }
}
