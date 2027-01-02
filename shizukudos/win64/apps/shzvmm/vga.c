/* SPDX-License-Identifier: GPL-2.0-only
 * A VGA adapter with the Bochs "dispi" (VBE) extension, enough for PC firmware, boot loaders and Linux: text modes,
 * 320x200x256 (mode 13h) and linear VBE modes of 8, 15, 16, 24 and 32 bits. Video memory is ordinary guest memory
 * (the legacy window at A0000h and the linear framebuffer of BAR 0), so drawing costs the guest no exits; planar
 * 16-colour graphics modes are not shown. */
#include "vmm.h"
#include "../../../supervisor/src/font8x8_basic.h"

#define V (dev.vga)

enum { VBE_ID, VBE_XRES, VBE_YRES, VBE_BPP, VBE_ENABLE, VBE_BANK, VBE_VWIDTH, VBE_VHEIGHT, VBE_XOFF, VBE_YOFF,
       VBE_VMEM64K };

void vga_reset(void)
{
    memset(&V, 0, sizeof V);
    V.vbe[VBE_ID] = 0xb0c5;
    V.dac_mask = 0xff;
    /* the 16 text colours until firmware loads its palette */
    static const uint8_t ega[16][3] = { { 0, 0, 0 }, { 0, 0, 42 }, { 0, 42, 0 }, { 0, 42, 42 }, { 42, 0, 0 },
        { 42, 0, 42 }, { 42, 21, 0 }, { 42, 42, 42 }, { 21, 21, 21 }, { 21, 21, 63 }, { 21, 63, 21 }, { 21, 63, 63 },
        { 63, 21, 21 }, { 63, 21, 63 }, { 63, 63, 21 }, { 63, 63, 63 } };
    for (unsigned i = 0; i < 16; ++i) {
        memcpy(&V.dac[3 * i], ega[i], 3);
        V.attr[i] = (uint8_t)i;
    }
    V.crtc[0x01] = 79;
    V.crtc[0x09] = 15;
    V.crtc[0x12] = 143;                                        /* 400 lines: bit 8 comes from the overflow register */
    V.crtc[0x07] = 0x02;
    V.misc = 0x67;
}

static uint16_t vbe_read(unsigned i)
{
    if (i >= 16) return 0;
    if ((V.vbe[VBE_ENABLE] & 2) && i >= VBE_XRES && i <= VBE_BPP)          /* "get capabilities" */
        return i == VBE_XRES ? VMIPC_MAX_W : i == VBE_YRES ? VMIPC_MAX_H : 32;
    if (i == VBE_VMEM64K) return VRAM_BYTES >> 16;
    return V.vbe[i];
}

static void vbe_write(unsigned i, uint16_t v)
{
    if (i >= 16 || i == VBE_VMEM64K) return;
    if (i == VBE_ID) { if (v >= 0xb0c0 && v <= 0xb0c5) V.vbe[0] = v; return; }
    if (i == VBE_ENABLE && (v & 1) && !(V.vbe[VBE_ENABLE] & 1)) {
        V.vbe[VBE_VWIDTH] = V.vbe[VBE_XRES];
        V.vbe[VBE_XOFF] = V.vbe[VBE_YOFF] = 0;
        if (!(v & 0x80)) memset(vram, 0, VRAM_BYTES);
    }
    V.vbe[i] = v;
}

uint32_t vga_in(uint16_t port, unsigned size)
{
    if (port == 0x1ce) return V.vbe_index;
    if (port == 0x1cf || port == 0x1d0) return vbe_read(V.vbe_index);
    if (size == 2) return vga_in(port, 1) | vga_in((uint16_t)(port + 1), 1) << 8;
    const int color = V.misc & 1;
    if ((port & 0xff8) == (color ? 0x3b0 : 0x3d0)) return 0xff;         /* the other CRTC address range */
    switch (port) {
    case 0x3c0: return V.attr_index;
    case 0x3c1: return V.attr[V.attr_index & 31];
    case 0x3c2: return 0x10;
    case 0x3c4: return V.seq_index;
    case 0x3c5: return V.seq[V.seq_index & 7];
    case 0x3c6: return V.dac_mask;
    case 0x3c7: return 3;
    case 0x3c8: return V.dac_write;
    case 0x3c9: {
        const uint8_t v = V.dac[(V.dac_read * 3u + V.dac_comp) % 768];
        if (++V.dac_comp == 3) { V.dac_comp = 0; ++V.dac_read; }
        return v;
    }
    case 0x3ca: return V.feature;
    case 0x3cc: return V.misc;
    case 0x3ce: return V.gc_index;
    case 0x3cf: return V.gc[V.gc_index & 15];
    case 0x3b4: case 0x3d4: return V.crtc_index;
    case 0x3b5: case 0x3d5: return V.crtc[V.crtc_index];
    case 0x3ba: case 0x3da:
        V.attr_data_next = 0;
        /* display enable and vertical retrace alternate so that software waiting for either gets on */
        V.retrace_toggle = (uint8_t)((V.retrace_toggle + 1) & 7);
        return V.retrace_toggle < 2 ? 0x09 : V.retrace_toggle < 4 ? 0x01 : 0;
    default: return 0xff;
    }
}

void vga_out(uint16_t port, uint32_t v, unsigned size)
{
    if (port == 0x1ce) { V.vbe_index = (uint16_t)v; return; }
    if (port == 0x1cf || port == 0x1d0) { vbe_write(V.vbe_index, (uint16_t)v); return; }
    if (size == 2) { vga_out(port, v & 0xff, 1); vga_out((uint16_t)(port + 1), v >> 8, 1); return; }
    const uint8_t b = (uint8_t)v;
    switch (port) {
    case 0x3c0:
        if (!V.attr_data_next) V.attr_index = b;
        else V.attr[V.attr_index & 31] = b;
        V.attr_data_next ^= 1;
        break;
    case 0x3c2: V.misc = b; break;
    case 0x3c4: V.seq_index = b; break;
    case 0x3c5: V.seq[V.seq_index & 7] = b; break;
    case 0x3c6: V.dac_mask = b; break;
    case 0x3c7: V.dac_read = b; V.dac_comp = 0; break;
    case 0x3c8: V.dac_write = b; V.dac_comp = 0; break;
    case 0x3c9:
        V.dac[(V.dac_write * 3u + V.dac_comp) % 768] = b & 0x3f;
        if (++V.dac_comp == 3) { V.dac_comp = 0; ++V.dac_write; }
        break;
    case 0x3ce: V.gc_index = b; break;
    case 0x3cf: V.gc[V.gc_index & 15] = b; break;
    case 0x3b4: case 0x3d4: V.crtc_index = b; break;
    case 0x3b5: case 0x3d5: V.crtc[V.crtc_index] = b; break;
    case 0x3ba: case 0x3da: V.feature = b; break;
    default: break;
    }
}

/* ---------------------------------------------------------------- rendering */
static uint32_t dac_color(unsigned i)
{
    const uint8_t *c = &V.dac[3 * (i & V.dac_mask)];
    const uint32_t r = (uint32_t)(c[0] << 2 | c[0] >> 4), g = (uint32_t)(c[1] << 2 | c[1] >> 4),
                   b = (uint32_t)(c[2] << 2 | c[2] >> 4);
    return r << 16 | g << 8 | b;
}

static const uint8_t *legacy(uint32_t offset) { return gpa_ptr(0xa0000 + offset, 1); }

static void text_geometry(unsigned *cols, unsigned *rows, unsigned *ch, const uint8_t **mem)
{
    *cols = V.crtc[1] + 1u;
    if (*cols > 132 || *cols < 20) *cols = 80;
    *ch = (V.crtc[9] & 31u) + 1;
    const unsigned lines = (V.crtc[0x12] | (V.crtc[7] & 2 ? 0x100u : 0) | (V.crtc[7] & 0x40 ? 0x200u : 0)) + 1;
    *rows = lines / *ch;
    if (*rows > 60 || *rows < 10) *rows = 25;
    if (*ch < 8 || *ch > 16) *ch = 16;
    const unsigned base = (V.gc[6] & 0x0c) == 0x08 ? 0x10000u : 0x18000u;  /* B0000h or B8000h */
    const unsigned start = ((unsigned)V.crtc[0x0c] << 8 | V.crtc[0x0d]) & 0x3fff;
    *mem = legacy(base + 2 * start);
}

static void render_text(uint32_t *out, uint32_t *width, uint32_t *height, int cursor_on)
{
    unsigned cols, rows, ch;
    const uint8_t *mem;
    text_geometry(&cols, &rows, &ch, &mem);
    const uint32_t w = cols * 8, h = rows * 16;
    *width = w;
    *height = h;
    const unsigned start = ((unsigned)V.crtc[0x0c] << 8 | V.crtc[0x0d]) & 0x3fff;
    const unsigned cursor = (((unsigned)V.crtc[0x0e] << 8 | V.crtc[0x0f]) - start) & 0x3fff;
    const int cursor_shown = cursor_on && !(V.crtc[0x0a] & 0x20);
    const int blink = V.attr[0x10] & 8;
    for (unsigned r = 0; r < rows; ++r)
        for (unsigned c = 0; c < cols; ++c) {
            const unsigned cell = r * cols + c;
            const uint8_t code = mem[2 * cell], attr = mem[2 * cell + 1];
            const uint32_t fg = dac_color(V.attr[attr & 15] & 0x3f);
            const uint32_t bg = dac_color(V.attr[(attr >> 4) & (blink ? 7 : 15)] & 0x3f);
            for (unsigned y = 0; y < 16; ++y) {
                uint8_t bits = code < 128 ? font8x8_basic[code][y / 2] : 0;
                if (code == 0xc4) bits = y == 8 ? 0xff : 0;                 /* the box lines boot menus draw */
                else if (code == 0xcd) bits = y == 6 || y == 10 ? 0xff : 0;
                else if (code == 0xb3 || code == 0xba) bits = 0x18;
                else if (code >= 0xb0 && code <= 0xdf && code != 0xb3 && code != 0xba) bits = code == 0xdb ? 0xff : 0x18;
                if (cursor_shown && cell == cursor && y >= 13 && y <= 14) bits = 0xff;
                uint32_t *p = out + (r * 16 + y) * w + c * 8;
                for (unsigned x = 0; x < 8; ++x) p[x] = bits & (1u << x) ? fg : bg;
            }
        }
}

int vga_render(uint32_t *out, uint32_t *width, uint32_t *height, int cursor_on)
{
    if (V.vbe[VBE_ENABLE] & 1) {
        uint32_t w = V.vbe[VBE_XRES], h = V.vbe[VBE_YRES];
        const uint32_t bpp = V.vbe[VBE_BPP] ? V.vbe[VBE_BPP] : 8;
        if (w > VMIPC_MAX_W) w = VMIPC_MAX_W;
        if (h > VMIPC_MAX_H) h = VMIPC_MAX_H;
        if (!w || !h) { w = 640; h = 480; }
        const uint32_t bytes = bpp == 15 ? 2 : (bpp + 7) / 8;
        const uint64_t pitch = (uint64_t)(V.vbe[VBE_VWIDTH] > w ? V.vbe[VBE_VWIDTH] : w) * bytes;
        uint64_t start = V.vbe[VBE_YOFF] * pitch + (uint64_t)V.vbe[VBE_XOFF] * bytes;
        *width = w;
        *height = h;
        for (uint32_t y = 0; y < h; ++y, start += pitch) {
            uint32_t *d = out + (uint64_t)y * w;
            if (start + (uint64_t)w * bytes > VRAM_BYTES) { memset(d, 0, w * 4); continue; }
            const uint8_t *s = vram + start;
            switch (bpp) {
            case 32: memcpy(d, s, w * 4); break;
            case 24: for (uint32_t x = 0; x < w; ++x, s += 3) d[x] = s[0] | (uint32_t)s[1] << 8 | (uint32_t)s[2] << 16; break;
            case 16:
                for (uint32_t x = 0; x < w; ++x) {
                    const uint32_t p = ((const uint16_t *)s)[x];
                    d[x] = ((p & 0xf800) << 8) | ((p & 0xe000) << 3) | ((p & 0x07e0) << 5) | ((p & 0x001f) << 3);
                }
                break;
            case 15:
                for (uint32_t x = 0; x < w; ++x) {
                    const uint32_t p = ((const uint16_t *)s)[x];
                    d[x] = ((p & 0x7c00) << 9) | ((p & 0x03e0) << 6) | ((p & 0x001f) << 3);
                }
                break;
            case 8: for (uint32_t x = 0; x < w; ++x) d[x] = dac_color(s[x]); break;
            default: memset(d, 0, w * 4); break;
            }
        }
        return 0;
    }
    if (!(V.gc[6] & 1)) {
        render_text(out, width, height, cursor_on);
        return 1;
    }
    *width = 320;
    *height = 200;
    if (V.gc[5] & 0x40) {                                       /* mode 13h */
        const uint8_t *s = legacy(0);
        for (unsigned i = 0; i < 320 * 200; ++i) out[i] = dac_color(s[i]);
    } else
        memset(out, 0, 320 * 200 * 4);
    return 0;
}

void vga_text(char *out, size_t cap)
{
    size_t n = 0;
    if (!cap) return;
    if (!(V.vbe[VBE_ENABLE] & 1) && !(V.gc[6] & 1)) {
        unsigned cols, rows, ch;
        const uint8_t *mem;
        text_geometry(&cols, &rows, &ch, &mem);
        for (unsigned r = 0; r < rows; ++r) {
            unsigned last = 0;
            for (unsigned c = 0; c < cols; ++c)
                if (mem[2 * (r * cols + c)] > 0x20) last = c + 1;
            for (unsigned c = 0; c < last && n + 2 < cap; ++c) {
                const uint8_t code = mem[2 * (r * cols + c)];
                out[n++] = code >= 0x20 && code < 0x7f ? (char)code : code ? '.' : ' ';
            }
            if (n + 1 < cap) out[n++] = '\n';
        }
    }
    out[n] = 0;
}
