/* SPDX-License-Identifier: GPL-2.0-only
 * An AC'97 audio controller (Intel 82801AA register set), playback only. The guest's buffer descriptor list is consumed
 * at the sampling rate, whether or not the host has a sound device. */
#include "vmm.h"

#define S (dev.ac97)
enum { SR_DCH = 1, SR_CELV = 2, SR_LVBCI = 4, SR_BCIS = 8, SR_FIFOE = 16 };
#define CR_RUN 1u

static void update_irq(void)
{
    const int on = ((S.sr & SR_LVBCI) && (S.cr & 4)) || ((S.sr & SR_BCIS) && (S.cr & 0x10));
    pci_irq(PCI_AUDIO, on);
}

void ac97_reset(void)
{
    memset(&S, 0, sizeof S);
    S.sr = SR_DCH;
    S.nam[0x02 / 2] = S.nam[0x04 / 2] = S.nam[0x18 / 2] = 0x8000;      /* muted, as after a codec reset */
    S.nam[0x26 / 2] = 0x000f;                                          /* powered up and ready */
    S.nam[0x28 / 2] = 0x0001;                                          /* variable rate audio */
    S.nam[0x2c / 2] = S.nam[0x32 / 2] = 48000;
    S.nam[0x7c / 2] = 0x8384;                                          /* SigmaTel STAC9700 */
    S.nam[0x7e / 2] = 0x7600;
}

static void stream_reset(void)
{
    S.bdbar = 0; S.civ = S.lvi = S.piv = S.cr = 0; S.picb = 0; S.sr = SR_DCH;
    S.running = 0; S.done_in_buffer = 0;
}

uint32_t ac97_in(int bar, uint16_t off, unsigned size)
{
    if (bar == 0) {
        if (off >= 0x80) return 0;
        const uint32_t v = S.nam[off / 2];
        return size == 4 ? v | (uint32_t)S.nam[(off / 2 + 1) & 63] << 16 : size == 1 ? (v >> (8 * (off & 1))) & 0xff : v;
    }
    uint32_t v = 0;
    for (unsigned i = 0; i < size; ++i) {
        const unsigned o = off + i;
        uint8_t b = 0;
        if (o >= 0x10 && o < 0x14) b = (uint8_t)(S.bdbar >> (8 * (o - 0x10)));
        else if (o == 0x14) b = S.civ;
        else if (o == 0x15) b = S.lvi;
        else if (o == 0x16) b = (uint8_t)S.sr;
        else if (o == 0x17) b = (uint8_t)(S.sr >> 8);
        else if (o == 0x18) b = (uint8_t)S.picb;
        else if (o == 0x19) b = (uint8_t)(S.picb >> 8);
        else if (o == 0x1a) b = S.piv;
        else if (o == 0x1b) b = S.cr;
        else if (o >= 0x2c && o < 0x30) b = (uint8_t)(S.glob_cnt >> (8 * (o - 0x2c)));
        else if (o >= 0x30 && o < 0x34) b = (uint8_t)(0x00000100u >> (8 * (o - 0x30)));   /* primary codec ready */
        else if (o == 0x06 || o == 0x26) b = SR_DCH;                  /* capture streams stay halted */
        v |= (uint32_t)b << (8 * i);
    }
    return v;
}

void ac97_out(int bar, uint16_t off, uint32_t v, unsigned size)
{
    if (bar == 0) {
        if (off >= 0x80) return;
        const unsigned r = off / 2;
        if (off == 0) { const uint16_t a = S.nam[0x7c / 2], b = S.nam[0x7e / 2]; ac97_reset(); S.nam[0x7c / 2] = a; S.nam[0x7e / 2] = b; return; }
        if (off == 0x26) S.nam[r] = (uint16_t)((v & 0xff00) | 0x0f);
        else if (off == 0x28 || off >= 0x7c) return;
        else S.nam[r] = (uint16_t)v;
        if (off == 0x2c && (S.nam[r] < 8000 || S.nam[r] > 48000)) S.nam[r] = 48000;
        if (size == 4 && r + 1 < 64) S.nam[r + 1] = (uint16_t)(v >> 16);
        return;
    }
    for (unsigned i = 0; i < size; ++i) {
        const unsigned o = off + i;
        const uint8_t b = (uint8_t)(v >> (8 * i));
        if (o >= 0x10 && o < 0x14) {
            const unsigned sh = 8 * (o - 0x10);
            S.bdbar = (S.bdbar & ~(0xffu << sh)) | (uint32_t)b << sh;
            S.bdbar &= ~7u;
        } else if (o == 0x15) {
            S.lvi = b & 31;
            if (S.sr & SR_CELV) { S.sr &= (uint16_t)~(SR_CELV | SR_DCH); S.civ = S.piv; S.piv = (S.piv + 1) & 31; S.picb = 0; }
        } else if (o == 0x16) {
            S.sr &= (uint16_t)~(b & (SR_LVBCI | SR_BCIS | SR_FIFOE));
        } else if (o == 0x1b) {
            if (b & 2) { stream_reset(); continue; }
            const uint8_t was = S.cr;
            S.cr = b & 0x1d;
            if ((S.cr & CR_RUN) && !(was & CR_RUN)) {
                S.sr &= (uint16_t)~SR_DCH;
                S.pace_ns = plat_ns();
                S.picb = 0;
                S.done_in_buffer = 0;
                S.running = 1;
            } else if (!(S.cr & CR_RUN) && (was & CR_RUN)) {
                S.sr |= SR_DCH;
                S.running = 0;
            }
        } else if (o >= 0x2c && o < 0x30) {
            const unsigned sh = 8 * (o - 0x2c);
            S.glob_cnt = (S.glob_cnt & ~(0xffu << sh)) | (uint32_t)b << sh;
        }
    }
    update_irq();
}

void ac97_poll(void)
{
    static int16_t out[2 * 2048];
    if (!S.running || (S.sr & SR_DCH)) return;
    const uint64_t now = plat_ns();
    const unsigned rate = S.nam[0x2c / 2] ? S.nam[0x2c / 2] : 48000;
    if (now - S.pace_ns > 500000000ull) S.pace_ns = now - 10000000ull;   /* paused or starved: do not catch up */
    uint32_t due = (uint32_t)((now - S.pace_ns) * rate / 1000000000ull);
    if (!due) return;
    if (due > 2048) due = 2048;
    const int muted = (S.nam[0x02 / 2] | S.nam[0x18 / 2]) & 0x8000;
    uint32_t frames = 0;
    while (frames < due && !(S.sr & SR_DCH)) {
        const uint32_t *bd = gpa_ptr(S.bdbar + 8u * S.civ, 8);
        if (!bd) { S.sr |= SR_DCH; break; }
        const uint32_t addr = bd[0] & ~1u, ctl = bd[1], samples = ctl & 0xffff;
        const uint32_t total = samples / 2;                     /* stereo sample frames in this buffer */
        uint32_t n = total > S.done_in_buffer ? total - S.done_in_buffer : 0;
        if (n > due - frames) n = due - frames;
        const int16_t *src = gpa_ptr((uint64_t)addr + 4ull * S.done_in_buffer, 4ull * n);
        for (uint32_t i = 0; i < 2 * n; ++i) out[2 * frames + i] = src && !muted ? src[i] : 0;
        frames += n;
        S.done_in_buffer += n;
        S.picb = (uint16_t)(2 * (total - S.done_in_buffer));
        if (S.done_in_buffer >= total) {
            S.done_in_buffer = 0;
            if (ctl & 0x80000000u) S.sr |= SR_BCIS;
            if (S.civ == S.lvi) {
                S.sr |= SR_LVBCI | SR_CELV | SR_DCH;
            } else {
                S.civ = S.piv;
                S.piv = (S.piv + 1) & 31;
            }
            if (!total) break;                                  /* empty descriptors cannot spin us */
        }
    }
    S.pace_ns += (uint64_t)frames * 1000000000ull / rate;
    if (frames) audio_push(out, frames, rate);
    update_irq();
}
