/* SPDX-License-Identifier: GPL-2.0-only
 * USB Audio Class 1: the AudioStreaming class (recording interfaces go to usb_mic.c), and playback as a backend of the PCM service (audio.c, audio.h), and the choice between it and the PCI
 * sound device.
 *
 * The service fills the same ring of 48 kHz stereo slots it would give an AC97 engine. The USB thread plays the part of
 * the engine: it takes frames out of the ring, converts them and queues one isochronous packet per service interval.
 * The reported position runs ahead of the speaker by what is queued, at most XHCIH_ISO_DEPTH intervals.
 *
 * A device unplugged while a stream is open leaves the ring running on the clock, silently, so that programs finish
 * instead of hanging; the next stream goes to whatever is there then. */
#include "usb_sound.h"
#include "usb_mic.h"

#ifdef SHZ_STANDALONE
#include "k64.h"
#include "../abi/shz_audio.h"
#include "../../drivers/xhci_usb/usb_audio.h"

#define AHEAD_US 32000u                 /* audio queued on the endpoint; the USB thread polls every few ms */
#define STUCK_NS 500000000ull

/* The ring the service writes: taken when the first device appears and kept (the kernel image has little room). */
static uint8_t (*g_slots)[AUDIO_SLOT_BYTES];
static struct {
    uint32_t samples[AUDIO_RING_SLOTS];
    uint32_t civ, lvi, used;            /* used: frames taken from slot civ */
    int running, halted, paused;
    uint64_t clock_ns;                  /* consumption without a device */
} g_ring;
static struct {
    struct xhcih_function *fn;
    struct shzua_convert convert;
    uint32_t rate, channels, period_us, remainder, ahead;
    uint32_t queued;                    /* after the last turn, to notice a stuck endpoint */
    uint64_t progress_ns;
    uint16_t vendor, product;
} g_dev;
static volatile int g_present, g_open;
static kmutex_t g_lock;                 /* ring and device state; taken alone */
static uint8_t g_packet[XHCIH_ISO_PACKET_MAX];  /* USB thread only */

/* ---------------------------------------------------------------- the ring */
static int pull(void *context, int16_t frame[2])
{
    const uint8_t *p;
    uint32_t frames;
    (void)context;
    for (;;) {
        if (!g_ring.running || g_ring.halted || g_ring.paused) return 0;
        frames = g_ring.samples[g_ring.civ] / 2u;
        if (g_ring.used < frames) break;
        if (g_ring.civ == g_ring.lvi) { g_ring.halted = 1; return 0; }
        g_ring.civ = (g_ring.civ + 1u) % AUDIO_RING_SLOTS;
        g_ring.used = 0;
    }
    p = g_slots[g_ring.civ] + g_ring.used * 4u;
    frame[0] = (int16_t)(p[0] | (p[1] << 8));
    frame[1] = (int16_t)(p[2] | (p[3] << 8));
    if (++g_ring.used == frames && g_ring.civ == g_ring.lvi) g_ring.halted = 1;
    return 1;
}
static void virtual_clock(void)
{
    const uint64_t now = shz_time_ns();
    uint64_t frames;
    int16_t unused[2];
    if (g_present || !g_ring.running || g_ring.paused) { g_ring.clock_ns = now; return; }
    frames = (now - g_ring.clock_ns) * 48u / 1000000u;
    if (!frames) return;
    g_ring.clock_ns += frames * 1000000u / 48u;
    if (frames > AUDIO_RING_SLOTS * AUDIO_SLOT_FRAMES) frames = AUDIO_RING_SLOTS * AUDIO_SLOT_FRAMES;
    while (frames-- && pull(0, unused)) {}
}

/* ---------------------------------------------------------------- audio_backend */
static int usb_probe(audio_hw_info *info)
{
    if (!g_present && !g_open) return -1;
    info->vendor = g_dev.vendor;
    info->device = g_dev.product;
    info->irq_line = 0xffffffffu;
    info->backend = SHZ_SND_BACKEND_AC97;       /* the service's ABI has no USB value */
    return 0;
}
static uint8_t *usb_slot_cpu(unsigned slot) { return g_slots[slot % AUDIO_RING_SLOTS]; }
static void usb_slot_program(unsigned slot, uint32_t samples16)
{
    mutex_lock(&g_lock);
    g_ring.samples[slot % AUDIO_RING_SLOTS] = samples16;
    mutex_unlock(&g_lock);
}
static int usb_irq_attach(void) { return -1; }
static void usb_irq_detach(void) {}
static int usb_start(unsigned lvi)
{
    mutex_lock(&g_lock);
    g_ring.civ = 0;
    g_ring.lvi = lvi % AUDIO_RING_SLOTS;
    g_ring.used = 0;
    g_ring.halted = g_ring.paused = 0;
    g_ring.running = 1;
    g_ring.clock_ns = shz_time_ns();
    shzua_convert_init(&g_dev.convert, g_dev.rate, g_dev.channels);
    mutex_unlock(&g_lock);
    return 0;
}
static int usb_extend(unsigned lvi)
{
    mutex_lock(&g_lock);
    virtual_clock();
    g_ring.lvi = lvi % AUDIO_RING_SLOTS;
    if (g_ring.halted) {
        g_ring.halted = 0;
        g_ring.civ = (g_ring.civ + 1u) % AUDIO_RING_SLOTS;
        g_ring.used = 0;
    }
    mutex_unlock(&g_lock);
    return 0;
}
static void usb_position(audio_hw_pos *p)
{
    mutex_lock(&g_lock);
    virtual_clock();
    p->sr = g_ring.halted ? AUDIO_SR_DCH | AUDIO_SR_CELV : g_ring.paused || !g_ring.running ? AUDIO_SR_DCH : 0u;
    p->civ = g_ring.civ;
    p->picb = g_ring.halted || g_ring.samples[g_ring.civ] / 2u < g_ring.used ? 0u
              : g_ring.samples[g_ring.civ] - g_ring.used * 2u;
    mutex_unlock(&g_lock);
}
static int usb_pause(int pause)
{
    mutex_lock(&g_lock);
    virtual_clock();
    g_ring.paused = pause != 0;
    mutex_unlock(&g_lock);
    return 0;
}
static int usb_stop(void)
{
    mutex_lock(&g_lock);
    g_ring.running = g_ring.halted = g_ring.paused = 0;
    mutex_unlock(&g_lock);
    return 0;
}
static uint32_t usb_irq_count(void) { return 0; }
static const audio_backend usb_backend = { usb_probe, usb_slot_cpu, usb_slot_program, usb_irq_attach, usb_irq_detach,
                                           usb_start, usb_extend, usb_position, usb_pause, usb_stop, usb_irq_count };

/* ---------------------------------------------------------------- the choice */
static const audio_backend *g_pci, *g_current;

static int select_probe(audio_hw_info *info)
{
    if (!g_open) g_current = g_present ? &usb_backend : g_pci;
    return g_current->probe(info);
}
static uint8_t *select_slot_cpu(unsigned slot) { return g_current->slot_cpu(slot); }
static void select_slot_program(unsigned slot, uint32_t n) { g_current->slot_program(slot, n); }
static int select_irq_attach(void) { g_open = 1; return g_current->irq_attach ? g_current->irq_attach() : -1; }
static void select_irq_detach(void)
{
    if (g_current->irq_detach) g_current->irq_detach();
    g_open = 0;
}
static int select_start(unsigned lvi) { return g_current->start(lvi); }
static int select_extend(unsigned lvi) { return g_current->extend(lvi); }
static void select_position(audio_hw_pos *p) { g_current->position(p); }
static int select_pause(int pause) { return g_current->pause(pause); }
static int select_stop(void) { return g_current->stop(); }
static uint32_t select_irq_count(void) { return g_current->irq_count ? g_current->irq_count() : 0u; }
static const audio_backend selected = { select_probe, select_slot_cpu, select_slot_program, select_irq_attach,
                                        select_irq_detach, select_start, select_extend, select_position, select_pause,
                                        select_stop, select_irq_count };

const audio_backend *k64_usbsound_select(const audio_backend *pci)
{
    g_pci = g_current = pci;
    return &selected;
}

/* ---------------------------------------------------------------- USB class (USB thread) */
static int claim(void *context, const struct xhcih_usb_id *id, const struct xhcih_usb_interface *intf)
{
    (void)context; (void)id;
    return intf->klass == 1u && intf->subclass == 2u && !intf->protocol;        /* AudioStreaming, UAC1 */
}
static int attach(void *context, struct xhcih_function *fn, const struct xhcih_usb_id *id,
                  const struct xhcih_usb_interface *intf, const uint8_t *config, uint32_t length)
{
    struct shzua_format f;
    uint32_t scale = id->speed >= 3u ? 8u : 1u;
    (void)context;
    if (!shzua_parse(config, length, intf->number, scale, &f))           /* not an output: a microphone? */
        return k64_usbmic_attach(fn, id, intf, config, length);
    if (g_dev.fn) return -1;                                             /* one output device */
    if (!g_slots && !(g_slots = kmalloc_large((uint64_t)AUDIO_RING_SLOTS * AUDIO_SLOT_BYTES))) return -1;
    if (xhcih_fn_iso_open(fn, f.alternate, f.endpoint, f.max_packet, f.interval)) return -1;
    if (f.rate_control) {
        uint8_t rate[3] = { (uint8_t)f.rate, (uint8_t)(f.rate >> 8), (uint8_t)(f.rate >> 16) };
        (void)xhcih_fn_control(fn, 0x22, 0x01, 0x0100, f.endpoint, rate, 3, 0);
    }
    if (f.feature_unit && f.has_mute) {
        uint8_t off = 0;
        (void)xhcih_fn_control(fn, 0x21, 0x01, 0x0100, (uint16_t)((f.feature_unit << 8) | f.ac_interface), &off, 1, 0);
    }
    mutex_lock(&g_lock);
    g_dev.fn = fn;
    g_dev.vendor = id->vendor;
    g_dev.product = id->product;
    g_dev.rate = f.rate;
    g_dev.channels = f.channels;
    g_dev.period_us = (1000u / scale) << (f.interval - 1u);
    g_dev.ahead = AHEAD_US / g_dev.period_us;
    if (g_dev.ahead > XHCIH_ISO_DEPTH) g_dev.ahead = XHCIH_ISO_DEPTH;
    g_dev.remainder = 0;
    g_dev.queued = 0;
    g_dev.progress_ns = shz_time_ns();
    shzua_convert_init(&g_dev.convert, f.rate, f.channels);
    g_present = 1;
    mutex_unlock(&g_lock);
    kprintf("K64 usb-audio: %04x:%04x playback, %u Hz, %u channel(s), every %u us\n", id->vendor, id->product, f.rate,
            f.channels, g_dev.period_us);
    return 0;
}
static void detach(void *context, struct xhcih_function *fn)
{
    (void)context;
    if (fn != g_dev.fn) { k64_usbmic_detach(fn); return; }
    mutex_lock(&g_lock);
    g_present = 0;
    g_dev.fn = 0;
    g_ring.clock_ns = shz_time_ns();
    mutex_unlock(&g_lock);
    kprintf("K64 usb-audio: output device removed\n");
}
static void poll(void *context, struct xhcih_function *fn)
{
    uint32_t queued, frames, bytes, sent = 0;
    const uint64_t now = shz_time_ns();
    (void)context;
    if (fn != g_dev.fn) { k64_usbmic_poll(fn); return; }
    queued = xhcih_fn_iso_queued(fn);
    if (!queued || queued < g_dev.queued) g_dev.progress_ns = now;
    else if (now - g_dev.progress_ns > STUCK_NS) {
        (void)xhcih_fn_iso_reset(fn);
        g_dev.progress_ns = now;
        queued = 0;
    }
    mutex_lock(&g_lock);
    while (queued + sent < g_dev.ahead && g_ring.running && !g_ring.halted && !g_ring.paused) {
        frames = shzua_due(g_dev.rate, g_dev.period_us, &g_dev.remainder);
        bytes = frames * g_dev.channels * 2u;
        if (!bytes || bytes > sizeof g_packet) break;
        (void)shzua_render(&g_dev.convert, g_packet, frames, pull, 0);
        if (xhcih_fn_iso_write(fn, g_packet, bytes)) break;
        ++sent;
    }
    mutex_unlock(&g_lock);
    if (sent) (void)xhcih_fn_iso_start(fn);
    g_dev.queued = queued + sent;
}
static void data(void *context, struct xhcih_function *fn, uint8_t endpoint, const uint8_t *bytes, uint32_t length)
{
    (void)context; (void)endpoint;
    k64_usbmic_data(fn, bytes, length);                                  /* only microphones receive */
}
const struct xhcih_class k64_usbsound_class = { "usb-audio", claim, attach, data, detach, poll, 0, 1 };
#else
typedef int k64_usb_sound_is_standalone_only;
#endif
