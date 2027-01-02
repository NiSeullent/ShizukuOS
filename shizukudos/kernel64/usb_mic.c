/* SPDX-License-Identifier: GPL-2.0-only
 * USB Audio Class 1 microphones (headsets, webcams) as a backend of the recording service (audio_capture.c,
 * audio.h), and the choice between them and the PCI sound device.
 *
 * The endpoint only streams while a recording runs: start() asks the USB thread to open it and stop() to close it.
 * The USB thread converts what arrives to 48 kHz stereo into a ring that read() empties. A microphone unplugged while
 * recording records silence on the clock, so that programs finish instead of hanging; plugged back in, it resumes. */
#include "usb_mic.h"

#ifdef SHZ_STANDALONE
#include "k64.h"
#include "../../drivers/xhci_usb/usb_audio.h"

#define RING_FRAMES 32768u              /* 683 ms */
#define WAIT_NS 2000000000ull

static int16_t *g_ring;                 /* RING_FRAMES stereo frames, allocated with the first microphone */
static struct {
    struct xhcih_function *fn;
    struct shzua_input format;
    struct shzua_capture convert;
    uint16_t vendor, product;
} g_mic;
static struct {
    uint32_t head, count;
    int lost;
    int want, running, failed;          /* want: a recording runs; running: the endpoint streams */
    uint64_t clock_ns;                  /* silence without a device */
} g_rec;
static volatile int g_present;
static kmutex_t g_lock;                 /* taken alone */

static void push(void *context, const int16_t frame[2])
{
    const uint32_t at = (g_rec.head + g_rec.count) % RING_FRAMES;
    (void)context;
    g_ring[at * 2u] = frame[0];
    g_ring[at * 2u + 1u] = frame[1];
    if (g_rec.count < RING_FRAMES) ++g_rec.count;
    else {
        g_rec.head = (g_rec.head + 1u) % RING_FRAMES;
        g_rec.lost = 1;
    }
}
/* g_lock held. */
static void silence(void)
{
    static const int16_t zero[2];
    const uint64_t now = shz_time_ns();
    uint64_t frames;
    if (g_present || !g_rec.want) { g_rec.clock_ns = now; return; }
    frames = (now - g_rec.clock_ns) * 48u / 1000000u;
    if (!frames) return;
    g_rec.clock_ns += frames * 1000000u / 48u;
    if (frames > RING_FRAMES) { frames = RING_FRAMES; g_rec.lost = 1; }
    while (frames--) push(0, zero);
}

/* ---------------------------------------------------------------- audio_capture_backend */
static int mic_probe(void) { return g_present || g_rec.want ? 0 : -1; }
static int mic_wait(int running)
{
    const uint64_t deadline = shz_time_ns() + WAIT_NS;
    int done;
    do {
        mutex_lock(&g_lock);
        done = g_rec.running == running || (running && (g_rec.failed || !g_present));
        mutex_unlock(&g_lock);
        if (done) break;
        thread_sleep_ms(2);
    } while (shz_time_ns() < deadline);
    mutex_lock(&g_lock);
    done = g_rec.running == running;
    mutex_unlock(&g_lock);
    return done ? 0 : -1;
}
static int mic_stop(void)
{
    mutex_lock(&g_lock);
    g_rec.want = 0;
    mutex_unlock(&g_lock);
    return mic_wait(0);
}
static int mic_start(void)
{
    mutex_lock(&g_lock);
    g_rec.head = g_rec.count = 0;
    g_rec.lost = g_rec.failed = 0;
    g_rec.clock_ns = shz_time_ns();
    g_rec.want = 1;
    mutex_unlock(&g_lock);
    if (!mic_wait(1)) return 0;
    (void)mic_stop();
    return -1;
}
static uint32_t mic_read(int16_t *dst, uint32_t frames, uint32_t *lost)
{
    uint32_t n, i;
    mutex_lock(&g_lock);
    silence();
    n = frames < g_rec.count ? frames : g_rec.count;
    for (i = 0; i < n; ++i) {
        const uint32_t at = (g_rec.head + i) % RING_FRAMES;
        dst[i * 2u] = g_ring[at * 2u];
        dst[i * 2u + 1u] = g_ring[at * 2u + 1u];
    }
    g_rec.head = (g_rec.head + n) % RING_FRAMES;
    g_rec.count -= n;
    if (lost) *lost = (uint32_t)g_rec.lost;
    g_rec.lost = 0;
    mutex_unlock(&g_lock);
    return n;
}
static const audio_capture_backend usb_capture = { mic_probe, mic_start, mic_read, mic_stop };

/* ---------------------------------------------------------------- the choice */
static const audio_capture_backend *g_pci, *g_current;

static int select_probe(void)
{
    if (g_rec.want) return g_current->probe();
    g_current = g_present ? &usb_capture : g_pci;
    return g_current ? g_current->probe() : -1;
}
static int select_start(void) { return g_current ? g_current->start() : -1; }
static uint32_t select_read(int16_t *dst, uint32_t frames, uint32_t *lost)
{
    return g_current ? g_current->read(dst, frames, lost) : 0u;
}
static int select_stop(void) { return g_current ? g_current->stop() : 0; }
static const audio_capture_backend selected = { select_probe, select_start, select_read, select_stop };

const audio_capture_backend *k64_usbmic_select(const audio_capture_backend *pci)
{
    g_pci = g_current = pci;
    return &selected;
}

/* ---------------------------------------------------------------- USB side (USB thread) */
int k64_usbmic_attach(struct xhcih_function *fn, const struct xhcih_usb_id *id,
                      const struct xhcih_usb_interface *intf, const uint8_t *config, uint32_t length)
{
    struct shzua_input f;
    if (g_mic.fn) return -1;                                             /* one microphone */
    if (!shzua_parse_input(config, length, intf->number, id->speed >= 3u ? 8u : 1u, &f)) return -1;
    if (!g_ring && !(g_ring = kmalloc_large((uint64_t)RING_FRAMES * 4u))) return -1;
    if (f.feature_unit && f.has_mute) {
        uint8_t off = 0;
        (void)xhcih_fn_control(fn, 0x21, 0x01, 0x0100, (uint16_t)((f.feature_unit << 8) | f.ac_interface), &off, 1, 0);
    }
    mutex_lock(&g_lock);
    g_mic.fn = fn;
    g_mic.format = f;
    g_mic.vendor = id->vendor;
    g_mic.product = id->product;
    g_rec.running = g_rec.failed = 0;
    g_present = 1;
    mutex_unlock(&g_lock);
    kprintf("K64 usb-audio: %04x:%04x microphone, %u Hz, %u channel(s)\n", id->vendor, id->product, f.rate, f.channels);
    return 0;
}
void k64_usbmic_data(struct xhcih_function *fn, const uint8_t *data, uint32_t length)
{
    if (fn != g_mic.fn) return;
    mutex_lock(&g_lock);
    if (g_rec.want) shzua_capture_bytes(&g_mic.convert, data, length, push, 0);
    mutex_unlock(&g_lock);
}
void k64_usbmic_detach(struct xhcih_function *fn)
{
    if (fn != g_mic.fn) return;
    mutex_lock(&g_lock);
    g_present = 0;
    g_mic.fn = 0;
    g_rec.running = 0;
    g_rec.clock_ns = shz_time_ns();
    mutex_unlock(&g_lock);
    kprintf("K64 usb-audio: microphone removed\n");
}
void k64_usbmic_poll(struct xhcih_function *fn)
{
    const struct shzua_input *f = &g_mic.format;
    int begin, stop;
    if (fn != g_mic.fn) return;
    mutex_lock(&g_lock);
    begin = g_rec.want && !g_rec.running && !g_rec.failed;
    stop = !g_rec.want && g_rec.running;
    mutex_unlock(&g_lock);
    if (begin) {
        int r;
        shzua_capture_init(&g_mic.convert, f->rate, f->channels);       /* only this thread converts */
        r = xhcih_fn_stream_open(fn, f->alternate, f->endpoint, f->max_packet, 0, f->max_packet, f->interval);
        if (!r && f->rate_control) {
            uint8_t rate[3] = { (uint8_t)f->rate, (uint8_t)(f->rate >> 8), (uint8_t)(f->rate >> 16) };
            (void)xhcih_fn_control(fn, 0x22, 0x01, 0x0100, f->endpoint, rate, 3, 0);
        }
        mutex_lock(&g_lock);
        if (r) g_rec.failed = 1;
        else g_rec.running = 1;
        mutex_unlock(&g_lock);
        if (r) kprintf("K64 usb-audio: cannot start the microphone (error %d)\n", r);
    } else if (stop) {
        xhcih_fn_stream_close(fn);
        mutex_lock(&g_lock);
        g_rec.running = 0;
        mutex_unlock(&g_lock);
    }
}
#else
typedef int k64_usb_mic_is_standalone_only;
#endif
