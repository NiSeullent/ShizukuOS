/* SPDX-License-Identifier: GPL-2.0-only
 * Kernel64 Intel High Definition Audio (PCI class 04/03, and Intel's 04/01 DSP controllers) playback backend. SHZ_STANDALONE only, like audio_ac97.c.
 *
 * Written from the Intel High Definition Audio Specification revision 1.0a (register map: chapter 3, controller reset
 * 4.3, CORB/RIRB 4.4, stream programming 4.5, immediate command interface 3.4). Codec graph handling is in
 * hda_codec.c, the mapping of audio.h's slot ring onto the cyclic stream buffer in hda_ring.c.
 *
 * One output stream, 48 kHz 16-bit stereo, polled: no interrupt is enabled. A kernel thread follows the link position
 * while the stream runs and mutes the speaker while a sensing headphone jack is occupied. Every hardware wait is bounded, so absent or broken hardware only makes the probe fail.
 *
 * DMA memory: CORB/RIRB page, BDL page and 32 ring pages from pmm_alloc(), below 4 GiB unless the controller reports
 * 64-bit addressing. Pages of an adopted controller are kept for the kernel lifetime.
 */
#include "audio.h"
#include "pci.h"
#include "hda_codec.h"
#include "hda_ring.h"
#include "../abi/shz_audio.h"
#ifdef SHZ_STANDALONE
#define R_GCAP 0x00
#define R_GCTL 0x08
#define R_WAKEEN 0x0c
#define R_STATESTS 0x0e
#define R_INTCTL 0x20
#define R_CORBLBASE 0x40
#define R_CORBUBASE 0x44
#define R_CORBWP 0x48
#define R_CORBRP 0x4a
#define R_CORBCTL 0x4c
#define R_CORBSIZE 0x4e
#define R_RIRBLBASE 0x50
#define R_RIRBUBASE 0x54
#define R_RIRBWP 0x58
#define R_RINTCNT 0x5a
#define R_RIRBCTL 0x5c
#define R_RIRBSTS 0x5d
#define R_RIRBSIZE 0x5e
#define R_ICOI 0x60
#define R_ICII 0x64
#define R_ICIS 0x68
/* stream descriptor, relative to its base */
#define SD_CTL 0x00
#define SD_CTL_TAG 0x02
#define SD_STS 0x03
#define SD_LPIB 0x04
#define SD_CBL 0x08
#define SD_LVI 0x0c
#define SD_FIFOS 0x10
#define SD_FMT 0x12
#define SD_BDPL 0x18
#define SD_BDPU 0x1c
#define SD_SRST 0x01
#define SD_RUN 0x02

#define STREAM_TAG 1u
#define MMIO_WINDOW 0x4000u
#define MMIO_TOP 0x400000000000ull              /* a BAR above this would leave the direct-map region */
#define MAX_CONTROLLERS 4u

static struct {
    pci_dev_t dev;
    volatile uint8_t *reg;
    uint32_t sd;                                /* first output stream descriptor */
    int wide;                                   /* 64-bit DMA addresses */
    int immediate;                              /* CORB/RIRB unusable: immediate command registers */
    uint64_t cmd_pa, bdl_pa;                    /* CORB at +0, RIRB at +2048 */
    volatile uint32_t *corb, *rirb;
    unsigned corb_n, rirb_n, corb_wp, rirb_rp;
    uint64_t ring_pa[HDA_RING_PAGES];
    uint64_t slot_pa[AUDIO_RING_SLOTS];
} hw;

static hda_codec codec, candidate;
static hda_route route, candidate_route;
static hda_ring ring;
static kmutex_t hda_lock;                       /* ring + controller; taken inside audio.c's audio_lock, never outside */
static ksem_t kick;
static int ready, tried, monitoring;

static uint8_t rd8(unsigned r) { return *(volatile uint8_t *)(hw.reg + r); }
static uint16_t rd16(unsigned r) { return *(volatile uint16_t *)(hw.reg + r); }
static uint32_t rd32(unsigned r) { return *(volatile uint32_t *)(hw.reg + r); }
static void wr8(unsigned r, uint8_t v) { *(volatile uint8_t *)(hw.reg + r) = v; }
static void wr16(unsigned r, uint16_t v) { *(volatile uint16_t *)(hw.reg + r) = v; }
static void wr32(unsigned r, uint32_t v) { *(volatile uint32_t *)(hw.reg + r) = v; }
static void fence(void) { __asm__ volatile("mfence" ::: "memory"); }
/* about a microsecond per POST-port write on PC hardware; no timer dependency */
static void delay_us(unsigned us) { while (us--) k_outb(0x80, 0); }

/* bounded poll of a register field; 1 when it reached the value */
static int wait8(unsigned r, uint8_t mask, uint8_t want, unsigned us)
{
    while ((rd8(r) & mask) != want) { if (!us--) return 0; delay_us(1); }
    return 1;
}
static int wait32(unsigned r, uint32_t mask, uint32_t want, unsigned us)
{
    while ((rd32(r) & mask) != want) { if (!us--) return 0; delay_us(1); }
    return 1;
}

/* ---------------------------------------------------------------- codec command transport */
static int immediate_verb(uint32_t verb, uint32_t *resp)
{
    unsigned t;
    for (t = 0; (rd16(R_ICIS) & 1u) && t < 1000; ++t) delay_us(1);
    if (rd16(R_ICIS) & 1u) return -1;
    wr16(R_ICIS, 2);                            /* clear "result valid" */
    wr32(R_ICOI, verb);
    wr16(R_ICIS, 1);
    for (t = 0; t < 20000; ++t) {
        if ((rd16(R_ICIS) & 3u) == 2u) { *resp = rd32(R_ICII); return 0; }
        delay_us(1);
    }
    return -1;
}

static int corb_verb(uint32_t verb, uint32_t *resp)
{
    unsigned t;
    if (!hw.corb_n) return -1;                  /* the rings were never started */
    hw.corb_wp = (hw.corb_wp + 1u) % hw.corb_n;
    hw.corb[hw.corb_wp] = verb;
    fence();
    wr16(R_CORBWP, (uint16_t)hw.corb_wp);
    for (t = 0; t < 20000; ++t) {
        while ((rd16(R_RIRBWP) & 0xffu) % hw.rirb_n != hw.rirb_rp) {
            uint32_t data, ex;
            hw.rirb_rp = (hw.rirb_rp + 1u) % hw.rirb_n;
            data = hw.rirb[hw.rirb_rp * 2];
            ex = hw.rirb[hw.rirb_rp * 2 + 1];
            if ((ex & 0x10u) || (ex & 0xfu) != verb >> 28) continue;    /* unsolicited, or a stale codec */
            *resp = data;
            wr8(R_RIRBSTS, 0x05);
            return 0;
        }
        delay_us(1);
    }
    wr8(R_RIRBSTS, 0x05);
    return -1;
}

static int verb_io(void *ctx, uint32_t verb, uint32_t *resp)
{
    (void)ctx;
    return hw.immediate ? immediate_verb(verb, resp) : corb_verb(verb, resp);
}

/* 1 only when both command DMA engines read back stopped */
static int corb_stop(void)
{
    wr8(R_CORBCTL, 0);
    wr8(R_RIRBCTL, 0);
    return wait8(R_CORBCTL, 0x02, 0, 1000) && wait8(R_RIRBCTL, 0x02, 0, 1000);
}

/* ring size register: capability bits 6:4 say which of 2/16/256 entries exist */
static unsigned ring_size(unsigned reg)
{
    const uint8_t cap = rd8(reg) >> 4;
    const unsigned sel = cap & 4 ? 2 : cap & 2 ? 1 : cap & 1 ? 0 : 2;
    wr8(reg, (uint8_t)sel);
    return sel == 2 ? 256u : sel == 1 ? 16u : 2u;
}

static void corb_start(void)
{
    hw.corb = (volatile uint32_t *)p2v(hw.cmd_pa);
    hw.rirb = (volatile uint32_t *)p2v(hw.cmd_pa + 2048);
    hw.corb_n = 0;
    if (!corb_stop()) return;                   /* left stopped: the first command times out, immediate mode takes over */
    hw.corb_n = ring_size(R_CORBSIZE);
    hw.rirb_n = ring_size(R_RIRBSIZE);
    wr32(R_CORBLBASE, (uint32_t)hw.cmd_pa);
    wr32(R_CORBUBASE, (uint32_t)(hw.cmd_pa >> 32));
    wr32(R_RIRBLBASE, (uint32_t)(hw.cmd_pa + 2048));
    wr32(R_RIRBUBASE, (uint32_t)((hw.cmd_pa + 2048) >> 32));
    wr16(R_CORBWP, 0);
    wr16(R_CORBRP, 0x8000);                     /* read pointer reset handshake */
    for (unsigned t = 0; !(rd16(R_CORBRP) & 0x8000) && t < 100; ++t) delay_us(1);
    wr16(R_CORBRP, 0);
    for (unsigned t = 0; (rd16(R_CORBRP) & 0x8000) && t < 100; ++t) delay_us(1);
    wr16(R_RIRBWP, 0x8000);                     /* write pointer reset */
    wr16(R_RINTCNT, 1);
    wr8(R_RIRBSTS, 0x05);
    hw.corb_wp = hw.rirb_rp = 0;
    wr8(R_RIRBCTL, 0x03);                       /* DMA + response status; INTCTL stays 0, so no interrupt is raised */
    wr8(R_CORBCTL, 0x02);
    (void)wait8(R_CORBCTL, 0x02, 0x02, 1000);
}

/* ---------------------------------------------------------------- stream */
static int stream_halt(void *ctx)
{
    (void)ctx;
    wr8(hw.sd + SD_CTL, rd8(hw.sd + SD_CTL) & (uint8_t)~SD_RUN);
    return wait8(hw.sd + SD_CTL, SD_RUN, 0, 10000) ? 0 : -1;
}

static uint32_t stream_lpib(void *ctx) { (void)ctx; return rd32(hw.sd + SD_LPIB); }
static uint64_t stream_now(void *ctx) { (void)ctx; return ticks_now() * (TICK_US / 1000u); }
static uint8_t *stream_slot(void *ctx, unsigned s) { (void)ctx; return (uint8_t *)p2v(hw.slot_pa[s]); }

static int stream_run(void *ctx)
{
    unsigned t;
    if (stream_halt(ctx)) return -1;
    wr8(hw.sd + SD_CTL, SD_SRST);
    (void)wait8(hw.sd + SD_CTL, SD_SRST, SD_SRST, 100);     /* not every implementation reads the bit back as set */
    wr8(hw.sd + SD_CTL, 0);
    if (!wait8(hw.sd + SD_CTL, SD_SRST, 0, 10000)) return -1;
    wr8(hw.sd + SD_CTL_TAG, STREAM_TAG << 4);
    wr32(hw.sd + SD_CBL, HDA_RING_BYTES);
    wr16(hw.sd + SD_LVI, HDA_RING_PAGES - 1u);
    wr16(hw.sd + SD_FMT, HDA_FMT_48K_S16_STEREO);
    wr32(hw.sd + SD_BDPL, (uint32_t)hw.bdl_pa);
    wr32(hw.sd + SD_BDPU, (uint32_t)(hw.bdl_pa >> 32));
    wr8(hw.sd + SD_STS, 0x1c);
    (void)hda_codec_jack_update(&codec, &route, verb_io, 0);
    fence();
    wr8(hw.sd + SD_CTL, SD_RUN);
    /* confirmed running: the link position moves (it can only do so with a converter bound to our stream) */
    for (t = 0; t < 250; ++t) {
        if ((rd8(hw.sd + SD_CTL) & SD_RUN) && rd32(hw.sd + SD_LPIB)) return 0;
        thread_sleep_ms(1);
    }
    kprintf("K64 audio: HD Audio stream did not start (ctl %x sts %x)\n", rd8(hw.sd + SD_CTL), rd8(hw.sd + SD_STS));
    (void)stream_halt(ctx);
    return -1;
}

static const hda_ring_ops ring_ops = { stream_run, stream_halt, stream_lpib, stream_now, stream_slot };

static void monitor(void *arg)
{
    unsigned beat = 0;
    (void)arg;
    for (;;) {
        int running;
        mutex_lock(&hda_lock);
        hda_ring_service(&ring);
        running = hda_ring_running(&ring);
        if (running && !(++beat & 127u))                        /* about twice a second: headphones in or out */
            (void)hda_codec_jack_update(&codec, &route, verb_io, 0);
        mutex_unlock(&hda_lock);
        if (running) thread_sleep_ms(4);
        else sem_wait(&kick);
    }
}

/* ---------------------------------------------------------------- bring-up */
/* Every function of every configured bus: AMD platforms and some Intel ones put the audio controller behind a bridge,
 * where pci_enumerate() (bus 0) does not look. */
static unsigned find_controllers(pci_dev_t *out, unsigned max)
{
    unsigned n = 0, bus, dev, fn;
    for (bus = 0; bus < 256; ++bus)
        for (dev = 0; dev < 32; ++dev)
            for (fn = 0; fn < 8; ++fn) {
                pci_dev_t d = { .bus = (uint8_t)bus, .dev = (uint8_t)dev, .fn = (uint8_t)fn };
                const uint32_t id = pci_cfg_read32(&d, 0);
                uint32_t cls, hdr;
                int hda;
                if ((id & 0xffffu) == 0xffffu) { if (!fn) break; continue; }
                cls = pci_cfg_read32(&d, 8);
                hdr = pci_cfg_read32(&d, 0x0c);
                if ((cls >> 16) == 0x0403u && n < max) {
                    hda = 1;
                } else if ((cls >> 16) == 0x0401u && (id & 0xffffu) == 0x8086u && n < max) {
                    /* Recent Intel laptops report the controller with an audio DSP as 04/01. Without DSP firmware it
                     * still runs as HD Audio, which reaches a codec's speakers and jacks but not microphones wired to
                     * the DSP, nor SoundWire codecs. Old ICH AC97 functions share the class but have I/O BARs; the DSP
                     * controller has a 64-bit memory BAR. */
                    hda = (pci_cfg_read32(&d, 0x10) & 7u) == 4u;
                } else {
                    hda = 0;
                }
                if (hda) {
                    d.vendor = (uint16_t)id;
                    d.device = (uint16_t)(id >> 16);
                    d.class_code = 4;
                    d.subclass = 3;
                    d.prog_if = (uint8_t)(cls >> 8);
                    d.irq_line = (uint8_t)pci_cfg_read32(&d, 0x3c);
                    out[n++] = d;
                }
                if (!fn && !((hdr >> 16) & 0x80u)) break;
            }
    return n;
}

static void config_prepare(const pci_dev_t *d)
{
    unsigned cap = pci_find_cap(d, 0x01);                       /* power management: firmware may leave D3hot */
    if (cap) {
        const uint32_t v = pci_cfg_read32(d, cap + 4);
        if (v & 3u) { pci_cfg_write32(d, cap + 4, v & 0xffffu & ~0x8003u); thread_sleep_ms(10); }
    }
    cap = pci_find_cap(d, 0x10);                                /* PCI Express: keep DMA cache coherent */
    if (cap) {
        const uint32_t v = pci_cfg_read32(d, cap + 8);
        if (v & 0x800u) pci_cfg_write32(d, cap + 8, v & 0xffffu & ~0x800u);
    }
    if (d->vendor == 0x8086) {                                  /* Intel TCSEL (config 0x44): traffic class 0 */
        const uint32_t v = pci_cfg_read32(d, 0x44);
        if (v & 7u) pci_cfg_write32(d, 0x44, v & ~7u);
    }
}

static int controller_reset(void)
{
    unsigned i, streams;
    const uint16_t gcap = rd16(R_GCAP);
    if (rd32(R_GCTL) == 0xffffffffu) return -1;                 /* nothing decodes the BAR */
    streams = ((gcap >> 12) & 0xfu) + ((gcap >> 8) & 0xfu) + ((gcap >> 3) & 0x1fu);
    if (rd32(R_GCTL) & 1u) {                                    /* stop whatever firmware left running */
        (void)corb_stop();
        for (i = 0; i < streams && i < 30; ++i) wr8(0x80 + i * 0x20, 0);
    }
    wr32(R_GCTL, rd32(R_GCTL) & ~1u);
    if (!wait32(R_GCTL, 1, 0, 20000)) return -1;
    delay_us(200);
    wr32(R_GCTL, rd32(R_GCTL) | 1u);
    if (!wait32(R_GCTL, 1, 1, 20000)) return -1;
    wr32(R_INTCTL, 0);
    wr16(R_WAKEEN, 0);
    thread_sleep_ms(2);                                         /* codecs announce themselves within 521 us */
    for (i = 0; i < 50 && !(rd16(R_STATESTS) & 0x7fffu); ++i) thread_sleep_ms(1);
    thread_sleep_ms(1);
    return 0;
}

static uint64_t dma_page(void)
{
    const uint64_t pa = pmm_alloc();
    if (pa && !hw.wide && pa + PAGE_SIZE - 1 > 0xffffffffull) { pmm_free(pa); return 0; }
    return pa;
}

static void free_dma(void)
{
    unsigned i;
    if (hw.cmd_pa) pmm_free(hw.cmd_pa);
    if (hw.bdl_pa) pmm_free(hw.bdl_pa);
    for (i = 0; i < HDA_RING_PAGES; ++i) if (hw.ring_pa[i]) pmm_free(hw.ring_pa[i]);
    for (i = 0; i < AUDIO_RING_SLOTS; ++i) if (hw.slot_pa[i]) pmm_free(hw.slot_pa[i]);
    hw.cmd_pa = hw.bdl_pa = 0;
    memset(hw.ring_pa, 0, sizeof hw.ring_pa);
    memset(hw.slot_pa, 0, sizeof hw.slot_pa);
}

/* gives a controller up: the stream was never run; command DMA must be proven stopped before its pages are reused */
static int abandon(const char *why)
{
    const int stopped = corb_stop();
    kprintf("K64 audio: HD Audio %x:%x at %x:%x.%x not used: %s\n", hw.dev.vendor, hw.dev.device, hw.dev.bus, hw.dev.dev,
            hw.dev.fn, why);
    wr32(R_GCTL, rd32(R_GCTL) & ~1u);
    if (stopped || wait32(R_GCTL, 1, 0, 20000)) free_dma();
    else { hw.cmd_pa = hw.bdl_pa = 0; memset(hw.ring_pa, 0, sizeof hw.ring_pa); memset(hw.slot_pa, 0, sizeof hw.slot_pa); }
    return -1;
}

/* every codec on the link; the one with the best analog output wins */
static unsigned find_codec(uint16_t mask)
{
    unsigned cad, best = 0;
    for (cad = 0; cad < 15; ++cad) {
        int rc;
        if (!(mask & (1u << cad))) continue;
        rc = hda_codec_discover(&candidate, cad, verb_io, 0);
        if (rc == -2 && !hw.immediate && !best) {               /* no answer through the rings: try immediate commands */
            (void)corb_stop();
            hw.immediate = 1;
            rc = hda_codec_discover(&candidate, cad, verb_io, 0);
            if (rc == -2) { hw.immediate = 0; corb_start(); }
        }
        if (rc) continue;
        if (hda_codec_select(&candidate, &candidate_route) > best) {
            best = candidate_route.score;
            codec = candidate;
            route = candidate_route;
        }
    }
    return best;
}

static int adopt(const pci_dev_t *d)
{
    uint64_t size = 0, bar;
    int is_io = 0;
    unsigned i, p;
    uint16_t gcap, mask;
    volatile uint32_t *bdl;
    if (pci_claimed_by(d)) return -1;
    config_prepare(d);
    bar = pci_bar(d, 0, &size, &is_io);
    if (is_io || !bar || size < 0x200 || bar >= MMIO_TOP || size > MMIO_TOP - bar) return -1;
    hw.dev = *d;
    hw.reg = mmio_map(bar, size < MMIO_WINDOW ? size : MMIO_WINDOW);
    if (!hw.reg) return -1;
    pci_enable(d, 0, 1, 0);
    if (controller_reset()) return abandon("controller reset timed out");
    gcap = rd16(R_GCAP);
    mask = rd16(R_STATESTS) & 0x7fffu;
    if (!((gcap >> 12) & 0xfu)) return abandon("no output stream");
    if (!mask) return abandon("no codec answered the reset");
    hw.sd = 0x80u + ((gcap >> 8) & 0xfu) * 0x20u;               /* input descriptors come first */
    if (hw.sd + 0x20 > size) return abandon("register window too small");
    hw.wide = gcap & 1;
    hw.immediate = 0;
    hw.cmd_pa = dma_page();
    hw.bdl_pa = dma_page();
    if (!hw.cmd_pa || !hw.bdl_pa) return abandon("no DMA memory");
    for (i = 0; i < HDA_RING_PAGES; ++i) if (!(hw.ring_pa[i] = dma_page())) return abandon("no DMA memory");
    for (i = 0; i < AUDIO_RING_SLOTS; ++i) if (!(hw.slot_pa[i] = dma_page())) return abandon("no DMA memory");
    pci_enable(d, 0, 1, 1);
    corb_start();
    if (!find_codec(mask)) return abandon("no codec with an analog output path");
    if (hda_codec_program(&codec, &route, STREAM_TAG, HDA_FMT_48K_S16_STEREO, verb_io, 0))
        return abandon("codec stopped answering");
    thread_sleep_ms(10);                                        /* converters and amplifiers leaving D3 */
    bdl = (volatile uint32_t *)p2v(hw.bdl_pa);
    for (i = 0; i < HDA_RING_PAGES; ++i) {
        bdl[i * 4 + 0] = (uint32_t)hw.ring_pa[i];
        bdl[i * 4 + 1] = (uint32_t)(hw.ring_pa[i] >> 32);
        bdl[i * 4 + 2] = HDA_PAGE_BYTES;
        bdl[i * 4 + 3] = 0;                                     /* no interrupt on completion */
    }
    fence();
    hda_ring_init(&ring, &ring_ops, 0);
    for (i = 0; i < HDA_RING_PAGES; ++i) ring.page[i] = (uint8_t *)p2v(hw.ring_pa[i]);
    pci_claim(d, "audio_hda (Intel HD Audio playback)");
    kprintf("K64 audio: HD Audio %x:%x at %x:%x.%x, codec %u id %x, %u output path(s), %s commands\n", d->vendor, d->device,
            d->bus, d->dev, d->fn, codec.cad, codec.vendor, route.npaths, hw.immediate ? "immediate" : "CORB/RIRB");
    for (p = 0; p < route.npaths; ++p)
        kprintf("K64 audio:   pin %u (config %x) <- DAC %u, %u node(s)\n", route.path[p].nid[0],
                codec.w[route.path[p].nid[0]].config, route.path[p].nid[route.path[p].len - 1], route.path[p].len);
    return 0;
}

static int hda_probe(audio_hw_info *info)
{
    pci_dev_t all[MAX_CONTROLLERS];
    unsigned n, i;
    if (ready) goto fill;
    if (tried) return -1;                                       /* one attempt per boot, like the AC97 backend */
    tried = 1;
    sem_init(&kick, 0);
    n = find_controllers(all, MAX_CONTROLLERS);
    for (i = 0; i < n && !ready; ++i) ready = adopt(&all[i]) == 0;
    if (!ready) return -1;
fill:
    info->vendor = hw.dev.vendor; info->device = hw.dev.device; info->irq_line = 0xffffffffu;
    info->backend = SHZ_SND_BACKEND_HDA;
    return 0;
}

/* ---------------------------------------------------------------- audio.h backend */
static uint8_t *hda_slot_cpu(unsigned s) { return ready && s < AUDIO_RING_SLOTS ? stream_slot(0, s) : 0; }

static void hda_slot_program(unsigned s, uint32_t samples)
{
    mutex_lock(&hda_lock);
    hda_ring_slot_program(&ring, s, samples);
    mutex_unlock(&hda_lock);
}

static int hda_irq_attach(void) { return -1; }                  /* polled */
static void hda_irq_detach(void) {}
static uint32_t hda_irq_count(void) { return 0; }

static int hda_start(unsigned lvi)
{
    int rc;
    if (!ready) return -1;
    if (!monitoring) {
        if (!thread_create("hda", monitor, 0)) return -1;
        monitoring = 1;
    }
    mutex_lock(&hda_lock);
    rc = hda_ring_start(&ring, lvi);
    mutex_unlock(&hda_lock);
    if (!rc) sem_post(&kick);
    return rc;
}

static int hda_extend(unsigned lvi)
{
    int rc, running;
    if (!ready) return -1;
    mutex_lock(&hda_lock);
    rc = hda_ring_extend(&ring, lvi);
    running = hda_ring_running(&ring);
    mutex_unlock(&hda_lock);
    if (!rc && running) sem_post(&kick);
    return rc;
}

static void hda_position(audio_hw_pos *p)
{
    mutex_lock(&hda_lock);
    hda_ring_position(&ring, p);
    mutex_unlock(&hda_lock);
}

static int hda_pause(int pause)
{
    int rc;
    mutex_lock(&hda_lock);
    rc = hda_ring_pause(&ring, pause);
    mutex_unlock(&hda_lock);
    if (!rc && !pause) sem_post(&kick);
    return rc;
}

static int hda_stop(void)
{
    int rc;
    if (!ready) return 0;
    mutex_lock(&hda_lock);
    rc = hda_ring_stop(&ring);
    mutex_unlock(&hda_lock);
    return rc;
}

/* ---------------------------------------------------------------- recording: one input stream, polled */
#define CAP_PAGES 32u
#define CAP_BYTES (CAP_PAGES * HDA_PAGE_BYTES)
#define CAP_TAG 2u
#define CAP_RING_MS (CAP_BYTES / 192u)                  /* 48 kHz stereo 16-bit: 192 bytes a millisecond */
static struct {
    uint64_t bdl_pa, page[CAP_PAGES];
    hda_path path;
    uint32_t rd;
    uint64_t last_ms;
    int probed, ok;
} cap;

static int cap_probe(void)
{
    audio_hw_info info;
    if (hda_probe(&info)) return -1;
    if (!cap.probed) {
        cap.probed = 1;
        cap.ok = ((rd16(R_GCAP) >> 8) & 0xfu) && hda_codec_select_input(&codec, &route, &cap.path);
        if (cap.ok) kprintf("K64 audio: recording from pin %u (config %x) through ADC %u\n", cap.path.nid[cap.path.len - 1],
                            codec.w[cap.path.nid[cap.path.len - 1]].config, cap.path.nid[0]);
    }
    return cap.ok ? 0 : -1;
}

static int cap_alloc(void)
{
    unsigned i;
    volatile uint32_t *bdl;
    if (cap.bdl_pa) return 0;
    for (i = 0; i < CAP_PAGES; ++i) if (!(cap.page[i] = dma_page())) goto fail;
    if (!(cap.bdl_pa = dma_page())) goto fail;
    bdl = (volatile uint32_t *)p2v(cap.bdl_pa);
    for (i = 0; i < CAP_PAGES; ++i) {
        bdl[i * 4 + 0] = (uint32_t)cap.page[i];
        bdl[i * 4 + 1] = (uint32_t)(cap.page[i] >> 32);
        bdl[i * 4 + 2] = HDA_PAGE_BYTES;
        bdl[i * 4 + 3] = 0;
    }
    fence();
    return 0;
fail:                                                   /* the engine never ran */
    for (i = 0; i < CAP_PAGES; ++i) if (cap.page[i]) { pmm_free(cap.page[i]); cap.page[i] = 0; }
    return -1;
}

static int cap_halt(void)                               /* the first input stream descriptor is at 0x80 */
{
    wr8(0x80 + SD_CTL, rd8(0x80 + SD_CTL) & (uint8_t)~SD_RUN);
    return wait8(0x80 + SD_CTL, SD_RUN, 0, 10000) ? 0 : -1;
}

static int cap_start(void)
{
    const uint32_t sd = 0x80;
    int rc = -1;
    if (cap_probe()) return -1;
    mutex_lock(&hda_lock);
    if (cap_alloc() || cap_halt()) goto out;
    if (hda_codec_program_input(&codec, &cap.path, CAP_TAG, HDA_FMT_48K_S16_STEREO, verb_io, 0)) goto out;
    wr8(sd + SD_CTL, SD_SRST);
    (void)wait8(sd + SD_CTL, SD_SRST, SD_SRST, 100);
    wr8(sd + SD_CTL, 0);
    if (!wait8(sd + SD_CTL, SD_SRST, 0, 10000)) goto out;
    wr8(sd + SD_CTL_TAG, CAP_TAG << 4);
    wr32(sd + SD_CBL, CAP_BYTES);
    wr16(sd + SD_LVI, CAP_PAGES - 1u);
    wr16(sd + SD_FMT, HDA_FMT_48K_S16_STEREO);
    wr32(sd + SD_BDPL, (uint32_t)cap.bdl_pa);
    wr32(sd + SD_BDPU, (uint32_t)(cap.bdl_pa >> 32));
    wr8(sd + SD_STS, 0x1c);
    fence();
    wr8(sd + SD_CTL, SD_RUN);
    cap.rd = 0;
    cap.last_ms = stream_now(0);
    rc = (rd8(sd + SD_CTL) & SD_RUN) ? 0 : -1;
out:
    mutex_unlock(&hda_lock);
    return rc;
}

static uint32_t cap_read(int16_t *dst, uint32_t frames, uint32_t *lost)
{
    const uint32_t pos = (rd32(0x80 + SD_LPIB) % CAP_BYTES) & ~3u;
    const uint32_t fifo = (rd16(0x80 + SD_FIFOS) + 4u) & ~3u;    /* bytes the position may be ahead of memory */
    const uint64_t now = stream_now(0);
    uint32_t avail, done = 0;
    if (now - cap.last_ms + 20u >= CAP_RING_MS) {               /* the ring wrapped past us */
        *lost = 1;
        cap.rd = pos;
        cap.last_ms = now;
        return 0;
    }
    cap.last_ms = now;
    avail = (pos + CAP_BYTES - cap.rd) % CAP_BYTES;
    avail = avail > fifo ? (avail - fifo) / 4u : 0;
    if (frames > avail) frames = avail;
    __asm__ volatile("mfence" ::: "memory");
    while (done < frames) {
        const uint32_t at = cap.rd % HDA_PAGE_BYTES;
        uint32_t n = (HDA_PAGE_BYTES - at) / 4u;
        if (n > frames - done) n = frames - done;
        memcpy(dst + done * 2u, (const uint8_t *)p2v(cap.page[cap.rd / HDA_PAGE_BYTES]) + at, n * 4u);
        done += n;
        cap.rd = (cap.rd + n * 4u) % CAP_BYTES;
    }
    return done;
}

static int cap_stop(void)
{
    int rc;
    mutex_lock(&hda_lock);
    rc = cap_halt();
    (void)hda_codec_stop_input(&codec, &cap.path, verb_io, 0);
    mutex_unlock(&hda_lock);
    return rc;
}

static const audio_capture_backend hda_capture = { cap_probe, cap_start, cap_read, cap_stop };
const audio_capture_backend *audio_hda_capture(void) { return &hda_capture; }

static const audio_backend hda = { hda_probe, hda_slot_cpu, hda_slot_program, hda_irq_attach, hda_irq_detach,
                                   hda_start, hda_extend, hda_position, hda_pause, hda_stop, hda_irq_count };
const audio_backend *audio_hda_backend(void) { return &hda; }
#endif
