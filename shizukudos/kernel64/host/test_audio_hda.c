/* SPDX-License-Identifier: GPL-2.0-only
 * Host control for the HD Audio backend: the production kernel64/audio.c, hda_ring.c and hda_codec.c (compiled
 * unmodified) over a modelled cyclic output stream and modelled codec graphs. Source-level behaviour only: it is not
 * evidence of audible sound, of a guest run or of real hardware.
 *   gcc -O1 -Wall -Wextra -I.. -I../.. -DAUDIO_HOST test_audio_hda.c ../audio.c ../hda_ring.c ../hda_codec.c -o out && out
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../proc_internal.h"
#include "../audio.h"
#include "../hda_codec.h"
#include "../hda_ring.h"
#include "../../abi/shz_audio.h"

static int fails, checks;
#define CHECK(c) do { ++checks; if (!(c)) { ++fails; printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)

/* ---- kernel service shims used by audio.c ---- */
void kpanic(const char *f, ...) { (void)f; printf("kpanic\n"); exit(2); }
void ob_ref(kobject_t *o) { ++o->refs; }
void ob_deref(kobject_t *o) { --o->refs; }
void mutex_lock(kmutex_t *m) { if (m->locked) { printf("mutex recursion\n"); exit(2); } m->locked = 1; }
void mutex_unlock(kmutex_t *m) { m->locked = 0; }
static uint64_t g_out_len, g_ret;
int64_t stack_arg(process_t *p, struct regs *r, unsigned n) { (void)p; (void)r; return (int64_t)(n == 5 ? g_out_len : g_ret); }
int copy_from_user(process_t *p, void *d, uint64_t u, uint64_t n) { (void)p; if (u < 0x10000) return -1; memcpy(d, (void *)(uintptr_t)u, n); return 0; }
int copy_to_user(process_t *p, uint64_t u, const void *s, uint64_t n) { (void)p; if (u < 0x10000) return -1; memcpy((void *)(uintptr_t)u, s, n); return 0; }
int shz_auth_sound_control_allowed(process_t *p) { (void)p; return 1; }

/* ---------------------------------------------------------------- modelled HDA output stream */
#define CAP_MAX (8u << 20)
static uint8_t dma[HDA_RING_PAGES][HDA_PAGE_BYTES], staging[AUDIO_RING_SLOTS][AUDIO_SLOT_BYTES], captured[CAP_MAX];
static uint32_t cap_len, lpib;
static int running, halt_fail, run_fail, runs;
static uint64_t now_us;
static hda_ring ring;

static int m_run(void *c) { (void)c; ++runs; if (run_fail) return -1; lpib = 0; running = 1; return 0; }
static int m_halt(void *c) { (void)c; if (halt_fail) return -1; running = 0; return 0; }
static uint32_t m_lpib(void *c) { (void)c; return lpib; }
static uint64_t m_now(void *c) { (void)c; return now_us / 1000u; }
static uint8_t *m_slot(void *c, unsigned s) { (void)c; return staging[s]; }
static const hda_ring_ops ops = { m_run, m_halt, m_lpib, m_now, m_slot };

/* the engine moves `bytes` of the cyclic buffer to the codec, whether or not software is looking */
static void engine(uint32_t bytes)
{
    now_us += (uint64_t)bytes * 1000u / HDA_RING_BYTES_PER_MS;
    while (running && bytes--) {
        if (cap_len < CAP_MAX) captured[cap_len++] = dma[lpib / HDA_PAGE_BYTES][lpib % HDA_PAGE_BYTES];
        lpib = (lpib + 1) % HDA_RING_BYTES;
    }
}
/* time passes with the driver's service thread running every `step` bytes */
static void play(uint32_t bytes, uint32_t step)
{
    while (bytes) {
        const uint32_t n = bytes < step ? bytes : step;
        engine(n);
        hda_ring_service(&ring);
        bytes -= n;
    }
}

static int b_probe(audio_hw_info *i) { i->vendor = 0x8086; i->device = 0x2668; i->irq_line = 0xffffffffu; i->backend = SHZ_SND_BACKEND_HDA; return 0; }
static uint8_t *b_cpu(unsigned s) { return staging[s]; }
static void b_prog(unsigned s, uint32_t n) { hda_ring_slot_program(&ring, s, n); }
static int b_irq_attach(void) { return -1; }
static void b_irq_detach(void) {}
static int b_start(unsigned l) { return hda_ring_start(&ring, l); }
static int b_extend(unsigned l) { return hda_ring_extend(&ring, l); }
static void b_pos(audio_hw_pos *p) { hda_ring_position(&ring, p); }
static int b_pause(int p) { return hda_ring_pause(&ring, p); }
static int b_stop(void) { return hda_ring_stop(&ring); }
static uint32_t b_irqc(void) { return 0; }
static const audio_backend model = { b_probe, b_cpu, b_prog, b_irq_attach, b_irq_detach, b_start, b_extend, b_pos, b_pause, b_stop, b_irqc };
const audio_backend *audio_backend_get(void) { return &model; }

int32_t sys_ext_audio(process_t *, struct regs *, uint32_t, uint64_t, uint64_t, uint64_t, uint64_t);

static int32_t snd(process_t *p, uint32_t op, void *in, uint32_t il, void *out, uint32_t ol)
{
    g_out_len = ol; g_ret = 0;
    return sys_ext_audio(p, 0, SYS_NtShzSound, op, (uint64_t)(uintptr_t)in, il, (uint64_t)(uintptr_t)out);
}
static uint64_t do_open(process_t *p)
{
    shz_snd_open_in in = { sizeof in, 2, 16, 48000, 0xffff, 0xffff, 0 };
    shz_snd_open_out out;
    memset(&out, 0, sizeof out);
    CHECK(snd(p, SHZ_SND_OP_OPEN, &in, sizeof in, &out, sizeof out) == STATUS_SUCCESS);
    return out.handle;
}
static uint32_t do_write(process_t *p, uint64_t h, const void *data, uint32_t len, uint64_t cookie)
{
    shz_snd_write_in in = { sizeof in, 0, h, (uint64_t)(uintptr_t)data, len, 0, cookie };
    shz_snd_write_out wo;
    memset(&wo, 0, sizeof wo);
    const int32_t st = snd(p, SHZ_SND_OP_WRITE, &in, sizeof in, &wo, sizeof wo);
    CHECK(st == STATUS_SUCCESS || st == STATUS_DEVICE_BUSY);
    return wo.accepted_bytes;
}
static uint64_t seen[4096];
static unsigned nseen;
static shz_snd_status status(process_t *p, uint64_t h)
{
    shz_snd_handle_in in = { sizeof in, 0, h };
    shz_snd_status s;
    memset(&s, 0, sizeof s);
    CHECK(snd(p, SHZ_SND_OP_STATUS, &in, sizeof in, &s, sizeof s) == STATUS_SUCCESS);
    for (uint32_t i = 0; i < s.cookie_count && nseen < 4096; ++i) seen[nseen++] = s.cookies[i].cookie;
    return s;
}
static void do_pause(process_t *p, uint64_t h, uint32_t on)
{
    shz_snd_pause_in in = { sizeof in, on, h };
    CHECK(snd(p, SHZ_SND_OP_PAUSE, &in, sizeof in, 0, 0) == STATUS_SUCCESS);
}
static void do_simple(process_t *p, uint32_t op, uint64_t h, int32_t expect)
{
    shz_snd_handle_in in = { sizeof in, 0, h };
    CHECK(snd(p, op, &in, sizeof in, 0, 0) == expect);
}

/* source PCM whose frames are all nonzero and numbered, so silence and replays are recognisable */
static uint32_t next_frame = 1;
static void fill(uint8_t *d, uint32_t bytes)
{
    for (uint32_t i = 0; i < bytes; i += 4, ++next_frame) {
        const uint32_t v = next_frame | 0x80000000u;
        memcpy(d + i, &v, 4);
    }
}
/* every frame first..last went out exactly once, in order; *gaps counts silent frames between them */
static int stream_exact(uint32_t first, uint32_t last, uint32_t *gaps)
{
    uint32_t expect = first, silent = 0;
    *gaps = 0;
    for (uint32_t i = 0; i + 4 <= cap_len; i += 4) {
        uint32_t v;
        memcpy(&v, captured + i, 4);
        if (!v) { if (expect != first && expect <= last) ++silent; continue; }
        if ((v & 0x7fffffffu) != expect) { printf("  frame %u where %u expected\n", v & 0x7fffffffu, expect); return 0; }
        *gaps += silent; silent = 0;
        ++expect;
    }
    if (expect != last + 1) { printf("  stopped at frame %u of %u\n", expect - 1, last); return 0; }
    return 1;
}
static void fresh_capture(void) { cap_len = 0; nseen = 0; }

static void stream_tests(void)
{
    static uint8_t pcm[65536];
    process_t p;
    kobject_t obj;
    shz_snd_status s;
    shz_snd_caps caps;
    uint32_t gaps, first;
    uint64_t h;
    memset(&p, 0, sizeof p); memset(&obj, 0, sizeof obj);
    p.used = 1; p.pid = 5; p.create_tick = 9; p.object = &obj;
    hda_ring_init(&ring, &ops, 0);
    for (unsigned i = 0; i < HDA_RING_PAGES; ++i) ring.page[i] = dma[i];

    CHECK(snd(&p, SHZ_SND_OP_QUERY, 0, 0, &caps, sizeof caps) == STATUS_SUCCESS);
    CHECK(caps.present == 1 && caps.backend == SHZ_SND_BACKEND_HDA && caps.hw_rate == 48000 && !(caps.flags & SHZ_SND_CAPF_IRQ));

    /* partial slots play back to back: no padding between writes queued ahead of the engine */
    h = do_open(&p);
    fresh_capture(); first = next_frame;
    for (unsigned i = 0; i < 6; ++i) { fill(pcm, 1000 + 4 * i); CHECK(do_write(&p, h, pcm, 1000 + 4 * i, 100 + i) == 1000 + 4 * i); }
    CHECK(running);
    s = status(&p, h); CHECK(s.cookie_count == 0 && s.queued_slots == 6 && s.played_bytes == 0);
    play(1004, 192);
    s = status(&p, h); CHECK(s.cookie_count == 1 && s.queued_slots == 5 && s.played_bytes == 1004);
    play(40000, 192);
    s = status(&p, h);
    CHECK(s.queued_slots == 0 && nseen == 6 && seen[0] == 100 && seen[5] == 105 && s.played_bytes == 6060);
    CHECK(stream_exact(first, next_frame - 1, &gaps) && gaps == 0);
    CHECK(!running);                                                    /* halted by itself once the data ran out */
    CHECK(s.flags & SHZ_SND_STF_UNDERRUN);

    /* the data ran out, but the engine keeps going until enough silence followed the last byte */
    fresh_capture(); first = next_frame;
    fill(pcm, 4096); do_write(&p, h, pcm, 4096, 150);
    play(4096 + HDA_RING_DRAIN - 384, 192); CHECK(running);
    s = status(&p, h); CHECK(nseen == 1 && (s.flags & SHZ_SND_STF_UNDERRUN));
    play(768, 192); CHECK(!running);
    fresh_capture();

    /* restart after the underrun; nothing stale is replayed */
    fresh_capture(); first = next_frame;
    fill(pcm, 8192); CHECK(do_write(&p, h, pcm, 8192, 200) == 8192);
    CHECK(running);
    play(40000, 192);
    s = status(&p, h); CHECK(nseen == 1 && seen[0] == 200 && !running);
    CHECK(stream_exact(first, next_frame - 1, &gaps) && gaps == 0);

    /* refill while draining (data ran out, not yet halted) */
    fresh_capture(); first = next_frame;
    fill(pcm, 960); do_write(&p, h, pcm, 960, 201);
    play(960 + 384, 192); CHECK(running);
    fill(pcm, 960); do_write(&p, h, pcm, 960, 202);
    play(40000, 192);
    status(&p, h); CHECK(nseen == 2 && stream_exact(first, next_frame - 1, &gaps));

    /* pause freezes the position; resume continues without loss or replay */
    fresh_capture(); first = next_frame;
    fill(pcm, 16384); do_write(&p, h, pcm, 16384, 210);
    play(6000, 192);
    do_pause(&p, h, 1);
    s = status(&p, h); CHECK((s.flags & SHZ_SND_STF_PAUSED) && s.queued_slots == 3 && nseen == 0);
    CHECK(running);                                                     /* not halted: fetched audio must play out */
    play(50000, 192); CHECK(!running);
    fill(pcm, 4096); do_write(&p, h, pcm, 4096, 211);                   /* queued while paused */
    s = status(&p, h); CHECK(s.queued_slots == 4 && nseen == 0 && !running);
    do_pause(&p, h, 0); CHECK(running);
    play(40000, 192);
    status(&p, h); CHECK(nseen == 2 && seen[0] == 210 && seen[1] == 211);
    CHECK(stream_exact(first, next_frame - 1, &gaps));

    /* resume before the silence has drained: the running engine is reused, and short pauses in a row lose nothing */
    fresh_capture(); first = next_frame;
    fill(pcm, 24576); do_write(&p, h, pcm, 24576, 215);
    { const int before = runs;
      for (unsigned i = 0; i < 20; ++i) {
          play(700, 192);
          do_pause(&p, h, 1); play(100 + 37 * i, 192);
          if (i & 1) { s = status(&p, h); CHECK(s.queued_slots > 0); }
          do_pause(&p, h, 0);
      }
      CHECK(runs == before && running); }
    play(60000, 192);
    status(&p, h); CHECK(nseen == 1 && seen[0] == 215 && stream_exact(first, next_frame - 1, &gaps));

    /* drained, then paused, then written: the new data must not be reported as played */
    fresh_capture(); first = next_frame;
    do_pause(&p, h, 1);
    s = status(&p, h); CHECK(s.queued_slots == 0);
    { const uint64_t played = s.played_bytes;
      fill(pcm, 12288); do_write(&p, h, pcm, 12288, 220);
      s = status(&p, h); CHECK(s.queued_slots == 3 && nseen == 0 && s.played_bytes == played); }
    do_pause(&p, h, 0); CHECK(running);
    play(40000, 192);
    status(&p, h); CHECK(nseen == 1 && seen[0] == 220 && stream_exact(first, next_frame - 1, &gaps) && gaps == 0);
    do_simple(&p, SHZ_SND_OP_CLOSE, h, STATUS_SUCCESS);
    CHECK(obj.refs == 0 && !running);

    /* long stream: many turns of the 32-slot queue and of the ring, random sizes and service intervals */
    h = do_open(&p);
    fresh_capture(); first = next_frame;
    srand(12345);
    { uint64_t cookie = 1000; uint32_t off = 0, len = 0, total = 0;
      while (total < 3u << 20) {
          if (off == len) { len = 4u * (1u + (uint32_t)rand() % 4000u); off = 0; fill(pcm, len); }
          const uint32_t got = do_write(&p, h, pcm + off, len - off, ++cookie);
          off += got; total += got;
          play(got ? (uint32_t)rand() % 3000u : 4000u + (uint32_t)rand() % 8000u, 64u + (uint32_t)rand() % 1500u);
          status(&p, h);
      }
      while (off < len) { play(8192, 192); off += do_write(&p, h, pcm + off, len - off, ++cookie); status(&p, h); } }
    play(HDA_RING_BYTES * 2, 768); status(&p, h); status(&p, h);
    CHECK(stream_exact(first, next_frame - 1, &gaps));
    CHECK(status(&p, h).queued_slots == 0 && !running);
    { int order = 1; for (unsigned i = 1; i < nseen; ++i) order &= seen[i] > seen[i - 1]; CHECK(order && nseen > 100); }

    /* the service thread is starved for more than a turn of the ring: everything written has gone out */
    fresh_capture();
    fill(pcm, 4096 * 4); do_write(&p, h, pcm, 4096 * 4, 300);
    engine(HDA_RING_BYTES + 1000);
    s = status(&p, h); CHECK(nseen == 1 && s.queued_slots == 0);
    play(8192 + HDA_RING_DRAIN, 192); CHECK(!running);
    fresh_capture(); first = next_frame;
    fill(pcm, 4096); do_write(&p, h, pcm, 4096, 301); play(40000, 192);
    status(&p, h); CHECK(nseen == 1 && stream_exact(first, next_frame - 1, &gaps));

    /* reset aborts what is unplayed */
    fill(pcm, 8192); do_write(&p, h, pcm, 8192, 400);
    do_simple(&p, SHZ_SND_OP_RESET, h, STATUS_SUCCESS); CHECK(!running);
    fresh_capture(); s = status(&p, h);
    CHECK(s.cookie_count == 1 && s.cookies[0].flags == SHZ_SND_COOKIEF_ABORTED && !s.queued_slots);
    fresh_capture(); first = next_frame;
    fill(pcm, 4096); do_write(&p, h, pcm, 4096, 401); play(40000, 192);
    status(&p, h); CHECK(nseen == 1 && stream_exact(first, next_frame - 1, &gaps));

    /* a stream that will not start faults the handle but not the device */
    run_fail = 1; fill(pcm, 4096);
    { shz_snd_write_in in = { sizeof in, 0, h, (uint64_t)(uintptr_t)pcm, 4096, 0, 500 }; shz_snd_write_out wo;
      CHECK(snd(&p, SHZ_SND_OP_WRITE, &in, sizeof in, &wo, sizeof wo) == STATUS_UNSUCCESSFUL); }
    run_fail = 0;
    do_simple(&p, SHZ_SND_OP_CLOSE, h, STATUS_SUCCESS);
    h = do_open(&p);
    fresh_capture(); first = next_frame;
    fill(pcm, 4096); do_write(&p, h, pcm, 4096, 501); play(40000, 192);
    status(&p, h); CHECK(nseen == 1 && stream_exact(first, next_frame - 1, &gaps));

    /* a halt that cannot be proven quarantines the device */
    fill(pcm, 4096); do_write(&p, h, pcm, 4096, 600);
    halt_fail = 1; do_simple(&p, SHZ_SND_OP_CLOSE, h, STATUS_UNSUCCESSFUL);
    CHECK(snd(&p, SHZ_SND_OP_QUERY, 0, 0, &caps, sizeof caps) == STATUS_SUCCESS && (caps.flags & SHZ_SND_CAPF_FAULTED));
}

/* ---------------------------------------------------------------- modelled codecs */
typedef struct {
    int present;
    uint32_t wcap, pincap, config, in_amp, out_amp, pcm, fg_type, nodes;
    unsigned nconn;
    uint16_t conn[16];                                  /* raw entries: 0x8000 marks a range end */
    /* state written by set verbs */
    int power, conn_sel, pin_ctl, eapd, stream, format, out_set;
    int in_set[16];
} fnode;
typedef struct { unsigned cad; int longform; int presence; int calls, fail_after; fnode n[128]; } fcodec;

static int fake_verb(void *ctx, uint32_t v, uint32_t *resp)
{
    fcodec *c = ctx;
    const unsigned cad = v >> 28, nid = (v >> 20) & 0x7f, v12 = (v >> 8) & 0xfff, v4 = (v >> 16) & 0xf;
    fnode *n = &c->n[nid];
    ++c->calls;
    if (cad != c->cad || (c->fail_after && c->calls >= c->fail_after)) return -1;
    *resp = 0;
    if (v4 == HDA_SET_CONV_FMT) { n->format = v & 0xffff; return 0; }
    if (v4 == HDA_SET_AMP) {
        const unsigned idx = (v >> 8) & 0xf, val = v & 0xff;
        if (v & 0x8000) n->out_set = 0x100 | val;
        if (v & 0x4000) n->in_set[idx] = 0x100 | val;
        return 0;
    }
    switch (v12) {
    case HDA_GET_PARAM:
        switch (v & 0xff) {
        case HDA_PAR_VENDOR: *resp = 0x10ec0892; break;
        case HDA_PAR_NODE_COUNT: *resp = n->nodes; break;
        case HDA_PAR_FG_TYPE: *resp = n->fg_type; break;
        case HDA_PAR_WIDGET_CAP: *resp = n->wcap; break;
        case HDA_PAR_PIN_CAP: *resp = n->pincap; break;
        case HDA_PAR_AMP_IN: *resp = n->in_amp; break;
        case HDA_PAR_AMP_OUT: *resp = n->out_amp; break;
        case HDA_PAR_PCM: *resp = n->pcm; break;
        case HDA_PAR_STREAM_FMT: *resp = 1; break;
        case HDA_PAR_CONN_LEN: *resp = n->nconn | (c->longform ? 0x80 : 0); break;
        }
        break;
    case HDA_GET_CONN_ENTRY: {
        const unsigned at = v & 0xff, per = c->longform ? 2 : 4, bits = c->longform ? 16 : 8;
        for (unsigned i = 0; i < per && at + i < n->nconn; ++i) {
            const uint16_t e = n->conn[at + i];
            *resp |= (uint32_t)(c->longform ? e : (e & 0x7f) | (e & 0x8000 ? 0x80 : 0)) << (i * bits);
        }
        break;
    }
    case HDA_GET_CONFIG: *resp = n->config; break;
    case HDA_SET_POWER: n->power = 0x100 | (v & 0xff); break;
    case HDA_SET_CONN_SELECT: n->conn_sel = 0x100 | (v & 0xff); break;
    case HDA_SET_STREAM: n->stream = v & 0xff; break;
    case HDA_SET_PIN_CTL: n->pin_ctl = 0x100 | (v & 0xff); break;
    case HDA_SET_EAPD: n->eapd = v & 0xff; break;
    case HDA_EXEC_PIN_SENSE: break;
    case HDA_GET_PIN_SENSE: *resp = c->presence ? 0x80000000u : 0; break;
    default: printf("  unknown verb %x\n", v); ++fails;
    }
    return 0;
}

#define W(t) ((uint32_t)(t) << 20)
#define CONNL (1u << 8)
#define IA HDA_WCAP_IN_AMP
#define OA HDA_WCAP_OUT_AMP
#define OVR HDA_WCAP_AMP_OVERRIDE
#define AMP(offset, steps) (0x80000000u | (3u << 16) | ((steps) << 8) | (offset))
#define CFG(conn, dev, assoc, seq) (((uint32_t)(conn) << 30) | ((uint32_t)(dev) << 20) | ((assoc) << 4) | (seq))
#define PCM_STD (HDA_PCM_48K | HDA_PCM_16BIT | (1u << 5))

static fnode *node(fcodec *c, unsigned nid, uint32_t wcap)
{
    fnode *n = &c->n[nid];
    n->present = 1; n->wcap = wcap;
    return n;
}
static void conns(fnode *n, unsigned count, ...)
{
    __builtin_va_list ap;
    __builtin_va_start(ap, count);
    n->nconn = count;
    n->wcap |= CONNL;
    for (unsigned i = 0; i < count; ++i) n->conn[i] = (uint16_t)__builtin_va_arg(ap, int);
    __builtin_va_end(ap);
}
static void pin(fcodec *c, unsigned nid, uint32_t extra, uint32_t pincap, uint32_t config)
{
    fnode *n = node(c, nid, W(HDA_W_PIN) | extra);
    n->pincap = pincap; n->config = config;
}
static void root(fcodec *c, unsigned afg, unsigned first, unsigned count)
{
    c->n[0].nodes = (afg << 16) | 1;
    c->n[afg].fg_type = 1;
    c->n[afg].nodes = (first << 16) | count;
    c->n[afg].pcm = PCM_STD;
    c->n[afg].out_amp = AMP(0x27, 0x27);                /* default for widgets without an override */
    c->n[afg].in_amp = AMP(0x17, 0x1f);
}

/* a desktop/laptop codec in the usual shape: DACs feeding mixers, pins selecting a mixer */
static void realtek_like(fcodec *c)
{
    memset(c, 0, sizeof *c);
    root(c, 1, 2, 0x22);
    node(c, 0x02, W(HDA_W_OUTPUT) | OA | OVR | HDA_WCAP_POWER)->out_amp = AMP(0x57, 0x57);
    node(c, 0x03, W(HDA_W_OUTPUT) | OA | OVR)->out_amp = AMP(0x57, 0x57);
    node(c, 0x06, W(HDA_W_OUTPUT) | HDA_WCAP_DIGITAL);
    conns(node(c, 0x07, W(HDA_W_INPUT) | IA), 1, 0x22);    /* ADC fed by a capture selector */
    conns(node(c, 0x22, W(HDA_W_SELECTOR) | IA), 2, 0x1a, 0x18);
    pin(c, 0x1a, IA, HDA_PINCAP_IN, CFG(0, 8, 6, 0));                                        /* line in */
    for (unsigned m = 0x0c; m <= 0x0d; ++m) {
        fnode *x = node(c, m, W(HDA_W_MIXER) | IA | OA);
        x->in_amp = AMP(0x17, 0x1f);
        conns(x, 2, m == 0x0c ? 0x02 : 0x03, 0x0b);       /* second input: the microphone loopback mixer */
    }
    node(c, 0x0b, W(HDA_W_MIXER) | IA);
    conns(&c->n[0x0b], 1, 0x18);
    pin(c, 0x14, OA, HDA_PINCAP_OUT | HDA_PINCAP_EAPD, CFG(2, 1, 1, 0));                     /* built-in speaker */
    conns(&c->n[0x14], 2, 0x0c, 0x0d);
    pin(c, 0x1b, OA, HDA_PINCAP_OUT | HDA_PINCAP_HP | HDA_PINCAP_PRESENCE | HDA_PINCAP_TRIGGER, CFG(0, 2, 2, 0)); /* jack */
    conns(&c->n[0x1b], 2, 0x0c, 0x0d);
    pin(c, 0x15, OA, HDA_PINCAP_OUT, CFG(1, 0, 3, 0));                                       /* not connected */
    conns(&c->n[0x15], 2, 0x0c, 0x0d);
    pin(c, 0x18, IA, HDA_PINCAP_OUT | HDA_PINCAP_IN | HDA_PINCAP_VREF80, CFG(0, 0xa, 4, 0)); /* microphone */
    conns(&c->n[0x18], 2, 0x0c, 0x0d);
    pin(c, 0x1e, HDA_WCAP_DIGITAL, HDA_PINCAP_OUT, CFG(0, 4, 5, 0));                         /* S/PDIF */
    conns(&c->n[0x1e], 1, 0x06);
}

static void codec_tests(void)
{
    static fcodec f;
    static hda_codec c;
    hda_route r;

    CHECK(hda_verb12(2, 0x14, HDA_SET_PIN_CTL, 0xc0) == 0x214707c0u);
    CHECK(hda_verb4(0, 0x02, HDA_SET_CONV_FMT, HDA_FMT_48K_S16_STEREO) == 0x00220011u);
    CHECK(hda_verb4(1, 0x0c, HDA_SET_AMP, 0xb000 | 0x27) == 0x10c3b027u);

    realtek_like(&f);
    CHECK(hda_codec_discover(&c, 0, fake_verb, &f) == 0 && c.afg == 1 && c.w[0x14].nconn == 2);
    CHECK(hda_codec_select(&c, &r) == 150 && r.npaths == 2);
    CHECK(r.path[0].nid[0] == 0x14 && r.path[0].len == 3 && r.path[0].nid[1] == 0x0c && r.path[0].nid[2] == 0x02);
    CHECK(r.path[1].nid[0] == 0x1b && r.path[1].nid[1] == 0x0d && r.path[1].nid[2] == 0x03 && r.path[1].idx[0] == 1);
    CHECK(hda_codec_program(&c, &r, 1, HDA_FMT_48K_S16_STEREO, fake_verb, &f) == 0);
    CHECK(f.n[0x02].stream == 0x10 && f.n[0x02].format == 0x0011 && f.n[0x02].out_set == (0x100 | 0x57) && f.n[0x02].power == 0x100);
    CHECK(f.n[0x03].stream == 0x10 && f.n[0x03].format == 0x0011);
    CHECK(f.n[0x14].pin_ctl == 0x140 && f.n[0x14].eapd == 2 && f.n[0x14].conn_sel == 0x100 && f.n[0x14].out_set == (0x100 | 0x27));
    CHECK(f.n[0x1b].pin_ctl == 0x1c0 && f.n[0x1b].conn_sel == 0x101);
    CHECK(f.n[0x0c].in_set[0] == (0x100 | 0x17) && f.n[0x0c].in_set[1] == 0x180);      /* DAC open, loopback muted */
    CHECK(f.n[0x15].pin_ctl == 0 && f.n[0x18].pin_ctl == 0 && f.n[0x1e].pin_ctl == 0 && f.n[0x06].stream == 0);

    CHECK(hda_codec_jack_update(&c, &r, fake_verb, &f) == 0 && f.n[0x14].pin_ctl == 0x140);
    f.presence = 1;
    CHECK(hda_codec_jack_update(&c, &r, fake_verb, &f) == 0 && f.n[0x14].pin_ctl == 0x100 && f.n[0x1b].pin_ctl == 0x1c0);
    f.presence = 0;
    CHECK(hda_codec_jack_update(&c, &r, fake_verb, &f) == 0 && f.n[0x14].pin_ctl == 0x140);

    {   /* recording: the microphone rather than line in, through the selector */
        hda_path in;
        CHECK(hda_codec_select_input(&c, &r, &in) == 1 && in.len == 3);
        CHECK(in.nid[0] == 0x07 && in.nid[1] == 0x22 && in.nid[2] == 0x18 && in.idx[1] == 1);
        CHECK(hda_codec_program_input(&c, &in, 2, HDA_FMT_48K_S16_STEREO, fake_verb, &f) == 0);
        CHECK(f.n[0x07].stream == 0x20 && f.n[0x07].format == 0x0011 && f.n[0x22].conn_sel == 0x101);
        CHECK(f.n[0x18].pin_ctl == 0x124);                  /* input enabled, 80 % microphone bias */
        CHECK(f.n[0x14].pin_ctl == 0x140 && f.n[0x0c].in_set[0] == (0x100 | 0x17));      /* playback untouched */
        CHECK(hda_codec_stop_input(&c, &in, fake_verb, &f) == 0 && f.n[0x07].stream == 0 && f.n[0x18].pin_ctl == 0x100);
    }

    /* a codec that stops answering: one failed verb ends the operation */
    realtek_like(&f); f.fail_after = 20;
    CHECK(hda_codec_discover(&c, 0, fake_verb, &f) == -2 && f.calls == 20);
    realtek_like(&f); CHECK(hda_codec_discover(&c, 3, fake_verb, &f) == -2 && f.calls == 1);

    /* QEMU hda-output shape: DAC wired straight to a line-out pin, different node numbers */
    memset(&f, 0, sizeof f); f.cad = 1;
    root(&f, 1, 2, 2);
    node(&f, 2, W(HDA_W_OUTPUT) | OA | OVR)->out_amp = AMP(0x4a, 0x4a);
    pin(&f, 3, 0, HDA_PINCAP_OUT, CFG(0, 0, 1, 0));
    conns(&f.n[3], 1, 2);
    CHECK(hda_codec_discover(&c, 1, fake_verb, &f) == 0 && hda_codec_select(&c, &r) == 30);
    CHECK(r.npaths == 1 && r.path[0].len == 2 && r.path[0].nid[0] == 3 && r.path[0].nid[1] == 2);
    CHECK(hda_codec_program(&c, &r, 1, HDA_FMT_48K_S16_STEREO, fake_verb, &f) == 0);
    CHECK(f.n[2].stream == 0x10 && f.n[3].pin_ctl == 0x140 && !f.n[3].conn_sel);

    /* selector between, one DAC for two pins (shared selection), range and long-form connection lists */
    for (int longform = 0; longform < 2; ++longform) {
        memset(&f, 0, sizeof f); f.longform = longform;
        root(&f, 1, 2, 0x30);
        node(&f, 0x10, W(HDA_W_INPUT));
        node(&f, 0x11, W(HDA_W_VENDOR));
        node(&f, 0x12, W(HDA_W_OUTPUT))->pcm = 0;
        node(&f, 0x20, W(HDA_W_SELECTOR) | IA | OA);
        conns(&f.n[0x20], 2, 0x10, 0x8012);              /* range 0x10..0x12: the DAC is index 2 */
        pin(&f, 0x24, 0, HDA_PINCAP_OUT, CFG(2, 1, 1, 0));
        conns(&f.n[0x24], 1, 0x20);
        pin(&f, 0x25, 0, HDA_PINCAP_OUT, CFG(0, 2, 2, 0));
        conns(&f.n[0x25], 1, 0x20);
        CHECK(hda_codec_discover(&c, 0, fake_verb, &f) == 0 && c.w[0x20].nconn == 3 && c.w[0x20].conn[2] == 0x12);
        CHECK(hda_codec_select(&c, &r) == 150 && r.npaths == 2 && r.path[0].nid[2] == 0x12 && r.path[1].nid[2] == 0x12);
        CHECK(hda_codec_program(&c, &r, 1, HDA_FMT_48K_S16_STEREO, fake_verb, &f) == 0);
        CHECK(f.n[0x20].conn_sel == 0x102 && f.n[0x20].out_set == (0x100 | 0x27) && f.n[0x20].in_set[2] == (0x100 | 0x17));
    }

    /* two pins behind one selector with two DACs: the second path must not flip the input the first one relies on */
    memset(&f, 0, sizeof f);
    root(&f, 1, 2, 0x30);
    node(&f, 0x02, W(HDA_W_OUTPUT));
    node(&f, 0x03, W(HDA_W_OUTPUT));
    node(&f, 0x20, W(HDA_W_SELECTOR));
    conns(&f.n[0x20], 2, 0x02, 0x03);
    pin(&f, 0x24, 0, HDA_PINCAP_OUT, CFG(2, 1, 1, 0));
    conns(&f.n[0x24], 1, 0x20);
    pin(&f, 0x25, 0, HDA_PINCAP_OUT, CFG(0, 2, 2, 0));
    conns(&f.n[0x25], 1, 0x20);
    CHECK(hda_codec_discover(&c, 0, fake_verb, &f) == 0 && hda_codec_select(&c, &r) == 150 && r.npaths == 2);
    CHECK(r.path[0].nid[2] == 0x02 && r.path[1].nid[2] == 0x02 && r.path[1].idx[1] == 0);
    CHECK(hda_codec_program(&c, &r, 1, HDA_FMT_48K_S16_STEREO, fake_verb, &f) == 0 && f.n[0x20].conn_sel == 0x100);

    /* an HDMI codec (digital pins and converters only) offers nothing */
    memset(&f, 0, sizeof f);
    root(&f, 1, 2, 4);
    node(&f, 2, W(HDA_W_OUTPUT) | HDA_WCAP_DIGITAL);
    pin(&f, 3, HDA_WCAP_DIGITAL, HDA_PINCAP_OUT, CFG(0, 5, 1, 0));
    conns(&f.n[3], 1, 2);
    CHECK(hda_codec_discover(&c, 0, fake_verb, &f) == 0 && hda_codec_select(&c, &r) == 0 && r.npaths == 0);
    CHECK(hda_codec_program(&c, &r, 1, HDA_FMT_48K_S16_STEREO, fake_verb, &f) == -1);

    /* only an "other" analog output: used as a fallback; a modem-only function group is not audio */
    memset(&f, 0, sizeof f);
    root(&f, 1, 2, 2);
    node(&f, 2, W(HDA_W_OUTPUT));
    pin(&f, 3, 0, HDA_PINCAP_OUT, CFG(0, 0xf, 1, 0));
    conns(&f.n[3], 1, 2);
    CHECK(hda_codec_discover(&c, 0, fake_verb, &f) == 0 && hda_codec_select(&c, &r) == 1);
    f.n[1].fg_type = 2;
    CHECK(hda_codec_discover(&c, 0, fake_verb, &f) == -1);

    /* a connection cycle among mixers terminates and finds nothing */
    memset(&f, 0, sizeof f);
    root(&f, 1, 2, 4);
    node(&f, 2, W(HDA_W_MIXER)); conns(&f.n[2], 1, 3);
    node(&f, 3, W(HDA_W_MIXER)); conns(&f.n[3], 1, 2);
    pin(&f, 4, 0, HDA_PINCAP_OUT, CFG(0, 0, 1, 0)); conns(&f.n[4], 1, 2);
    CHECK(hda_codec_discover(&c, 0, fake_verb, &f) == 0 && hda_codec_select(&c, &r) == 0);
}

int main(void)
{
    codec_tests();
    stream_tests();
    printf("audio hda host control: %d checks, %d failed\n", checks, fails);
    return fails != 0;
}
