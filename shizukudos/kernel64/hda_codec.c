/* SPDX-License-Identifier: GPL-2.0-only
 * HDA codec discovery, output path selection and programming (see hda_codec.h). No hardware access here: every codec
 * access goes through the caller's verb transport, and the first transport failure ends the operation so that a codec
 * that stops answering cannot stall boot for one timeout per widget.
 */
#include "hda_codec.h"

typedef struct { const hda_codec *c; hda_verb_fn fn; void *ctx; int failed; } io_t;

static uint32_t cmd(io_t *io, uint32_t verb)
{
    uint32_t r = 0;
    if (io->failed) return 0;
    if (io->fn(io->ctx, verb, &r)) { io->failed = 1; return 0; }
    return r;
}
static uint32_t param(io_t *io, unsigned cad, unsigned nid, unsigned id) { return cmd(io, hda_verb12(cad, nid, HDA_GET_PARAM, id)); }
static void set12(io_t *io, unsigned nid, unsigned verb, unsigned payload) { (void)cmd(io, hda_verb12(io->c->cad, nid, verb, payload)); }
static void set4(io_t *io, unsigned nid, unsigned verb, unsigned payload) { (void)cmd(io, hda_verb4(io->c->cad, nid, verb, payload)); }

/* Connection list (7.1.2): short form packs four 8-bit entries per response, long form two 16-bit entries; the top bit
 * of an entry says "every node from the previous entry up to this one". */
static void read_conn(io_t *io, unsigned cad, unsigned nid, hda_widget *w)
{
    const uint32_t len = param(io, cad, nid, HDA_PAR_CONN_LEN);
    const unsigned lng = (len >> 7) & 1u, n = len & 0x7fu, per = lng ? 2u : 4u, bits = lng ? 16u : 8u;
    unsigned i, prev = 0;
    uint32_t r = 0;
    w->nconn = 0;
    for (i = 0; i < n && !io->failed; ++i) {
        uint32_t e;
        unsigned id, v, range;
        if (i % per == 0) r = cmd(io, hda_verb12(cad, nid, HDA_GET_CONN_ENTRY, i));
        e = (r >> ((i % per) * bits)) & (lng ? 0xffffu : 0xffu);
        range = e >> (bits - 1u);
        id = e & ((1u << (bits - 1u)) - 1u);
        if (range && i) {
            for (v = prev + 1u; v <= id && v < HDA_MAX_NODES && w->nconn < HDA_MAX_CONN; ++v) w->conn[w->nconn++] = (uint8_t)v;
        } else if (w->nconn < HDA_MAX_CONN) {
            /* an id outside the 7-bit node space keeps its slot so that later indices stay right */
            w->conn[w->nconn++] = (uint8_t)(id < HDA_MAX_NODES ? id : 0);
        }
        prev = id;
    }
}

int hda_codec_discover(hda_codec *c, unsigned cad, hda_verb_fn verb, void *ctx)
{
    io_t io = { c, verb, ctx, 0 };
    unsigned start, count, i, nid;
    uint32_t nodes, afg_pcm, afg_fmt, afg_in, afg_out;
    {
        unsigned char *p = (unsigned char *)c;
        for (i = 0; i < sizeof *c; ++i) p[i] = 0;
    }
    c->cad = (uint8_t)cad;
    c->vendor = param(&io, cad, 0, HDA_PAR_VENDOR);
    nodes = param(&io, cad, 0, HDA_PAR_NODE_COUNT);
    if (io.failed) return -2;
    start = (nodes >> 16) & 0xffu;
    count = nodes & 0xffu;
    for (i = 0; i < count && start + i < HDA_MAX_NODES; ++i) {
        const uint32_t t = param(&io, cad, start + i, HDA_PAR_FG_TYPE);
        if (io.failed) return -2;
        if ((t & 0xffu) == 1u) { c->afg = (uint8_t)(start + i); break; }   /* audio function group */
    }
    if (!c->afg) return -1;
    afg_pcm = param(&io, cad, c->afg, HDA_PAR_PCM);
    afg_fmt = param(&io, cad, c->afg, HDA_PAR_STREAM_FMT);
    afg_in = param(&io, cad, c->afg, HDA_PAR_AMP_IN);
    afg_out = param(&io, cad, c->afg, HDA_PAR_AMP_OUT);
    nodes = param(&io, cad, c->afg, HDA_PAR_NODE_COUNT);
    start = (nodes >> 16) & 0xffu;
    count = nodes & 0xffu;
    for (i = 0; i < count && !io.failed; ++i) {
        hda_widget *w;
        nid = start + i;
        if (!nid || nid >= HDA_MAX_NODES) continue;
        w = &c->w[nid];
        w->wcap = param(&io, cad, nid, HDA_PAR_WIDGET_CAP);
        w->type = (uint8_t)((w->wcap >> 20) & 0xfu);
        w->present = 1;
        if (w->type == HDA_W_OUTPUT) {
            if (w->wcap & HDA_WCAP_FMT_OVERRIDE) {
                w->pcm = param(&io, cad, nid, HDA_PAR_PCM);
                w->stream_fmt = param(&io, cad, nid, HDA_PAR_STREAM_FMT);
            }
            if (!w->pcm) w->pcm = afg_pcm;
            if (!w->stream_fmt) w->stream_fmt = afg_fmt;
        }
        if (w->wcap & HDA_WCAP_IN_AMP)
            w->in_amp = (w->wcap & HDA_WCAP_AMP_OVERRIDE) ? param(&io, cad, nid, HDA_PAR_AMP_IN) : afg_in;
        if (w->wcap & HDA_WCAP_OUT_AMP)
            w->out_amp = (w->wcap & HDA_WCAP_AMP_OVERRIDE) ? param(&io, cad, nid, HDA_PAR_AMP_OUT) : afg_out;
        if (w->type == HDA_W_PIN) {
            w->pincap = param(&io, cad, nid, HDA_PAR_PIN_CAP);
            w->config = cmd(&io, hda_verb12(cad, nid, HDA_GET_CONFIG, 0));
        }
        if (w->type == HDA_W_PIN || w->type == HDA_W_MIXER || w->type == HDA_W_SELECTOR || w->type == HDA_W_INPUT) read_conn(&io, cad, nid, w);
    }
    return io.failed ? -2 : 0;
}

/* ---------------------------------------------------------------- path selection */
static int dac_usable(const hda_widget *w)
{
    /* analog PCM converter that takes 48 kHz 16-bit; a codec that reports no formats at all is given the benefit */
    if (!w->present || w->type != HDA_W_OUTPUT || (w->wcap & HDA_WCAP_DIGITAL)) return 0;
    if (w->pcm && (!(w->pcm & HDA_PCM_48K) || !(w->pcm & HDA_PCM_16BIT))) return 0;
    return !w->stream_fmt || (w->stream_fmt & 1u);
}

/* Breadth-first search from `pin` to the nearest DAC. `locked` holds the connection index an earlier path already chose
 * for a node with an input multiplexer (-1: free): such a node can only be crossed through that same input. */
static int find_path(const hda_codec *c, unsigned pin, const uint8_t *dac_used, int need_unused, const int8_t *locked,
                     hda_path *out)
{
    uint8_t queue[HDA_MAX_NODES], parent[HDA_MAX_NODES], pidx[HDA_MAX_NODES], depth[HDA_MAX_NODES];
    unsigned head = 0, tail = 0, i;
    for (i = 0; i < HDA_MAX_NODES; ++i) depth[i] = 0;
    queue[tail++] = (uint8_t)pin;
    depth[pin] = 1;
    while (head < tail) {
        const unsigned n = queue[head++];
        const hda_widget *w = &c->w[n];
        for (i = 0; i < w->nconn; ++i) {
            const unsigned m = w->conn[i];
            const hda_widget *s = &c->w[m];
            if (locked[n] >= 0 && (unsigned)locked[n] != i) continue;
            if (!m || !s->present || depth[m] || depth[n] >= HDA_MAX_DEPTH) continue;
            depth[m] = (uint8_t)(depth[n] + 1);
            parent[m] = (uint8_t)n;
            pidx[m] = (uint8_t)i;
            if (dac_usable(s) && !(need_unused && dac_used[m])) {
                unsigned k = depth[m], v = m;
                out->len = (uint8_t)k;
                while (k--) {
                    out->nid[k] = (uint8_t)v;
                    if (k) { out->idx[k - 1] = pidx[v]; v = parent[v]; }
                }
                out->idx[out->len - 1] = 0;
                return 1;
            }
            if (s->type == HDA_W_MIXER || s->type == HDA_W_SELECTOR) queue[tail++] = (uint8_t)m;
        }
    }
    return 0;
}

/* lower sorts first; 0xffffffff: not a candidate in this pass */
static uint32_t pin_rank(const hda_widget *w, int fallback)
{
    static const uint8_t order[3] = { 2 /* line out */, 0 /* speaker */, 1 /* headphone */ };
    const unsigned dev = HDA_CFG_DEVICE(w->config);
    if (!w->present || w->type != HDA_W_PIN || (w->wcap & HDA_WCAP_DIGITAL) || !(w->pincap & HDA_PINCAP_OUT)) return 0xffffffffu;
    if (HDA_CFG_CONNECTIVITY(w->config) == 1) return 0xffffffffu;              /* the board wires nothing to this pin */
    if (dev <= HDA_DEV_HP) return ((uint32_t)order[dev] << 8) | (w->config & 0xffu);   /* association, then sequence */
    /* fallback: "AUX"/other analog outputs; SPDIF, digital, modem and every input device stay off */
    if (!fallback || (dev != 3 /* CD */ && dev != 0xf)) return 0xffffffffu;
    return (3u << 8) | (w->config & 0xffu);
}

unsigned hda_codec_select(const hda_codec *c, hda_route *route)
{
    uint8_t dac_used[HDA_MAX_NODES], done[HDA_MAX_NODES];
    int8_t locked[HDA_MAX_NODES];
    unsigned i, pass;
    route->npaths = 0;
    route->score = 0;
    for (i = 0; i < HDA_MAX_NODES; ++i) { dac_used[i] = 0; done[i] = 0; locked[i] = -1; }
    for (pass = 0; pass < 2 && !route->npaths; ++pass) {
        for (;;) {
            unsigned best = 0;
            uint32_t rank = 0xffffffffu;
            hda_path p;
            for (i = 1; i < HDA_MAX_NODES; ++i) {
                const uint32_t r = pin_rank(&c->w[i], (int)pass);
                if (!done[i] && r < rank) { rank = r; best = i; }
            }
            if (!best || route->npaths == HDA_MAX_PATHS) break;
            done[best] = 1;
            /* an own DAC where one is reachable, otherwise share: all DACs carry the same stream */
            if (!find_path(c, best, dac_used, 1, locked, &p) && !find_path(c, best, dac_used, 0, locked, &p)) continue;
            for (i = 0; i + 1 < p.len; ++i)
                if (c->w[p.nid[i]].type != HDA_W_MIXER) locked[p.nid[i]] = (int8_t)p.idx[i];
            dac_used[p.nid[p.len - 1]] = 1;
            route->path[route->npaths++] = p;
            {
                const unsigned dev = HDA_CFG_DEVICE(c->w[best].config);
                route->score += pass ? 1u : dev == HDA_DEV_SPEAKER ? 100u : dev == HDA_DEV_HP ? 50u : 30u;
            }
        }
        for (i = 0; i < HDA_MAX_NODES; ++i) done[i] = 0;
    }
    return route->score;
}

/* ---------------------------------------------------------------- programming */
/* amplifier gain step for 0 dB: the capability's offset field, limited to the number of steps */
static unsigned zero_db(uint32_t cap)
{
    const unsigned offset = cap & 0x7fu, steps = (cap >> 8) & 0x7fu;
    return offset < steps ? offset : steps;
}

static int on_route_input(const hda_route *r, unsigned nid, unsigned index)
{
    unsigned p, i;
    for (p = 0; p < r->npaths; ++p)
        for (i = 0; i + 1 < r->path[p].len; ++i)
            if (r->path[p].nid[i] == nid && r->path[p].idx[i] == index) return 1;
    return 0;
}

static unsigned pin_control(const hda_widget *w)
{
    return 0x40u | (HDA_CFG_DEVICE(w->config) == HDA_DEV_HP && (w->pincap & HDA_PINCAP_HP) ? 0x80u : 0u);
}

int hda_codec_program(const hda_codec *c, const hda_route *route, unsigned stream_tag, unsigned format,
                      hda_verb_fn verb, void *ctx)
{
    io_t io = { c, verb, ctx, 0 };
    unsigned p, i, j;
    if (!route->npaths) return -1;
    set12(&io, c->afg, HDA_SET_POWER, 0);                                       /* D0 */
    for (p = 0; p < route->npaths && !io.failed; ++p) {
        const hda_path *path = &route->path[p];
        const unsigned dac = path->nid[path->len - 1];
        for (i = 0; i < path->len; ++i)
            if (c->w[path->nid[i]].wcap & HDA_WCAP_POWER) set12(&io, path->nid[i], HDA_SET_POWER, 0);
        set4(&io, dac, HDA_SET_CONV_FMT, format);
        set12(&io, dac, HDA_SET_STREAM, (stream_tag & 0xfu) << 4);              /* channel 0: front left/right */
        for (i = 0; i < path->len; ++i) {
            const unsigned nid = path->nid[i];
            const hda_widget *w = &c->w[nid];
            if (i + 1 < path->len) {
                if (w->type != HDA_W_MIXER && w->nconn > 1) set12(&io, nid, HDA_SET_CONN_SELECT, path->idx[i]);
                if (w->type == HDA_W_MIXER && (w->wcap & HDA_WCAP_IN_AMP)) {
                    /* open the inputs some path uses, mute the others (no microphone/line-in loopback) */
                    for (j = 0; j < w->nconn; ++j)
                        set4(&io, nid, HDA_SET_AMP, 0x7000u | (j << 8) |
                                                    (on_route_input(route, nid, j) ? zero_db(w->in_amp) : 0x80u));
                } else if (w->type == HDA_W_SELECTOR && (w->wcap & HDA_WCAP_IN_AMP)) {
                    set4(&io, nid, HDA_SET_AMP, 0x7000u | ((unsigned)path->idx[i] << 8) | zero_db(w->in_amp));
                }
            }
            if (w->wcap & HDA_WCAP_OUT_AMP) set4(&io, nid, HDA_SET_AMP, 0xb000u | zero_db(w->out_amp));
        }
        {
            const hda_widget *pin = &c->w[path->nid[0]];
            set12(&io, path->nid[0], HDA_SET_PIN_CTL, pin_control(pin));
            if (pin->pincap & HDA_PINCAP_EAPD) set12(&io, path->nid[0], HDA_SET_EAPD, 0x02);
        }
    }
    return io.failed ? -1 : 0;
}

int hda_codec_jack_update(const hda_codec *c, const hda_route *route, hda_verb_fn verb, void *ctx)
{
    io_t io = { c, verb, ctx, 0 };
    unsigned p;
    int headphone = 0, sensed = 0;
    for (p = 0; p < route->npaths && !io.failed; ++p) {
        const unsigned nid = route->path[p].nid[0];
        const hda_widget *w = &c->w[nid];
        /* bit 8 of the configuration default: the board says the jack-detect switch must not be used */
        if (HDA_CFG_DEVICE(w->config) != HDA_DEV_HP || HDA_CFG_CONNECTIVITY(w->config) != 0 ||
            !(w->pincap & HDA_PINCAP_PRESENCE) || (w->config & 0x100u)) continue;
        sensed = 1;
        if (w->pincap & HDA_PINCAP_TRIGGER) set12(&io, nid, HDA_EXEC_PIN_SENSE, 0);
        if (cmd(&io, hda_verb12(c->cad, nid, HDA_GET_PIN_SENSE, 0)) >> 31) headphone = 1;
    }
    if (!sensed || io.failed) return io.failed ? -1 : 0;
    for (p = 0; p < route->npaths && !io.failed; ++p) {
        const unsigned nid = route->path[p].nid[0];
        const hda_widget *w = &c->w[nid];
        if (HDA_CFG_DEVICE(w->config) == HDA_DEV_SPEAKER) set12(&io, nid, HDA_SET_PIN_CTL, headphone ? 0 : pin_control(w));
    }
    return io.failed ? -1 : 0;
}

/* ---------------------------------------------------------------- recording */
/* lower sorts first; 0xffffffff: nothing to record from */
static uint32_t input_rank(const hda_widget *w)
{
    const unsigned dev = HDA_CFG_DEVICE(w->config);
    uint32_t order;
    if (!w->present || w->type != HDA_W_PIN || (w->wcap & HDA_WCAP_DIGITAL) || !(w->pincap & HDA_PINCAP_IN)) return 0xffffffffu;
    if (HDA_CFG_CONNECTIVITY(w->config) == 1) return 0xffffffffu;
    if (dev == HDA_DEV_MIC) order = 0;
    else if (dev == HDA_DEV_LINE_IN) order = 1;
    else if (dev == 3 /* CD */ || dev == 9 /* aux */ || dev == 0xf) order = 2;
    else return 0xffffffffu;
    /* a built-in microphone before an (often empty) jack */
    return (order << 12) | (HDA_CFG_CONNECTIVITY(w->config) == 2 ? 0u : 1u << 8) | (w->config & 0xffu);
}

static int on_output_route(const hda_route *r, unsigned nid)
{
    unsigned p, i;
    for (p = 0; p < r->npaths; ++p)
        for (i = 0; i < r->path[p].len; ++i)
            if (r->path[p].nid[i] == nid) return 1;
    return 0;
}

static void find_input(const hda_codec *c, unsigned adc, const hda_route *out, hda_path *best, uint32_t *best_rank)
{
    uint8_t queue[HDA_MAX_NODES], parent[HDA_MAX_NODES], pidx[HDA_MAX_NODES], depth[HDA_MAX_NODES];
    unsigned head = 0, tail = 0, i;
    for (i = 0; i < HDA_MAX_NODES; ++i) depth[i] = 0;
    queue[tail++] = (uint8_t)adc;
    depth[adc] = 1;
    while (head < tail) {
        const unsigned n = queue[head++];
        const hda_widget *w = &c->w[n];
        for (i = 0; i < w->nconn; ++i) {
            const unsigned m = w->conn[i];
            const hda_widget *s = &c->w[m];
            if (!m || m >= HDA_MAX_NODES || !s->present || depth[m] || depth[n] >= HDA_MAX_DEPTH) continue;
            depth[m] = (uint8_t)(depth[n] + 1);
            parent[m] = (uint8_t)n;
            pidx[m] = (uint8_t)i;
            if (s->type == HDA_W_PIN) {
                const uint32_t r = input_rank(s);
                if (r < *best_rank) {
                    unsigned k = depth[m], v = m;
                    *best_rank = r;
                    best->len = (uint8_t)k;
                    while (k--) {
                        best->nid[k] = (uint8_t)v;
                        if (k) { best->idx[k - 1] = pidx[v]; v = parent[v]; }
                    }
                    best->idx[best->len - 1] = 0;
                }
            } else if ((s->type == HDA_W_MIXER || s->type == HDA_W_SELECTOR) && !on_output_route(out, m)) {
                queue[tail++] = (uint8_t)m;
            }
        }
    }
}

unsigned hda_codec_select_input(const hda_codec *c, const hda_route *out, hda_path *path)
{
    uint32_t rank = 0xffffffffu;
    unsigned nid;
    path->len = 0;
    for (nid = 1; nid < HDA_MAX_NODES; ++nid) {
        const hda_widget *w = &c->w[nid];
        if (!w->present || w->type != HDA_W_INPUT || (w->wcap & HDA_WCAP_DIGITAL)) continue;
        if (w->pcm && (!(w->pcm & HDA_PCM_48K) || !(w->pcm & HDA_PCM_16BIT))) continue;
        find_input(c, nid, out, path, &rank);
    }
    return rank != 0xffffffffu;
}

int hda_codec_program_input(const hda_codec *c, const hda_path *path, unsigned stream_tag, unsigned format,
                            hda_verb_fn verb, void *ctx)
{
    io_t io = { c, verb, ctx, 0 };
    unsigned i, j;
    const hda_widget *pin;
    unsigned vref = 0;
    if (path->len < 2) return -1;
    set12(&io, c->afg, HDA_SET_POWER, 0);
    for (i = 0; i < path->len; ++i)
        if (c->w[path->nid[i]].wcap & HDA_WCAP_POWER) set12(&io, path->nid[i], HDA_SET_POWER, 0);
    set4(&io, path->nid[0], HDA_SET_CONV_FMT, format);
    set12(&io, path->nid[0], HDA_SET_STREAM, (stream_tag & 0xfu) << 4);
    for (i = 0; i + 1 < path->len; ++i) {
        const unsigned nid = path->nid[i];
        const hda_widget *w = &c->w[nid];
        if (w->type != HDA_W_MIXER && w->nconn > 1) set12(&io, nid, HDA_SET_CONN_SELECT, path->idx[i]);
        if (w->wcap & HDA_WCAP_IN_AMP) {
            if (w->type == HDA_W_MIXER)
                for (j = 0; j < w->nconn; ++j)
                    set4(&io, nid, HDA_SET_AMP, 0x7000u | (j << 8) | (j == path->idx[i] ? zero_db(w->in_amp) : 0x80u));
            else
                set4(&io, nid, HDA_SET_AMP, 0x7000u | ((unsigned)path->idx[i] << 8) | zero_db(w->in_amp));
        }
        if (i && (w->wcap & HDA_WCAP_OUT_AMP)) set4(&io, nid, HDA_SET_AMP, 0xb000u | zero_db(w->out_amp));
    }
    pin = &c->w[path->nid[path->len - 1]];
    if (pin->wcap & HDA_WCAP_IN_AMP) set4(&io, path->nid[path->len - 1], HDA_SET_AMP, 0x7000u | zero_db(pin->in_amp));
    if (HDA_CFG_DEVICE(pin->config) == HDA_DEV_MIC)         /* bias voltage for an electret microphone */
        vref = (pin->pincap & HDA_PINCAP_VREF80) ? 4u : (pin->pincap & HDA_PINCAP_VREF50) ? 1u : 0u;
    set12(&io, path->nid[path->len - 1], HDA_SET_PIN_CTL, 0x20u | vref);
    return io.failed ? -1 : 0;
}

int hda_codec_stop_input(const hda_codec *c, const hda_path *path, hda_verb_fn verb, void *ctx)
{
    io_t io = { c, verb, ctx, 0 };
    if (path->len < 2) return 0;
    set12(&io, path->nid[0], HDA_SET_STREAM, 0);
    set12(&io, path->nid[path->len - 1], HDA_SET_PIN_CTL, 0);
    return io.failed ? -1 : 0;
}
