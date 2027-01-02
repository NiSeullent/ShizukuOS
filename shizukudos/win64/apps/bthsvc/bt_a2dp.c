/* SPDX-License-Identifier: GPL-2.0-only
 * A2DP source: the AVDTP signalling that sets up a stream to headphones or a speaker, and the media packets (RTP with
 * SBC) that carry it. One stream at a time. The signalling is radio input: lengths are checked before every read, and
 * the channels only exist on an encrypted link to a bonded device (bt_l2cap.c). */
#include "bt_int.h"

enum { SIG_DISCOVER = 1, SIG_GET_CAPABILITIES = 2, SIG_SET_CONFIGURATION = 3, SIG_OPEN = 6, SIG_START = 7,
       SIG_CLOSE = 8, SIG_SUSPEND = 9, SIG_ABORT = 10, SIG_GET_ALL_CAPABILITIES = 12 };
enum { MSG_COMMAND = 0, MSG_GENERAL_REJECT = 1, MSG_ACCEPT = 2, MSG_REJECT = 3 };

#define PSM_AVDTP 0x0019
#define LOCAL_SEID 1u
#define CODEC_OCTET1 0x11u                      /* 48 kHz, joint stereo */
#define CODEC_OCTET2 0x15u                      /* 16 blocks, 8 subbands, loudness */
#define SIGNAL_TIMEOUT_MS 8000u
#define RTP_BYTES 13u                           /* RTP header and the SBC payload header */

static uint64_t now(struct bt_stack *s) { return s->port.now_ms(s->port.context); }

static void reply(struct bt_stack *s, struct bt_chan *c, uint8_t label, uint8_t type, uint8_t signal,
                  const uint8_t *payload, uint16_t n)
{
    uint8_t p[24];
    if (n > sizeof p - 2u) return;
    p[0] = (uint8_t)((label << 4) | type);
    p[1] = signal;
    if (n) memcpy(p + 2, payload, n);
    (void)bt_l2cap_send(s, c, p, (uint16_t)(n + 2u));
}

static void command(struct bt_stack *s, uint8_t signal, const uint8_t *payload, uint16_t n)
{
    struct bt_a2dp *a = &s->a2dp;
    struct bt_chan *c = bt_chan_find(s, a->link, OWN_AVDTP_SIGNAL);
    if (!c) return;
    a->label = (uint8_t)((a->label + 1u) & 15u);
    a->pending = signal;
    a->deadline = now(s) + SIGNAL_TIMEOUT_MS;
    reply(s, c, a->label, MSG_COMMAND, signal, payload, n);
}

static void stop(struct bt_stack *s)
{
    struct bt_a2dp *a = &s->a2dp;
    if ((a->state == A2DP_STREAMING || a->held) && s->port.audio_stop) s->port.audio_stop(s->port.context, a->link->id);
    a->held = 0;
    a->fill = 0;
    a->frames = 0;
    a->packet_length = 0;
}

static void streaming(struct bt_stack *s)
{
    struct bt_a2dp *a = &s->a2dp;
    if (a->state == A2DP_STREAMING) return;
    a->state = A2DP_STREAMING;
    a->held = 0;
    a->pending = 0;
    a->deadline = 0;
    a->fill = 0;
    a->frames = 0;
    a->packet_length = 0;
    memset(&a->sbc, 0, sizeof a->sbc);
    if (a->link->dev) a->link->dev->profiles |= 2;
    bt_avrcp_expect(s, a->link);
    if (s->port.audio_start) s->port.audio_start(s->port.context, a->link->id, a->link->dev ? a->link->dev->name : "");
    bt_changed(s);
}

/* The stream (not the signalling channel) is gone; the device may configure it again. */
static void stream_down(struct bt_stack *s)
{
    struct bt_a2dp *a = &s->a2dp;
    struct bt_chan *m = bt_chan_find(s, a->link, OWN_AVDTP_MEDIA);
    stop(s);
    a->state = A2DP_IDLE;
    a->pending = 0;
    a->deadline = 0;
    if (m) bt_l2cap_disconnect(s, m);
}

/* Gives up on audio for this link; the link itself stays. */
static void abandon(struct bt_stack *s)
{
    struct bt_a2dp *a = &s->a2dp;
    struct bt_chan *c;
    struct bt_link *l = a->link;
    if (!l) return;
    stream_down(s);
    a->link = 0;
    if (l->dev) bt_fail(s, l->dev, BT_E_UNSUPPORTED);
    if ((c = bt_chan_find(s, l, OWN_AVDTP_SIGNAL))) bt_l2cap_disconnect(s, c);
}

/* The next audio sink of the peer, or give up. */
static void next_sink(struct bt_stack *s)
{
    struct bt_a2dp *a = &s->a2dp;
    uint8_t p;
    if (a->sep_next >= a->sep_count) { abandon(s); return; }
    a->remote_seid = a->sep[a->sep_next++];
    p = (uint8_t)(a->remote_seid << 2);
    command(s, SIG_GET_CAPABILITIES, &p, 1);
}

/* The SBC entry of a capability list: 6 bytes starting at the media type, or NULL. */
static const uint8_t *sbc_capability(const uint8_t *p, uint32_t n)
{
    while (n >= 2u) {
        const uint32_t len = p[1];
        if (len > n - 2u) return 0;
        if (p[0] == 0x07 && len == 6u && (p[2] >> 4) == 0 && p[3] == 0) return p + 2;
        p += 2u + len;
        n -= 2u + len;
    }
    return 0;
}

static void configuration(uint8_t *out, uint8_t min, uint8_t max)
{
    static const uint8_t head[6] = { 0x01, 0x00, 0x07, 0x06, 0x00, 0x00 };
    memcpy(out, head, 6);
    out[6] = CODEC_OCTET1; out[7] = CODEC_OCTET2; out[8] = min; out[9] = max;
}

static uint8_t clamp_bitpool(uint8_t min, uint8_t max)
{
    uint8_t v = max < BT_SBC_BITPOOL_MAX ? max : BT_SBC_BITPOOL_MAX;
    return v < min ? 0 : v;
}

static void response(struct bt_stack *s, uint8_t type, const uint8_t *p, uint16_t n)
{
    struct bt_a2dp *a = &s->a2dp;
    const uint8_t signal = a->pending, seid = (uint8_t)(a->remote_seid << 2);
    uint16_t i;
    a->pending = 0;
    a->deadline = 0;
    if (type != MSG_ACCEPT) {
        if (signal == SIG_GET_CAPABILITIES) next_sink(s);
        else if (signal == SIG_START && a->state == A2DP_STREAMING) return;       /* both sides started it */
        else if (signal == SIG_SUSPEND) a->state = A2DP_STREAMING;               /* it keeps listening: fine */
        else abandon(s);
        return;
    }
    if (signal == SIG_DISCOVER) {
        a->sep_count = a->sep_next = 0;
        for (i = 0; (uint32_t)i + 2u <= n && a->sep_count < sizeof a->sep; i = (uint16_t)(i + 2))
            if (!(p[i] & 2) && (p[i + 1] >> 4) == 0 && (p[i + 1] & 0x08) && (p[i] >> 2))   /* a free audio sink */
                a->sep[a->sep_count++] = (uint8_t)(p[i] >> 2);
        next_sink(s);
    } else if (signal == SIG_GET_CAPABILITIES) {
        const uint8_t *k = sbc_capability(p, n);
        uint8_t q[12], bitpool;
        if (!k || (k[2] & CODEC_OCTET1) != CODEC_OCTET1 || (k[3] & CODEC_OCTET2) != CODEC_OCTET2 ||
            !(bitpool = clamp_bitpool(k[4] < 2 ? 2 : k[4], k[5]))) { next_sink(s); return; }
        a->bitpool = bitpool;
        q[0] = seid;
        q[1] = LOCAL_SEID << 2;
        configuration(q + 2, k[4] < 2 ? 2 : k[4], bitpool);
        command(s, SIG_SET_CONFIGURATION, q, sizeof q);
    } else if (signal == SIG_SET_CONFIGURATION) {
        command(s, SIG_OPEN, &seid, 1);
    } else if (signal == SIG_OPEN) {
        a->state = A2DP_MEDIA;
        a->deadline = now(s) + SIGNAL_TIMEOUT_MS;
        if (!bt_l2cap_connect(s, a->link, PSM_AVDTP, OWN_AVDTP_MEDIA)) abandon(s);
    } else if (signal == SIG_START) {
        if (bt_chan_find(s, a->link, OWN_AVDTP_MEDIA)) streaming(s);
    }
}

/* The headphones drive the signalling themselves (typical when they reconnect). */
static void request(struct bt_stack *s, struct bt_chan *c, uint8_t label, uint8_t signal, const uint8_t *p, uint16_t n)
{
    struct bt_a2dp *a = &s->a2dp;
    const int ours = n >= 1 && (p[0] >> 2) == LOCAL_SEID;
    uint8_t q[10], error = 0x12;                           /* BAD_ACP_SEID */
    switch (signal) {
    case SIG_DISCOVER:
        q[0] = (uint8_t)((LOCAL_SEID << 2) | (a->state != A2DP_IDLE ? 2 : 0));
        q[1] = 0x00;                                       /* audio source */
        reply(s, c, label, MSG_ACCEPT, signal, q, 2);
        return;
    case SIG_GET_CAPABILITIES: case SIG_GET_ALL_CAPABILITIES:
        if (!ours) break;
        configuration(q, 2, BT_SBC_BITPOOL_MAX);
        reply(s, c, label, MSG_ACCEPT, signal, q, 10);
        return;
    case SIG_SET_CONFIGURATION: {
        const uint8_t *k = ours && n >= 2 ? sbc_capability(p + 2, (uint32_t)n - 2u) : 0;
        uint8_t bitpool = 0;
        q[0] = 0x07; q[1] = 0x29;                          /* codec: unsupported configuration */
        if (k && k[2] == CODEC_OCTET1 && k[3] == CODEC_OCTET2 && k[4] >= 2) bitpool = clamp_bitpool(k[4], k[5]);
        if (!ours || a->state != A2DP_IDLE || !bitpool) { reply(s, c, label, MSG_REJECT, signal, q, 2); return; }
        a->bitpool = bitpool;
        a->remote_seid = (uint8_t)(p[1] >> 2);
        a->state = A2DP_CONFIGURED;
        a->pending = 0;                                    /* theirs replaces anything we had started */
        a->deadline = 0;
        reply(s, c, label, MSG_ACCEPT, signal, 0, 0);
        return;
    }
    case SIG_OPEN:
        if (!ours || a->state != A2DP_CONFIGURED) { error = 0x31; break; }        /* BAD_STATE */
        a->state = A2DP_MEDIA;
        reply(s, c, label, MSG_ACCEPT, signal, 0, 0);
        return;
    case SIG_START:
        if (!ours || !bt_chan_find(s, a->link, OWN_AVDTP_MEDIA) || a->state < A2DP_MEDIA) {
            q[0] = n ? p[0] : 0; q[1] = 0x31;
            reply(s, c, label, MSG_REJECT, signal, q, 2);
            return;
        }
        reply(s, c, label, MSG_ACCEPT, signal, 0, 0);
        streaming(s);
        return;
    case SIG_SUSPEND:
        if (ours && a->held) { reply(s, c, label, MSG_ACCEPT, signal, 0, 0); return; }     /* already suspended */
        if (!ours || a->state != A2DP_STREAMING) { q[0] = n ? p[0] : 0; q[1] = 0x31; reply(s, c, label, MSG_REJECT, signal, q, 2); return; }
        reply(s, c, label, MSG_ACCEPT, signal, 0, 0);
        stop(s);
        a->state = A2DP_SUSPENDED;
        bt_changed(s);
        return;
    case SIG_CLOSE: case SIG_ABORT:
        if (!ours) break;
        reply(s, c, label, MSG_ACCEPT, signal, 0, 0);
        stream_down(s);
        return;
    default:
        reply(s, c, label, MSG_GENERAL_REJECT, signal, 0, 0);
        return;
    }
    reply(s, c, label, MSG_REJECT, signal, &error, 1);
}

void bt_a2dp_signal(struct bt_stack *s, struct bt_chan *c, const uint8_t *p, uint16_t n)
{
    struct bt_a2dp *a = &s->a2dp;
    uint8_t label, type;
    if (n < 2 || a->link != c->link || (p[0] & 0x0c)) return;            /* fragmented messages are not used */
    label = p[0] >> 4;
    type = p[0] & 3;
    if (type == MSG_COMMAND) request(s, c, label, p[1] & 0x3f, p + 2, (uint16_t)(n - 2));
    else if (a->pending && label == a->label && (p[1] & 0x3f) == a->pending)
        response(s, type, p + 2, (uint16_t)(n - 2));
}

void bt_a2dp_opened(struct bt_stack *s, struct bt_chan *c)
{
    struct bt_a2dp *a = &s->a2dp;
    if (a->link != c->link) return;
    if (c->owner == OWN_AVDTP_SIGNAL) {
        if (c->initiator) command(s, SIG_DISCOVER, 0, 0);
    } else if (a->state == A2DP_MEDIA) {
        const uint8_t p = (uint8_t)(a->remote_seid << 2);
        command(s, SIG_START, &p, 1);
    }
}

void bt_a2dp_closed(struct bt_stack *s, struct bt_chan *c)
{
    struct bt_a2dp *a = &s->a2dp;
    if (!a->link || a->link != c->link) return;
    if (c->owner == OWN_AVDTP_SIGNAL) {
        stream_down(s);
        a->link = 0;
    } else {
        stop(s);
        a->state = A2DP_IDLE;
    }
    bt_changed(s);
}

/* A headset's voice link and its music stream share the radio: suspend the stream while the voice link is needed. The
 * output stays with the mixer, and bt_audio_write sends it over the voice link instead. */
void bt_a2dp_hold(struct bt_stack *s, const struct bt_link *l)
{
    struct bt_a2dp *a = &s->a2dp;
    const uint8_t seid = (uint8_t)(a->remote_seid << 2);
    if (a->link != l || a->state != A2DP_STREAMING) return;
    a->held = 1;
    a->state = A2DP_SUSPENDED;
    a->fill = 0;
    a->frames = 0;
    a->packet_length = 0;
    command(s, SIG_SUSPEND, &seid, 1);
}

void bt_a2dp_release(struct bt_stack *s)
{
    struct bt_a2dp *a = &s->a2dp;
    const uint8_t seid = (uint8_t)(a->remote_seid << 2);
    if (!a->link || !a->held) return;
    if (a->state == A2DP_STREAMING) { a->held = 0; return; }        /* it never suspended */
    if (a->state == A2DP_SUSPENDED && !a->pending) command(s, SIG_START, &seid, 1);
}

int bt_a2dp_accept(struct bt_stack *s, struct bt_link *l)
{
    struct bt_a2dp *a = &s->a2dp;
    if (a->link && a->link != l) return 0;
    if (!a->link) {
        a->link = l;
        a->state = A2DP_IDLE;
        a->pending = 0;
        a->deadline = 0;
    }
    l->audio_at = 0;
    return 1;
}

/* A secured link to an audio device: open the signalling ourselves, after giving the device the chance to do it. */
void bt_a2dp_link_ready(struct bt_stack *s, struct bt_link *l)
{
    l->audio_at = now(s) + (l->initiator ? 300u : 3000u);
}

void bt_a2dp_tick(struct bt_stack *s)
{
    struct bt_a2dp *a = &s->a2dp;
    const uint64_t t = now(s);
    unsigned i;
    if (a->link && a->deadline && t >= a->deadline) abandon(s);
    for (i = 0; i < BT_MAX_LINKS; ++i) {
        struct bt_link *l = &s->link[i];
        if (!l->used || l->le || !l->audio_at || t < l->audio_at) continue;
        l->audio_at = 0;
        if (l->closing || !l->encrypted || (a->link && a->link != l) || bt_chan_find(s, l, OWN_AVDTP_SIGNAL)) continue;
        (void)bt_a2dp_accept(s, l);
        if (!bt_l2cap_connect(s, l, PSM_AVDTP, OWN_AVDTP_SIGNAL)) a->link = 0;
    }
}

static void send_packet(struct bt_stack *s, struct bt_chan *m)
{
    struct bt_a2dp *a = &s->a2dp;
    a->packet[12] = a->frames;
    /* Audio is worthless late: when the controller is behind, drop it rather than queue behind other traffic. */
    if (s->tx_count >= BT_TXQ / 2 || bt_l2cap_send(s, m, a->packet, (uint16_t)a->packet_length) != BT_OK)
        ++a->dropped;
    ++a->sequence;
    a->frames = 0;
    a->packet_length = 0;
}

uint32_t bt_audio_write(struct bt_stack *s, uint32_t id, const int16_t *pcm, uint32_t frames)
{
    struct bt_a2dp *a = &s->a2dp;
    struct bt_chan *m;
    uint32_t done = 0, mtu, one, per_packet;
    if (bt_hfp_takes_audio(s, id)) return bt_hfp_audio_write(s, pcm, frames);
    if (!a->link || a->link->id != id || a->state != A2DP_STREAMING) return 0;
    m = bt_chan_find(s, a->link, OWN_AVDTP_MEDIA);
    if (!m || m->state != CH_OPEN) return 0;
    mtu = m->remote_mtu < BT_TX_PDU - 4 ? m->remote_mtu : BT_TX_PDU - 4;
    while (a->bitpool > 2 && RTP_BYTES + bt_sbc_frame_length(a->bitpool) > mtu) --a->bitpool;
    one = bt_sbc_frame_length(a->bitpool);
    if (RTP_BYTES + one > mtu) return 0;
    per_packet = (mtu - RTP_BYTES) / one;
    if (per_packet > 15) per_packet = 15;
    while (done < frames) {
        uint32_t n = BT_SBC_SAMPLES - a->fill;
        if (n > frames - done) n = frames - done;
        memcpy(a->pcm + 2u * a->fill, pcm + 2u * done, n * 4u);
        a->fill = (uint16_t)(a->fill + n);
        done += n;
        if (a->fill < BT_SBC_SAMPLES) break;
        a->fill = 0;
        if (!a->packet_length) {
            uint8_t *h = a->packet;
            memset(h, 0, RTP_BYTES);
            h[0] = 0x80; h[1] = 0x60;
            wr16be(h + 2, a->sequence);
            wr16be(h + 4, (uint16_t)(a->timestamp >> 16));
            wr16be(h + 6, (uint16_t)a->timestamp);
            h[11] = 1;                                     /* synchronisation source */
            a->packet_length = RTP_BYTES;
        }
        a->packet_length += bt_sbc_encode(&a->sbc, a->pcm, a->bitpool, a->packet + a->packet_length);
        a->timestamp += BT_SBC_SAMPLES;
        if (++a->frames >= per_packet) send_packet(s, m);
    }
    return done;
}
