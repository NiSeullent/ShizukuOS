/* SPDX-License-Identifier: GPL-2.0-only
 * Hands-free, seen from the audio gateway: a headset with a microphone. The headset configures the link with AT
 * commands over an RFCOMM channel (bt_rfcomm.c); voice travels both ways on a synchronous connection next to the ACL
 * link, as 16-bit 8 kHz samples that the controller turns into CVSD. There is no telephone behind it: the "call" the
 * headset is told about is a program here recording from its microphone (bt_voice_mic), and while that lasts what is
 * played goes to the headset over the same voice link. A headset without A2DP also plays through it.
 *
 * Only narrow band (CVSD) is offered: no codec negotiation, so no mSBC. The AT commands and the voice packets are radio
 * input: lines are bounded and packets checked against the connection they claim to belong to. The RFCOMM channel only
 * exists on an encrypted link to a bonded device (bt_l2cap.c). */
#include "bt_int.h"

#define OP_DISCONNECT   0x0406
#define OP_SETUP_SYNC   0x0428
#define OP_ACCEPT_SYNC  0x0429
#define OP_REJECT_SYNC  0x042A
#define VOICE_BANDWIDTH 8000u                 /* bytes a second, each way */
#define VOICE_SETTING   0x0060u               /* linear 16-bit two's complement, CVSD over the air */
#define SCO_TIMEOUT_MS  8000u
#define SCO_RETRY_MS    3000u
#define QUIET_MS        5000u                 /* a voice link opened only to play is closed after this silence */
#define OUTPUT_DELAY_MS 3000u                 /* time for A2DP to claim the headset's playback */
#define LOUD            128

/* Low-pass at 3.4 kHz for 48 kHz, Q15, used both ways between 48 kHz and 8 kHz (one in six). */
static const int16_t filter[BT_VOICE_TAPS] = {
    -31, -22, -7, 18, 52, 94, 131, 147, 124, 46, -91, -272, -463, -612, -657, -539, -214, 331, 1069, 1935, 2833, 3647,
    4265, 4599, 4601, 4265, 3647, 2833, 1935, 1069, 331, -214, -539, -657, -612, -463, -272, -91, 46, 124, 147, 131,
    94, 52, 18, -7, -22, -31 };

static uint64_t now(struct bt_stack *s) { return s->port.now_ms(s->port.context); }

static int16_t clamp16(int32_t v) { return (int16_t)(v > 32767 ? 32767 : v < -32768 ? -32768 : v); }

static int headset(const struct bt_stack *s, const struct bt_link *l)
{
    return l && l->used && !l->le && l->dev && (l->dev->flags & BT_DEV_AUDIO) && s->port.voice_ready &&
           s->port.voice_gone && s->port.voice_input && s->port.voice_pipes && !s->hfp.no_voice;
}

int bt_hfp_wants(struct bt_stack *s, const struct bt_link *l)
{
    return headset(s, l) && (!s->hfp.link || s->hfp.link == l);
}

int bt_hfp_claim(struct bt_stack *s, struct bt_link *l)
{
    if (!bt_hfp_wants(s, l)) return 0;
    s->hfp.link = l;
    l->hfp_at = 0;
    return 1;
}

/* A secured link to an audio device: look for its hands-free side, after giving it the chance to come to us. */
void bt_hfp_link_ready(struct bt_stack *s, struct bt_link *l)
{
    if (headset(s, l)) l->hfp_at = now(s) + (l->initiator ? 1200u : 3500u);
}

void bt_hfp_channel(struct bt_stack *s, struct bt_link *l, uint8_t server_channel)
{
    if (s->hfp.link != l || bt_rfcomm_of(s, RF_HFP)) return;          /* it connected to us meanwhile */
    if (!server_channel || !l->encrypted || bt_rfcomm_open(s, l, server_channel, RF_HFP) != BT_OK) s->hfp.link = 0;
}

/* ---------------------------------------------------------------- the voice link */
static void disconnect_handle(struct bt_stack *s, uint16_t handle)
{
    uint8_t p[3];
    wr16(p, handle);
    p[2] = 0x13;
    bt_cmd(s, OP_DISCONNECT, p, 3);
}

static void sync_parameters(uint8_t *p)
{
    p[0] = (uint8_t)VOICE_BANDWIDTH; p[1] = (uint8_t)(VOICE_BANDWIDTH >> 8); p[2] = p[3] = 0;
    memcpy(p + 4, p, 4);
    wr16(p + 8, 0xFFFF);                              /* any latency */
    wr16(p + 10, VOICE_SETTING);
    p[12] = 0xFF;                                     /* any retransmission effort */
    wr16(p + 13, 0x003F);                             /* every packet type */
}

static void voice_start(struct bt_stack *s)
{
    struct bt_hfp *h = &s->hfp;
    h->sco = SCO_SETUP;
    h->deadline = now(s) + SCO_TIMEOUT_MS;
    h->ring_head = h->ring_count = 0;
    h->down_at = h->down_phase = 0;
    memset(h->down, 0, sizeof h->down);
    memset(h->up, 0, sizeof h->up);
    bt_a2dp_hold(s, h->link);
}

static void voice_open(struct bt_stack *s)
{
    uint8_t p[2 + 15];
    if (s->hfp.sco != SCO_NONE || s->hfp.no_voice) return;
    voice_start(s);
    wr16(p, s->hfp.link->handle);
    sync_parameters(p + 2);
    bt_cmd(s, OP_SETUP_SYNC, p, sizeof p);
}

static void voice_close(struct bt_stack *s)
{
    struct bt_hfp *h = &s->hfp;
    if (h->sco == SCO_UP) {
        (void)s->port.voice_pipes(s->port.context, h->sco_handle, 0);
        disconnect_handle(s, h->sco_handle);
        h->sco = SCO_CLOSING;
        h->deadline = now(s) + SCO_TIMEOUT_MS;
    } else if (h->sco == SCO_SETUP) {
        h->sco = SCO_CLOSING;                        /* taken down when it completes */
    }
}

/* ---------------------------------------------------------------- the headset's end */
/* Forgets the headset: the voice link, the mixer's devices and the held music stream. */
static void drop(struct bt_stack *s)
{
    struct bt_hfp *h = &s->hfp;
    const uint32_t id = h->link ? h->link->id : 0;
    const uint8_t no_voice = h->no_voice, slc = h->slc, output = h->output;
    if (!h->link) return;
    voice_close(s);
    memset(h, 0, sizeof *h);
    h->no_voice = no_voice;
    if (output && s->port.audio_stop) s->port.audio_stop(s->port.context, id);
    if (slc && s->port.voice_gone) s->port.voice_gone(s->port.context, id);
    bt_a2dp_release(s);
}

void bt_hfp_down(struct bt_stack *s) { drop(s); }

void bt_hfp_link_down(struct bt_stack *s, const struct bt_link *l)
{
    if (s->hfp.link == l) drop(s);
}

void bt_hfp_reset(struct bt_stack *s)
{
    drop(s);
    memset(&s->hfp, 0, sizeof s->hfp);
}

void bt_hfp_up(struct bt_stack *s)
{
    struct bt_hfp *h = &s->hfp;
    h->slc = 0;
    h->line_length = 0;
    h->overlong = 0;
    h->reply_head = h->reply_count = 0;
}

void bt_hfp_pump(struct bt_stack *s)
{
    struct bt_hfp *h = &s->hfp;
    while (h->reply_count) {
        const uint16_t n = bt_rfcomm_write(s, RF_HFP, h->reply + h->reply_head, h->reply_count);
        if (!n) break;
        h->reply_head = (uint16_t)(h->reply_head + n);
        h->reply_count = (uint16_t)(h->reply_count - n);
    }
    if (!h->reply_count) h->reply_head = 0;
}

/* Queues one result line; a headset that floods us with commands loses answers, nothing else. */
static void answer(struct bt_stack *s, const char *text)
{
    struct bt_hfp *h = &s->hfp;
    const size_t n = strlen(text);
    uint8_t *at;
    if (n + 4u > sizeof h->reply - h->reply_count) return;
    if (h->reply_head + h->reply_count + n + 4u > sizeof h->reply) {
        memmove(h->reply, h->reply + h->reply_head, h->reply_count);
        h->reply_head = 0;
    }
    at = h->reply + h->reply_head + h->reply_count;
    at[0] = '\r'; at[1] = '\n';
    memcpy(at + 2, text, n);
    at[2 + n] = '\r'; at[3 + n] = '\n';
    h->reply_count = (uint16_t)(h->reply_count + n + 4u);
}

static int starts(const char *line, const char *prefix) { return !strncmp(line, prefix, strlen(prefix)); }

static void command(struct bt_stack *s, const char *line)
{
    struct bt_hfp *h = &s->hfp;
    static const char *const accepted[] = { "AT+CMER=", "AT+CLIP=", "AT+CCWA=", "AT+CMEE=", "AT+NREC=", "AT+VGS=",
                                            "AT+VGM=", "AT+CKPD=", "AT+BIA=", "AT+COPS=", "AT+BTRH?", "AT+CLCC" };
    unsigned i;
    if (starts(line, "AT+BRSF=")) {
        answer(s, "+BRSF: 0");                       /* no three-way calls, codec negotiation or voice dialling */
        answer(s, "OK");
        return;
    }
    if (!strcmp(line, "AT+CIND=?")) {
        answer(s, "+CIND: (\"service\",(0,1)),(\"call\",(0,1)),(\"callsetup\",(0-3)),(\"callheld\",(0-2)),"
                  "(\"signal\",(0-5)),(\"roam\",(0,1)),(\"battchg\",(0-5))");
        answer(s, "OK");
        return;
    }
    if (!strcmp(line, "AT+CIND?")) {
        answer(s, h->mic ? "+CIND: 1,1,0,0,5,0,5" : "+CIND: 1,0,0,0,5,0,5");
        answer(s, "OK");
        return;
    }
    if (!strcmp(line, "AT+COPS?")) {
        answer(s, "+COPS: 0");
        answer(s, "OK");
        return;
    }
    for (i = 0; i < sizeof accepted / sizeof accepted[0]; ++i)
        if (starts(line, accepted[i])) break;
    if (i == sizeof accepted / sizeof accepted[0]) {
        answer(s, "ERROR");
        return;
    }
    answer(s, "OK");
    if (i == 0 && !h->slc) {                          /* event reporting set up: the service level link is up */
        h->slc = 1;
        h->output_at = now(s) + OUTPUT_DELAY_MS;
        if (h->link->dev) h->link->dev->profiles |= 2;
        s->port.voice_ready(s->port.context, h->link->id, h->link->dev ? h->link->dev->name : "");
        bt_changed(s);
    }
}

void bt_hfp_receive(struct bt_stack *s, const uint8_t *p, uint16_t n)
{
    struct bt_hfp *h = &s->hfp;
    uint16_t i;
    if (!h->link) return;
    for (i = 0; i < n; ++i) {
        const char c = (char)p[i];
        if (c == '\r') {
            h->line[h->line_length] = 0;
            if (h->overlong) answer(s, "ERROR");
            else if (h->line_length) command(s, h->line);
            h->line_length = 0;
            h->overlong = 0;
        } else if (c == '\n' || !c) {
            continue;
        } else if (h->line_length + 1u < sizeof h->line) {
            h->line[h->line_length++] = (char)(c >= 'a' && c <= 'z' ? c - 32 : c);
        } else {
            h->overlong = 1;
        }
    }
    bt_hfp_pump(s);
}

/* ---------------------------------------------------------------- the controller's events */
void bt_hfp_event(struct bt_stack *s, uint8_t code, const uint8_t *p, uint8_t n)
{
    struct bt_hfp *h = &s->hfp;
    if (code == 0x04 && n >= 10) {                    /* the headset asks for the voice link itself */
        uint8_t q[6 + 15];
        memcpy(q, p, 6);
        if (!h->link || !h->slc || h->no_voice || h->sco != SCO_NONE || memcmp(p, h->link->peer.b, 6)) {
            q[6] = 0x0D;                              /* limited resources */
            bt_cmd(s, OP_REJECT_SYNC, q, 7);
            return;
        }
        voice_start(s);
        h->quiet_at = now(s) + QUIET_MS;
        sync_parameters(q + 6);
        bt_cmd(s, OP_ACCEPT_SYNC, q, sizeof q);
    } else if (code == 0x2C && n >= 11) {             /* Synchronous Connection Complete */
        const uint16_t handle = rd16(p + 1) & 0x0fff;
        if (!h->link || (h->sco != SCO_SETUP && h->sco != SCO_CLOSING) || memcmp(p + 3, h->link->peer.b, 6)) {
            if (!p[0]) disconnect_handle(s, handle);
            return;
        }
        if (p[0]) {
            h->sco = SCO_NONE;
            h->deadline = now(s) + SCO_RETRY_MS;
            return;
        }
        h->sco_handle = handle;
        if (h->sco == SCO_CLOSING) {
            disconnect_handle(s, handle);
            h->deadline = now(s) + SCO_TIMEOUT_MS;
            return;
        }
        h->sco = SCO_UP;
        if (s->port.voice_pipes(s->port.context, handle, 1)) {          /* the adapter cannot carry voice */
            disconnect_handle(s, handle);
            h->sco = SCO_CLOSING;
            h->deadline = now(s) + SCO_TIMEOUT_MS;
            h->no_voice = 1;
            h->mic = 0;
            if (h->slc) { h->slc = 0; s->port.voice_gone(s->port.context, h->link->id); }
        }
    }
}

void bt_hfp_command_failed(struct bt_stack *s)
{
    struct bt_hfp *h = &s->hfp;
    if (h->sco == SCO_SETUP || h->sco == SCO_CLOSING) {
        h->sco = SCO_NONE;
        h->deadline = now(s) + SCO_RETRY_MS;
    }
}

int bt_hfp_disconnected(struct bt_stack *s, uint16_t handle)
{
    struct bt_hfp *h = &s->hfp;
    if (!h->link || (h->sco != SCO_UP && h->sco != SCO_CLOSING) || handle != h->sco_handle) return 0;
    if (h->sco == SCO_UP) (void)s->port.voice_pipes(s->port.context, handle, 0);     /* the headset closed it */
    h->sco = SCO_NONE;
    h->deadline = now(s) + SCO_RETRY_MS;
    return 1;
}

/* ---------------------------------------------------------------- samples */
static void ring_put(struct bt_hfp *h, int16_t v)
{
    if (h->ring_count == BT_VOICE_RING) {            /* old voice is worth nothing */
        h->ring_head = (uint16_t)((h->ring_head + 1u) % BT_VOICE_RING);
        --h->ring_count;
    }
    h->ring[(h->ring_head + h->ring_count) % BT_VOICE_RING] = v;
    ++h->ring_count;
}

int bt_hfp_takes_audio(const struct bt_stack *s, uint32_t id)
{
    const struct bt_hfp *h = &s->hfp;
    if (!h->link || h->link->id != id) return 0;
    return h->mic || h->sco != SCO_NONE ||
           (h->output && !(s->a2dp.link == h->link && s->a2dp.state == A2DP_STREAMING));
}

uint32_t bt_hfp_audio_write(struct bt_stack *s, const int16_t *pcm, uint32_t frames)
{
    struct bt_hfp *h = &s->hfp;
    uint32_t i;
    unsigned k;
    for (i = 0; i < frames; ++i)
        if (pcm[2 * i] > LOUD || pcm[2 * i] < -LOUD || pcm[2 * i + 1] > LOUD || pcm[2 * i + 1] < -LOUD) {
            h->quiet_at = now(s) + QUIET_MS;
            if (h->output && h->sco == SCO_NONE && now(s) >= h->deadline) voice_open(s);
            break;
        }
    if (h->sco != SCO_UP && h->sco != SCO_SETUP) return frames;
    for (i = 0; i < frames; ++i) {
        h->down[h->down_at] = (int16_t)(((int32_t)pcm[2 * i] + pcm[2 * i + 1]) / 2);
        h->down_at = (uint8_t)((h->down_at + 1u) % BT_VOICE_TAPS);
        if (++h->down_phase == 6) {
            int32_t sum = 0;
            h->down_phase = 0;
            for (k = 0; k < BT_VOICE_TAPS; ++k) sum += filter[k] * h->down[(h->down_at + k) % BT_VOICE_TAPS];
            ring_put(h, clamp16(sum >> 15));         /* the filter is symmetric: oldest first is as good */
        }
    }
    return frames;
}

/* One 8 kHz sample becomes six 48 kHz stereo frames. */
static void interpolate(struct bt_hfp *h, int16_t v, int16_t *out)
{
    unsigned p, k;
    for (k = 7; k; --k) h->up[k] = h->up[k - 1];
    h->up[0] = v;
    for (p = 0; p < 6; ++p) {
        int32_t sum = 0;
        for (k = 0; k < 8; ++k) sum += filter[6 * k + p] * h->up[k];
        out[2 * p] = out[2 * p + 1] = clamp16((sum * 6) >> 15);
    }
}

/* A voice packet from the headset. The link is symmetric, so each one also clocks out one of the same size. */
void bt_hfp_sco(struct bt_stack *s, const uint8_t *p, uint32_t n)
{
    struct bt_hfp *h = &s->hfp;
    uint8_t out[3 + 255];
    uint32_t i, samples;
    if (h->sco != SCO_UP || n < 3 || (rd16(p) & 0x0fff) != h->sco_handle || p[2] != n - 3) return;
    samples = p[2] / 2u;
    if (h->mic) {
        int16_t wide[2 * 6 * 16];
        uint32_t have = 0;
        for (i = 0; i < samples; ++i) {
            interpolate(h, (int16_t)rd16(p + 3 + 2 * i), wide + 2 * 6 * have);
            if (++have == 16 || i + 1 == samples) {
                s->port.voice_input(s->port.context, h->link->id, wide, 6 * have);
                have = 0;
            }
        }
    }
    wr16(out, h->sco_handle);
    out[2] = p[2];
    memset(out + 3, 0, p[2]);
    for (i = 0; i < samples && h->ring_count; ++i) {
        wr16(out + 3 + 2 * i, (uint16_t)h->ring[h->ring_head]);
        h->ring_head = (uint16_t)((h->ring_head + 1u) % BT_VOICE_RING);
        --h->ring_count;
    }
    (void)s->port.send(s->port.context, BT_PKT_SCO, out, 3u + p[2]);
}

/* ---------------------------------------------------------------- the program */
int bt_voice_mic(struct bt_stack *s, uint32_t id, int on)
{
    struct bt_hfp *h = &s->hfp;
    if (!h->link || h->link->id != id || !h->slc) return BT_E_NOT_FOUND;
    if ((on != 0) == h->mic) return BT_OK;
    h->mic = on != 0;
    answer(s, h->mic ? "+CIEV: 2,1" : "+CIEV: 2,0");
    if (h->mic) {
        h->deadline = 0;
        voice_open(s);
    } else if (!h->output) {
        voice_close(s);
    }
    bt_hfp_pump(s);
    return BT_OK;
}

void bt_hfp_tick(struct bt_stack *s)
{
    struct bt_hfp *h = &s->hfp;
    const uint64_t t = now(s);
    unsigned i;
    for (i = 0; i < BT_MAX_LINKS; ++i) {
        struct bt_link *l = &s->link[i];
        if (!l->used || l->le || !l->hfp_at || t < l->hfp_at) continue;
        if (!bt_hfp_wants(s, l) || l->closing || !l->encrypted || bt_chan_find(s, l, OWN_RFCOMM)) { l->hfp_at = 0; continue; }
        if (s->sdp.stage) { l->hfp_at = t + 500u; continue; }
        l->hfp_at = 0;
        h->link = l;
        bt_sdp_query_hfp(s, l);
    }
    if (!h->link) return;
    if ((h->sco == SCO_SETUP || h->sco == SCO_CLOSING) && t >= h->deadline) {
        h->sco = SCO_NONE;
        h->deadline = t + SCO_RETRY_MS;
    }
    if (h->slc) {
        const int music = s->a2dp.link == h->link;
        if (music) {
            h->output = 0;                           /* A2DP registers the headset with the mixer */
        } else if (!h->output && t >= h->output_at && s->port.audio_start) {
            h->output = 1;
            s->port.audio_start(s->port.context, h->link->id, h->link->dev ? h->link->dev->name : "");
        }
        if (h->mic && h->sco == SCO_NONE && t >= h->deadline) voice_open(s);
    }
    if (!h->mic && h->sco == SCO_UP && t >= h->quiet_at) voice_close(s);
    if (!h->mic && h->sco == SCO_NONE) bt_a2dp_release(s);
    bt_hfp_pump(s);
}
