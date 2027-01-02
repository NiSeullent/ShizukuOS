/* SPDX-License-Identifier: GPL-2.0-only
 * Sending and receiving one file (OBEX Object Push over RFCOMM). The stack never touches a file: the program that asked
 * for the transfer feeds the bytes in (bt_file_write) or takes them out (bt_file_read), and the radio waits for it: a
 * packet is acknowledged only when there is room for the next. We receive only while a program waits for a file, and
 * only from bonded devices (bt_l2cap.c). Packets and names are radio input. */
#include "bt_int.h"

enum { OP_CONNECT = 0x80, OP_DISCONNECT = 0x81, OP_PUT = 0x02, OP_PUT_FINAL = 0x82, OP_ABORT = 0xFF };
enum { RSP_CONTINUE = 0x90, RSP_SUCCESS = 0xA0, RSP_BAD_REQUEST = 0xC0, RSP_FORBIDDEN = 0xC3,
       RSP_NOT_IMPLEMENTED = 0xD1 };
enum { HI_NAME = 0x01, HI_BODY = 0x48, HI_END_OF_BODY = 0x49, HI_LENGTH = 0xC3 };
enum { STEP_NONE = 0, STEP_LINK, STEP_SDP, STEP_RFCOMM, STEP_CONNECT, STEP_PUT, STEP_DISCONNECT };

#define LINK_MS 40000u
#define ANSWER_MS 90000u                        /* phones ask their owner before they take a file */
#define CLIENT_MS 30000u                        /* the program stopped feeding or taking */
#define WAIT_MS 180000u                         /* how long a program waits for someone to send */

static uint64_t now(struct bt_stack *s) { return s->port.now_ms(s->port.context); }
static void rearm(struct bt_stack *s, uint32_t ms) { s->opp.deadline = now(s) + ms; }

static int active(const struct bt_opp *o)
{
    return o->state == BT_FILE_CONNECTING || o->state == BT_FILE_SENDING || o->state == BT_FILE_WAITING ||
           o->state == BT_FILE_RECEIVING;
}

static void finished(struct bt_stack *s, int error)
{
    struct bt_opp *o = &s->opp;
    o->state = error ? BT_FILE_FAILED : BT_FILE_DONE;
    o->error = error;
    o->step = STEP_NONE;
    o->tx_length = o->tx_offset = 0;
    o->rx_length = 0;
    o->reply_due = 0;
    if (error) { o->head = o->count = 0; bt_rfcomm_close(s, RF_OPP); }
    bt_changed(s);
}

int bt_obex_listening(const struct bt_stack *s) { return s->opp.state == BT_FILE_WAITING; }

/* ---------------------------------------------------------------- packets out */
static void pump_out(struct bt_stack *s)
{
    struct bt_opp *o = &s->opp;
    while (o->tx_offset < o->tx_length) {
        const uint16_t n = bt_rfcomm_write(s, RF_OPP, o->tx + o->tx_offset, (uint16_t)(o->tx_length - o->tx_offset));
        if (!n) return;
        o->tx_offset = (uint16_t)(o->tx_offset + n);
    }
}

static void send_packet(struct bt_stack *s, uint8_t code, uint16_t length)
{
    struct bt_opp *o = &s->opp;
    o->tx[0] = code;
    wr16be(o->tx + 1, length);
    o->tx_length = length;
    o->tx_offset = 0;
    pump_out(s);
}

static void connect_packet(struct bt_stack *s, uint8_t code)
{
    uint8_t *t = s->opp.tx;
    t[3] = 0x10; t[4] = 0;                        /* OBEX 1.0 */
    wr16be(t + 5, BT_OBEX_MAX);
    send_packet(s, code, 7);
}

static uint32_t take(struct bt_opp *o, uint8_t *out, uint32_t n)
{
    uint32_t i;
    if (n > o->count) n = o->count;
    for (i = 0; i < n; ++i) out[i] = o->data[(o->head + i) % BT_FILE_BUFFER];
    o->head = (o->head + n) % BT_FILE_BUFFER;
    o->count -= n;
    return n;
}

static uint32_t give(struct bt_opp *o, const uint8_t *in, uint32_t n)
{
    uint32_t i;
    if (n > BT_FILE_BUFFER - o->count) n = BT_FILE_BUFFER - o->count;
    for (i = 0; i < n; ++i) o->data[(o->head + o->count + i) % BT_FILE_BUFFER] = in[i];
    o->count += n;
    return n;
}

/* The file name as UTF-16BE with its terminating zero; characters beyond the buffer are left out. */
static uint16_t name_header(const char *name, uint8_t *out, uint16_t room)
{
    const uint8_t *p = (const uint8_t *)name;
    uint16_t at = 3;
    while (*p && at + 6u <= room) {
        uint32_t c = *p++, more = 0;
        if (c >= 0xF0) { c &= 7; more = 3; }
        else if (c >= 0xE0) { c &= 15; more = 2; }
        else if (c >= 0xC0) { c &= 31; more = 1; }
        else if (c >= 0x80) c = '_';
        while (more-- && (*p & 0xC0) == 0x80) c = (c << 6) | (*p++ & 0x3F);
        if (c > 0xFFFF) {
            c -= 0x10000;
            wr16be(out + at, (uint16_t)(0xD800 | (c >> 10))); at = (uint16_t)(at + 2);
            c = 0xDC00 | (c & 0x3FF);
        }
        wr16be(out + at, (uint16_t)c); at = (uint16_t)(at + 2);
    }
    wr16be(out + at, 0); at = (uint16_t)(at + 2);
    out[0] = HI_NAME;
    wr16be(out + 1, at);
    return at;
}

/* The next piece of the file, once the program has delivered enough of it for a whole packet. */
static void put_next(struct bt_stack *s)
{
    struct bt_opp *o = &s->opp;
    uint8_t *t = o->tx;
    uint16_t at = 3;
    uint64_t left = o->size - o->done;
    uint32_t room, n;
    if (o->step != STEP_PUT || o->waiting || o->tx_offset < o->tx_length) return;
    if (!o->started) {
        at = (uint16_t)(at + name_header(o->name, t + at, (uint16_t)(o->peer_max / 2)));
        if (o->size <= 0xFFFFFFFFu) {
            t[at] = HI_LENGTH;
            wr16be(t + at + 1, (uint16_t)(o->size >> 16));
            wr16be(t + at + 3, (uint16_t)o->size);
            at = (uint16_t)(at + 5);
        }
    }
    room = (uint32_t)o->peer_max - at - 3u;
    if (room > o->count && o->count < left) return;                  /* wait for the program */
    n = take(o, t + at + 3, room < left ? room : (uint32_t)left);
    o->started = 1;
    o->sent = n;
    o->waiting = 1;
    o->final = n == left;
    t[at] = o->final ? HI_END_OF_BODY : HI_BODY;
    wr16be(t + at + 1, (uint16_t)(n + 3));
    rearm(s, ANSWER_MS);
    send_packet(s, o->final ? OP_PUT_FINAL : OP_PUT, (uint16_t)(at + 3 + n));
}

/* ---------------------------------------------------------------- packets in */
static void answer(struct bt_stack *s, uint8_t code) { send_packet(s, code, 3); }

/* A received packet is acknowledged once the program has made room: all of it for the last one. */
static void reply_when_ready(struct bt_stack *s)
{
    struct bt_opp *o = &s->opp;
    const uint8_t code = o->reply_due;
    if (!code || o->tx_offset < o->tx_length) return;
    if (code == RSP_SUCCESS ? o->count != 0 : BT_FILE_BUFFER - o->count < BT_OBEX_MAX) return;
    o->reply_due = 0;
    answer(s, code);
    if (code == RSP_SUCCESS) finished(s, 0);
}

/* Windows takes these names, with any extension, for devices. */
static int device_name(const char *name)
{
    static const char names[][5] = { "con", "prn", "aux", "nul", "com#", "lpt#" };
    unsigned i, k;
    for (i = 0; i < sizeof names / sizeof names[0]; ++i) {
        for (k = 0; names[i][k]; ++k) {
            const char c = name[k] >= 'A' && name[k] <= 'Z' ? (char)(name[k] + 32) : name[k];
            if (names[i][k] == '#' ? c < '0' || c > '9' : c != names[i][k]) break;
        }
        if (!names[i][k] && (!name[k] || name[k] == '.')) return 1;
    }
    return 0;
}

/* Only the last path component, without control characters or characters Windows file names may not have. */
static void take_name(struct bt_opp *o, const uint8_t *p, uint32_t n)
{
    uint32_t i;
    size_t at = 0;
    for (i = 0; i + 2 <= n; i += 2) {
        uint32_t c = rd16be(p + i);
        if (!c) break;
        if (c >= 0xD800 && c < 0xDC00 && i + 4 <= n && rd16be(p + i + 2) >= 0xDC00 && rd16be(p + i + 2) < 0xE000) {
            c = 0x10000 + ((c - 0xD800) << 10) + (rd16be(p + i + 2) - 0xDC00u);
            i += 2;
        }
        if (c == '/' || c == '\\') { at = 0; continue; }
        if (c < 32 || c == 127 || c == ':' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|' ||
            (c >= 0xD800 && c < 0xE000) || (c >= 0x202A && c <= 0x202E) || (c >= 0x2066 && c <= 0x2069))
            c = '_';                                  /* the last two ranges reorder text: "txt.exe" tricks */
        if (at + 5 > sizeof o->name) break;
        if (c < 0x80) o->name[at++] = (char)c;
        else if (c < 0x800) {
            o->name[at++] = (char)(0xC0 | (c >> 6));
            o->name[at++] = (char)(0x80 | (c & 0x3F));
        } else if (c < 0x10000) {
            o->name[at++] = (char)(0xE0 | (c >> 12));
            o->name[at++] = (char)(0x80 | ((c >> 6) & 0x3F));
            o->name[at++] = (char)(0x80 | (c & 0x3F));
        } else {
            o->name[at++] = (char)(0xF0 | (c >> 18));
            o->name[at++] = (char)(0x80 | ((c >> 12) & 0x3F));
            o->name[at++] = (char)(0x80 | ((c >> 6) & 0x3F));
            o->name[at++] = (char)(0x80 | (c & 0x3F));
        }
    }
    while (at && (o->name[at - 1] == '.' || o->name[at - 1] == ' ')) --at;
    o->name[at] = 0;
    if (device_name(o->name) && at + 2 <= sizeof o->name) {
        memmove(o->name + 1, o->name, at + 1);
        o->name[0] = '_';
    }
}

static void put(struct bt_stack *s, const uint8_t *p, uint16_t n, int final)
{
    struct bt_opp *o = &s->opp;
    uint16_t at = 3;
    int body = 0;
    if (o->state != BT_FILE_WAITING && o->state != BT_FILE_RECEIVING) { answer(s, RSP_FORBIDDEN); return; }
    while (at < n) {
        const uint8_t id = p[at];
        uint32_t size;
        const uint8_t *v;
        if ((id & 0xC0) == 0x80) size = 2;
        else if ((id & 0xC0) == 0xC0) size = 5;
        else {
            if (n - at < 3) break;
            size = rd16be(p + at + 1);
            if (size < 3) break;
        }
        if (size > (uint32_t)(n - at)) break;
        v = p + at + 3;
        if (id == HI_NAME && o->state == BT_FILE_WAITING) take_name(o, v, size - 3);
        else if (id == HI_LENGTH) o->size = ((uint32_t)rd16be(p + at + 1) << 16) | rd16be(p + at + 3);
        else if (id == HI_BODY || id == HI_END_OF_BODY) {
            body = 1;
            /* There is room: the previous packet was only acknowledged once there was. */
            if (give(o, v, size - 3) != size - 3) { answer(s, RSP_BAD_REQUEST); finished(s, BT_E_FAILED); return; }
        }
        at = (uint16_t)(at + size);
    }
    if (at != n) { answer(s, RSP_BAD_REQUEST); finished(s, BT_E_FAILED); return; }
    /* A last packet without any body asks to delete, which this is not for. */
    if (final && !body && o->state == BT_FILE_WAITING) { answer(s, RSP_FORBIDDEN); return; }
    if (!o->name[0]) memcpy(o->name, "received", 9);
    o->state = BT_FILE_RECEIVING;
    o->reply_due = final ? RSP_SUCCESS : RSP_CONTINUE;
    rearm(s, CLIENT_MS);
    reply_when_ready(s);
    bt_changed(s);
}

static void packet(struct bt_stack *s, const uint8_t *p, uint16_t n)
{
    struct bt_opp *o = &s->opp;
    const uint8_t code = p[0];
    if (o->sending) {
        switch (o->step) {
        case STEP_CONNECT:
            if (code != RSP_SUCCESS || n < 7) { finished(s, BT_E_REJECTED); return; }
            o->peer_max = rd16be(p + 5);
            if (o->peer_max > BT_OBEX_MAX) o->peer_max = BT_OBEX_MAX;
            if (o->peer_max < 255) o->peer_max = 255;
            o->step = STEP_PUT;
            o->state = BT_FILE_SENDING;
            rearm(s, CLIENT_MS);
            put_next(s);
            bt_changed(s);
            return;
        case STEP_PUT:
            if (!o->waiting || code != (o->final ? RSP_SUCCESS : RSP_CONTINUE)) { finished(s, BT_E_REJECTED); return; }
            o->waiting = 0;
            o->done += o->sent;
            rearm(s, CLIENT_MS);
            if (o->final) {
                o->step = STEP_DISCONNECT;
                send_packet(s, OP_DISCONNECT, 3);
            } else {
                put_next(s);
            }
            bt_changed(s);
            return;
        case STEP_DISCONNECT:
            finished(s, 0);
            bt_rfcomm_close(s, RF_OPP);
            return;
        default:
            return;
        }
    }
    switch (code) {
    case OP_CONNECT: connect_packet(s, RSP_SUCCESS); break;
    case OP_DISCONNECT: answer(s, RSP_SUCCESS); break;
    case OP_ABORT:
        answer(s, RSP_SUCCESS);
        if (o->state == BT_FILE_RECEIVING) finished(s, BT_E_REJECTED);
        break;
    case OP_PUT: case OP_PUT_FINAL:
        if (o->reply_due) { finished(s, BT_E_FAILED); return; }     /* did not wait for our answer */
        put(s, p, n, code == OP_PUT_FINAL);
        break;
    default: answer(s, RSP_NOT_IMPLEMENTED); break;
    }
}

void bt_obex_receive(struct bt_stack *s, const uint8_t *data, uint16_t n)
{
    struct bt_opp *o = &s->opp;
    while (n) {
        uint16_t need = 3, part;
        if (o->rx_length >= 3) need = rd16be(o->rx + 1);
        part = (uint16_t)(need - o->rx_length);
        if (part > n) part = n;
        memcpy(o->rx + o->rx_length, data, part);
        o->rx_length = (uint16_t)(o->rx_length + part);
        data += part;
        n = (uint16_t)(n - part);
        if (o->rx_length < 3) continue;
        need = rd16be(o->rx + 1);
        if (need < 3 || need > BT_OBEX_MAX) {
            if (active(o)) finished(s, BT_E_FAILED);
            bt_rfcomm_close(s, RF_OPP);
            return;
        }
        if (o->rx_length == need) {
            o->rx_length = 0;
            packet(s, o->rx, need);
            if (!bt_rfcomm_of(s, RF_OPP)) return;                   /* that packet ended the session */
        }
    }
}

/* ---------------------------------------------------------------- the channel underneath */
void bt_obex_up(struct bt_stack *s)
{
    struct bt_opp *o = &s->opp;
    o->rx_length = o->tx_length = o->tx_offset = 0;
    if (o->sending && o->step == STEP_RFCOMM) {
        o->step = STEP_CONNECT;
        rearm(s, ANSWER_MS);
        connect_packet(s, OP_CONNECT);
    }
}

void bt_obex_down(struct bt_stack *s)
{
    struct bt_opp *o = &s->opp;
    o->rx_length = o->tx_length = o->tx_offset = 0;
    o->reply_due = 0;
    if (o->sending && active(o) && o->step >= STEP_RFCOMM) finished(s, o->step == STEP_DISCONNECT ? 0 : BT_E_FAILED);
    else if (o->state == BT_FILE_RECEIVING) finished(s, BT_E_FAILED);
}

void bt_obex_channel(struct bt_stack *s, struct bt_link *l, uint8_t server_channel)
{
    struct bt_opp *o = &s->opp;
    if (o->step != STEP_SDP || !l->dev || memcmp(l->dev->addr.b, o->peer.b, 6)) return;
    if (!server_channel) { finished(s, BT_E_UNSUPPORTED); return; }      /* the device does not take files */
    o->step = STEP_RFCOMM;
    rearm(s, LINK_MS);
    if (bt_rfcomm_open(s, l, server_channel, RF_OPP) != BT_OK) finished(s, BT_E_BUSY);
}

void bt_obex_pump(struct bt_stack *s)
{
    pump_out(s);
    put_next(s);
    reply_when_ready(s);
}

void bt_obex_tick(struct bt_stack *s)
{
    struct bt_opp *o = &s->opp;
    if (!active(o)) {
        /* A session left open after a transfer is ended once the peer had its chance to end it. */
        if (bt_rfcomm_of(s, RF_OPP) && now(s) >= o->deadline) bt_rfcomm_close(s, RF_OPP);
        return;
    }
    if (now(s) >= o->deadline) { finished(s, BT_E_TIMEOUT); return; }
    if (o->sending && o->step == STEP_LINK) {
        struct bt_dev *d = bt_dev_find(s, o->peer.b, 0, 0);
        struct bt_link *l = d ? bt_link_of(s, d) : 0;
        if (!d || (!l && d->phase == DEV_IDLE)) { finished(s, d && d->last_error ? d->last_error : BT_E_FAILED); return; }
        if (l && l->encrypted && !s->sdp.stage) {
            o->step = STEP_SDP;
            bt_sdp_query_opp(s, l);
        }
    }
    bt_obex_pump(s);
}

/* ---------------------------------------------------------------- the program */
static void start(struct bt_stack *s, uint8_t state)
{
    struct bt_opp *o = &s->opp;
    bt_rfcomm_close(s, RF_OPP);
    o->state = state;
    o->error = 0;
    ++o->id;
    o->size = o->done = 0;
    o->name[0] = 0;
    o->head = o->count = 0;
    o->tx_length = o->tx_offset = o->rx_length = 0;
    o->waiting = o->final = o->started = o->reply_due = o->sending = 0;
    o->step = STEP_NONE;
    memset(&o->peer, 0, sizeof o->peer);
}

int bt_file_send(struct bt_stack *s, const struct bt_addr *a, const char *name, uint64_t size)
{
    struct bt_opp *o = &s->opp;
    size_t n;
    int r;
    if (s->adapter.state != BT_STATE_ON) return BT_E_NOT_READY;
    if (active(o)) return BT_E_BUSY;
    n = strlen(name);
    if (!n || n >= sizeof o->name || a->type != BT_ADDR_BREDR) return BT_E_INVALID;
    {
        const struct bt_dev *d = bt_dev_find(s, a->b, 0, 0);
        if (!d) return BT_E_NOT_FOUND;
        if (!d->bond.has_link_key) return BT_E_AUTH;                     /* pair first */
    }
    start(s, BT_FILE_CONNECTING);
    o->sending = 1;
    o->peer = *a;
    o->size = size;
    memcpy(o->name, name, n + 1);
    o->step = STEP_LINK;
    rearm(s, LINK_MS);
    r = bt_connect(s, a);
    if (r != BT_OK) { finished(s, r); return r; }
    bt_changed(s);
    return BT_OK;
}

int bt_file_receive(struct bt_stack *s)
{
    struct bt_opp *o = &s->opp;
    if (s->adapter.state != BT_STATE_ON) return BT_E_NOT_READY;
    if (active(o)) return BT_E_BUSY;
    /* A phone sending several files keeps its session: the next one goes the same way. */
    if (o->state == BT_FILE_DONE && !o->sending && bt_rfcomm_of(s, RF_OPP)) {
        o->state = BT_FILE_WAITING;
        ++o->id;
        o->size = o->done = 0;
        o->name[0] = 0;
    } else {
        start(s, BT_FILE_WAITING);
    }
    rearm(s, WAIT_MS);
    bt_changed(s);
    return BT_OK;
}

int bt_file_cancel(struct bt_stack *s)
{
    if (active(&s->opp)) finished(s, BT_E_REJECTED);
    return BT_OK;
}

uint32_t bt_file_write(struct bt_stack *s, const uint8_t *data, uint32_t length)
{
    struct bt_opp *o = &s->opp;
    uint64_t rest;
    if (!o->sending || !active(o)) return 0;
    rest = o->size - o->done - o->count - (o->waiting ? o->sent : 0);
    if (length > rest) length = (uint32_t)rest;
    length = give(o, data, length);
    if (length && o->step == STEP_PUT && !o->waiting) rearm(s, CLIENT_MS);
    put_next(s);
    return length;
}

uint32_t bt_file_read(struct bt_stack *s, uint8_t *data, uint32_t capacity)
{
    struct bt_opp *o = &s->opp;
    uint32_t n;
    if (o->sending || (o->state != BT_FILE_RECEIVING && o->state != BT_FILE_DONE)) return 0;
    n = take(o, data, capacity);
    o->done += n;
    if (n && o->state == BT_FILE_RECEIVING) rearm(s, CLIENT_MS);
    reply_when_ready(s);
    return n;
}

void bt_get_file(const struct bt_stack *s, struct bt_file_info *out)
{
    const struct bt_opp *o = &s->opp;
    const struct bt_rfcomm *r = bt_rfcomm_of((struct bt_stack *)s, RF_OPP);
    memset(out, 0, sizeof *out);
    out->state = o->state;
    out->id = o->id;
    out->error = o->error;
    out->size = o->size;
    out->done = o->done;
    out->buffered = o->count;
    out->sending = o->sending;
    if (o->sending) out->peer = o->peer;
    else if (r && r->link->dev) out->peer = r->link->dev->addr;
    memcpy(out->name, o->name, sizeof out->name);
}
