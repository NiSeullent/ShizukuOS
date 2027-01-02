/* SPDX-License-Identifier: GPL-2.0-only
 * RFCOMM (the serial-port layer over L2CAP PSM 3, a subset of TS 07.10), only as far as file transfer and hands-free
 * need it: one data channel per session, one session per link, credit based flow control. We open a session to send a
 * file or to reach a headset, or accept one while we wait for a file or for a headset. The bytes of the channel are
 * OBEX (bt_obex.c) or hands-free AT commands (bt_hfp.c). Frames are radio input: every length is checked before use,
 * and the L2CAP channel only exists on an encrypted link to a bonded device (bt_l2cap.c). */
#include "bt_int.h"

enum { F_SABM = 0x2F, F_UA = 0x63, F_DM = 0x0F, F_DISC = 0x43, F_UIH = 0xEF, F_PF = 0x10 };
/* Multiplexer control message types, as commands (the response clears bit 1). */
enum { M_PN = 0x83, M_MSC = 0xE3, M_RPN = 0x93, M_RLS = 0x53, M_TEST = 0x23, M_FCON = 0xA3, M_FCOFF = 0x63,
       M_NSC = 0x11 };
#define CREDITS 7u                              /* what the peer may send before we grant more */
#define FRAME_SIZE 990u
#define V24_SIGNALS 0x8Du                       /* ready to communicate, ready to receive, data valid */

static uint8_t fcs_of(const uint8_t *p, unsigned n)
{
    uint8_t crc = 0xFF;
    unsigned i;
    while (n--) {
        crc ^= *p++;
        for (i = 0; i < 8; ++i) crc = (uint8_t)((crc & 1) ? (crc >> 1) ^ 0xE0 : crc >> 1);
    }
    return (uint8_t)(0xFF - crc);
}

/* One frame. `credits` is sent when not negative (UIH only, sets the P/F bit). */
static int frame(struct bt_stack *s, struct bt_rfcomm *r, uint8_t dlci, uint8_t type, int command,
                 const uint8_t *data, uint16_t n, int credits)
{
    struct bt_chan *c = r->link ? bt_chan_find(s, r->link, OWN_RFCOMM) : 0;
    uint8_t f[FRAME_SIZE + 8];
    unsigned at = 2, header;
    /* Commands and data carry the initiator's C/R bit; responses carry the command's. */
    const unsigned cr = command ? r->initiator : !r->initiator;
    if (!c || n > FRAME_SIZE) return BT_E_NOT_READY;
    f[0] = (uint8_t)(0x01 | (cr << 1) | (dlci << 2));
    f[1] = (uint8_t)(type | (type != F_UIH || credits >= 0 ? F_PF : 0));
    if (n < 128) f[at++] = (uint8_t)((n << 1) | 1);
    else { f[at++] = (uint8_t)(n << 1); f[at++] = (uint8_t)(n >> 7); }
    header = at;
    if (credits >= 0) f[at++] = (uint8_t)credits;
    if (n) memcpy(f + at, data, n);
    at += n;
    f[at] = fcs_of(f, type == F_UIH ? 2 : header);
    return bt_l2cap_send(s, c, f, (uint16_t)(at + 1));
}

static struct bt_rfcomm *on_link(struct bt_stack *s, const struct bt_link *l)
{
    unsigned i;
    for (i = 0; i < BT_RFCOMM_SESSIONS; ++i)
        if (s->rfcomm[i].link == l) return &s->rfcomm[i];
    return 0;
}

struct bt_rfcomm *bt_rfcomm_of(struct bt_stack *s, uint8_t service)
{
    unsigned i;
    for (i = 0; i < BT_RFCOMM_SESSIONS; ++i)
        if (s->rfcomm[i].link && s->rfcomm[i].service == service) return &s->rfcomm[i];
    return 0;
}

static void up(struct bt_stack *s, const struct bt_rfcomm *r)
{
    if (r->service == RF_OPP) bt_obex_up(s);
    else if (r->service == RF_HFP) bt_hfp_up(s);
}

static void down(struct bt_stack *s, uint8_t service)
{
    if (service == RF_OPP) bt_obex_down(s);
    else if (service == RF_HFP) bt_hfp_down(s);
}

static void control(struct bt_stack *s, struct bt_rfcomm *r, uint8_t type, const uint8_t *value, uint8_t n)
{
    uint8_t m[2 + 16];
    if (n > 16) return;
    m[0] = type;
    m[1] = (uint8_t)((n << 1) | 1);
    if (n) memcpy(m + 2, value, n);
    (void)frame(s, r, 0, F_UIH, 1, m, (uint16_t)(2 + n), -1);
}

static void send_msc(struct bt_stack *s, struct bt_rfcomm *r)
{
    const uint8_t v[2] = { (uint8_t)(0x03 | (r->dlci << 2)), V24_SIGNALS };
    control(s, r, M_MSC, v, 2);
}

static void send_pn(struct bt_stack *s, struct bt_rfcomm *r, uint8_t type, uint8_t flow)
{
    uint8_t v[8] = { r->dlci, flow, 7, 0, 0, 0, 0, CREDITS };
    wr16(v + 4, r->frame_size);
    control(s, r, type, v, 8);
}

static void close_session(struct bt_stack *s, struct bt_rfcomm *r)
{
    struct bt_chan *c;
    if (!r || !r->link) return;
    c = bt_chan_find(s, r->link, OWN_RFCOMM);
    if (c && r->dlc == DLC_OPEN) (void)frame(s, r, r->dlci, F_DISC, 1, 0, 0, -1);
    if (c && r->mux) (void)frame(s, r, 0, F_DISC, 1, 0, 0, -1);
    memset(r, 0, sizeof *r);
    if (c) bt_l2cap_disconnect(s, c);
}

void bt_rfcomm_close(struct bt_stack *s, uint8_t service) { close_session(s, bt_rfcomm_of(s, service)); }

static struct bt_rfcomm *session(struct bt_stack *s, struct bt_link *l)
{
    struct bt_rfcomm *r;
    unsigned i;
    if (on_link(s, l)) return 0;                                   /* one multiplexer per link */
    for (i = 0; i < BT_RFCOMM_SESSIONS; ++i)
        if (!s->rfcomm[i].link) {
            r = &s->rfcomm[i];
            memset(r, 0, sizeof *r);
            r->link = l;
            return r;
        }
    return 0;
}

int bt_rfcomm_open(struct bt_stack *s, struct bt_link *l, uint8_t server_channel, uint8_t service)
{
    struct bt_rfcomm *r;
    if (bt_rfcomm_of(s, service) || !server_channel || server_channel > 30 || !(r = session(s, l))) return BT_E_BUSY;
    r->initiator = 1;
    r->service = service;
    r->dlci = (uint8_t)(server_channel << 1);
    if (!bt_l2cap_connect(s, l, PSM_RFCOMM, OWN_RFCOMM)) { memset(r, 0, sizeof *r); return BT_E_FULL; }
    return BT_OK;
}

/* Is there anything a device may open a session with us for? Which one it wants shows in the channel it asks for. */
int bt_rfcomm_accept(struct bt_stack *s, struct bt_link *l)
{
    const int file = bt_obex_listening(s) && !bt_rfcomm_of(s, RF_OPP), voice = bt_hfp_wants(s, l);
    if (!file && !voice) return 0;
    return session(s, l) != 0;
}

/* The device names a data channel: give the session to the service behind it, or refuse. */
static int assign(struct bt_stack *s, struct bt_rfcomm *r, uint8_t dlci)
{
    if (r->service) return dlci == r->dlci;
    if (dlci == BT_OPP_CHANNEL << 1 && bt_obex_listening(s) && !bt_rfcomm_of(s, RF_OPP)) r->service = RF_OPP;
    else if (dlci == BT_HFP_CHANNEL << 1 && !bt_rfcomm_of(s, RF_HFP) && bt_hfp_claim(s, r->link))
        r->service = RF_HFP;
    else return 0;
    r->dlci = dlci;
    return 1;
}

void bt_rfcomm_opened(struct bt_stack *s, struct bt_chan *c)
{
    struct bt_rfcomm *r = on_link(s, c->link);
    if (!r) return;
    r->frame_size = FRAME_SIZE;
    if (c->remote_mtu - 6u < r->frame_size) r->frame_size = (uint16_t)(c->remote_mtu - 6u);
    if (r->initiator) (void)frame(s, r, 0, F_SABM, 1, 0, 0, -1);
}

void bt_rfcomm_closed(struct bt_stack *s, struct bt_chan *c)
{
    struct bt_rfcomm *r = on_link(s, c->link);
    uint8_t service;
    if (!r) return;
    service = r->service;
    memset(r, 0, sizeof *r);
    down(s, service);
}

/* The data channel is usable once both ends have said how their lines stand. */
static void ready(struct bt_stack *s, struct bt_rfcomm *r)
{
    if (r->dlc != DLC_MSC) return;
    r->dlc = DLC_OPEN;
    up(s, r);
}

static void parameters(struct bt_stack *s, struct bt_rfcomm *r, const uint8_t *v, int command)
{
    const uint16_t size = rd16(v + 4);
    if (command) {
        if (r->initiator) return;
        if (r->dlc > DLC_PN || !assign(s, r, v[0] & 0x3F)) { (void)frame(s, r, v[0] & 0x3F, F_DM, 0, 0, 0, -1); return; }
        r->dlc = DLC_PN;
        r->cfc = (v[1] & 0xF0) == 0xF0;
        if (size >= 23 && size < r->frame_size) r->frame_size = size;
        r->tx_credits = (uint8_t)(r->cfc ? v[7] & 7 : 0);
        r->rx_credits = CREDITS;
        send_pn(s, r, M_PN & ~2, r->cfc ? 0xE0 : 0);
    } else {
        if (!r->initiator || r->dlc != DLC_PN || (v[0] & 0x3F) != r->dlci) return;
        r->cfc = (v[1] & 0xF0) == 0xE0;
        if (size >= 23 && size < r->frame_size) r->frame_size = size;
        r->tx_credits = (uint8_t)(r->cfc ? v[7] & 7 : 0);
        r->rx_credits = CREDITS;
        r->dlc = DLC_SABM;
        (void)frame(s, r, r->dlci, F_SABM, 1, 0, 0, -1);
    }
}

static void messages(struct bt_stack *s, struct bt_rfcomm *r, const uint8_t *p, uint16_t n)
{
    while (n >= 2 && r->link) {
        const uint8_t type = p[0], length = p[1] >> 1;
        const uint8_t *v = p + 2;
        const int command = (type & 2) != 0;
        if (!(p[1] & 1) || length > n - 2) return;
        switch (type | 2) {
        case M_PN:
            if (length == 8) parameters(s, r, v, command);
            break;
        case M_MSC:
            if (length < 2 || (v[0] >> 2) != r->dlci) break;
            if (command) control(s, r, M_MSC & ~2, v, length);
            ready(s, r);
            break;
        case M_RPN: case M_RLS: case M_TEST: case M_FCON: case M_FCOFF:
            if (command && length <= 16) control(s, r, (uint8_t)(type & ~2), v, length);
            break;
        case M_NSC | 2:
            break;
        default:
            if (command) control(s, r, M_NSC, &type, 1);
            break;
        }
        p += 2 + length;
        n = (uint16_t)(n - 2 - length);
    }
}

void bt_rfcomm_data(struct bt_stack *s, struct bt_chan *c, const uint8_t *p, uint16_t n)
{
    struct bt_rfcomm *r = on_link(s, c->link);
    uint8_t dlci, type, credits = 0;
    uint16_t length, header = 3;
    if (!r || n < 4) return;
    dlci = p[0] >> 2;
    type = p[1] & (uint8_t)~F_PF;
    length = p[2] >> 1;
    if (!(p[2] & 1)) { length |= (uint16_t)(p[3] << 7); header = 4; }
    if (type == F_UIH && (p[1] & F_PF) && dlci && r->cfc) credits = 1;
    if ((uint32_t)header + credits + length + 1u != n || fcs_of(p, type == F_UIH ? 2 : header) != p[n - 1]) return;

    switch (type) {
    case F_SABM:
        if (r->initiator) { (void)frame(s, r, dlci, F_DM, 0, 0, 0, -1); break; }
        if (!dlci) {
            r->mux = 1;
            (void)frame(s, r, 0, F_UA, 0, 0, 0, -1);
        } else if (r->mux && r->dlc <= DLC_PN && assign(s, r, dlci)) {
            r->dlc = DLC_MSC;
            (void)frame(s, r, dlci, F_UA, 0, 0, 0, -1);
            send_msc(s, r);
        } else {
            (void)frame(s, r, dlci, F_DM, 0, 0, 0, -1);
        }
        break;
    case F_UA:
        if (!dlci && r->initiator && !r->mux) {
            r->mux = 1;
            r->dlc = DLC_PN;
            send_pn(s, r, M_PN, 0xF0);
        } else if (dlci == r->dlci && r->dlc == DLC_SABM) {
            r->dlc = DLC_MSC;
            send_msc(s, r);
        }
        break;
    case F_DM: {
        const uint8_t service = r->service;
        close_session(s, r);
        down(s, service);
        break;
    }
    case F_DISC:
        (void)frame(s, r, dlci, F_UA, 0, 0, 0, -1);
        if (!dlci || dlci == r->dlci) {
            if (!dlci) r->mux = 0;
            r->dlc = DLC_CLOSED;
            down(s, r->service);
        }
        break;
    case F_UIH:
        if (!dlci) { messages(s, r, p + header, length); break; }
        if (dlci != r->dlci || r->dlc < DLC_MSC) break;
        ready(s, r);                                       /* a peer that sends data has its lines up */
        if (credits) {
            const unsigned total = (unsigned)r->tx_credits + p[header];
            r->tx_credits = (uint8_t)(total > 255 ? 255 : total);
        }
        if (length) {
            if (r->cfc) {
                if (r->rx_credits) --r->rx_credits;
                if (r->rx_credits <= 2 && frame(s, r, r->dlci, F_UIH, 1, 0, 0, CREDITS - r->rx_credits) == BT_OK)
                    r->rx_credits = CREDITS;
            }
            if (r->service == RF_OPP) bt_obex_receive(s, p + header + credits, length);
            else if (r->service == RF_HFP) bt_hfp_receive(s, p + header + credits, length);
        }
        if (r->link && r->service == RF_OPP) bt_obex_pump(s);
        else if (r->link && r->service == RF_HFP) bt_hfp_pump(s);
        break;
    default:
        break;
    }
}

/* Sends what fits in one frame; returns the bytes taken, 0 while the peer or the controller has no room. */
uint16_t bt_rfcomm_write(struct bt_stack *s, uint8_t service, const uint8_t *data, uint16_t n)
{
    struct bt_rfcomm *r = bt_rfcomm_of(s, service);
    if (!r || r->dlc != DLC_OPEN || (r->cfc && !r->tx_credits) || s->tx_count > BT_TXQ / 2) return 0;
    if (n > r->frame_size - 1u) n = (uint16_t)(r->frame_size - 1u);
    if (frame(s, r, r->dlci, F_UIH, 1, data, n, -1) != BT_OK) return 0;
    if (r->cfc) --r->tx_credits;
    return n;
}
