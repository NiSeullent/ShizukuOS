/* SPDX-License-Identifier: GPL-2.0-only
 * L2CAP basic mode: signalling on the BR/EDR and LE signalling channels, dynamic channels and fixed channel dispatch. */
#include "bt_int.h"

#define CID_SIGNAL 0x0001
#define CID_ATT 0x0004
#define CID_LE_SIGNAL 0x0005
#define CID_SMP 0x0006
#define PSM_SDP 0x0001
#define PSM_HID_CONTROL 0x0011
#define PSM_HID_INTERRUPT 0x0013
#define PSM_AVDTP 0x0019
#define CHAN_TIMEOUT_MS 15000u

enum { SIG_REJECT = 1, SIG_CONN_REQ, SIG_CONN_RSP, SIG_CONF_REQ, SIG_CONF_RSP, SIG_DISC_REQ, SIG_DISC_RSP,
       SIG_ECHO_REQ, SIG_ECHO_RSP, SIG_INFO_REQ, SIG_INFO_RSP, SIG_PARAM_REQ = 0x12, SIG_PARAM_RSP = 0x13 };

static uint64_t now(struct bt_stack *s) { return s->port.now_ms(s->port.context); }

static void signal_send(struct bt_stack *s, struct bt_link *l, uint8_t code, uint8_t ident, const void *data,
                        uint16_t length)
{
    uint8_t p[4 + 64];
    if (length > sizeof p - 4) return;
    p[0] = code; p[1] = ident; wr16(p + 2, length);
    if (length) memcpy(p + 4, data, length);
    (void)bt_acl_send(s, l, l->le ? CID_LE_SIGNAL : CID_SIGNAL, p, (uint16_t)(4 + length));
}

static uint8_t next_ident(struct bt_stack *s)
{
    if (!++s->next_ident) s->next_ident = 1;
    return s->next_ident;
}

static struct bt_chan *chan_alloc(struct bt_stack *s, struct bt_link *l)
{
    unsigned i;
    for (i = 0; i < BT_MAX_CHANNELS; ++i)
        if (s->chan[i].state == CH_FREE) {
            memset(&s->chan[i], 0, sizeof s->chan[i]);
            s->chan[i].link = l;
            s->chan[i].scid = (uint16_t)(0x40 + i);
            s->chan[i].remote_mtu = 672;
            return &s->chan[i];
        }
    return 0;
}

static struct bt_chan *chan_by_scid(struct bt_stack *s, struct bt_link *l, uint16_t scid)
{
    if (scid < 0x40 || scid >= 0x40 + BT_MAX_CHANNELS) return 0;
    if (s->chan[scid - 0x40].state == CH_FREE || s->chan[scid - 0x40].link != l) return 0;
    return &s->chan[scid - 0x40];
}

struct bt_chan *bt_chan_find(struct bt_stack *s, struct bt_link *l, uint8_t owner)
{
    unsigned i;
    for (i = 0; i < BT_MAX_CHANNELS; ++i)
        if (s->chan[i].state != CH_FREE && s->chan[i].link == l && s->chan[i].owner == owner) return &s->chan[i];
    return 0;
}

static void closed(struct bt_stack *s, struct bt_chan *c)
{
    const uint8_t owner = c->owner;
    c->state = CH_FREE;
    if (owner == OWN_SDP_CLIENT) bt_sdp_closed(s, c);
    else if (owner == OWN_HID_CONTROL || owner == OWN_HID_INTERRUPT) bt_hid_closed(s, c);
    else if (owner == OWN_AVDTP_SIGNAL || owner == OWN_AVDTP_MEDIA) bt_a2dp_closed(s, c);
    else if (owner == OWN_AVCTP) bt_avrcp_closed(s, c);
    else if (owner == OWN_RFCOMM) bt_rfcomm_closed(s, c);
}

static void send_config(struct bt_stack *s, struct bt_chan *c)
{
    uint8_t p[8];
    wr16(p, c->dcid); wr16(p + 2, 0);
    p[4] = 0x01; p[5] = 2; wr16(p + 6, BT_L2CAP_MTU);
    c->ident = next_ident(s);
    signal_send(s, c->link, SIG_CONF_REQ, c->ident, p, 8);
}

static void maybe_open(struct bt_stack *s, struct bt_chan *c)
{
    if (c->state != CH_CONFIG || !c->local_done || !c->remote_done) return;
    c->state = CH_OPEN;
    c->deadline = 0;
    if (c->owner == OWN_SDP_CLIENT) bt_sdp_open(s, c);
    else if (c->owner == OWN_HID_CONTROL || c->owner == OWN_HID_INTERRUPT) bt_hid_opened(s, c);
    else if (c->owner == OWN_AVDTP_SIGNAL || c->owner == OWN_AVDTP_MEDIA) bt_a2dp_opened(s, c);
    else if (c->owner == OWN_AVCTP) bt_avrcp_opened(s, c);
    else if (c->owner == OWN_RFCOMM) bt_rfcomm_opened(s, c);
}

struct bt_chan *bt_l2cap_connect(struct bt_stack *s, struct bt_link *l, uint16_t psm, uint8_t owner)
{
    uint8_t p[4];
    struct bt_chan *c = chan_alloc(s, l);
    if (!c) return 0;
    c->owner = owner;
    c->psm = psm;
    c->initiator = 1;
    c->state = CH_WAIT_CONNECT;
    c->deadline = now(s) + CHAN_TIMEOUT_MS;
    c->ident = next_ident(s);
    wr16(p, psm); wr16(p + 2, c->scid);
    signal_send(s, l, SIG_CONN_REQ, c->ident, p, 4);
    return c;
}

void bt_l2cap_disconnect(struct bt_stack *s, struct bt_chan *c)
{
    uint8_t p[4];
    if (c->state == CH_FREE || c->state == CH_WAIT_DISCONNECT) return;
    if (c->state == CH_WAIT_CONNECT || c->state == CH_WAIT_SECURITY) { closed(s, c); return; }
    c->state = CH_WAIT_DISCONNECT;
    c->deadline = now(s) + CHAN_TIMEOUT_MS;
    c->ident = next_ident(s);
    wr16(p, c->dcid); wr16(p + 2, c->scid);
    signal_send(s, c->link, SIG_DISC_REQ, c->ident, p, 4);
}

int bt_l2cap_send(struct bt_stack *s, struct bt_chan *c, const void *data, uint16_t length)
{
    if (c->state != CH_OPEN) return BT_E_NOT_READY;
    if (length > c->remote_mtu) return BT_E_INVALID;
    return bt_acl_send(s, c->link, c->dcid, data, length);
}

static void conn_response(struct bt_stack *s, struct bt_link *l, uint8_t ident, uint16_t dcid, uint16_t scid,
                          uint16_t result)
{
    uint8_t p[8];
    wr16(p, dcid); wr16(p + 2, scid); wr16(p + 4, result); wr16(p + 6, 0);
    signal_send(s, l, SIG_CONN_RSP, ident, p, 8);
}

/* HID channels carry keystrokes: only a bonded device on an encrypted link may open them. */
static int link_secure(const struct bt_link *l)
{
    return l->encrypted && l->key_size_ok && l->dev && l->dev->bond.has_link_key;
}

static void connect_request(struct bt_stack *s, struct bt_link *l, uint8_t ident, uint16_t psm, uint16_t dcid)
{
    struct bt_chan *c;
    uint8_t owner;
    if (dcid < 0x40) { conn_response(s, l, ident, 0, dcid, 6 /* invalid source CID */); return; }
    switch (psm) {
    case PSM_SDP: owner = OWN_SDP_SERVER; break;
    case PSM_HID_CONTROL: owner = OWN_HID_CONTROL; break;
    case PSM_HID_INTERRUPT: owner = OWN_HID_INTERRUPT; break;
    case PSM_AVCTP: owner = OWN_AVCTP; break;
    case PSM_RFCOMM: owner = OWN_RFCOMM; break;
    case PSM_AVDTP:                                          /* the first channel signals, the second carries audio */
        owner = bt_chan_find(s, l, OWN_AVDTP_SIGNAL) ? OWN_AVDTP_MEDIA : OWN_AVDTP_SIGNAL;
        break;
    default: conn_response(s, l, ident, 0, dcid, 2); return;
    }
    if (owner != OWN_SDP_SERVER) {
        if (!l->dev || !l->dev->bond.has_link_key) { conn_response(s, l, ident, 0, dcid, 3); return; }
        c = bt_chan_find(s, l, owner);
        /* Both ends may open the buttons' channel at once: ours still unanswered does not turn theirs away. */
        if (c && !(owner == OWN_AVCTP && c->state == CH_WAIT_CONNECT)) { conn_response(s, l, ident, 0, dcid, 4); return; }
        if ((owner == OWN_AVDTP_SIGNAL || owner == OWN_AVDTP_MEDIA) && !bt_a2dp_accept(s, l)) {
            conn_response(s, l, ident, 0, dcid, 4);
            return;
        }
        /* Only while a program waits for a file. */
        if (owner == OWN_RFCOMM && !bt_rfcomm_accept(s, l)) { conn_response(s, l, ident, 0, dcid, 4); return; }
    }
    c = chan_alloc(s, l);
    if (!c) { conn_response(s, l, ident, 0, dcid, 4); return; }
    c->owner = owner;
    c->psm = psm;
    c->dcid = dcid;
    c->ident = ident;
    c->deadline = now(s) + CHAN_TIMEOUT_MS;
    if (owner != OWN_SDP_SERVER && !link_secure(l)) {
        c->state = CH_WAIT_SECURITY;
        conn_response(s, l, ident, c->scid, dcid, 1 /* pending */);
        bt_classic_secure(s, l);
        return;
    }
    c->state = CH_CONFIG;
    conn_response(s, l, ident, c->scid, dcid, 0);
    send_config(s, c);
}

void bt_l2cap_security_changed(struct bt_stack *s, struct bt_link *l)
{
    unsigned i;
    for (i = 0; i < BT_MAX_CHANNELS; ++i) {
        struct bt_chan *c = &s->chan[i];
        if (c->state != CH_WAIT_SECURITY || c->link != l) continue;
        if (link_secure(l)) {
            c->state = CH_CONFIG;
            conn_response(s, l, c->ident, c->scid, c->dcid, 0);
            send_config(s, c);
        } else {
            conn_response(s, l, c->ident, c->scid, c->dcid, 3);
            closed(s, c);
        }
    }
}

static void config_request(struct bt_stack *s, struct bt_link *l, uint8_t ident, const uint8_t *p, uint16_t n)
{
    struct bt_chan *c;
    uint8_t rsp[17];
    uint16_t off = 4, result = 0, mtu;
    if (n < 4) return;
    c = chan_by_scid(s, l, rd16(p));
    if (!c || (c->state != CH_CONFIG && c->state != CH_OPEN)) {
        uint8_t rej[6];
        wr16(rej, 2 /* invalid CID */); wr16(rej + 2, rd16(p)); wr16(rej + 4, 0);
        signal_send(s, l, SIG_REJECT, ident, rej, 6);
        return;
    }
    mtu = c->remote_mtu;
    while (off + 2u <= n) {
        const uint8_t type = p[off] & 0x7f, len = p[off + 1];
        if ((uint32_t)off + 2u + len > n) return;
        if (type == 0x01 && len == 2) mtu = rd16(p + off + 2);
        else if (type == 0x04 && len >= 1 && p[off + 2] != 0) result = 1;     /* only basic mode */
        off = (uint16_t)(off + 2 + len);
    }
    if (mtu < 48) result = 1;
    wr16(rsp, c->dcid); wr16(rsp + 2, 0); wr16(rsp + 4, result);
    if (result) {
        rsp[6] = 0x04; rsp[7] = 9; memset(rsp + 8, 0, 9);                    /* propose basic mode */
        signal_send(s, l, SIG_CONF_RSP, ident, rsp, sizeof rsp);
        return;
    }
    c->remote_mtu = mtu;
    signal_send(s, l, SIG_CONF_RSP, ident, rsp, 6);
    if (p[2] & 1) return;                                                    /* continuation follows */
    c->remote_done = 1;
    maybe_open(s, c);
}

static void signalling(struct bt_stack *s, struct bt_link *l, const uint8_t *p, uint16_t n)
{
    while (n >= 4) {
        const uint8_t code = p[0], ident = p[1];
        const uint16_t len = rd16(p + 2);
        const uint8_t *d = p + 4;
        struct bt_chan *c;
        if (len > n - 4) return;
        p += 4u + len;
        n = (uint16_t)(n - 4 - len);
        if (l->le) {
            if (code == SIG_PARAM_REQ && len >= 8) {
                uint8_t r[2] = { 0, 0 };                        /* accept: HID devices ask for short intervals */
                uint8_t u[14];
                const uint16_t mn = rd16(d), mx = rd16(d + 2), lat = rd16(d + 4), to = rd16(d + 6);
                const int ok = mn >= 6 && mn <= mx && mx <= 3200 && lat <= 499 && to >= 10 && to <= 3200 &&
                               (uint32_t)to * 4u > (uint32_t)(lat + 1) * mx;
                r[0] = !ok;
                signal_send(s, l, SIG_PARAM_RSP, ident, r, 2);
                if (ok) {
                    wr16(u, l->handle); wr16(u + 2, mn); wr16(u + 4, mx); wr16(u + 6, lat); wr16(u + 8, to);
                    wr16(u + 10, 0); wr16(u + 12, 0);
                    bt_cmd(s, 0x2013, u, 14);
                }
            } else if (code != SIG_REJECT && code != SIG_PARAM_RSP) {
                uint8_t rej[2] = { 0, 0 };
                signal_send(s, l, SIG_REJECT, ident, rej, 2);
            }
            continue;
        }
        switch (code) {
        case SIG_CONN_REQ:
            if (len >= 4) connect_request(s, l, ident, rd16(d), rd16(d + 2));
            break;
        case SIG_CONN_RSP:
            if (len < 8) break;
            c = chan_by_scid(s, l, rd16(d + 2));
            if (!c || c->state != CH_WAIT_CONNECT || ident != c->ident) break;
            if (rd16(d + 4) == 1) break;                                     /* pending */
            if (rd16(d + 4) || rd16(d) < 0x40) { closed(s, c); break; }
            c->dcid = rd16(d);
            c->state = CH_CONFIG;
            send_config(s, c);
            break;
        case SIG_CONF_REQ:
            config_request(s, l, ident, d, len);
            break;
        case SIG_CONF_RSP:
            if (len < 6) break;
            c = chan_by_scid(s, l, rd16(d));
            if (!c || c->state != CH_CONFIG) break;
            if (rd16(d + 4) == 4) break;                                     /* pending */
            if (rd16(d + 4)) { bt_l2cap_disconnect(s, c); break; }
            c->local_done = 1;
            maybe_open(s, c);
            break;
        case SIG_DISC_REQ:
            if (len < 4) break;
            c = chan_by_scid(s, l, rd16(d));
            if (!c || c->dcid != rd16(d + 2)) {
                uint8_t rej[6];
                wr16(rej, 2); memcpy(rej + 2, d, 4);
                signal_send(s, l, SIG_REJECT, ident, rej, 6);
                break;
            }
            signal_send(s, l, SIG_DISC_RSP, ident, d, 4);
            closed(s, c);
            break;
        case SIG_DISC_RSP:
            if (len < 4) break;
            c = chan_by_scid(s, l, rd16(d + 2));
            if (c && c->state == CH_WAIT_DISCONNECT) closed(s, c);
            break;
        case SIG_ECHO_REQ:
            signal_send(s, l, SIG_ECHO_RSP, ident, 0, 0);
            break;
        case SIG_INFO_REQ: {
            uint8_t r[12];
            uint16_t type, m = 4;
            if (len < 2) break;
            type = rd16(d);
            wr16(r, type); wr16(r + 2, 0);
            if (type == 2) { memset(r + 4, 0, 4); r[4] = 0x80; m = 8; }       /* fixed channels supported */
            else if (type == 3) { memset(r + 4, 0, 8); r[4] = 0x02; m = 12; } /* signalling only */
            else wr16(r + 2, 1);
            signal_send(s, l, SIG_INFO_RSP, ident, r, m);
            break;
        }
        case SIG_ECHO_RSP: case SIG_INFO_RSP: case SIG_REJECT:
            break;
        default: {
            uint8_t rej[2] = { 0, 0 };                                       /* command not understood */
            signal_send(s, l, SIG_REJECT, ident, rej, 2);
            break;
        }
        }
    }
}

void bt_l2cap_receive(struct bt_stack *s, struct bt_link *l, const uint8_t *pdu, uint16_t n)
{
    uint16_t len, cid;
    struct bt_chan *c;
    if (n < 4) return;
    len = rd16(pdu);
    cid = rd16(pdu + 2);
    if (len != n - 4) return;
    pdu += 4;
    if (l->le) {
        if (cid == CID_LE_SIGNAL) signalling(s, l, pdu, len);
        else if (cid == CID_ATT) bt_le_att(s, l, pdu, len);
        else if (cid == CID_SMP) bt_le_smp(s, l, pdu, len);
        return;
    }
    if (cid == CID_SIGNAL) { signalling(s, l, pdu, len); return; }
    c = chan_by_scid(s, l, cid);
    if (!c || c->state != CH_OPEN || len > BT_L2CAP_MTU) return;
    if (c->owner == OWN_SDP_CLIENT) bt_sdp_data(s, c, pdu, len);
    else if (c->owner == OWN_SDP_SERVER) bt_sdp_server_data(s, c, pdu, len);
    else if (c->owner == OWN_HID_CONTROL || c->owner == OWN_HID_INTERRUPT) bt_hid_data(s, c, pdu, len);
    else if (c->owner == OWN_AVDTP_SIGNAL) bt_a2dp_signal(s, c, pdu, len);
    else if (c->owner == OWN_AVCTP) bt_avrcp_data(s, c, pdu, len);
    else if (c->owner == OWN_RFCOMM) bt_rfcomm_data(s, c, pdu, len);
}

void bt_l2cap_link_down(struct bt_stack *s, struct bt_link *l)
{
    unsigned i;
    for (i = 0; i < BT_MAX_CHANNELS; ++i)
        if (s->chan[i].state != CH_FREE && s->chan[i].link == l) closed(s, &s->chan[i]);
}

void bt_l2cap_tick(struct bt_stack *s)
{
    const uint64_t t = now(s);
    unsigned i;
    for (i = 0; i < BT_MAX_CHANNELS; ++i) {
        struct bt_chan *c = &s->chan[i];
        if (c->state != CH_FREE && c->deadline && t >= c->deadline) closed(s, c);
    }
}
