/* SPDX-License-Identifier: GPL-2.0-only
 * HCI layer: command queue and credits, ACL fragmentation and flow control, the device table, scanning and the public
 * entry points. */
#include "bt_int.h"

#define OP_INQUIRY              0x0401
#define OP_INQUIRY_CANCEL       0x0402
#define OP_DISCONNECT           0x0406
#define OP_CREATE_CANCEL        0x0408
#define OP_SET_EVENT_MASK       0x0C01
#define OP_RESET                0x0C03
#define OP_WRITE_LOCAL_NAME     0x0C13
#define OP_WRITE_PAGE_TIMEOUT   0x0C18
#define OP_WRITE_SCAN_ENABLE    0x0C1A
#define OP_WRITE_COD            0x0C24
#define OP_WRITE_INQUIRY_MODE   0x0C45
#define OP_WRITE_EIR            0x0C52
#define OP_WRITE_SSP_MODE       0x0C56
#define OP_WRITE_LE_HOST        0x0C6D
#define OP_WRITE_SC_HOST        0x0C7A
#define OP_WRITE_LINK_POLICY    0x080F
#define OP_READ_LOCAL_VERSION   0x1001
#define OP_READ_COMMANDS        0x1002
#define OP_READ_FEATURES        0x1003
#define OP_READ_BUFFER_SIZE     0x1005
#define OP_READ_BD_ADDR         0x1009
#define OP_LE_SET_EVENT_MASK    0x2001
#define OP_LE_READ_BUFFER_SIZE  0x2002
#define OP_LE_SCAN_PARAMS       0x200B
#define OP_LE_SCAN_ENABLE       0x200C
#define OP_LE_CREATE_CANCEL     0x200E

#define SCAN_MS 12000u

size_t bt_stack_size(void) { return sizeof(struct bt_stack); }

void bt_init(struct bt_stack *s, const struct bt_port *port, const char *local_name)
{
    size_t n = strlen(local_name);
    memset(s, 0, sizeof *s);
    s->port = *port;
    if (n >= sizeof s->local_name) n = sizeof s->local_name - 1;
    memcpy(s->local_name, local_name, n);
    memcpy(s->adapter.name, s->local_name, sizeof s->adapter.name);
    s->cmd_credits = 1;
}

void bt_changed(struct bt_stack *s) { if (s->port.changed) s->port.changed(s->port.context); }
static uint64_t now(struct bt_stack *s) { return s->port.now_ms(s->port.context); }

/* ---------------------------------------------------------------- commands */
static void cmd_pump(struct bt_stack *s)
{
    while (!s->cmd_waiting && s->cmd_credits && s->cmd_count) {
        struct bt_cmd *c = &s->cmdq[s->cmd_head];
        if (s->port.send(s->port.context, BT_PKT_CMD, c->data, c->length)) return;
        s->cmd_waiting = 1;
        s->cmd_waiting_opcode = c->opcode;
        s->cmd_deadline = now(s) + 3000u;
        s->cmd_head = (uint8_t)((s->cmd_head + 1) % BT_CMDQ);
        --s->cmd_count;
    }
}

void bt_cmd(struct bt_stack *s, uint16_t opcode, const void *params, uint8_t length)
{
    struct bt_cmd *c;
    if (s->cmd_count == BT_CMDQ) return;          /* only reachable if the controller stops answering */
    c = &s->cmdq[(s->cmd_head + s->cmd_count) % BT_CMDQ];
    c->opcode = opcode;
    c->length = (uint16_t)(3u + length);
    wr16(c->data, opcode);
    c->data[2] = length;
    if (length) memcpy(c->data + 3, params, length);
    ++s->cmd_count;
    cmd_pump(s);
}

void bt_cmd_bdaddr(struct bt_stack *s, uint16_t opcode, const uint8_t addr[6]) { bt_cmd(s, opcode, addr, 6); }

static void cmd8(struct bt_stack *s, uint16_t opcode, uint8_t v) { bt_cmd(s, opcode, &v, 1); }

/* ---------------------------------------------------------------- devices */
static int same6(const uint8_t *a, const uint8_t *b) { return !memcmp(a, b, 6); }

static int resolves(const struct bt_dev *d, const uint8_t addr[6])
{
    uint8_t hash[3];
    if (!d->bond.has_irk || (addr[5] & 0xc0) != 0x40) return 0;   /* resolvable private address */
    bt_smp_ah(d->bond.irk, addr + 3, hash);
    return !memcmp(hash, addr, 3);
}

struct bt_dev *bt_dev_find(struct bt_stack *s, const uint8_t addr[6], int le, int type)
{
    unsigned i;
    for (i = 0; i < BT_MAX_DEVICES; ++i) {
        struct bt_dev *d = &s->dev[i];
        if (!d->used || (d->addr.type != BT_ADDR_BREDR) != !!le) continue;
        if (!le) { if (same6(d->addr.b, addr)) return d; continue; }
        if (same6(d->addr.b, addr) && (type < 0 || d->addr.type == type)) return d;
        if (type == BT_ADDR_LE_RANDOM && resolves(d, addr)) return d;
        if (type == BT_ADDR_LE_RANDOM && d->rpa_valid && same6(d->rpa.b, addr)) return d;
    }
    return 0;
}

struct bt_dev *bt_dev_get(struct bt_stack *s, const uint8_t addr[6], int le, int type)
{
    struct bt_dev *d = bt_dev_find(s, addr, le, type), *oldest = 0;
    unsigned i;
    if (d) return d;
    for (i = 0; i < BT_MAX_DEVICES; ++i) {
        struct bt_dev *c = &s->dev[i];
        if (!c->used) { d = c; break; }
        if (!c->bond.has_link_key && !c->bond.has_ltk && c->phase == DEV_IDLE && !c->pairing && !c->want_connect &&
            c != s->le_target && c != s->name_target && !bt_link_of(s, c) && (!oldest || c->seen_ms < oldest->seen_ms))
            oldest = c;
    }
    if (!d) d = oldest;
    if (!d) return 0;
    if (s->prompt.kind && same6(s->prompt.addr.b, d->addr.b)) memset(&s->prompt, 0, sizeof s->prompt);
    memset(d, 0, sizeof *d);
    d->used = 1;
    memcpy(d->addr.b, addr, 6);
    d->addr.type = (uint8_t)(le ? type : BT_ADDR_BREDR);
    d->rssi = 127;
    return d;
}

static struct bt_dev *dev_by_addr(struct bt_stack *s, const struct bt_addr *a)
{
    unsigned i;
    for (i = 0; i < BT_MAX_DEVICES; ++i)
        if (s->dev[i].used && s->dev[i].addr.type == a->type && same6(s->dev[i].addr.b, a->b)) return &s->dev[i];
    return 0;
}

struct bt_link *bt_link_by_handle(struct bt_stack *s, uint16_t handle)
{
    unsigned i;
    for (i = 0; i < BT_MAX_LINKS; ++i)
        if (s->link[i].used && s->link[i].handle == handle) return &s->link[i];
    return 0;
}

struct bt_link *bt_link_of(struct bt_stack *s, const struct bt_dev *d)
{
    unsigned i;
    for (i = 0; i < BT_MAX_LINKS; ++i)
        if (s->link[i].used && s->link[i].dev == d) return &s->link[i];
    return 0;
}

void bt_link_drop(struct bt_stack *s, struct bt_link *l, uint8_t reason)
{
    uint8_t p[3];
    if (l->closing) return;
    l->closing = 1;
    wr16(p, l->handle); p[2] = reason;
    bt_cmd(s, OP_DISCONNECT, p, 3);
}

void bt_fail(struct bt_stack *s, struct bt_dev *d, int error)
{
    if (!d) return;
    d->last_error = error;
    d->pairing = 0;
    d->want_connect = 0;
    bt_prompt_clear(s, d);
    bt_changed(s);
}

void bt_prompt_set(struct bt_stack *s, uint32_t kind, const struct bt_dev *d, uint32_t number)
{
    s->prompt.kind = kind;
    s->prompt.number = number;
    s->prompt.serial = ++s->next_serial;
    s->prompt.addr = d->addr;
    s->prompt_deadline = now(s) + BT_PROMPT_TIMEOUT_MS;
    bt_changed(s);
}

void bt_prompt_clear(struct bt_stack *s, const struct bt_dev *d)
{
    if (s->prompt.kind && d && same6(s->prompt.addr.b, d->addr.b)) {
        memset(&s->prompt, 0, sizeof s->prompt);
        bt_changed(s);
    }
}

void bt_paired(struct bt_stack *s, struct bt_dev *d)
{
    d->pairing = 0;
    d->last_error = BT_OK;
    d->user_disconnected = 0;
    bt_prompt_clear(s, d);
    if (s->port.keys_changed) s->port.keys_changed(s->port.context);
    bt_changed(s);
    bt_scan_update(s);
}

/* ---------------------------------------------------------------- ACL */
static void tx_flush(struct bt_stack *s)
{
    while (s->tx_count) {
        struct bt_tx *t = &s->txq[s->tx_head];
        struct bt_link *l = bt_link_by_handle(s, t->handle);
        uint16_t *credits = (t->le && !s->le_shared) ? &s->le_credits : &s->acl_credits;
        const uint16_t mtu = (t->le && !s->le_shared) ? s->le_mtu : s->acl_mtu;
        uint8_t pkt[4 + BT_TX_PDU];
        uint16_t n, flags;
        if (!l || !mtu) goto pop;
        if (!*credits) return;
        n = (uint16_t)(t->length - t->offset);
        if (n > mtu) n = mtu;
        flags = t->offset ? 0x1000u : (t->le ? 0x0000u : 0x2000u);      /* PB: continuation / first */
        wr16(pkt, (uint16_t)(t->handle | flags));
        wr16(pkt + 2, n);
        memcpy(pkt + 4, t->data + t->offset, n);
        if (s->port.send(s->port.context, BT_PKT_ACL, pkt, 4u + n)) return;
        --*credits;
        ++l->in_flight;
        t->offset = (uint16_t)(t->offset + n);
        if (t->offset < t->length) continue;
    pop:
        s->tx_head = (uint8_t)((s->tx_head + 1) % BT_TXQ);
        --s->tx_count;
    }
}

int bt_acl_send(struct bt_stack *s, struct bt_link *l, uint16_t cid, const void *data, uint16_t length)
{
    struct bt_tx *t;
    if (length > BT_TX_PDU - 4 || s->tx_count == BT_TXQ) return BT_E_FULL;
    t = &s->txq[(s->tx_head + s->tx_count) % BT_TXQ];
    t->handle = l->handle;
    t->le = l->le;
    t->offset = 0;
    t->length = (uint16_t)(length + 4);
    wr16(t->data, length);
    wr16(t->data + 2, cid);
    memcpy(t->data + 4, data, length);
    ++s->tx_count;
    tx_flush(s);
    return BT_OK;
}

static void acl_receive(struct bt_stack *s, const uint8_t *p, uint32_t n)
{
    struct bt_link *l;
    uint16_t handle, len, pb;
    if (n < 4) return;
    handle = rd16(p) & 0x0fff;
    pb = (rd16(p) >> 12) & 3;
    len = rd16(p + 2);
    if (len > n - 4) return;
    l = bt_link_by_handle(s, handle);
    if (!l) return;
    p += 4;
    if (pb != 1) {                                        /* start of an L2CAP PDU */
        l->rx_len = l->rx_need = 0;
        if (len < 4) return;
        if ((uint32_t)rd16(p) + 4u > BT_RX_PDU) return;
        l->rx_need = (uint16_t)(rd16(p) + 4);
    } else if (!l->rx_need) {
        return;
    }
    if (len > (uint16_t)(l->rx_need - l->rx_len)) { l->rx_len = l->rx_need = 0; return; }
    memcpy(l->rx + l->rx_len, p, len);
    l->rx_len = (uint16_t)(l->rx_len + len);
    if (l->rx_len == l->rx_need) {
        const uint16_t total = l->rx_need;
        l->rx_len = l->rx_need = 0;
        bt_l2cap_receive(s, l, l->rx, total);
    }
}

/* ---------------------------------------------------------------- scanning */
static void le_scan_set(struct bt_stack *s, uint8_t mode)
{
    uint8_t p[7], en[2];
    if (!s->adapter.le_supported || mode == s->le_scan_active) return;
    if (s->le_scan_active) { en[0] = 0; en[1] = 0; bt_cmd(s, OP_LE_SCAN_ENABLE, en, 2); }
    if (mode) {
        p[0] = mode == 1;                                  /* active scan asks for names */
        wr16(p + 1, mode == 1 ? 0x0060 : 0x0800);          /* interval */
        wr16(p + 3, mode == 1 ? 0x0030 : 0x0050);          /* window */
        p[5] = 0;                                          /* own public address */
        p[6] = 0;
        bt_cmd(s, OP_LE_SCAN_PARAMS, p, 7);
        en[0] = 1; en[1] = mode == 1;                      /* filter duplicates while searching */
        bt_cmd(s, OP_LE_SCAN_ENABLE, en, 2);
    }
    s->le_scan_active = mode;
}

void bt_scan_update(struct bt_stack *s)
{
    uint8_t mode = 0;
    unsigned i;
    if (s->adapter.state != BT_STATE_ON) return;
    if (s->scanning) mode = 1;
    else
        for (i = 0; i < BT_MAX_DEVICES; ++i) {
            const struct bt_dev *d = &s->dev[i];
            if (d->used && d->addr.type != BT_ADDR_BREDR && d->bond.has_ltk && !d->user_disconnected &&
                !bt_link_of(s, d))
                mode = 2;                                  /* wait for a bonded device to advertise */
        }
    if (s->le_connecting) mode = 0;
    le_scan_set(s, mode);
}

/* ---------------------------------------------------------------- power */
static void drop_everything(struct bt_stack *s)
{
    unsigned i;
    for (i = 0; i < BT_MAX_LINKS; ++i)
        if (s->link[i].used) {
            bt_l2cap_link_down(s, &s->link[i]);
            bt_le_link_down(s, &s->link[i]);
            s->link[i].used = 0;
        }
    for (i = 0; i < BT_MAX_DEVICES; ++i) {
        s->dev[i].phase = DEV_IDLE;
        s->dev[i].pairing = s->dev[i].want_connect = s->dev[i].name_requested = 0;
    }
    memset(&s->prompt, 0, sizeof s->prompt);
    s->cmd_head = s->cmd_count = s->cmd_waiting = 0;
    s->cmd_credits = 1;
    s->tx_head = s->tx_count = 0;
    s->scanning = s->discoverable = s->inquiry_active = s->le_scan_active = s->le_connecting = 0;
    s->le_target = s->name_target = 0;
    s->sdp.stage = 0;
    s->sdp.link = 0;
    (void)bt_file_cancel(s);
    memset(s->rfcomm, 0, sizeof s->rfcomm);
    bt_hfp_reset(s);
}

int bt_power(struct bt_stack *s, int on)
{
    if (on) {
        if (s->adapter.state == BT_STATE_ON || s->adapter.state == BT_STATE_STARTING) return BT_OK;
        drop_everything(s);
        s->want_on = 1;
        s->adapter.state = BT_STATE_STARTING;
        bt_cmd(s, OP_RESET, 0, 0);
    } else {
        if (s->adapter.state == BT_STATE_OFF) return BT_OK;
        drop_everything(s);
        s->want_on = 0;
        s->adapter.state = BT_STATE_OFF;
        bt_cmd(s, OP_RESET, 0, 0);                         /* drops every link and stops the radio */
    }
    bt_changed(s);
    return BT_OK;
}

static void init_after_reset(struct bt_stack *s)
{
    static const uint8_t mask[8] = { 0xff, 0xff, 0xfb, 0xff, 0x07, 0xf8, 0xbf, 0x3d };
    uint8_t name[248], eir[241], cod[3] = { 0x04, 0x01, 0x10 };          /* computer, desktop; takes files */
    size_t n = strlen(s->local_name);
    bt_cmd(s, OP_READ_LOCAL_VERSION, 0, 0);
    bt_cmd(s, OP_READ_COMMANDS, 0, 0);
    bt_cmd(s, OP_READ_FEATURES, 0, 0);
    bt_cmd(s, OP_READ_BD_ADDR, 0, 0);
    bt_cmd(s, OP_READ_BUFFER_SIZE, 0, 0);
    bt_cmd(s, OP_SET_EVENT_MASK, mask, 8);
    cmd8(s, OP_WRITE_SSP_MODE, 1);
    cmd8(s, OP_WRITE_SC_HOST, 1);
    bt_cmd(s, OP_WRITE_COD, cod, 3);
    memset(name, 0, sizeof name);
    memcpy(name, s->local_name, n);
    bt_cmd(s, OP_WRITE_LOCAL_NAME, name, sizeof name);
    memset(eir, 0, sizeof eir);
    eir[1] = (uint8_t)(n + 1); eir[2] = 0x09;              /* FEC off; complete local name */
    memcpy(eir + 3, s->local_name, n);
    bt_cmd(s, OP_WRITE_EIR, eir, sizeof eir);
    cmd8(s, OP_WRITE_INQUIRY_MODE, 2);
    { uint8_t t[2] = { 0x00, 0x20 }; bt_cmd(s, OP_WRITE_PAGE_TIMEOUT, t, 2); }   /* 5.12 s */
    { uint8_t lp[2] = { 0x05, 0x00 }; bt_cmd(s, OP_WRITE_LINK_POLICY, lp, 2); }  /* role switch, sniff */
    cmd8(s, OP_WRITE_SCAN_ENABLE, 0x02);                   /* page scan: bonded devices can reconnect */
}

static void init_finish(struct bt_stack *s)
{
    unsigned i;
    s->adapter.state = BT_STATE_ON;
    s->adapter.le_supported = (s->features[4] & 0x40) != 0;
    if (!s->adapter.le_supported) s->le_shared = 1;
    for (i = 0; i < BT_MAX_DEVICES; ++i) {                  /* one reconnect attempt for classic bonds */
        struct bt_dev *d = &s->dev[i];
        if (d->used && d->addr.type == BT_ADDR_BREDR && d->bond.has_link_key) {
            d->want_connect = 1;
            d->user_disconnected = 0;
            d->retry_ms = now(s) + 500u;
        }
    }
    bt_scan_update(s);
    bt_changed(s);
}

static void command_done(struct bt_stack *s, uint16_t opcode, const uint8_t *r, uint8_t n)
{
    const uint8_t status = n ? r[0] : 0;
    switch (opcode) {
    case OP_RESET:
        if (s->adapter.state != BT_STATE_STARTING) break;
        if (status) { s->adapter.state = BT_STATE_FAILED; bt_changed(s); break; }
        init_after_reset(s);
        break;
    case OP_READ_LOCAL_VERSION:
        if (!status && n >= 9) { s->adapter.hci_version = r[1]; s->adapter.manufacturer = rd16(r + 5); }
        break;
    case OP_READ_COMMANDS:
        if (!status && n >= 65) memcpy(s->commands, r + 1, 64);
        break;
    case OP_READ_FEATURES:
        if (!status && n >= 9) {
            memcpy(s->features, r + 1, 8);
            if (s->features[4] & 0x40) {
                static const uint8_t le_mask[8] = { 0xff, 0x01, 0, 0, 0, 0, 0, 0 };
                uint8_t host[2] = { 1, 0 };
                bt_cmd(s, OP_WRITE_LE_HOST, host, 2);
                bt_cmd(s, OP_LE_SET_EVENT_MASK, le_mask, 8);
                bt_cmd(s, OP_LE_READ_BUFFER_SIZE, 0, 0);
            }
        }
        break;
    case OP_READ_BD_ADDR:
        if (!status && n >= 7) memcpy(s->adapter.address, r + 1, 6);
        break;
    case OP_READ_BUFFER_SIZE:
        if (!status && n >= 8) { s->acl_mtu = rd16(r + 1); s->acl_credits = rd16(r + 4); }
        break;
    case OP_LE_READ_BUFFER_SIZE:
        if (!status && n >= 4) {
            s->le_mtu = rd16(r + 1);
            s->le_credits = r[3];
            s->le_shared = !s->le_mtu || !s->le_credits;
        }
        break;
    default:
        bt_classic_command(s, opcode, r, n);
        break;
    }
}

/* ---------------------------------------------------------------- events */
static void disconnected(struct bt_stack *s, const uint8_t *p, uint8_t n)
{
    struct bt_link *l;
    struct bt_dev *d;
    if (n < 4 || p[0]) return;
    if (bt_hfp_disconnected(s, rd16(p + 1) & 0x0fff)) return;
    l = bt_link_by_handle(s, rd16(p + 1) & 0x0fff);
    if (!l) return;
    d = l->dev;
    l->closing = 1;                                  /* the link is gone: nothing below may ask to drop it again */
    bt_l2cap_link_down(s, l);
    bt_le_link_down(s, l);
    bt_hfp_link_down(s, l);
    if (l->le && !s->le_shared) s->le_credits = (uint16_t)(s->le_credits + l->in_flight);
    else s->acl_credits = (uint16_t)(s->acl_credits + l->in_flight);
    l->used = 0;
    if (s->sdp.link == l) { s->sdp.link = 0; s->sdp.stage = 0; }
    if (d) {
        d->phase = DEV_IDLE;
        if (d->pairing) bt_fail(s, d, BT_E_AUTH);
        d->want_connect = 0;
        bt_prompt_clear(s, d);
    }
    tx_flush(s);
    bt_scan_update(s);
    bt_changed(s);
}

static void event(struct bt_stack *s, const uint8_t *p, uint32_t n)
{
    uint8_t code, len;
    unsigned i;
    if (n < 2 || (uint32_t)p[1] + 2u > n) return;
    code = p[0]; len = p[1]; p += 2;
    switch (code) {
    case 0x0e:                                             /* Command Complete */
        if (len < 3) return;
        s->cmd_credits = p[0];
        if (s->cmd_waiting && rd16(p + 1) == s->cmd_waiting_opcode) {
            s->cmd_waiting = 0;
            command_done(s, rd16(p + 1), p + 3, (uint8_t)(len - 3));
        }
        cmd_pump(s);
        if (s->adapter.state == BT_STATE_STARTING && !s->cmd_waiting && !s->cmd_count && s->acl_mtu) init_finish(s);
        return;
    case 0x0f:                                             /* Command Status */
        if (len < 4) return;
        s->cmd_credits = p[1];
        if (s->cmd_waiting && rd16(p + 2) == s->cmd_waiting_opcode) {
            s->cmd_waiting = 0;
            if (p[0]) {                                     /* refused: undo what was waiting for its event */
                const uint16_t op = rd16(p + 2);
                if (op == 0x200D) {                         /* LE Create Connection */
                    s->le_connecting = 0;
                    if (s->le_target) { s->le_target->phase = DEV_IDLE; bt_fail(s, s->le_target, BT_E_FAILED); }
                    s->le_target = 0;
                } else if (op == 0x0405) {                  /* Create Connection */
                    for (i = 0; i < BT_MAX_DEVICES; ++i)
                        if (s->dev[i].used && s->dev[i].addr.type == BT_ADDR_BREDR &&
                            s->dev[i].phase == DEV_CONNECTING) {
                            s->dev[i].phase = DEV_IDLE;
                            bt_fail(s, &s->dev[i], BT_E_FAILED);
                        }
                } else if (op == 0x0428 || op == 0x0429) {  /* Setup / Accept Synchronous Connection */
                    bt_hfp_command_failed(s);
                } else if (op == OP_INQUIRY) {
                    s->inquiry_active = 0;
                } else {
                    bt_le_event(s, 0, 0);                   /* key generation refused */
                }
            }
        }
        cmd_pump(s);
        return;
    case 0x13:                                             /* Number Of Completed Packets */
        if (!len || len < 1u + 4u * p[0]) return;
        for (i = 0; i < p[0]; ++i) {
            struct bt_link *l = bt_link_by_handle(s, rd16(p + 1 + 4 * i) & 0x0fff);
            uint16_t done = rd16(p + 3 + 4 * i);
            if (!l) continue;
            if (done > l->in_flight) done = l->in_flight;
            l->in_flight = (uint16_t)(l->in_flight - done);
            if (l->le && !s->le_shared) s->le_credits = (uint16_t)(s->le_credits + done);
            else s->acl_credits = (uint16_t)(s->acl_credits + done);
        }
        tx_flush(s);
        return;
    case 0x05:
        disconnected(s, p, len);
        return;
    case 0x3e:
        if (s->adapter.state == BT_STATE_ON) bt_le_event(s, p, len);
        return;
    case 0x08: case 0x30:                                  /* Encryption Change / Key Refresh */
        if (len >= 3) {
            struct bt_link *l = bt_link_by_handle(s, rd16(p + 1) & 0x0fff);
            if (l && l->le) {
                bt_le_encryption(s, l, !p[0] && (code == 0x30 || (len >= 4 && p[3])));
                return;
            }
        }
        break;
    default:
        break;
    }
    if (s->adapter.state == BT_STATE_ON) bt_classic_event(s, code, p, len);
}

void bt_receive(struct bt_stack *s, uint8_t type, const uint8_t *p, uint32_t n)
{
    if (s->adapter.state == BT_STATE_FAILED || !p) return;
    if (type == BT_PKT_EVT) event(s, p, n);
    else if (type == BT_PKT_ACL && s->adapter.state == BT_STATE_ON) acl_receive(s, p, n);
    else if (type == BT_PKT_SCO && s->adapter.state == BT_STATE_ON) bt_hfp_sco(s, p, n);
    cmd_pump(s);
}

/* ---------------------------------------------------------------- public operations */
int bt_scan(struct bt_stack *s, int on)
{
    unsigned i;
    if (s->adapter.state != BT_STATE_ON) return BT_E_NOT_READY;
    if (on) {
        if (!s->scanning) {
            for (i = 0; i < BT_MAX_DEVICES; ++i) s->dev[i].flags &= ~BT_DEV_SEEN;
            s->scanning = 1;
        }
        s->scan_deadline = now(s) + SCAN_MS;
        if (!s->inquiry_active) {
            const uint8_t inq[5] = { 0x33, 0x8b, 0x9e, 0x08, 0x00 };      /* GIAC, 10.24 s, unlimited */
            s->inquiry_active = 1;
            bt_cmd(s, OP_INQUIRY, inq, 5);
        }
    } else {
        if (s->inquiry_active) { s->inquiry_active = 0; bt_cmd(s, OP_INQUIRY_CANCEL, 0, 0); }
        s->scanning = 0;
    }
    bt_scan_update(s);
    bt_changed(s);
    return BT_OK;
}

int bt_set_discoverable(struct bt_stack *s, int on)
{
    if (s->adapter.state != BT_STATE_ON) return BT_E_NOT_READY;
    s->discoverable = on != 0;
    cmd8(s, OP_WRITE_SCAN_ENABLE, on ? 0x03 : 0x02);
    bt_changed(s);
    return BT_OK;
}

static int connect_dev(struct bt_stack *s, struct bt_dev *d)
{
    if (d->addr.type == BT_ADDR_BREDR) return bt_classic_connect(s, d);
    return bt_le_connect(s, d);
}

int bt_pair(struct bt_stack *s, const struct bt_addr *a)
{
    struct bt_dev *d;
    int r;
    if (s->adapter.state != BT_STATE_ON) return BT_E_NOT_READY;
    d = dev_by_addr(s, a);
    if (!d) return BT_E_NOT_FOUND;
    if (bt_link_of(s, d)) return (d->bond.has_link_key || d->bond.has_ltk) ? BT_OK : BT_E_BUSY;
    d->pairing = 1;
    d->want_connect = 1;
    d->user_disconnected = 0;
    d->last_error = BT_OK;
    d->deadline = now(s) + BT_PAIR_TIMEOUT_MS;
    r = connect_dev(s, d);
    bt_changed(s);
    return r == BT_E_BUSY ? BT_OK : r;                     /* the tick retries when the radio is free */
}

int bt_connect(struct bt_stack *s, const struct bt_addr *a)
{
    struct bt_dev *d;
    int r;
    if (s->adapter.state != BT_STATE_ON) return BT_E_NOT_READY;
    d = dev_by_addr(s, a);
    if (!d) return BT_E_NOT_FOUND;
    d->user_disconnected = 0;
    if (bt_link_of(s, d)) return BT_OK;
    if (!d->bond.has_link_key && !d->bond.has_ltk) return BT_E_AUTH;      /* pair first */
    d->want_connect = 1;
    d->last_error = BT_OK;
    d->deadline = now(s) + BT_CONNECT_TIMEOUT_MS;
    r = connect_dev(s, d);
    bt_scan_update(s);
    bt_changed(s);
    return r == BT_E_BUSY ? BT_OK : r;
}

int bt_disconnect(struct bt_stack *s, const struct bt_addr *a)
{
    struct bt_dev *d = dev_by_addr(s, a);
    struct bt_link *l;
    if (!d) return BT_E_NOT_FOUND;
    d->user_disconnected = 1;
    d->want_connect = d->pairing = 0;
    bt_prompt_clear(s, d);
    l = bt_link_of(s, d);
    if (l) bt_link_drop(s, l, 0x13);
    else if (s->le_target == d) bt_cmd(s, OP_LE_CREATE_CANCEL, 0, 0);
    else if (d->phase == DEV_CONNECTING && d->addr.type == BT_ADDR_BREDR) bt_cmd_bdaddr(s, OP_CREATE_CANCEL, d->addr.b);
    d->phase = DEV_IDLE;
    bt_scan_update(s);
    bt_changed(s);
    return BT_OK;
}

int bt_forget(struct bt_stack *s, const struct bt_addr *a)
{
    struct bt_dev *d = dev_by_addr(s, a);
    if (!d) return BT_E_NOT_FOUND;
    bt_disconnect(s, a);
    memset(&d->bond, 0, sizeof d->bond);
    d->flags &= ~BT_DEV_SEEN;
    d->rpa_valid = 0;
    if (s->port.keys_changed) s->port.keys_changed(s->port.context);
    bt_scan_update(s);
    bt_changed(s);
    return BT_OK;
}

int bt_answer(struct bt_stack *s, uint32_t serial, int accept, uint32_t passkey)
{
    struct bt_dev *d;
    struct bt_link *l;
    uint32_t kind;
    if (!s->prompt.kind || s->prompt.serial != serial) return BT_E_NOT_FOUND;
    if (accept && s->prompt.kind == BT_PROMPT_ENTER_PASSKEY && passkey > 999999u) return BT_E_INVALID;
    d = dev_by_addr(s, &s->prompt.addr);
    kind = s->prompt.kind;
    if (kind == BT_PROMPT_SHOW_PASSKEY && accept) return BT_OK;      /* answered on the other device */
    memset(&s->prompt, 0, sizeof s->prompt);
    bt_changed(s);
    if (!d) return BT_E_NOT_FOUND;
    l = bt_link_of(s, d);
    if (!accept) { d->pairing = 0; d->last_error = BT_E_REJECTED; }
    if (d->addr.type != BT_ADDR_BREDR) {
        if (l) bt_le_answer(s, l, accept, passkey);
        return BT_OK;
    }
    switch (kind) {
    case BT_PROMPT_CONFIRM_NUMBER:
    case BT_PROMPT_CONFIRM_PAIR:
        bt_cmd_bdaddr(s, accept ? 0x042C : 0x042D, d->addr.b);
        break;
    case BT_PROMPT_SHOW_PASSKEY:
        if (l) bt_link_drop(s, l, 0x13);
        break;
    case BT_PROMPT_ENTER_PASSKEY:
        if (accept) {
            uint8_t p[10];
            memcpy(p, d->addr.b, 6);
            p[6] = (uint8_t)passkey; p[7] = (uint8_t)(passkey >> 8);
            p[8] = (uint8_t)(passkey >> 16); p[9] = 0;
            bt_cmd(s, 0x042E, p, 10);
        } else {
            bt_cmd_bdaddr(s, 0x042F, d->addr.b);
        }
        break;
    default: break;
    }
    return BT_OK;
}

void bt_tick(struct bt_stack *s)
{
    const uint64_t t = now(s);
    unsigned i;
    if (s->cmd_waiting && t >= s->cmd_deadline) {
        s->cmd_waiting = 0;
        s->cmd_credits = 1;
        if (s->adapter.state == BT_STATE_STARTING) { s->adapter.state = BT_STATE_FAILED; bt_changed(s); }
    }
    cmd_pump(s);
    if (s->adapter.state != BT_STATE_ON) return;
    if (s->scanning && t >= s->scan_deadline) {
        if (s->inquiry_active) { s->inquiry_active = 0; bt_cmd(s, OP_INQUIRY_CANCEL, 0, 0); }
        s->scanning = 0;
        bt_scan_update(s);
        bt_changed(s);
    }
    if (s->prompt.kind && t >= s->prompt_deadline) (void)bt_answer(s, s->prompt.serial, 0, 0);
    for (i = 0; i < BT_MAX_DEVICES; ++i) {
        struct bt_dev *d = &s->dev[i];
        if (!d->used) continue;
        if (d->pairing && t >= d->deadline) {
            struct bt_link *l = bt_link_of(s, d);
            if (l) bt_link_drop(s, l, 0x13);
            else (void)bt_disconnect(s, &d->addr);
            bt_fail(s, d, BT_E_TIMEOUT);
        } else if (d->want_connect && !d->pairing && d->deadline && t >= d->deadline && d->phase == DEV_IDLE) {
            bt_fail(s, d, BT_E_TIMEOUT);
        } else if (d->want_connect && d->phase == DEV_IDLE && !bt_link_of(s, d) && t >= d->retry_ms) {
            if (connect_dev(s, d) == BT_E_BUSY) d->retry_ms = t + 500u;
        }
    }
    for (i = 0; i < BT_MAX_LINKS; ++i) {
        struct bt_link *l = &s->link[i];
        if (l->used && l->deadline && t >= l->deadline) {
            l->deadline = 0;
            bt_link_drop(s, l, 0x13);                       /* never became usable */
        }
    }
    bt_le_tick(s);
    bt_l2cap_tick(s);
    bt_a2dp_tick(s);
    bt_hfp_tick(s);
    bt_avrcp_tick(s);
    bt_obex_tick(s);
}

void bt_get_adapter(const struct bt_stack *s, struct bt_adapter_info *out)
{
    *out = s->adapter;
    out->scanning = s->scanning;
    out->discoverable = s->discoverable;
}

int bt_get_device(const struct bt_stack *s, uint32_t index, struct bt_device_info *out)
{
    unsigned i, j;
    for (i = 0; i < BT_MAX_DEVICES; ++i) {
        const struct bt_dev *d = &s->dev[i];
        const struct bt_link *l = 0;
        const int bonded = d->bond.has_link_key || d->bond.has_ltk;
        if (!d->used || (!bonded && !(d->flags & BT_DEV_SEEN) && !d->pairing)) continue;
        if (index--) continue;
        for (j = 0; j < BT_MAX_LINKS; ++j)
            if (s->link[j].used && s->link[j].dev == d) l = &s->link[j];
        memset(out, 0, sizeof *out);
        out->addr = d->addr;
        out->flags = (d->flags & (BT_DEV_SEEN | BT_DEV_HID | BT_DEV_AUDIO | BT_DEV_KEYBOARD | BT_DEV_POINTER |
                                  BT_DEV_GAMEPAD)) |
                     (bonded ? BT_DEV_BONDED : 0) | (d->addr.type != BT_ADDR_BREDR ? BT_DEV_LE : 0) |
                     (l ? BT_DEV_CONNECTED : 0) | (l && l->encrypted ? BT_DEV_ENCRYPTED : 0) |
                     (d->pairing || d->want_connect ? BT_DEV_BUSY : 0);
        out->cod = d->cod;
        out->appearance = d->appearance;
        out->rssi = d->rssi;
        memcpy(out->name, d->name, sizeof out->name);
        return BT_OK;
    }
    return BT_E_NOT_FOUND;
}

void bt_get_prompt(const struct bt_stack *s, struct bt_prompt *out) { *out = s->prompt; }

int bt_last_error(const struct bt_stack *s, const struct bt_addr *a)
{
    const struct bt_dev *d = dev_by_addr((struct bt_stack *)s, a);
    return d ? d->last_error : BT_E_NOT_FOUND;
}

/* ---------------------------------------------------------------- persistence
 * "SHZB" u16 version u16 count, then fixed-size little-endian records. */
#define REC 152u
size_t bt_keys_export(const struct bt_stack *s, uint8_t *out, size_t cap)
{
    size_t n = 8;
    uint16_t count = 0;
    unsigned i;
    if (cap < 8) return 0;
    for (i = 0; i < BT_MAX_DEVICES; ++i) {
        const struct bt_dev *d = &s->dev[i];
        const struct bt_bond *b = &d->bond;
        uint8_t *r;
        if (!d->used || (!b->has_link_key && !b->has_ltk)) continue;
        if (cap - n < REC) break;
        r = out + n;
        memset(r, 0, REC);
        memcpy(r, d->addr.b, 6); r[6] = d->addr.type;
        r[7] = (uint8_t)((b->has_link_key ? 1 : 0) | (b->has_ltk ? 2 : 0) | (b->has_irk ? 4 : 0) | (b->sc ? 8 : 0));
        r[8] = b->link_key_type; r[9] = b->key_size; r[10] = d->profiles;
        memcpy(r + 12, b->link_key, 16);
        memcpy(r + 28, b->ltk, 16);
        memcpy(r + 44, b->rand, 8);
        wr16(r + 52, b->ediv); wr16(r + 54, b->vendor); wr16(r + 56, b->product);
        memcpy(r + 58, b->irk, 16);
        r[74] = (uint8_t)d->cod; r[75] = (uint8_t)(d->cod >> 8); r[76] = (uint8_t)(d->cod >> 16);
        wr16(r + 78, d->appearance);
        memcpy(r + 80, d->name, BT_NAME_MAX);
        wr16(r + 144, (uint16_t)(d->flags & (BT_DEV_HID | BT_DEV_AUDIO | BT_DEV_KEYBOARD | BT_DEV_POINTER |
                                            BT_DEV_GAMEPAD)));
        n += REC;
        ++count;
    }
    memcpy(out, "SHZB", 4);
    wr16(out + 4, 1);
    wr16(out + 6, count);
    return n;
}

int bt_keys_import(struct bt_stack *s, const uint8_t *in, size_t n)
{
    unsigned i, count;
    if (!in || n < 8 || memcmp(in, "SHZB", 4) || rd16(in + 4) != 1) return BT_E_INVALID;
    count = rd16(in + 6);
    if (count > BT_MAX_DEVICES || n != 8u + (size_t)count * REC) return BT_E_INVALID;
    for (i = 0; i < count; ++i) {
        const uint8_t *r = in + 8 + i * REC;
        struct bt_dev *d;
        struct bt_bond *b;
        if (r[6] > BT_ADDR_LE_RANDOM || !(r[7] & 3)) return BT_E_INVALID;
        d = bt_dev_get(s, r, r[6] != BT_ADDR_BREDR, r[6]);
        if (!d) return BT_E_FULL;
        b = &d->bond;
        b->has_link_key = (r[7] & 1) != 0; b->has_ltk = (r[7] & 2) != 0;
        b->has_irk = (r[7] & 4) != 0; b->sc = (r[7] & 8) != 0;
        b->link_key_type = r[8]; b->key_size = r[9]; d->profiles = r[10];
        memcpy(b->link_key, r + 12, 16);
        memcpy(b->ltk, r + 28, 16);
        memcpy(b->rand, r + 44, 8);
        b->ediv = rd16(r + 52); b->vendor = rd16(r + 54); b->product = rd16(r + 56);
        memcpy(b->irk, r + 58, 16);
        d->cod = (uint32_t)r[74] | ((uint32_t)r[75] << 8) | ((uint32_t)r[76] << 16);
        d->appearance = rd16(r + 78);
        memcpy(d->name, r + 80, BT_NAME_MAX);
        d->name[BT_NAME_MAX - 1] = 0;
        d->flags = rd16(r + 144) & (BT_DEV_HID | BT_DEV_AUDIO | BT_DEV_KEYBOARD | BT_DEV_POINTER | BT_DEV_GAMEPAD);
    }
    return BT_OK;
}
