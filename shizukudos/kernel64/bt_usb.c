/* SPDX-License-Identifier: GPL-2.0-only
 * USB Bluetooth adapters (class E0/01/01, the HCI USB transport of the Bluetooth Core specification, volume 4 part
 * B) as a function class of the xHCI host: commands go out on the control pipe, events come in on the interrupt
 * pipe, ACL data on the bulk pipes, and a headset's voice (synchronous data) on the isochronous pipes of the adapter's
 * second interface, which are only open while a call or the microphone needs them. Nothing is parsed here beyond what
 * is needed to put packets back together (bt_sco.h for voice). Runs on the USB thread; only send() and sco() are
 * called from another one.
 *
 * Not handled: vendor firmware loading.
 */
#include "bt_usb.h"
#include "bt_sco.h"

#ifdef SHZ_STANDALONE
#include "k64.h"
#include "bthci.h"

#define TX_SLOTS 16u
#define TX_BYTES 1028u              /* an ACL header and the stack's largest fragment, or a command */
#define ACL_BYTES 2048u
#define EVENT_BYTES 257u
#define OUT_TIMEOUT_US 200000u
#define SCO_SLOTS 16u
#define SCO_BACKLOG 24u             /* frames waiting on the pipe: older voice is worth nothing */

struct packet {
    uint16_t length;
    uint8_t type;
    uint8_t data[TX_BYTES];
};
struct sco_packet {
    uint16_t length;
    uint8_t data[BT_SCO_PACKET_MAX];
};
struct assembly {
    uint32_t length;
    uint8_t data[ACL_BYTES];
};
static struct {
    struct xhcih_function *fn;                  /* NULL: no adapter */
    uint8_t event_in, acl_in, acl_out;
    kmutex_t lock;                              /* the transmit ring */
    struct packet tx[TX_SLOTS];
    unsigned head, count;
    struct assembly event, acl;
    struct xhcih_function *voice;               /* the isochronous interface; NULL: none */
    struct bt_sco_alt alt;
    int sco_want, sco_applied;                  /* the voice connection's handle, -1: none. want is under lock */
    int sco_open;                               /* the isochronous pipes are up */
    struct sco_packet sco_tx[SCO_SLOTS];
    unsigned sco_head, sco_count;
    struct bt_sco_gather voice_in;
} g;

static uint8_t endpoint_of(const struct xhcih_usb_interface *i, unsigned attributes, unsigned in)
{
    unsigned k;
    for (k = 0; k < i->endpoint_count; ++k)
        if ((i->endpoint[k].attributes & 3u) == attributes && (unsigned)(i->endpoint[k].address >> 7) == in)
            return i->endpoint[k].address;
    return 0;
}

static int hci_interface(const struct xhcih_usb_interface *i)
{
    return endpoint_of(i, 3u, 1u) && endpoint_of(i, 2u, 1u) && endpoint_of(i, 2u, 0u);
}

static int bt_claim(void *context, const struct xhcih_usb_id *id, const struct xhcih_usb_interface *i)
{
    unsigned k;
    (void)context; (void)id;
    if (i->klass != 0xe0u || i->subclass != 0x01u || i->protocol != 0x01u) return 0;
    if (hci_interface(i)) return 1;
    /* The isochronous interface of the same adapter has the same class codes but no interrupt or bulk pipe. */
    for (k = 0; k < i->endpoint_count; ++k)
        if ((i->endpoint[k].attributes & 3u) != 1u) return 0;
    return 1;
}

static int bt_send(void *context, uint8_t type, const uint8_t *data, uint32_t length)
{
    int rc = -1;
    (void)context;
    if (type == 3u) {                               /* voice has its own queue and is never worth waiting for */
        if (length < BT_SCO_HEADER || length > BT_SCO_PACKET_MAX) return -1;
        mutex_lock(&g.lock);
        if (g.fn && g.sco_want >= 0 && g.sco_count < SCO_SLOTS) {
            struct sco_packet *p = &g.sco_tx[(g.sco_head + g.sco_count) % SCO_SLOTS];
            p->length = (uint16_t)length;
            memcpy(p->data, data, length);
            ++g.sco_count;
            rc = 0;
        }
        mutex_unlock(&g.lock);
        return rc;
    }
    if (!length || length > TX_BYTES) return -1;
    mutex_lock(&g.lock);
    if (g.fn && g.count < TX_SLOTS) {
        struct packet *p = &g.tx[(g.head + g.count) % TX_SLOTS];
        p->type = type;
        p->length = (uint16_t)length;
        memcpy(p->data, data, length);
        ++g.count;
        rc = 0;
    }
    mutex_unlock(&g.lock);
    return rc;
}

/* Asks the USB thread to open (handle >= 0) or close (-1) the voice pipes. */
static int bt_sco(void *context, int handle)
{
    int rc = 0;
    (void)context;
    mutex_lock(&g.lock);
    if (handle >= 0 && (!g.fn || !g.voice || !g.alt.alternate || !xhcih_fn_same_device(g.fn, g.voice))) rc = -1;
    else {
        g.sco_want = handle;
        g.sco_head = g.sco_count = 0;
    }
    mutex_unlock(&g.lock);
    return rc;
}

static void voice_close(void)
{
    if (!g.voice) return;
    xhcih_fn_stream_close(g.voice);
    xhcih_fn_iso_close(g.voice);
    g.sco_open = 0;
}

static void voice_packet(void *context, const uint8_t *packet, uint32_t n)
{
    (void)context;
    k64_bt_adapter_packet(3u, packet, n);
}

static void voice_poll(void)
{
    static struct sco_packet p;
    int want;
    mutex_lock(&g.lock);
    want = g.sco_want;
    mutex_unlock(&g.lock);
    if (want != g.sco_applied) {
        voice_close();
        g.sco_applied = want;
        g.voice_in.length = 0;
        if (want >= 0) {
            if (xhcih_fn_iso_open(g.voice, g.alt.alternate, g.alt.out, g.alt.out_mps, g.alt.out_interval) ||
                xhcih_fn_stream_open(g.voice, g.alt.alternate, g.alt.in, g.alt.in_mps, 0, g.alt.in_mps,
                                     g.alt.in_interval)) {
                kprintf("K64 bluetooth: no voice pipes\n");
                voice_close();
            } else {
                g.sco_open = 1;
            }
        }
    }
    if (!g.sco_open) return;
    for (;;) {
        uint32_t at;
        mutex_lock(&g.lock);
        if (!g.sco_count) { mutex_unlock(&g.lock); break; }
        p = g.sco_tx[g.sco_head];
        g.sco_head = (g.sco_head + 1u) % SCO_SLOTS;
        --g.sco_count;
        mutex_unlock(&g.lock);
        if (xhcih_fn_iso_queued(g.voice) > SCO_BACKLOG) continue;
        for (at = 0; at < p.length; at += g.alt.out_mps) {
            const uint32_t n = p.length - at > g.alt.out_mps ? g.alt.out_mps : p.length - at;
            if (xhcih_fn_iso_write(g.voice, p.data + at, n)) break;
        }
    }
    if (xhcih_fn_iso_queued(g.voice)) (void)xhcih_fn_iso_start(g.voice);
}

static int voice_attach(struct xhcih_function *fn, const struct xhcih_usb_interface *i, const uint8_t *config,
                        uint32_t length)
{
    if (g.voice || (g.fn && !xhcih_fn_same_device(g.fn, fn))) return 1;
    bt_sco_find_alt(config, length, i->number, &g.alt);
    if (!g.alt.alternate) return 1;
    g.sco_open = 0;
    g.sco_applied = -1;
    g.voice = fn;
    return 0;
}

static int bt_attach(void *context, struct xhcih_function *fn, const struct xhcih_usb_id *id,
                     const struct xhcih_usb_interface *i, const uint8_t *config, uint32_t length)
{
    struct k64_bt_transport t;
    (void)context;
    if (!hci_interface(i)) return voice_attach(fn, i, config, length);
    if (g.fn) return 1;                         /* one adapter */
    g.event_in = endpoint_of(i, 3u, 1u);
    g.acl_in = endpoint_of(i, 2u, 1u);
    g.acl_out = endpoint_of(i, 2u, 0u);
    g.event.length = g.acl.length = 0;
    g.head = g.count = 0;
    g.sco_want = -1;
    g.sco_head = g.sco_count = 0;
    if (xhcih_fn_listen(fn, g.event_in) || xhcih_fn_listen(fn, g.acl_in)) return 1;
    g.fn = fn;
    memset(&t, 0, sizeof t);
    t.send = bt_send;
    t.sco = bt_sco;
    t.vendor = id->vendor;
    t.product = id->product;
    if (k64_bt_adapter_add(&t)) { g.fn = 0; return 1; }
    return 0;
}

/* Appends one transfer and delivers every complete packet. `header` bytes end with the payload length (1 byte for an
 * event, 2 for ACL data). A length that cannot be right drops what was gathered. */
static void gather(struct assembly *a, uint32_t limit, unsigned header, uint8_t type, const uint8_t *data, uint32_t n)
{
    if (n > limit - a->length) { a->length = 0; return; }
    memcpy(a->data + a->length, data, n);
    a->length += n;
    while (a->length >= header) {
        const uint32_t payload = header == 2u ? a->data[1] : (uint32_t)a->data[2] | ((uint32_t)a->data[3] << 8);
        const uint32_t total = header + payload;
        if (total > limit) { a->length = 0; return; }
        if (a->length < total) return;
        k64_bt_adapter_packet(type, a->data, total);
        a->length -= total;
        memmove(a->data, a->data + total, a->length);
    }
}

static void bt_data(void *context, struct xhcih_function *fn, uint8_t endpoint, const uint8_t *data, uint32_t length)
{
    (void)context;
    if (fn == g.voice && g.sco_open && endpoint == g.alt.in)
        bt_sco_gather_add(&g.voice_in, (uint16_t)g.sco_applied, data, length, voice_packet, 0);
    if (fn != g.fn) return;
    if (endpoint == g.event_in) gather(&g.event, EVENT_BYTES, 2u, 4u, data, length);
    else if (endpoint == g.acl_in) gather(&g.acl, ACL_BYTES, 4u, 2u, data, length);
}

static void bt_poll(void *context, struct xhcih_function *fn)
{
    static struct packet p;                     /* the USB thread's copy, so send() never waits for a transfer */
    unsigned budget;
    (void)context;
    if (fn == g.voice) voice_poll();
    if (fn != g.fn) return;
    for (budget = 0; budget < TX_SLOTS; ++budget) {
        uint32_t actual = 0;
        int rc;
        mutex_lock(&g.lock);
        if (!g.count) { mutex_unlock(&g.lock); break; }
        p = g.tx[g.head];
        g.head = (g.head + 1u) % TX_SLOTS;
        --g.count;
        mutex_unlock(&g.lock);
        if (p.type == 1u) rc = xhcih_fn_control(fn, 0x20u, 0, 0, 0, p.data, p.length, &actual);
        else rc = xhcih_fn_bulk(fn, g.acl_out, p.data, p.length, &actual, OUT_TIMEOUT_US);
        if (rc) kprintf("K64 bluetooth: USB %s failed (%d)\n", p.type == 1u ? "command" : "data", rc);
    }
    k64_bt_poll();
}

static void bt_detach(void *context, struct xhcih_function *fn)
{
    (void)context;
    if (fn == g.voice) {
        mutex_lock(&g.lock);
        g.voice = 0;
        g.sco_open = 0;
        g.sco_want = -1;
        mutex_unlock(&g.lock);
    }
    if (fn != g.fn) return;
    mutex_lock(&g.lock);
    g.fn = 0;
    g.count = 0;
    g.sco_want = -1;
    g.sco_count = 0;
    mutex_unlock(&g.lock);
    k64_bt_adapter_remove();
}

/* alternates: the voice interface has no usable endpoint until its alternate setting is selected. */
const struct xhcih_class k64_bt_usb_class = { "bluetooth", bt_claim, bt_attach, bt_data, bt_detach, bt_poll, 0, 1 };
#else  /* Supervisor profile: no USB host */
const struct xhcih_class k64_bt_usb_class = { "bluetooth", 0, 0, 0, 0, 0, 0, 0 };
#endif
