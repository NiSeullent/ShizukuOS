/* SPDX-License-Identifier: GPL-2.0-only
 * USB Bluetooth adapters (class E0/01/01, the HCI USB transport of the Bluetooth Core specification, volume 4 part
 * B) as a function class of the xHCI host: commands go out on the control pipe, events come in on the interrupt
 * pipe, ACL data on the bulk pipes. Nothing is parsed here beyond the two length fields needed to put packets back
 * together. Runs on the USB thread; only send() is called from another one.
 *
 * Not handled: isochronous audio (SCO, the headset microphone) and vendor firmware loading.
 */
#include "bt_usb.h"

#ifdef SHZ_STANDALONE
#include "k64.h"
#include "bthci.h"

#define TX_SLOTS 16u
#define TX_BYTES 1028u              /* an ACL header and the stack's largest fragment, or a command */
#define ACL_BYTES 2048u
#define EVENT_BYTES 257u
#define OUT_TIMEOUT_US 200000u

struct packet {
    uint16_t length;
    uint8_t type;
    uint8_t data[TX_BYTES];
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
} g;

static uint8_t endpoint_of(const struct xhcih_usb_interface *i, unsigned attributes, unsigned in)
{
    unsigned k;
    for (k = 0; k < i->endpoint_count; ++k)
        if ((i->endpoint[k].attributes & 3u) == attributes && (unsigned)(i->endpoint[k].address >> 7) == in)
            return i->endpoint[k].address;
    return 0;
}

static int bt_claim(void *context, const struct xhcih_usb_id *id, const struct xhcih_usb_interface *i)
{
    (void)context; (void)id;
    /* The isochronous interface of the same adapter has the same class codes but no interrupt or bulk pipe. */
    return i->klass == 0xe0u && i->subclass == 0x01u && i->protocol == 0x01u &&
           endpoint_of(i, 3u, 1u) && endpoint_of(i, 2u, 1u) && endpoint_of(i, 2u, 0u);
}

static int bt_send(void *context, uint8_t type, const uint8_t *data, uint32_t length)
{
    int rc = -1;
    (void)context;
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

static int bt_attach(void *context, struct xhcih_function *fn, const struct xhcih_usb_id *id,
                     const struct xhcih_usb_interface *i, const uint8_t *config, uint32_t length)
{
    struct k64_bt_transport t;
    (void)context; (void)config; (void)length;
    if (g.fn) return 1;                         /* one adapter */
    g.event_in = endpoint_of(i, 3u, 1u);
    g.acl_in = endpoint_of(i, 2u, 1u);
    g.acl_out = endpoint_of(i, 2u, 0u);
    g.event.length = g.acl.length = 0;
    g.head = g.count = 0;
    if (xhcih_fn_listen(fn, g.event_in) || xhcih_fn_listen(fn, g.acl_in)) return 1;
    g.fn = fn;
    memset(&t, 0, sizeof t);
    t.send = bt_send;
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
    if (fn != g.fn) return;
    if (endpoint == g.event_in) gather(&g.event, EVENT_BYTES, 2u, 4u, data, length);
    else if (endpoint == g.acl_in) gather(&g.acl, ACL_BYTES, 4u, 2u, data, length);
}

static void bt_poll(void *context, struct xhcih_function *fn)
{
    static struct packet p;                     /* the USB thread's copy, so send() never waits for a transfer */
    unsigned budget;
    (void)context;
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
    if (fn != g.fn) return;
    mutex_lock(&g.lock);
    g.fn = 0;
    g.count = 0;
    mutex_unlock(&g.lock);
    k64_bt_adapter_remove();
}

const struct xhcih_class k64_bt_usb_class = { "bluetooth", bt_claim, bt_attach, bt_data, bt_detach, bt_poll, 0, 0 };
#else  /* Supervisor profile: no USB host */
const struct xhcih_class k64_bt_usb_class = { "bluetooth", 0, 0, 0, 0, 0, 0, 0 };
#endif
