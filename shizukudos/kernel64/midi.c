/* SPDX-License-Identifier: GPL-2.0-only
 * MIDI ports of USB-MIDI 1.0 devices, served through the MIDI ops of NtShzSound (../abi/shz_audio.h).
 *
 * The USB thread owns the hardware: input packets arrive in data() and go to the queue of the program that has the
 * port open; output is queued per device by the caller and sent from poll(). One lock covers devices and handles. */
#include "midi.h"

#ifdef SHZ_STANDALONE
#include "proc_internal.h"
#include "../abi/shz_audio.h"
#include "../../drivers/xhci_usb/usb_midi.h"

#define DEVICES 4u
#define OPENS 16u
#define EVENTS 256u                     /* input waiting per open port */
#define PACKETS 1024u                   /* output waiting per device */
#define SEND_TIMEOUT_US 10000u
#define SEND_FAILURES 200u              /* a device that takes nothing this often loses what is queued */
#define STATUS_NOT_CONNECTED ((int32_t)0xC000009D)

typedef struct {
    struct xhcih_function *fn;          /* 0: free slot */
    uint32_t first_port, ports;         /* ids first_port .. first_port + ports - 1; index = cable */
    uint32_t in_cables, out_cables;
    uint16_t vendor, product;
    uint16_t name[SHZ_MIDI_NAME];
    uint8_t in, out;                    /* endpoint addresses; 0 none */
    uint16_t out_packet;                /* bytes per transfer */
    uint32_t head, count, failures;
    uint8_t (*queue)[4];                /* PACKETS entries; kept with the slot once taken */
} device_t;
typedef struct {
    int used;
    uint64_t handle;
    process_t *owner;
    kobject_t *object;
    uint32_t port, direction;
    struct shzum_encoder encoder;
    uint32_t head, count, dropped;
    shz_midi_event *events;             /* EVENTS entries, input ports only */
} open_t;

static kmutex_t g_lock;
static device_t g_dev[DEVICES];
static open_t g_open[OPENS];
static ksem_t g_input;                  /* posted when input or an unplug may wake a reader */
static uint64_t g_generation;
static uint32_t g_next_port = 1;
static uint8_t g_send[512];             /* USB thread only */

/* ---------------------------------------------------------------- lookups (g_lock held) */
static device_t *device_of(uint32_t port, uint32_t *cable)
{
    unsigned i;
    for (i = 0; i < DEVICES; ++i)
        if (g_dev[i].fn && port >= g_dev[i].first_port && port - g_dev[i].first_port < g_dev[i].ports) {
            *cable = port - g_dev[i].first_port;
            return &g_dev[i];
        }
    return 0;
}
static uint32_t directions(const device_t *d, uint32_t cable)
{
    return (cable < d->in_cables ? SHZ_MIDI_DIR_IN : 0u) | (cable < d->out_cables ? SHZ_MIDI_DIR_OUT : 0u);
}
static open_t *find_open(const process_t *p, uint64_t handle)
{
    unsigned i;
    for (i = 0; i < OPENS; ++i)
        if (g_open[i].used && g_open[i].handle == handle && g_open[i].owner == p) return &g_open[i];
    return 0;
}
static void release_open(open_t *o)
{
    if (o->object) ob_deref(o->object);
    if (o->events) kfree(o->events);
    memset(o, 0, sizeof *o);
}

/* ---------------------------------------------------------------- the system call */
static int32_t reply(process_t *cur, uint64_t uout, uint64_t out_len, uint64_t uret, const void *src, uint32_t n)
{
    if (!uout || out_len < n) {
        if (uret && copy_to_user(cur, uret, &n, 4)) return STATUS_ACCESS_VIOLATION;
        return STATUS_BUFFER_TOO_SMALL;
    }
    if (copy_to_user(cur, uout, src, n)) return STATUS_ACCESS_VIOLATION;
    if (uret && copy_to_user(cur, uret, &n, 4)) return STATUS_ACCESS_VIOLATION;
    return STATUS_SUCCESS;
}
static int32_t request(process_t *cur, uint64_t uin, uint32_t in_len, void *in, uint32_t want)
{
    if (in_len != want) return STATUS_INFO_LENGTH_MISMATCH;
    if (copy_from_user(cur, in, uin, want)) return STATUS_ACCESS_VIOLATION;
    return *(const uint32_t *)in == want ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}
static int32_t op_info(process_t *cur, const shz_midi_info_in *in, uint64_t uout, uint64_t out_len, uint64_t uret)
{
    shz_midi_info o;
    uint32_t i, cable, seen = 0;
    memset(&o, 0, sizeof o);
    o.size = sizeof o;
    mutex_lock(&g_lock);
    for (i = 0; i < DEVICES; ++i) {
        const device_t *d = &g_dev[i];
        if (!d->fn) continue;
        for (cable = 0; cable < d->ports; ++cable, ++seen) {
            uint32_t n = 0;
            if (seen != in->index) continue;
            o.port = d->first_port + cable;
            o.directions = directions(d, cable);
            o.vendor = d->vendor;
            o.product = d->product;
            while (n < SHZ_MIDI_NAME - 1u && d->name[n]) { o.name[n] = d->name[n]; ++n; }
            if (cable) {                                                    /* "name (2)" for the further cables */
                const uint32_t number = cable + 1u;
                if (n > SHZ_MIDI_NAME - 6u) n = SHZ_MIDI_NAME - 6u;
                o.name[n++] = ' '; o.name[n++] = '(';
                if (number >= 10u) o.name[n++] = (uint16_t)('0' + number / 10u);
                o.name[n++] = (uint16_t)('0' + number % 10u);
                o.name[n++] = ')'; o.name[n] = 0;
            }
        }
    }
    o.count = seen;
    mutex_unlock(&g_lock);
    return reply(cur, uout, out_len, uret, &o, sizeof o);
}
static int32_t op_open(process_t *cur, const shz_midi_open_in *in, uint64_t uout, uint64_t out_len, uint64_t uret)
{
    shz_midi_open_out o;
    open_t *slot = 0;
    device_t *d;
    uint32_t i, cable;
    int32_t s;
    if (in->reserved || (in->direction != SHZ_MIDI_DIR_IN && in->direction != SHZ_MIDI_DIR_OUT))
        return STATUS_INVALID_PARAMETER;
    mutex_lock(&g_lock);
    if (cur->teardown || cur->terminated || !cur->object) { s = STATUS_PROCESS_IS_TERMINATING; goto out; }
    d = device_of(in->port, &cable);
    if (!d || !(directions(d, cable) & in->direction)) { s = STATUS_NOT_CONNECTED; goto out; }
    for (i = 0; i < OPENS; ++i) {
        if (!g_open[i].used) { if (!slot) slot = &g_open[i]; continue; }
        if (g_open[i].port == in->port && g_open[i].direction == in->direction) { s = STATUS_DEVICE_BUSY; goto out; }
    }
    if (!slot) { s = STATUS_INSUFFICIENT_RESOURCES; goto out; }
    memset(slot, 0, sizeof *slot);
    if (in->direction == SHZ_MIDI_DIR_IN && !(slot->events = kmalloc(EVENTS * sizeof *slot->events))) {
        s = STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }
    slot->used = 1;
    slot->handle = (++g_generation << 8) | 0x4du;
    slot->owner = cur;
    slot->object = cur->object;
    ob_ref(slot->object);
    slot->port = in->port;
    slot->direction = in->direction;
    memset(&o, 0, sizeof o);
    o.size = sizeof o;
    o.handle = slot->handle;
    s = reply(cur, uout, out_len, uret, &o, sizeof o);
    if (s) release_open(slot);
out:
    mutex_unlock(&g_lock);
    return s;
}
static int32_t op_write(process_t *cur, const shz_midi_write_in *in, uint64_t uout, uint64_t out_len, uint64_t uret)
{
    shz_midi_write_out o = { sizeof o, 0 };
    uint8_t chunk[256];
    int32_t s = STATUS_SUCCESS;
    int full = 0;
    if (!in->data || !in->length || in->length > SHZ_SND_MAX_WRITE_BYTES) return STATUS_INVALID_PARAMETER;
    while (o.accepted < in->length && !full && !s) {
        const uint32_t n = in->length - o.accepted < sizeof chunk ? in->length - o.accepted : (uint32_t)sizeof chunk;
        uint32_t i, cable;
        open_t *h;
        device_t *d;
        if (copy_from_user(cur, chunk, in->data + o.accepted, n)) return STATUS_ACCESS_VIOLATION;
        mutex_lock(&g_lock);
        h = find_open(cur, in->handle);
        if (!h || h->direction != SHZ_MIDI_DIR_OUT) s = STATUS_INVALID_HANDLE;
        else if (!(d = device_of(h->port, &cable))) s = STATUS_NOT_CONNECTED;
        else for (i = 0; i < n; ++i) {
            if (d->count == PACKETS) { full = 1; break; }       /* one byte makes at most one packet */
            if (shzum_encode(&h->encoder, (uint8_t)cable, chunk[i], d->queue[(d->head + d->count) % PACKETS])) ++d->count;
            ++o.accepted;
        }
        mutex_unlock(&g_lock);
    }
    if (s && !o.accepted) return s;
    if (!o.accepted) return STATUS_DEVICE_BUSY;
    return reply(cur, uout, out_len, uret, &o, sizeof o);
}
static int32_t op_read(process_t *cur, const shz_midi_read_in *in, uint64_t uout, uint64_t out_len, uint64_t uret)
{
    shz_midi_read_out o;
    const uint64_t deadline = shz_time_ns() + (uint64_t)(in->timeout_ms > 60000u ? 60000u : in->timeout_ms) * 1000000u;
    uint32_t cable;
    int32_t s;
    if (!uout || out_len < sizeof o) return reply(cur, uout, out_len, uret, &o, sizeof o);     /* nothing is taken */
    for (;;) {
        open_t *h;
        uint64_t now;
        mutex_lock(&g_lock);
        h = find_open(cur, in->handle);
        if (!h || h->direction != SHZ_MIDI_DIR_IN) s = STATUS_INVALID_HANDLE;
        else if (h->count) {
            memset(&o, 0, sizeof o);
            o.size = sizeof o;
            while (o.count < SHZ_MIDI_EVENTS && h->count) {
                o.events[o.count++] = h->events[h->head];
                h->head = (h->head + 1u) % EVENTS;
                --h->count;
            }
            o.dropped = h->dropped;
            h->dropped = 0;
            mutex_unlock(&g_lock);
            return reply(cur, uout, out_len, uret, &o, sizeof o);
        }
        else if (!device_of(h->port, &cable)) s = STATUS_NOT_CONNECTED;
        else s = STATUS_SUCCESS;
        mutex_unlock(&g_lock);
        if (s) return s;
        now = shz_time_ns();
        if (now >= deadline || cur->teardown || cur->terminated) return STATUS_TIMEOUT;
        /* short slices: a dying process is not left waiting, and a post meant for another reader costs little */
        (void)sem_wait_timeout(&g_input, (deadline - now) / 1000000u < 5u ? 1u : 5u);
    }
}
int32_t k64_midi_call(process_t *cur, uint32_t op, uint64_t uin, uint32_t in_len, uint64_t uout, uint64_t out_len,
                      uint64_t uret)
{
    union {
        shz_midi_info_in info; shz_midi_open_in open; shz_midi_write_in write; shz_midi_read_in read;
        shz_snd_handle_in handle;
    } in;
    int32_t s;
    open_t *h;
    memset(&in, 0, sizeof in);
    switch (op) {
    case SHZ_SND_OP_MIDI_INFO:
        s = request(cur, uin, in_len, &in, sizeof in.info);
        return s ? s : op_info(cur, &in.info, uout, out_len, uret);
    case SHZ_SND_OP_MIDI_OPEN:
        s = request(cur, uin, in_len, &in, sizeof in.open);
        return s ? s : op_open(cur, &in.open, uout, out_len, uret);
    case SHZ_SND_OP_MIDI_CLOSE:
        if ((s = request(cur, uin, in_len, &in, sizeof in.handle)) != 0) return s;
        mutex_lock(&g_lock);
        h = find_open(cur, in.handle.handle);
        if (h) release_open(h);
        mutex_unlock(&g_lock);
        sem_post(&g_input);
        return h ? STATUS_SUCCESS : STATUS_INVALID_HANDLE;
    case SHZ_SND_OP_MIDI_WRITE:
        s = request(cur, uin, in_len, &in, sizeof in.write);
        return s ? s : op_write(cur, &in.write, uout, out_len, uret);
    case SHZ_SND_OP_MIDI_READ:
        s = request(cur, uin, in_len, &in, sizeof in.read);
        return s ? s : op_read(cur, &in.read, uout, out_len, uret);
    default: return STATUS_INVALID_PARAMETER;
    }
}
void midi_process_teardown(process_t *p)
{
    unsigned i;
    mutex_lock(&g_lock);
    for (i = 0; i < OPENS; ++i) if (g_open[i].used && g_open[i].owner == p) release_open(&g_open[i]);
    mutex_unlock(&g_lock);
}

/* ---------------------------------------------------------------- USB class (USB thread) */
static int claim(void *context, const struct xhcih_usb_id *id, const struct xhcih_usb_interface *intf)
{
    (void)context; (void)id;
    return intf->klass == 1u && intf->subclass == 3u;                   /* MIDIStreaming */
}
static void product_name(struct xhcih_function *fn, uint16_t out[SHZ_MIDI_NAME])
{
    static const char fallback[] = "USB MIDI device";
    uint8_t d[64];
    uint32_t got = 0, i = 0;
    if (!xhcih_fn_control(fn, 0x80, 6, 0x0100, 0, d, 18, &got) && got == 18u && d[15] &&
        !xhcih_fn_control(fn, 0x80, 6, (uint16_t)(0x0300u | d[15]), 0x0409, d, sizeof d, &got) && got >= 4u && d[1] == 3u)
        for (; i < SHZ_MIDI_NAME - 1u && 2u * i + 3u < got && 2u * i + 3u < d[0]; ++i)
            out[i] = (uint16_t)(d[2u + 2u * i] | (d[3u + 2u * i] << 8));
    if (!i) for (; fallback[i]; ++i) out[i] = (uint8_t)fallback[i];
    out[i] = 0;
}
static int attach(void *context, struct xhcih_function *fn, const struct xhcih_usb_id *id,
                  const struct xhcih_usb_interface *intf, const uint8_t *config, uint32_t length)
{
    device_t *d = 0;
    uint8_t (*queue)[4];
    uint16_t name[SHZ_MIDI_NAME];
    uint32_t i, in_cables = 0, out_cables = 0, out_packet = 0;
    uint8_t in = 0, out = 0;
    (void)context;
    for (i = 0; i < intf->endpoint_count; ++i) {
        const struct xhcih_usb_endpoint *e = &intf->endpoint[i];
        if ((e->attributes & 3u) < 2u || !e->max_packet || e->max_packet > 1024u) continue;
        if ((e->address & 0x80u) && !in) {
            in = e->address;
            in_cables = shzum_cables(config, length, intf->number, in);
        } else if (!(e->address & 0x80u) && !out) {
            out = e->address;
            out_cables = shzum_cables(config, length, intf->number, out);
            out_packet = e->max_packet < sizeof g_send ? e->max_packet & ~3u : (uint32_t)sizeof g_send;
        }
    }
    if (out && !out_packet) { out = 0; out_cables = 0; }
    if (!in && !out) return -1;
    for (i = 0; i < DEVICES; ++i) if (!g_dev[i].fn) { d = &g_dev[i]; break; }
    if (!d) return -1;
    queue = d->queue;
    if (!queue && !(queue = kmalloc(PACKETS * sizeof *queue))) return -1;
    d->queue = queue;
    if (in && xhcih_fn_listen(fn, in)) return -1;
    product_name(fn, name);
    mutex_lock(&g_lock);
    memset(d, 0, sizeof *d);
    d->queue = queue;
    memcpy(d->name, name, sizeof name);
    d->vendor = id->vendor;
    d->product = id->product;
    d->in = in;
    d->out = out;
    d->out_packet = (uint16_t)out_packet;
    d->in_cables = in_cables;
    d->out_cables = out_cables;
    d->ports = in_cables > out_cables ? in_cables : out_cables;
    d->first_port = g_next_port;
    g_next_port += d->ports;
    d->fn = fn;
    mutex_unlock(&g_lock);
    kprintf("K64 usb-midi: %04x:%04x, %u input and %u output port(s)\n", id->vendor, id->product, in_cables, out_cables);
    return 0;
}
static device_t *device_for(const struct xhcih_function *fn)
{
    unsigned i;
    for (i = 0; i < DEVICES; ++i) if (g_dev[i].fn == fn) return &g_dev[i];
    return 0;
}
static void data(void *context, struct xhcih_function *fn, uint8_t endpoint, const uint8_t *bytes, uint32_t length)
{
    const uint32_t now = (uint32_t)(shz_time_ns() / 1000000u);
    device_t *d;
    uint32_t pos, i;
    int posted = 0;
    (void)context;
    mutex_lock(&g_lock);
    d = device_for(fn);
    for (pos = 0; d && endpoint == d->in && pos + 4u <= length; pos += 4u) {
        shz_midi_event e = { now, 0, {0, 0, 0} };
        uint8_t cable;
        e.length = (uint8_t)shzum_decode(bytes + pos, &cable, e.data);
        if (!e.length || cable >= d->in_cables) continue;
        for (i = 0; i < OPENS; ++i) {
            open_t *h = &g_open[i];
            if (!h->used || h->direction != SHZ_MIDI_DIR_IN || h->port != d->first_port + cable) continue;
            if (h->count == EVENTS) { ++h->dropped; continue; }
            h->events[(h->head + h->count++) % EVENTS] = e;
            posted = 1;
        }
    }
    mutex_unlock(&g_lock);
    if (posted) sem_post(&g_input);
}
static void poll(void *context, struct xhcih_function *fn)
{
    device_t *d;
    uint32_t n, i, sent = 0;
    uint8_t out;
    int r;
    (void)context;
    mutex_lock(&g_lock);
    d = device_for(fn);
    if (!d || !d->out || !d->count) { mutex_unlock(&g_lock); return; }
    n = d->out_packet / 4u;
    if (n > d->count) n = d->count;
    for (i = 0; i < n; ++i) memcpy(g_send + 4u * i, d->queue[(d->head + i) % PACKETS], 4);
    out = d->out;
    mutex_unlock(&g_lock);
    r = xhcih_fn_bulk(fn, out, g_send, n * 4u, &sent, SEND_TIMEOUT_US);
    mutex_lock(&g_lock);
    if (!r) {
        d->failures = 0;
        d->head = (d->head + n) % PACKETS;
        d->count -= n;
    } else if (++d->failures >= SEND_FAILURES) {
        d->failures = 0;
        d->head = d->count = 0;
    }
    mutex_unlock(&g_lock);
}
static void detach(void *context, struct xhcih_function *fn)
{
    device_t *d;
    (void)context;
    mutex_lock(&g_lock);
    d = device_for(fn);
    if (d) d->fn = 0;
    mutex_unlock(&g_lock);
    sem_post(&g_input);
    if (d) kprintf("K64 usb-midi: device removed\n");
}
const struct xhcih_class k64_usbmidi_class = { "usb-midi", claim, attach, data, detach, poll, 0, 0 };
#else
const struct xhcih_class k64_usbmidi_class;
#endif
