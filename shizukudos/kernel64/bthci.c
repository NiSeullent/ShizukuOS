/* SPDX-License-Identifier: GPL-2.0-only
 * Kernel64 side of Bluetooth. The kernel part is only what cannot run in a program: the queue between the adapter's
 * transport and the protocol stack, the hand-over of paired HID devices to the input system (which needs kernel64/
 * hid_input.h) and the pairing record in the walled account directory. The protocol stack, pairing and every parser
 * of radio data are in BTHSVC.EXE, which this file starts when an adapter appears and restarts when it dies.
 *
 * Syscall NtShzBluetooth (abi/shz_bt.h) is accepted only from the process started here.
 */
#include "proc_internal.h"
#include "bthci.h"
#include "hid_input.h"
#include "sfs_mount.h"
#include "../abi/shz_bt.h"

/* The bus-independent HID layer is optional at link time: without it, keyboards and mice are refused. */
#pragma weak k64_hid_attach
#pragma weak k64_hid_input
#pragma weak k64_hid_poll
#pragma weak k64_hid_detach

#define SERVICE_PATH "C:\\SHZ\\SYS64\\BTHSVC.EXE"
#define KEYS_RECORD "BTKEYS"
#define QUEUE_SLOTS 128u
#define HID_MAX 8u
#define RESTART_WINDOW_MS 60000u
#define RESTART_LIMIT 5u
#define STATUS_BT_WRITE_PROTECTED ((int32_t)0xC00000A2)     /* STATUS_MEDIA_WRITE_PROTECTED */
#define STATUS_BT_NOT_CONNECTED ((int32_t)0xC000009D)       /* STATUS_DEVICE_NOT_CONNECTED */
#define STATUS_BT_BUSY ((int32_t)0x80000011)                /* STATUS_DEVICE_BUSY */

typedef struct {
    uint32_t kind, type, length;
    int32_t id;
    uint8_t data[];
} bt_event_t;

static kmutex_t lock;               /* queue and adapter */
static kmutex_t hid_lock;           /* serializes every k64_hid_* call; taken before `lock` */
static ksem_t ready;
static bt_event_t *queue[QUEUE_SLOTS];
static unsigned queue_head, queue_count, queue_drops;
static struct k64_bt_transport adapter;
static int adapter_present;
static uint32_t generation, seen_generation;

static process_t *service;          /* valid from creation until proc_wait() below */
static int hid_ids[HID_MAX];
static int supervisor_started;

/* ------------------------------------------------------------------------------------------------ event queue ---- */

static void queue_flush_locked(void)
{
    while (queue_count) {
        kfree(queue[queue_head]);
        queue_head = (queue_head + 1u) % QUEUE_SLOTS;
        --queue_count;
    }
}

static void queue_push(uint32_t kind, uint32_t type, int32_t id, const uint8_t *data, uint32_t length)
{
    bt_event_t *e;
    if (length > SHZ_BT_DATA_MAX || !service) return;
    e = kmalloc(sizeof *e + length);
    if (!e) return;
    e->kind = kind; e->type = type; e->id = id; e->length = length;
    memcpy(e->data, data, length);
    mutex_lock(&lock);
    if (queue_count == QUEUE_SLOTS) {
        ++queue_drops;
        mutex_unlock(&lock);
        kfree(e);
        return;
    }
    queue[(queue_head + queue_count) % QUEUE_SLOTS] = e;
    ++queue_count;
    mutex_unlock(&lock);
    sem_post(&ready);
}

/* ------------------------------------------------------------------------------------------------------ HID ------ */

static int hid_output(void *context, const uint8_t *report, uint32_t length)
{
    const unsigned slot = (unsigned)(uintptr_t)context;
    if (slot >= HID_MAX || !hid_ids[slot]) return -1;
    queue_push(SHZ_BT_EVENT_HID_OUTPUT, 0, hid_ids[slot], report, length);
    return 0;
}

static int hid_slot_of(int id)
{
    unsigned i;
    if (id <= 0) return -1;
    for (i = 0; i < HID_MAX; ++i) if (hid_ids[i] == id) return (int)i;
    return -1;
}

static void hid_release_all(void)
{
    unsigned i;
    mutex_lock(&hid_lock);
    for (i = 0; i < HID_MAX; ++i) if (hid_ids[i]) {
        k64_hid_detach(hid_ids[i]);
        hid_ids[i] = 0;
    }
    mutex_unlock(&hid_lock);
}

static int32_t hid_attach(const uint8_t *descriptor, uint32_t length, uint16_t vendor, uint16_t product, int32_t *id)
{
    struct k64_hid_transport transport;
    unsigned i;
    int got;
    if (!&k64_hid_attach) return STATUS_NOT_IMPLEMENTED;
    mutex_lock(&hid_lock);
    for (i = 0; i < HID_MAX && hid_ids[i]; ++i) {}
    if (i == HID_MAX) { mutex_unlock(&hid_lock); return STATUS_INSUFFICIENT_RESOURCES; }
    transport.context = (void *)(uintptr_t)i;
    transport.output = hid_output;
    got = k64_hid_attach(descriptor, length, vendor, product, &transport);
    if (got > 0) hid_ids[i] = got;
    mutex_unlock(&hid_lock);
    if (got <= 0) return STATUS_NOT_SUPPORTED;
    *id = got;
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------------------------------------- transport ----- */

static void supervisor(void *arg);

int k64_bt_adapter_add(const struct k64_bt_transport *transport)
{
    int start;
    if (!transport || !transport->send) return -1;
    mutex_lock(&lock);
    if (adapter_present) { mutex_unlock(&lock); return -1; }
    adapter = *transport;
    adapter_present = 1;
    ++generation;
    queue_flush_locked();
    start = !supervisor_started;
    supervisor_started = 1;
    mutex_unlock(&lock);
    sem_post(&ready);
    kprintf("K64 bluetooth: adapter %04x:%04x\n", (unsigned)transport->vendor, (unsigned)transport->product);
    if (start && !thread_create("bt-supervisor", supervisor, 0)) kprintf("K64 bluetooth: no supervisor thread\n");
    return 0;
}

void k64_bt_adapter_packet(uint8_t type, const uint8_t *data, uint32_t length)
{
    if (!adapter_present || !length) return;
    queue_push(SHZ_BT_EVENT_PACKET, type, 0, data, length);
}

void k64_bt_adapter_remove(void)
{
    mutex_lock(&lock);
    if (!adapter_present) { mutex_unlock(&lock); return; }
    adapter_present = 0;
    ++generation;
    queue_flush_locked();
    mutex_unlock(&lock);
    sem_post(&ready);
    hid_release_all();                      /* no key may stay held down once the radio is gone */
    kprintf("K64 bluetooth: adapter removed\n");
}

/* ------------------------------------------------------------------------------------------------ supervision ---- */

static int start_service(void)
{
    ldr_create_ex_t ex;
    process_t *p = 0;
    thread_t *t = 0;
    int32_t st;
    memset(&ex, 0, sizeof ex);
    ex.suspended = 1;                       /* `service` must be set before its first syscall */
    st = ldr_create_process_ex(0, SERVICE_PATH, "BTHSVC.EXE", "C:\\SHZ\\SYS64", &ex, &p, &t);
    if (st || !p || !t) {
        kprintf("K64 bluetooth: BTHSVC.EXE did not start (%x)\n", (uint32_t)st);
        return -1;
    }
    mutex_lock(&lock);
    queue_flush_locked();
    seen_generation = generation - 1u;      /* the new process is told about the adapter */
    service = p;
    mutex_unlock(&lock);
    thread_resume(t);
    return 0;
}

static void supervisor(void *arg)
{
    uint64_t now = 0, window = 0, next_start = 0;
    unsigned exits = 0;
    (void)arg;
    for (;;) {
        unsigned step, i, hid = 0;
        if (service && service->terminated && !service->threads_alive) {
            process_t *p = service;
            int64_t code = 0;
            int faulted = 0;
            hid_release_all();
            mutex_lock(&lock);
            service = 0;
            queue_flush_locked();
            mutex_unlock(&lock);
            proc_wait(p->pid, &code, &faulted);
            kprintf("K64 bluetooth: BTHSVC.EXE ended (exit %d, faulted %d)\n", (int)code, faulted);
            if (now - window > RESTART_WINDOW_MS) { window = now; exits = 0; }
            ++exits;
            next_start = now + 1000u * exits;
            if (exits > RESTART_LIMIT) {
                kprintf("K64 bluetooth: BTHSVC.EXE keeps ending, waiting a minute\n");
                next_start = now + RESTART_WINDOW_MS;
            }
        }
        if (!service && adapter_present && now >= next_start && start_service()) next_start = now + 5000u;
        if (&k64_hid_poll) {
            mutex_lock(&hid_lock);
            for (i = 0; i < HID_MAX; ++i) if (hid_ids[i]) { k64_hid_poll(hid_ids[i]); hid = 1; }
            mutex_unlock(&hid_lock);
        }
        step = hid ? 5u : 50u;
        thread_sleep_ms(step);
        now += step;
    }
}

/* ---------------------------------------------------------------------------------------------------- syscall ---- */

static int32_t wait_event(process_t *cur, shz_bt_call *c)
{
    const uint32_t timeout = c->timeout_ms > SHZ_BT_WAIT_MAX_MS ? SHZ_BT_WAIT_MAX_MS : c->timeout_ms;
    bt_event_t *e = 0;
    int attempt;
    c->kind = SHZ_BT_EVENT_NONE; c->length = 0; c->id = 0; c->type = 0;
    for (attempt = 0; attempt < 2; ++attempt) {
        mutex_lock(&lock);
        if (seen_generation != generation) {
            seen_generation = generation;
            c->kind = adapter_present ? SHZ_BT_EVENT_ADAPTER : SHZ_BT_EVENT_ADAPTER_GONE;
            c->vendor = adapter_present ? adapter.vendor : 0;
            c->product = adapter_present ? adapter.product : 0;
            mutex_unlock(&lock);
            return STATUS_SUCCESS;
        }
        if (queue_count) {
            e = queue[queue_head];
            queue_head = (queue_head + 1u) % QUEUE_SLOTS;
            --queue_count;
        }
        mutex_unlock(&lock);
        if (e || attempt || !timeout) break;
        /* Posts left over from events already taken only make this return early. */
        sem_wait_timeout(&ready, timeout);
    }
    if (!e) return STATUS_SUCCESS;
    if (e->length > c->capacity) { kfree(e); return STATUS_BUFFER_TOO_SMALL; }
    c->kind = e->kind; c->type = e->type; c->id = e->id; c->length = e->length;
    if (copy_to_user(cur, c->data, e->data, e->length)) { kfree(e); return STATUS_ACCESS_VIOLATION; }
    kfree(e);
    return STATUS_SUCCESS;
}

static int32_t keys_load(process_t *cur, shz_bt_call *c)
{
    uint8_t *buf = kmalloc(SHZ_BT_KEYS_MAX);
    uint32_t got = 0;
    uint64_t seq = 0;
    int32_t st = STATUS_SUCCESS;
    if (!buf) return STATUS_NO_MEMORY;
    c->length = 0;
    if (!sfsk_record_get(0, KEYS_RECORD, buf, SHZ_BT_KEYS_MAX, &got, &seq) && got <= SHZ_BT_KEYS_MAX) {
        if (got > c->capacity) st = STATUS_BUFFER_TOO_SMALL;
        else if (copy_to_user(cur, c->data, buf, got)) st = STATUS_ACCESS_VIOLATION;
        else c->length = got;
    }
    memset(buf, 0, SHZ_BT_KEYS_MAX);
    kfree(buf);
    return st;
}

static int32_t with_input(process_t *cur, uint32_t op, shz_bt_call *c)
{
    const uint32_t max = op == SHZ_BT_KEYS_SAVE ? SHZ_BT_KEYS_MAX : SHZ_BT_DATA_MAX;
    uint8_t *buf;
    uint64_t seq = 0;
    int32_t st = STATUS_SUCCESS;
    if (!c->length || c->length > max) return STATUS_INVALID_PARAMETER;
    buf = kmalloc(c->length);
    if (!buf) return STATUS_NO_MEMORY;
    if (copy_from_user(cur, buf, c->data, c->length)) st = STATUS_ACCESS_VIOLATION;
    else if (op == SHZ_BT_SEND) {
        mutex_lock(&lock);
        if (!adapter_present) st = STATUS_BT_NOT_CONNECTED;
        else if (c->type != 1u && c->type != 2u) st = STATUS_INVALID_PARAMETER;
        else if (adapter.send(adapter.context, (uint8_t)c->type, buf, c->length)) st = STATUS_BT_BUSY;
        mutex_unlock(&lock);
    } else if (op == SHZ_BT_HID_ATTACH) {
        st = hid_attach(buf, c->length, c->vendor, c->product, &c->id);
    } else if (op == SHZ_BT_HID_INPUT) {
        mutex_lock(&hid_lock);
        if (hid_slot_of(c->id) < 0) st = STATUS_INVALID_HANDLE;
        else k64_hid_input(c->id, buf, c->length);
        mutex_unlock(&hid_lock);
    } else {
        if (sfsk_record_put(0, KEYS_RECORD, buf, c->length, &seq)) st = STATUS_BT_WRITE_PROTECTED;
    }
    memset(buf, 0, c->length);              /* link keys do not stay in freed memory */
    kfree(buf);
    return st;
}

int32_t sys_ext_bt(process_t *cur, struct regs *r, uint32_t num, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4)
{
    shz_bt_call c;
    int32_t st;
    int slot;
    (void)r; (void)a3; (void)a4;
    if (num != SYS_NtShzBluetooth) return STATUS_INVALID_SYSTEM_SERVICE;
    if (!service || cur != service) return STATUS_ACCESS_DENIED;
    if (copy_from_user(cur, &c, a2, sizeof c)) return STATUS_ACCESS_VIOLATION;
    if (c.size != sizeof c || c.version != SHZ_BT_ABI_VERSION || c.reserved) return STATUS_INVALID_PARAMETER;
    switch (a1) {
    case SHZ_BT_OPEN:
        mutex_lock(&lock);
        seen_generation = generation;
        c.id = adapter_present;
        c.vendor = adapter_present ? adapter.vendor : 0;
        c.product = adapter_present ? adapter.product : 0;
        mutex_unlock(&lock);
        st = STATUS_SUCCESS;
        break;
    case SHZ_BT_WAIT: st = wait_event(cur, &c); break;
    case SHZ_BT_SEND:
    case SHZ_BT_HID_ATTACH:
    case SHZ_BT_HID_INPUT:
    case SHZ_BT_KEYS_SAVE: st = with_input(cur, (uint32_t)a1, &c); break;
    case SHZ_BT_HID_DETACH:
        mutex_lock(&hid_lock);
        slot = hid_slot_of(c.id);
        if (slot >= 0) { k64_hid_detach(c.id); hid_ids[slot] = 0; }
        mutex_unlock(&hid_lock);
        st = slot >= 0 ? STATUS_SUCCESS : STATUS_INVALID_HANDLE;
        break;
    case SHZ_BT_KEYS_LOAD: st = keys_load(cur, &c); break;
    default: return STATUS_INVALID_PARAMETER;
    }
    if (copy_to_user(cur, a2, &c, sizeof c)) return STATUS_ACCESS_VIOLATION;
    return st;
}
