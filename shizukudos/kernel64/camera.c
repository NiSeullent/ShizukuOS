/* SPDX-License-Identifier: GPL-2.0-only
 * USB Video Class cameras behind NtShzCamera (../abi/shz_camera.h).
 *
 * The USB thread owns the hardware. A program's open or close becomes a request that poll() carries out; frames are
 * assembled in data() into one of three buffers (being filled, newest complete, being copied to the reader), so neither
 * side waits for the other. */
#include "camera.h"

#ifdef SHZ_STANDALONE
#ifndef STATUS_DEVICE_BUSY
#define STATUS_DEVICE_BUSY ((int32_t)0x80000011u)
#endif
#include "proc_internal.h"
#include "ntsys.h"
#include "../abi/shz_camera.h"
#include "../../drivers/xhci_usb/usb_video.h"

#define CAMERAS 2u
#define START_WAIT_MS 4000u
#define STATUS_NOT_CONNECTED ((int32_t)0xC000009D)

typedef struct {
    struct xhcih_function *fn;          /* 0: free slot */
    uint32_t id;
    uint8_t interface;
    uint16_t vendor, product;
    uint16_t name[SHZ_CAM_NAME];
    struct shzuv_device video;
    /* the open camera */
    uint64_t handle;                    /* 0: not open */
    process_t *owner;
    kobject_t *object;
    uint32_t mode;
    int want, running, failed, reading; /* want: the program wants frames; running: the endpoint is streaming */
    uint8_t *fill, *ready, *copy;
    uint32_t capacity, ready_length, sequence, read_sequence, ready_ms;
    struct shzuv_assembler assembler;
} camera_t;

static kmutex_t g_lock;
static camera_t *g_cam;                 /* CAMERAS entries, allocated when the first camera appears */
static ksem_t g_event;                  /* a frame, a start or stop result, or an unplug */
static uint32_t g_next_id = 1;
static uint64_t g_generation;

extern int shz_auth_sound_control_allowed(process_t *);

/* ---------------------------------------------------------------- lookups (g_lock held) */
static camera_t *by_id(uint32_t id)
{
    unsigned i;
    for (i = 0; g_cam && i < CAMERAS; ++i) if (g_cam[i].fn && g_cam[i].id == id) return &g_cam[i];
    return 0;
}
static camera_t *by_fn(const struct xhcih_function *fn)
{
    unsigned i;
    for (i = 0; g_cam && i < CAMERAS; ++i) if (g_cam[i].fn == fn) return &g_cam[i];
    return 0;
}
static camera_t *by_handle(const process_t *p, uint64_t handle)
{
    unsigned i;
    for (i = 0; g_cam && handle && i < CAMERAS; ++i)
        if (g_cam[i].handle == handle && g_cam[i].owner == p) return &g_cam[i];
    return 0;
}
/* Ends a program's use; the USB thread stops the stream and the buffers stay until then. */
static void release(camera_t *c)
{
    if (c->object) ob_deref(c->object);
    c->object = 0;
    c->owner = 0;
    c->handle = 0;
    c->want = 0;
}
static void free_buffers(camera_t *c)
{
    if (c->reading) return;             /* a reader is copying: the next open or stop frees them */
    if (c->fill) kfree_large(c->fill);
    if (c->ready) kfree_large(c->ready);
    if (c->copy) kfree_large(c->copy);
    c->fill = c->ready = c->copy = 0;
}
static void public_mode(const struct shzuv_mode *m, shz_cam_mode *o)
{
    o->fourcc = m->kind == SHZUV_YUY2 ? SHZ_CAM_YUY2 : SHZ_CAM_MJPEG;
    o->width = m->width;
    o->height = m->height;
    o->fps = m->interval ? (10000000u + m->interval / 2u) / m->interval : 0u;
    o->max_frame = m->max_frame;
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
static int32_t op_info(process_t *cur, const shz_cam_info_in *in, uint64_t uout, uint64_t out_len, uint64_t uret)
{
    shz_cam_info *o = kmalloc(sizeof *o);
    uint32_t i, k, seen = 0;
    int32_t s;
    if (!o) return STATUS_INSUFFICIENT_RESOURCES;
    memset(o, 0, sizeof *o);
    o->size = sizeof *o;
    mutex_lock(&g_lock);
    for (i = 0; g_cam && i < CAMERAS; ++i) {
        const camera_t *c = &g_cam[i];
        if (!c->fn) continue;
        if (seen++ != in->index) continue;
        o->id = c->id;
        o->vendor = c->vendor;
        o->product = c->product;
        memcpy(o->name, c->name, sizeof o->name);
        o->mode_count = c->video.modes < SHZ_CAM_MODES ? c->video.modes : SHZ_CAM_MODES;
        for (k = 0; k < o->mode_count; ++k) public_mode(&c->video.mode[k], &o->mode[k]);
    }
    o->count = seen;
    mutex_unlock(&g_lock);
    s = reply(cur, uout, out_len, uret, o, sizeof *o);
    kfree(o);
    return s;
}
static int32_t op_open(process_t *cur, const shz_cam_open_in *in, uint64_t uout, uint64_t out_len, uint64_t uret)
{
    shz_cam_open_out o;
    camera_t *c;
    uint64_t handle, deadline;
    int32_t s = STATUS_SUCCESS;
    if (in->reserved) return STATUS_INVALID_PARAMETER;
    if (!shz_auth_sound_control_allowed(cur)) return STATUS_ACCESS_DENIED;
    mutex_lock(&g_lock);
    c = by_id(in->id);
    if (cur->teardown || cur->terminated || !cur->object) s = STATUS_PROCESS_IS_TERMINATING;
    else if (!c) s = STATUS_NOT_CONNECTED;
    else if (in->mode >= c->video.modes) s = STATUS_INVALID_PARAMETER;
    else if (c->handle || c->running || c->reading) s = STATUS_DEVICE_BUSY;  /* running: still stopping */
    if (s) { mutex_unlock(&g_lock); return s; }
    free_buffers(c);
    c->capacity = c->video.mode[in->mode].max_frame;
    c->fill = kmalloc_large(c->capacity);
    c->ready = kmalloc_large(c->capacity);
    c->copy = kmalloc_large(c->capacity);
    if (!c->fill || !c->ready || !c->copy) {
        free_buffers(c);
        mutex_unlock(&g_lock);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    c->mode = in->mode;
    c->handle = handle = (++g_generation << 8) | 0xcau;
    c->owner = cur;
    c->object = cur->object;
    ob_ref(c->object);
    c->want = 1;
    c->failed = 0;
    c->ready_length = c->sequence = c->read_sequence = 0;
    memset(&o, 0, sizeof o);
    o.size = sizeof o;
    o.max_frame = c->capacity;
    o.handle = handle;
    public_mode(&c->video.mode[in->mode], &o.mode);
    mutex_unlock(&g_lock);
    for (deadline = shz_time_ns() + (uint64_t)START_WAIT_MS * 1000000u;;) {
        mutex_lock(&g_lock);
        c = by_handle(cur, handle);
        if (!c) s = STATUS_NOT_CONNECTED;
        else if (c->running) s = STATUS_SUCCESS;
        else if (c->failed || shz_time_ns() >= deadline) s = STATUS_UNSUCCESSFUL;
        else s = STATUS_PENDING;
        mutex_unlock(&g_lock);
        if (s != STATUS_PENDING) break;
        (void)sem_wait_timeout(&g_event, 5);
    }
    if (!s) {
        kprintf("K64 camera: opened by pid %d (%ux%u)\n", cur->pid, o.mode.width, o.mode.height);
        s = reply(cur, uout, out_len, uret, &o, sizeof o);
    }
    if (s) {
        mutex_lock(&g_lock);
        if ((c = by_handle(cur, handle)) != 0) release(c);
        mutex_unlock(&g_lock);
    }
    return s;
}
static int32_t op_read(process_t *cur, const shz_cam_read_in *in, uint64_t uout, uint64_t out_len, uint64_t uret)
{
    shz_cam_read_out o;
    const uint64_t deadline = shz_time_ns() + (uint64_t)(in->timeout_ms > 60000u ? 60000u : in->timeout_ms) * 1000000u;
    camera_t *c;
    uint8_t *taken;
    int32_t s;
    if (in->reserved || !in->data) return STATUS_INVALID_PARAMETER;
    for (;;) {
        mutex_lock(&g_lock);
        c = by_handle(cur, in->handle);
        if (!c) {                       /* an unplugged camera keeps its handle until CLOSE */
            unsigned i;
            s = STATUS_INVALID_HANDLE;
            for (i = 0; g_cam && i < CAMERAS; ++i)
                if (g_cam[i].handle == in->handle && g_cam[i].owner == cur) s = STATUS_NOT_CONNECTED;
        } else if (!c->fn) s = STATUS_NOT_CONNECTED;
        else if (in->capacity < c->capacity) s = STATUS_BUFFER_TOO_SMALL;
        else if (c->reading) s = STATUS_DEVICE_BUSY;
        else if (c->sequence != c->read_sequence) break;        /* leaves with the lock held */
        else s = STATUS_SUCCESS;
        mutex_unlock(&g_lock);
        if (s) return s;
        if (shz_time_ns() >= deadline || cur->teardown || cur->terminated) return STATUS_TIMEOUT;
        (void)sem_wait_timeout(&g_event, 5);
    }
    taken = c->ready;
    c->ready = c->copy;
    c->copy = taken;
    c->reading = 1;
    c->read_sequence = c->sequence;
    o.size = sizeof o;
    o.length = c->ready_length;
    o.sequence = c->sequence;
    o.time_ms = c->ready_ms;
    mutex_unlock(&g_lock);
    s = copy_to_user(cur, in->data, taken, o.length) ? STATUS_ACCESS_VIOLATION : reply(cur, uout, out_len, uret, &o, sizeof o);
    mutex_lock(&g_lock);
    c->reading = 0;
    mutex_unlock(&g_lock);
    return s;
}
int32_t sys_ext_camera(process_t *cur, struct regs *r, uint32_t num, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4)
{
    extern int64_t stack_arg(process_t *p, struct regs *r, unsigned n);
    union { shz_cam_info_in info; shz_cam_open_in open; shz_cam_read_in read; shz_cam_handle_in handle; } in;
    const uint64_t out_len = (uint32_t)stack_arg(cur, r, 5);
    const uint64_t uret = (uint64_t)stack_arg(cur, r, 6);
    uint32_t want, i;
    (void)num;
    if (a1 > SHZ_CAM_OP_READ) return STATUS_INVALID_PARAMETER;
    want = a1 == SHZ_CAM_OP_INFO ? sizeof in.info : a1 == SHZ_CAM_OP_OPEN ? sizeof in.open :
           a1 == SHZ_CAM_OP_READ ? sizeof in.read : sizeof in.handle;
    if (a3 != want) return STATUS_INFO_LENGTH_MISMATCH;
    memset(&in, 0, sizeof in);
    if (copy_from_user(cur, &in, a2, want)) return STATUS_ACCESS_VIOLATION;
    if (in.handle.size != want) return STATUS_INVALID_PARAMETER;
    switch (a1) {
    case SHZ_CAM_OP_INFO: return op_info(cur, &in.info, a4, out_len, uret);
    case SHZ_CAM_OP_OPEN: return op_open(cur, &in.open, a4, out_len, uret);
    case SHZ_CAM_OP_READ: return op_read(cur, &in.read, a4, out_len, uret);
    default:
        mutex_lock(&g_lock);
        for (i = 0; g_cam && i < CAMERAS; ++i)
            if (in.handle.handle && g_cam[i].handle == in.handle.handle && g_cam[i].owner == cur) {
                release(&g_cam[i]);
                if (!g_cam[i].running) free_buffers(&g_cam[i]);
                break;
            }
        mutex_unlock(&g_lock);
        sem_post(&g_event);
        return g_cam && i < CAMERAS ? STATUS_SUCCESS : STATUS_INVALID_HANDLE;
    }
}
void camera_process_teardown(process_t *p)
{
    unsigned i;
    mutex_lock(&g_lock);
    for (i = 0; g_cam && i < CAMERAS; ++i)
        if (g_cam[i].handle && g_cam[i].owner == p) {
            g_cam[i].reading = 0;       /* its threads are gone */
            release(&g_cam[i]);
            if (!g_cam[i].running) free_buffers(&g_cam[i]);
        }
    mutex_unlock(&g_lock);
}

/* ---------------------------------------------------------------- USB class (USB thread) */
static int claim(void *context, const struct xhcih_usb_id *id, const struct xhcih_usb_interface *intf)
{
    (void)context; (void)id;
    return intf->klass == 0x0eu && intf->subclass == 2u;               /* VideoStreaming */
}
static void product_name(struct xhcih_function *fn, uint16_t out[SHZ_CAM_NAME])
{
    static const char fallback[] = "USB camera";
    uint8_t d[64];
    uint32_t got = 0, i = 0;
    if (!xhcih_fn_control(fn, 0x80, 6, 0x0100, 0, d, 18, &got) && got == 18u && d[15] &&
        !xhcih_fn_control(fn, 0x80, 6, (uint16_t)(0x0300u | d[15]), 0x0409, d, sizeof d, &got) && got >= 4u && d[1] == 3u)
        for (; i < SHZ_CAM_NAME - 1u && 2u * i + 3u < got && 2u * i + 3u < d[0]; ++i)
            out[i] = (uint16_t)(d[2u + 2u * i] | (d[3u + 2u * i] << 8));
    if (!i) for (; fallback[i]; ++i) out[i] = (uint8_t)fallback[i];
    out[i] = 0;
}
static int attach(void *context, struct xhcih_function *fn, const struct xhcih_usb_id *id,
                  const struct xhcih_usb_interface *intf, const uint8_t *config, uint32_t length)
{
    struct shzuv_device *video;
    uint16_t name[SHZ_CAM_NAME];
    camera_t *c = 0;
    unsigned i;
    (void)context;
    if (!(video = kmalloc(sizeof *video))) return -1;
    if (!shzuv_parse(config, length, intf->number, XHCIH_STREAM_PAYLOAD_MAX, video)) {
        kprintf("K64 camera: %04x:%04x has no YUY2 or MJPEG mode on an isochronous endpoint\n", id->vendor, id->product);
        kfree(video);
        return -1;
    }
    product_name(fn, name);
    mutex_lock(&g_lock);
    if (!g_cam && (g_cam = kmalloc_large(CAMERAS * sizeof *g_cam)) != 0) memset(g_cam, 0, CAMERAS * sizeof *g_cam);
    for (i = 0; g_cam && i < CAMERAS; ++i)
        if (!g_cam[i].fn && !g_cam[i].handle && !g_cam[i].reading) { c = &g_cam[i]; break; }
    if (c) {
        free_buffers(c);
        memset(c, 0, sizeof *c);
        c->video = *video;
        c->vendor = id->vendor;
        c->product = id->product;
        c->interface = intf->number;
        memcpy(c->name, name, sizeof name);
        c->id = g_next_id++;
        c->fn = fn;
    }
    mutex_unlock(&g_lock);
    kfree(video);
    if (!c) return -1;
    kprintf("K64 camera: %04x:%04x, %u mode(s)\n", id->vendor, id->product, c->video.modes);
    return 0;
}
/* Negotiates the mode (probe, commit) and starts the isochronous stream. */
static int start(camera_t *c)
{
    const struct shzuv_mode *m = &c->video.mode[c->mode];
    const struct shzuv_alternate *a;
    const uint16_t length = (uint16_t)shzuv_probe_length(&c->video);
    uint8_t control[48];
    uint32_t got = 0, payload;
    memset(control, 0, sizeof control);
    control[0] = 1;                                                     /* bmHint: keep the frame interval */
    control[2] = m->format_index;
    control[3] = m->frame_index;
    control[4] = (uint8_t)m->interval;
    control[5] = (uint8_t)(m->interval >> 8);
    control[6] = (uint8_t)(m->interval >> 16);
    control[7] = (uint8_t)(m->interval >> 24);
    if (xhcih_fn_control(c->fn, 0x21, 0x01, 0x0100, c->interface, control, length, &got)) return -1;
    if (xhcih_fn_control(c->fn, 0xa1, 0x81, 0x0100, c->interface, control, length, &got) || got < 26u) return -1;
    payload = control[22] | ((uint32_t)control[23] << 8) | ((uint32_t)control[24] << 16) | ((uint32_t)control[25] << 24);
    if (xhcih_fn_control(c->fn, 0x21, 0x01, 0x0200, c->interface, control, length, &got)) return -1;
    a = &c->video.alternate[shzuv_alternate_for(&c->video, payload)];
    memset(&c->assembler, 0, sizeof c->assembler);
    return xhcih_fn_stream_open(c->fn, a->alternate, a->endpoint, a->max_packet, a->burst, a->payload, a->interval);
}
static void poll(void *context, struct xhcih_function *fn)
{
    camera_t *c;
    int begin, stop;
    (void)context;
    mutex_lock(&g_lock);
    c = by_fn(fn);
    begin = c && c->want && !c->running && !c->failed;
    stop = c && !c->want && c->running;
    mutex_unlock(&g_lock);
    if (begin) {                        /* this thread only: the slot cannot be reused under us */
        const int r = start(c);
        mutex_lock(&g_lock);
        if (r) c->failed = 1;
        else c->running = 1;
        mutex_unlock(&g_lock);
        if (r) kprintf("K64 camera: cannot start the stream (error %d)\n", r);
        sem_post(&g_event);
    } else if (stop) {
        xhcih_fn_stream_close(fn);
        mutex_lock(&g_lock);
        c->running = 0;
        if (!c->want) free_buffers(c);
        mutex_unlock(&g_lock);
    }
}
static void data(void *context, struct xhcih_function *fn, uint8_t endpoint, const uint8_t *bytes, uint32_t length)
{
    camera_t *c;
    uint32_t n;
    int posted = 0;
    (void)context; (void)endpoint;
    mutex_lock(&g_lock);
    c = by_fn(fn);
    if (c && c->want && c->fill) {
        const struct shzuv_mode *m = &c->video.mode[c->mode];
        n = shzuv_payload(&c->assembler, bytes, length, c->fill, c->capacity, m->kind == SHZUV_YUY2 ? m->max_frame : 0);
        if (n) {
            uint8_t *swap = c->ready;
            c->ready = c->fill;
            c->fill = swap;
            c->ready_length = n;
            c->ready_ms = (uint32_t)(shz_time_ns() / 1000000u);
            ++c->sequence;
            posted = 1;
        }
    }
    mutex_unlock(&g_lock);
    if (posted) sem_post(&g_event);
}
static void detach(void *context, struct xhcih_function *fn)
{
    camera_t *c;
    (void)context;
    mutex_lock(&g_lock);
    c = by_fn(fn);
    if (c) {
        c->fn = 0;
        c->running = c->want = 0;
        free_buffers(c);
    }
    mutex_unlock(&g_lock);
    sem_post(&g_event);
    if (c) kprintf("K64 camera: camera removed\n");
}
const struct xhcih_class k64_usbvideo_class = { "usb-video", claim, attach, data, detach, poll, 0, 1 };
#else
const struct xhcih_class k64_usbvideo_class;
#endif
