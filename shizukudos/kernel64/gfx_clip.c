/* SPDX-License-Identifier: GPL-2.0-only
 * Kernel64 GUI: the clipboard (NtUserClipboard). ONE system-wide clipboard shared by every process, as on Windows:
 *
 *  - At most one thread has it open (OpenClipboard); only that thread may empty it or put data on it. EmptyClipboard makes
 *    the opener's window the owner and bumps the sequence number, as does every SetClipboardData.
 *  - Data are byte strings the kernel keeps (pages of the graphics arena) per format; user32 turns handles into bytes
 *    (HGLOBAL contents, CF_BITMAP -> CF_DIB) and back, and synthesises the text conversions. A format set without data is
 *    delay-rendered: user32 asks the owner (WM_RENDERFORMAT) when somebody wants it.
 *  - On CloseClipboard after a change every registered listener (AddClipboardFormatListener) gets WM_CLIPBOARDUPDATE.
 *  - A window that is destroyed stops being owner/listener; a thread that dies with the clipboard open closes it.
 *  - The data belong to the account that put them there. Another account sees an empty clipboard and replaces it when it
 *    copies something; it never reads what the first one copied.
 * Limits: GCLIP_MAX_FORMATS formats, GCLIP_MAX_BYTES bytes in total.
 */
#include "gfx.h"
#include "auth_policy.h"
#include "box.h"

#define GCLIP_MAX_FORMATS 32
#define GCLIP_MAX_LISTENERS 32
#define GCLIP_MAX_BYTES (32u << 20)
#define WM_CLIPBOARDUPDATE_ 0x031Du

typedef struct { uint32_t format; uint8_t *data; uint64_t size; int delayed; } gclipfmt_t;

/* One clipboard for the machine and one per sandbox box (box.c); `cl` picks one under gfx_lock. */
#define GCLIP_BOXES 5
typedef struct {
    uint32_t box;                                            /* 0: the machine's own, or a free box slot */
    gclipfmt_t fmt[GCLIP_MAX_FORMATS];
    uint32_t nfmt;
    uint64_t total;
    uint32_t seq;
    uint64_t owner, open_hwnd;
    uint32_t open_tid;                                       /* thread id of the opener, 0 = closed */
    int changed;
    uint32_t data_uid;                                       /* account that owns the data, 0 before enrollment */
    uint64_t listen[GCLIP_MAX_LISTENERS];
} gclip_t;

static gclip_t g_clips[GCLIP_BOXES] = { { .seq = 1 } };
static gclip_t *cl = &g_clips[0];

/* The clipboard a caller in `box` uses; 0 when no slot is left. Box keys are never reused. */
static gclip_t *clip_of(uint32_t box)
{
    unsigned i;
    gclip_t *unused = 0;
    if (!box) return &g_clips[0];
    for (i = 1; i < GCLIP_BOXES; ++i) {
        if (g_clips[i].box == box) return &g_clips[i];
        if (!g_clips[i].box && !unused) unused = &g_clips[i];
    }
    if (unused) { unused->box = box; unused->seq = 1; }
    return unused;
}

static void fmt_free(gclipfmt_t *f)
{
    if (f->data) gfx_pages_free(f->data, f->size);
    cl->total -= f->data ? f->size : 0;
    f->data = 0;
    f->size = 0;
}

static void clear_all(void)
{
    uint32_t i;
    for (i = 0; i < cl->nfmt; ++i) fmt_free(&cl->fmt[i]);
    cl->nfmt = 0;
}

static gclipfmt_t *fmt_find(uint32_t format)
{
    uint32_t i;
    for (i = 0; i < cl->nfmt; ++i) if (cl->fmt[i].format == format) return &cl->fmt[i];
    return 0;
}

static void notify_listeners(void)
{
    unsigned i;
    for (i = 0; i < GCLIP_MAX_LISTENERS; ++i) {
        gwin_t *w = cl->listen[i] ? wm_lookup(cl->listen[i]) : 0;
        if (!w) { cl->listen[i] = 0; continue; }
        if (w->q) gq_post(w->q, w->handle, WM_CLIPBOARDUPDATE_, 0, 0);
    }
}

void gclip_window_gone(uint64_t hwnd)
{
    unsigned i, k;
    for (k = 0; k < GCLIP_BOXES; ++k) {
        cl = &g_clips[k];
        for (i = 0; i < GCLIP_MAX_LISTENERS; ++i) if (cl->listen[i] == hwnd) cl->listen[i] = 0;
        if (cl->owner == hwnd) cl->owner = 0;
        if (cl->open_hwnd == hwnd) cl->open_hwnd = 0;
    }
}

void gclip_queue_gone(gqueue_t *q)
{
    unsigned k;
    for (k = 0; k < GCLIP_BOXES; ++k) {
        cl = &g_clips[k];
        if (cl->open_tid && cl->open_tid == q->thread_id) {
            cl->open_tid = 0;
            cl->open_hwnd = 0;
            if (cl->changed) notify_listeners();
            cl->changed = 0;
        }
    }
}

/* The box is gone: nothing it copied survives it. */
void gclip_box_clear(uint32_t box)
{
    unsigned k;
    mutex_lock(&gfx_lock);
    for (k = 1; box && k < GCLIP_BOXES; ++k)
        if (g_clips[k].box == box) {
            cl = &g_clips[k];
            clear_all();
            memset(cl, 0, sizeof *cl);
        }
    mutex_unlock(&gfx_lock);
}

int32_t gfx_syscall_clipboard(process_t *cur, uint64_t arg)
{
    shz_clip_t c;
    gqueue_t *q;
    int32_t st = STATUS_SUCCESS;
    uint8_t *tmp = 0;
    uint64_t tmp_size = 0;
    uint32_t uid;
    int foreign;
    if (copy_from_user(cur, &c, arg, sizeof c)) return STATUS_ACCESS_VIOLATION;
    if (c.op == SHZ_CB_SET && c.buf) {                         /* read the data before taking the lock */
        if (!c.size || c.size > GCLIP_MAX_BYTES) return STATUS_INVALID_PARAMETER;
        tmp = gfx_pages_alloc(c.size);
        if (!tmp) return STATUS_NO_MEMORY;
        tmp_size = c.size;
        if (copy_from_user(cur, tmp, c.buf, c.size)) { gfx_pages_free(tmp, tmp_size); return STATUS_ACCESS_VIOLATION; }
    }
    uid = shz_auth_clipboard_uid(cur);
    mutex_lock(&gfx_lock);
    q = gq_current(1);
    if (!q) { st = STATUS_NO_MEMORY; goto out; }
    c.out0 = c.out1 = c.out2 = 0;
    cl = clip_of(shz_box_clipboard(cur));                     /* the sequence number starts at 0 in a new box */
    if (!cl) { st = STATUS_NO_MEMORY; goto out; }
    foreign = cl->nfmt && cl->data_uid != uid;
    switch (c.op) {
    case SHZ_CB_OPEN: {
        gwin_t *w = c.hwnd ? wm_lookup(c.hwnd) : 0;
        if (c.hwnd && !w) { st = STATUS_INVALID_HANDLE; break; }
        if (cl->open_tid && cl->open_tid != q->thread_id) { st = STATUS_ACCESS_DENIED; break; }
        cl->open_tid = q->thread_id;
        cl->open_hwnd = c.hwnd;
        break;
    }
    case SHZ_CB_CLOSE:
        if (cl->open_tid != q->thread_id) { st = STATUS_INVALID_PARAMETER; break; }
        cl->open_tid = 0;
        cl->open_hwnd = 0;
        c.out0 = (uint64_t)cl->changed;
        if (cl->changed) notify_listeners();
        cl->changed = 0;
        break;
    case SHZ_CB_EMPTY:
        if (cl->open_tid != q->thread_id) { st = STATUS_ACCESS_DENIED; break; }
        c.out1 = cl->owner;                                       /* the previous owner (WM_DESTROYCLIPBOARD) */
        clear_all();
        cl->data_uid = uid;
        cl->owner = cl->open_hwnd;
        ++cl->seq;
        cl->changed = 1;
        break;
    case SHZ_CB_SET: {
        gclipfmt_t *f;
        if (!c.format) { st = STATUS_INVALID_PARAMETER; break; }
        if (foreign) {
            if (cl->open_tid != q->thread_id) { st = STATUS_ACCESS_DENIED; break; }
            clear_all();
            cl->owner = cl->open_hwnd;
        }
        f = fmt_find(c.format);
        if (cl->open_tid != q->thread_id) {                          /* else only the owner rendering a delayed format (WM_RENDERFORMAT) */
            gwin_t *ow = cl->owner ? wm_lookup(cl->owner) : 0;
            if (!ow || ow->pid != (uint32_t)cur->pid || !f || !f->delayed || !tmp) { st = STATUS_ACCESS_DENIED; break; }
        }
        if (!f) {
            if (cl->nfmt >= GCLIP_MAX_FORMATS) { st = STATUS_NO_MEMORY; break; }
            f = &cl->fmt[cl->nfmt++];
            f->format = c.format;
            f->data = 0;
            f->size = 0;
        }
        if (tmp && cl->total - (f->data ? f->size : 0) + tmp_size > GCLIP_MAX_BYTES) { st = STATUS_NO_MEMORY; break; }
        fmt_free(f);
        cl->data_uid = uid;
        f->delayed = tmp == 0;
        f->data = tmp;
        f->size = tmp ? tmp_size : 0;
        cl->total += f->size;
        tmp = 0;
        ++cl->seq;
        cl->changed = 1;
        break;
    }
    case SHZ_CB_GET: {
        gclipfmt_t *f = foreign ? 0 : fmt_find(c.format);
        if (!f) { st = STATUS_NOT_FOUND; break; }
        c.out0 = f->size;
        c.out1 = (uint64_t)f->delayed;
        if (f->data && c.buf && c.size >= f->size && copy_to_user(cur, c.buf, f->data, f->size)) st = STATUS_ACCESS_VIOLATION;
        break;
    }
    case SHZ_CB_ENUM: {
        uint32_t i;
        if (foreign) break;
        if (!c.format) { c.out0 = cl->nfmt ? cl->fmt[0].format : 0; break; }
        for (i = 0; i < cl->nfmt; ++i)
            if (cl->fmt[i].format == c.format) { c.out0 = i + 1 < cl->nfmt ? cl->fmt[i + 1].format : 0; break; }
        break;
    }
    case SHZ_CB_COUNT: c.out0 = foreign ? 0 : cl->nfmt; break;
    case SHZ_CB_INFO:
        c.out0 = cl->seq;
        c.out1 = cl->owner && wm_lookup(cl->owner) ? cl->owner : 0;
        c.out2 = cl->open_tid ? cl->open_hwnd : 0;
        break;
    case SHZ_CB_LISTEN: {
        unsigned i, freei = GCLIP_MAX_LISTENERS;
        gwin_t *w = wm_lookup(c.hwnd);
        if (!w) { st = STATUS_INVALID_HANDLE; break; }
        for (i = 0; i < GCLIP_MAX_LISTENERS; ++i) {
            if (cl->listen[i] == c.hwnd) break;
            if (!cl->listen[i] && freei == GCLIP_MAX_LISTENERS) freei = i;
        }
        if (c.format) {
            if (i < GCLIP_MAX_LISTENERS) break;                   /* already listening */
            if (freei == GCLIP_MAX_LISTENERS) { st = STATUS_NO_MEMORY; break; }
            cl->listen[freei] = c.hwnd;
        } else {
            if (i == GCLIP_MAX_LISTENERS) { st = STATUS_NOT_FOUND; break; }
            cl->listen[i] = 0;
        }
        break;
    }
    default: st = STATUS_INVALID_PARAMETER;
    }
out:
    mutex_unlock(&gfx_lock);
    if (tmp) gfx_pages_free(tmp, tmp_size);
    if (!st && copy_to_user(cur, arg, &c, sizeof c)) return STATUS_ACCESS_VIOLATION;
    return st;
}
