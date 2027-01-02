/* SPDX-License-Identifier: GPL-2.0-only
 * user32: touch. WM_POINTER*, WM_TOUCH and WM_GESTURE come from the kernel (kernel64/gfx_touch.c). What a window does
 * not handle reaches DefWindowProc, which asks the kernel for mouse input and gestures (WM_POINTERDOWN, WM_TOUCH) and
 * turns gestures into wheel messages (WM_GESTURE), so that programs written for a mouse scroll and zoom under a finger. */
#include "user32_int.h"
#include "shztouch.h"

static int32_t touch_op(shz_input_t *in)
{
    const int32_t st = NtUserInput(in);
    if (st < 0) u32_err(st);
    return st;
}

static int32_t touch_simple(uint32_t op, int64_t a, int64_t b, int64_t c, shz_input_t *out)
{
    memset(out, 0, sizeof *out);
    out->op = op;
    out->a = a; out->b = b; out->c = c;
    return touch_op(out);
}

/* tablet mode (bit 0), a touch screen is present (bit 1), a keyboard is attached (bit 2); max contacts in *contacts. Not an error without a display. */
uint32_t u32_tablet_state(uint32_t *contacts)
{
    shz_input_t in;
    if (contacts) *contacts = 0;
    if (!u32_display(0)) return 0;
    memset(&in, 0, sizeof in);
    in.op = SHZ_IN_TABLET;
    in.a = -1;
    if (NtUserInput(&in) < 0) return 0;
    if (contacts) *contacts = (uint32_t)in.out1;
    return (uint32_t)in.out0;
}

/* ShizukuOS: the bits above, for the tablet controller. */
DLLAPI DWORD WINAPI ShzTabletState(void)
{
    return u32_tablet_state(0);
}

/* ShizukuOS: switch tablet mode (every top-level window gets WM_SETTINGCHANGE). Used by the tablet controller. */
DLLAPI BOOL WINAPI ShzSetTabletMode(BOOL on)
{
    shz_input_t in;
    U32_NEED_GFX(FALSE);
    return touch_simple(SHZ_IN_TABLET, on != 0, 0, 0, &in) >= 0;
}

/* ShizukuOS: post msg to hwnd for edge swipes and three-finger gestures (wparam SHZ_SYSG_* | fingers << 16); 0 stops. */
DLLAPI BOOL WINAPI ShzRegisterSystemGestures(HWND hwnd, UINT msg)
{
    shz_input_t in;
    U32_NEED_GFX(FALSE);
    return touch_simple(SHZ_IN_SYSGESTURE, (int64_t)(uintptr_t)hwnd, msg, 0, &in) >= 0;
}

/* ---------------------------------------------------------------- WM_TOUCH */
static BOOL touch_window(HWND hwnd, uint32_t op, uint32_t value)
{
    shz_input_t in;
    U32_NEED_GFX(FALSE);
    return touch_simple(SHZ_IN_TOUCH_WINDOW, (int64_t)(uintptr_t)hwnd, op, value, &in) >= 0;
}

DLLAPI BOOL WINAPI RegisterTouchWindow(HWND hwnd, ULONG flags) { (void)flags; return touch_window(hwnd, SHZ_TW_REGISTER, 0); }
DLLAPI BOOL WINAPI UnregisterTouchWindow(HWND hwnd) { return touch_window(hwnd, SHZ_TW_UNREGISTER, 0); }

DLLAPI BOOL WINAPI IsTouchWindow(HWND hwnd, PULONG flags)
{
    shz_input_t in;
    if (flags) *flags = 0;
    if (!u32_display(0) || touch_simple(SHZ_IN_TOUCH_WINDOW, (int64_t)(uintptr_t)hwnd, SHZ_TW_QUERY, 0, &in) < 0) return FALSE;
    return (in.out0 & 1) != 0;
}

static int touch_frame(HTOUCHINPUT h, shz_contact_t *c, uint32_t *n)
{
    shz_input_t in;
    memset(&in, 0, sizeof in);
    in.op = SHZ_IN_TOUCH_GET;
    in.a = (int64_t)(uintptr_t)h;
    in.buf = (uint64_t)(uintptr_t)c;
    in.buf_len = SHZ_TOUCH_MAX * (uint32_t)sizeof *c;
    if (touch_op(&in) < 0) return 0;
    *n = (uint32_t)in.out0;
    return 1;
}

DLLAPI BOOL WINAPI GetTouchInputInfo(HTOUCHINPUT h, UINT n, PTOUCHINPUT out, int cb)
{
    shz_contact_t c[SHZ_TOUCH_MAX];
    uint32_t have, i;
    if (cb != (int)sizeof(TOUCHINPUT) || !out) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!touch_frame(h, c, &have)) return FALSE;
    if (n < have) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    for (i = 0; i < have; ++i) {
        TOUCHINPUT *t = &out[i];
        memset(t, 0, sizeof *t);
        t->x = c[i].x * 100;                                            /* hundredths of a screen pixel */
        t->y = c[i].y * 100;
        t->dwID = c[i].id;
        t->dwTime = c[i].time;
        t->dwFlags = (c[i].flags & SHZ_CONTACT_WENT_UP) ? TOUCHEVENTF_UP
                   : (c[i].flags & SHZ_CONTACT_WENT_DOWN) ? (TOUCHEVENTF_DOWN | TOUCHEVENTF_INRANGE)
                                                          : (TOUCHEVENTF_MOVE | TOUCHEVENTF_INRANGE);
        if (c[i].flags & SHZ_CONTACT_PRIMARY) t->dwFlags |= TOUCHEVENTF_PRIMARY;
    }
    return TRUE;
}

/* The handle names one of the kernel's recent frames; there is nothing to free. */
DLLAPI BOOL WINAPI CloseTouchInputHandle(HTOUCHINPUT h)
{
    if (!h) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    return TRUE;
}

/* ---------------------------------------------------------------- gestures */
DLLAPI BOOL WINAPI SetGestureConfig(HWND hwnd, DWORD reserved, UINT n, PGESTURECONFIG cfg, UINT cb)
{
    shz_input_t in;
    uint32_t block;
    UINT i;
    if (reserved || !n || !cfg || cb != sizeof *cfg) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    U32_NEED_GFX(FALSE);
    if (touch_simple(SHZ_IN_TOUCH_WINDOW, (int64_t)(uintptr_t)hwnd, SHZ_TW_QUERY, 0, &in) < 0) return FALSE;
    block = (uint32_t)(in.out0 >> 32);
    for (i = 0; i < n; ++i) {
        uint32_t bits = 0;
        int want, unwant;
        switch (cfg[i].dwID) {
        case 0: bits = SHZ_TB_ZOOM | SHZ_TB_ROTATE | SHZ_TB_PAN | SHZ_TB_TWOFINGERPAN; break;
        case GID_ZOOM: bits = SHZ_TB_ZOOM; break;
        case GID_PAN: bits = SHZ_TB_PAN | SHZ_TB_TWOFINGERPAN; break;
        case GID_ROTATE: bits = SHZ_TB_ROTATE; break;
        default: break;                                                 /* the taps cannot be turned off */
        }
        want = cfg[i].dwWant != 0;
        unwant = cfg[i].dwID == GID_PAN ? (cfg[i].dwBlock & GC_PAN) != 0 : cfg[i].dwBlock != 0;
        if (want) block &= ~bits;
        if (unwant) block |= bits;
    }
    return touch_window(hwnd, SHZ_TW_BLOCK, block);
}

static int gesture_get(HGESTUREINFO h, shz_gesture_t *g)
{
    shz_input_t in;
    memset(&in, 0, sizeof in);
    in.op = SHZ_IN_GESTURE_GET;
    in.a = (int64_t)(uintptr_t)h;
    in.buf = (uint64_t)(uintptr_t)g;
    in.buf_len = sizeof *g;
    return touch_op(&in) >= 0;
}

DLLAPI BOOL WINAPI GetGestureInfo(HGESTUREINFO h, PGESTUREINFO out)
{
    shz_gesture_t g;
    if (!out || out->cbSize != sizeof *out) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!gesture_get(h, &g)) return FALSE;
    out->dwFlags = g.flags;
    out->dwID = g.id;
    out->hwndTarget = (HWND)(uintptr_t)g.hwnd;
    out->ptsLocation.x = (SHORT)g.x;
    out->ptsLocation.y = (SHORT)g.y;
    out->dwInstanceID = g.instance;
    out->dwSequenceID = g.sequence;
    out->ullArguments = g.arguments;
    out->cbExtraArgs = 0;
    return TRUE;
}

DLLAPI BOOL WINAPI CloseGestureInfoHandle(HGESTUREINFO h)
{
    if (!h) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    return TRUE;
}
DLLAPI BOOL WINAPI GetGestureExtraArgs(HGESTUREINFO h, UINT cb, PBYTE p)
{
    (void)h; (void)cb; (void)p;
    SetLastError(ERROR_INVALID_DATA);                                   /* no gesture here has extra arguments */
    return FALSE;
}

/* DefWindowProc's view of a gesture sequence (one per thread: gestures do not interleave). A small table keyed by thread
 * id: __thread would need libgcc's emulated TLS, which this DLL does not link. */
struct scroll { DWORD tid; int32_t x, y, ax, ay, zoom; };

static struct scroll *scroll_state(void)
{
    static struct scroll slots[16];
    const DWORD tid = GetCurrentThreadId();
    struct scroll *s = &slots[(tid >> 2) % 16];
    if (s->tid != tid) {
        memset(s, 0, sizeof *s);
        s->tid = tid;
    }
    return s;
}

#define WHEEL_QUANTUM 40                /* programs divide by 40; three wheel units per pixel of finger travel */

static void wheel(HWND hwnd, UINT msg, int delta, WORD keys, int x, int y)
{
    SendMessageW(hwnd, msg, MAKEWPARAM(keys, (WORD)(SHORT)delta), MAKELPARAM((WORD)x, (WORD)y));
}

static void default_gesture(HWND hwnd, const shz_gesture_t *g)
{
    struct scroll *const sc = scroll_state();
    if (g->id == GID_PAN) {
        if (g->flags & GF_BEGIN) {
            HWND top = GetAncestor(hwnd, GA_ROOT);
            if (top && top != GetForegroundWindow() && !(GetWindowLongW(top, GWL_EXSTYLE) & WS_EX_NOACTIVATE))
                SetForegroundWindow(top);
            sc->ax = sc->ay = 0;
        } else {
            sc->ax -= (g->x - sc->x) * 3;                     /* the content follows the finger */
            sc->ay += (g->y - sc->y) * 3;
        }
        sc->x = g->x;
        sc->y = g->y;
        {
            const int dy = sc->ay / WHEEL_QUANTUM * WHEEL_QUANTUM, dx = sc->ax / WHEEL_QUANTUM * WHEEL_QUANTUM;
            sc->ay -= dy;
            sc->ax -= dx;
            if (dy) wheel(hwnd, WM_MOUSEWHEEL, dy, 0, g->x, g->y);
            if (dx) wheel(hwnd, WM_MOUSEHWHEEL, dx, 0, g->x, g->y);
        }
    } else if (g->id == GID_ZOOM) {
        const int d = (int)g->arguments;
        if (g->flags & GF_BEGIN) sc->zoom = d > 0 ? d : 1;
        else if (sc->zoom > 0 && d * 10 >= sc->zoom * 11) {   /* one wheel notch for every tenth */
            wheel(hwnd, WM_MOUSEWHEEL, WHEEL_DELTA, MK_CONTROL, g->x, g->y);
            sc->zoom = d;
        } else if (sc->zoom > 0 && d > 0 && d * 11 <= sc->zoom * 10) {
            wheel(hwnd, WM_MOUSEWHEEL, -WHEEL_DELTA, MK_CONTROL, g->x, g->y);
            sc->zoom = d;
        }
    }
}

/* DefWindowProc: the touch messages. */
LRESULT u32_def_touch(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, int *handled)
{
    shz_input_t in;
    *handled = 1;
    switch (msg) {
    case WM_POINTERDOWN:
        touch_simple(SHZ_IN_POINTER_PROMOTE, LOWORD(wp), 0, 0, &in);
        return 0;
    case WM_POINTERUPDATE:
    case WM_POINTERUP:
    case WM_POINTERCAPTURECHANGED:
        return 0;
    case WM_TOUCH: {
        shz_contact_t c[SHZ_TOUCH_MAX];
        uint32_t n, i;
        if (touch_frame((HTOUCHINPUT)lp, c, &n))
            for (i = 0; i < n; ++i)
                if (c[i].flags & SHZ_CONTACT_WENT_DOWN) touch_simple(SHZ_IN_POINTER_PROMOTE, c[i].id, 0, 0, &in);
        return 0;
    }
    case WM_GESTURE: {
        shz_gesture_t g;
        if (gesture_get((HGESTUREINFO)lp, &g)) default_gesture(hwnd, &g);
        return 0;
    }
    default:
        *handled = 0;
        return 0;
    }
}

/* ---------------------------------------------------------------- pointer information */
static int pointer_get(UINT32 id, shz_pointer_t *p)
{
    shz_input_t in;
    memset(&in, 0, sizeof in);
    in.op = SHZ_IN_POINTER_GET;
    in.a = id;
    in.buf = (uint64_t)(uintptr_t)p;
    in.buf_len = sizeof *p;
    return u32_display(0) && touch_op(&in) >= 0;
}

static void fill_pointer(const shz_pointer_t *p, POINTER_INFO *info)
{
    memset(info, 0, sizeof *info);
    info->pointerType = PT_TOUCH;
    info->pointerId = p->pointer_id;
    info->frameId = p->frame;
    info->pointerFlags = POINTER_FLAG_INRANGE | POINTER_FLAG_FIRSTBUTTON;
    if (p->flags & SHZ_CONTACT_DOWN) info->pointerFlags |= POINTER_FLAG_INCONTACT | POINTER_FLAG_UPDATE;
    else info->pointerFlags |= POINTER_FLAG_UP;
    if (p->flags & SHZ_CONTACT_PRIMARY) info->pointerFlags |= POINTER_FLAG_PRIMARY;
    if (p->flags & SHZ_CONTACT_CANCELED) info->pointerFlags |= POINTER_FLAG_CANCELED;
    info->hwndTarget = (HWND)(uintptr_t)p->hwnd;
    info->ptPixelLocation.x = info->ptPixelLocationRaw.x = p->x;
    info->ptPixelLocation.y = info->ptPixelLocationRaw.y = p->y;
    info->dwTime = p->time;
    info->historyCount = 1;
}

DLLAPI BOOL WINAPI GetPointerType(UINT32 id, POINTER_INPUT_TYPE *type)
{
    shz_pointer_t p;
    if (!type) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (id == 1) { *type = PT_MOUSE; return TRUE; }
    if (!pointer_get(id, &p)) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    *type = PT_TOUCH;
    return TRUE;
}

DLLAPI BOOL WINAPI GetPointerInfo(UINT32 id, POINTER_INFO *info)
{
    shz_pointer_t p;
    if (!info || !pointer_get(id, &p)) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    fill_pointer(&p, info);
    return TRUE;
}

DLLAPI BOOL WINAPI GetPointerTouchInfo(UINT32 id, POINTER_TOUCH_INFO *info)
{
    shz_pointer_t p;
    if (!info || !pointer_get(id, &p)) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    memset(info, 0, sizeof *info);
    fill_pointer(&p, &info->pointerInfo);
    return TRUE;
}

DLLAPI BOOL WINAPI GetPointerPenInfo(UINT32 id, POINTER_PEN_INFO *info)
{
    (void)id; (void)info;
    SetLastError(ERROR_INVALID_PARAMETER);                              /* no pens */
    return FALSE;
}

DLLAPI BOOL WINAPI RegisterPointerDeviceNotifications(HWND hwnd, BOOL range)
{
    (void)range;
    return IsWindow(hwnd);
}

DLLAPI BOOL WINAPI GetPointerDevices(UINT32 *count, POINTER_DEVICE_INFO *devs)
{
    uint32_t contacts, have;
    if (!count) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    have = (u32_tablet_state(&contacts) & 2u) ? 1 : 0;
    if (devs && have && *count >= 1) {
        static const WCHAR name[] = { 'T', 'o', 'u', 'c', 'h', ' ', 's', 'c', 'r', 'e', 'e', 'n', 0 };
        memset(devs, 0, sizeof *devs);
        devs->device = (HANDLE)(uintptr_t)1;
        devs->pointerDeviceType = POINTER_DEVICE_TYPE_TOUCH;
        devs->maxActiveContacts = (USHORT)contacts;
        memcpy(devs->productString, name, sizeof name);
    }
    *count = have;
    return TRUE;
}

DLLAPI BOOL WINAPI GetPointerDevice(HANDLE dev, POINTER_DEVICE_INFO *info)
{
    UINT32 n = 1;
    if (dev != (HANDLE)(uintptr_t)1 || !info || !GetPointerDevices(&n, info) || !n) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}

/* ---------------------------------------------------------------- injection */
static UINT32 g_inject_max;

DLLAPI BOOL WINAPI InitializeTouchInjection(UINT32 max_count, DWORD mode)
{
    (void)mode;
    if (!max_count || max_count > SHZ_TOUCH_MAX) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    g_inject_max = max_count;
    return TRUE;
}

DLLAPI BOOL WINAPI InjectTouchInput(UINT32 n, const POINTER_TOUCH_INFO *t)
{
    shz_contact_t c[SHZ_TOUCH_MAX];
    shz_input_t in;
    UINT32 i;
    if (!n || n > g_inject_max || !t) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    U32_NEED_GFX(FALSE);
    for (i = 0; i < n; ++i) {
        const POINTER_INFO *p = &t[i].pointerInfo;
        memset(&c[i], 0, sizeof c[i]);
        if (p->pointerType != PT_TOUCH) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
        c[i].id = p->pointerId;
        c[i].x = p->ptPixelLocation.x;
        c[i].y = p->ptPixelLocation.y;
        if ((p->pointerFlags & POINTER_FLAG_INCONTACT) && !(p->pointerFlags & POINTER_FLAG_UP)) c[i].flags |= SHZ_CONTACT_DOWN;
        if (p->pointerFlags & POINTER_FLAG_CANCELED) c[i].flags = SHZ_CONTACT_CANCELED;
    }
    memset(&in, 0, sizeof in);
    in.op = SHZ_IN_TOUCH_INJECT;
    in.a = n;
    in.buf = (uint64_t)(uintptr_t)c;
    in.buf_len = n * (uint32_t)sizeof c[0];
    return touch_op(&in) >= 0;
}
