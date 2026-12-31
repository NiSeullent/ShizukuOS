/* SPDX-License-Identifier: GPL-2.0-only
 * dinput8.dll - DirectInput 8 over the game controller slots (shzpad.h) and user32's keyboard and pointer state.
 *
 * Devices: the system mouse, the system keyboard and one game pad per occupied controller slot, mapped as Windows maps an
 * Xbox pad (shzpad.h): X/Y, Z (both triggers), Rx/Ry, one POV hat, ten buttons. The A and W interfaces have the same
 * method order, so one vtable serves both and `wide` picks the string form.
 *
 * Every device is sampled, not event driven: state and buffered data come from the calls GetDeviceState, GetDeviceData and
 * Poll, so a change that reverts between two calls is not seen (the keyboard keeps quick taps through GetAsyncKeyState's
 * "pressed since the last call" bit). The mouse reports no wheel; its relative motion is the pointer's motion, recentred
 * in the window in foreground-exclusive mode. There is no force feedback and no action mapping. */
#include "nt.h"
#include <wingdi.h>
#include <winuser.h>
#define COBJMACROS
#define CINTERFACE
#include <initguid.h>
#include <unknwn.h>
#define DIRECTINPUT_VERSION 0x0800
#include <dinput.h>
#include <string.h>
#include "shzpad.h"
#include "shzkbd.h"

#define MAX_OBJECTS 128
#define MAX_EMPTY_POVS 8
#define MAX_BUFFER 1024u
#define ASPECT_MASK 0x00000F00u

enum { KIND_MOUSE, KIND_KEYBOARD, KIND_PAD };
/* what an object reads: pads use SRC_X.. SRC_BUTTON + n, the mouse SRC_X/Y/Z and SRC_BUTTON + n, the keyboard a VK code */
enum { SRC_X, SRC_Y, SRC_Z, SRC_RX, SRC_RY, SRC_POV, SRC_BUTTON };

typedef struct {
    const GUID *guid;
    DWORD type;                         /* DIDFT_* kind | instance << 8 */
    DWORD native;                       /* offset in the device's own format (DIJOYSTATE, DIK code, DIMOUSESTATE2) */
    WORD page, usage;
    int src;
} di_object;

typedef struct {
    LONG lo, hi;
    DWORD dead, sat;                    /* 0..10000 */
} di_axis;

typedef struct {
    const IDirectInputDevice8WVtbl *lpVtbl;
    LONG refs;
    int wide, kind;
    unsigned slot;                      /* KIND_PAD */
    SRWLOCK lock;
    di_object obj[MAX_OBJECTS];
    unsigned objects;
    int ofs[MAX_OBJECTS];               /* offset in the application's format, -1 when not asked for */
    di_axis axis[5];                    /* KIND_PAD: by SRC_X..SRC_RY */
    DWORD data_size;                    /* 0: no format set */
    DWORD empty_pov[MAX_EMPTY_POVS];    /* POV entries of the format that no object fills: they read "centred" */
    unsigned empty_povs;
    int relative;                       /* mouse axis mode */
    HWND window;
    DWORD coop;
    int acquired;
    HANDLE event;
    LONG last[MAX_OBJECTS];             /* the sample buffered data is compared with */
    LONG accum[3];                      /* relative mouse motion not yet read by GetDeviceState */
    LONG total[3];                      /* absolute mouse axes */
    POINT pointer;
    DIDEVICEOBJECTDATA *queue;
    DWORD queue_cap, queue_head, queue_count, sequence;
    int overflow;
    DWORD buffer_size;
} di_device;

typedef struct {
    const IDirectInput8WVtbl *lpVtbl;
    LONG refs;
    int wide;
} di_input;

static const IDirectInputDevice8WVtbl device_vtbl;
static const IDirectInput8WVtbl input_vtbl;

/* ---------------------------------------------------------------- identity */

/* {5348505A-4144-0000-8000-53485A5041xx}: the instance GUID of controller slot xx */
static void pad_instance_guid(GUID *g, unsigned slot)
{
    static const GUID base = {0x5348505Au, 0x4144, 0x0000, {0x80, 0x00, 'S', 'H', 'Z', 'P', 'A', 0}};
    *g = base;
    g->Data4[7] = (BYTE)slot;
}

/* The product GUID form of HID devices: {PPPPVVVV-0000-0000-0000-504944564944}. */
static void pad_product_guid(GUID *g, const shz_pad_t *p)
{
    static const GUID base = {0, 0, 0, {0, 0, 'P', 'I', 'D', 'V', 'I', 'D'}};
    *g = base;
    g->Data1 = (DWORD)p->vendor | (DWORD)p->product << 16;
}

static const char *pad_name(const shz_pad_t *p)
{
    switch (p->type) {
    case SHZ_PAD_XBOX360: return "Controller (Xbox 360 compatible)";
    case SHZ_PAD_XBOXONE: return "Controller (Xbox One compatible)";
    case SHZ_PAD_PLAYSTATION: return "Wireless Controller";
    default: return "HID Game Controller";
    }
}

static void put_a(char *dst, const char *src, unsigned cap)
{
    unsigned i = 0;
    for (; src[i] && i + 1 < cap; ++i) dst[i] = src[i];
    dst[i] = 0;
}

static void put_w(WCHAR *dst, const char *src, unsigned cap)
{
    unsigned i = 0;
    for (; src[i] && i + 1 < cap; ++i) dst[i] = (unsigned char)src[i];
    dst[i] = 0;
}

static DWORD device_type(int kind)
{
    if (kind == KIND_MOUSE) return DI8DEVTYPE_MOUSE | (DI8DEVTYPEMOUSE_TRADITIONAL << 8);
    if (kind == KIND_KEYBOARD) return DI8DEVTYPE_KEYBOARD | (DI8DEVTYPEKEYBOARD_PCENH << 8);
    return DI8DEVTYPE_GAMEPAD | (DI8DEVTYPEGAMEPAD_STANDARD << 8) | DIDEVTYPE_HID;
}

/* Fills a DIDEVICEINSTANCE{A,W} (either size version); info->dwSize is checked by the caller. */
static void fill_instance(int wide, void *out, int kind, unsigned slot, const shz_pad_t *pad)
{
    GUID instance, product;
    const char *name;
    DWORD type = device_type(kind), size = *(DWORD *)out;
    WORD page = 1, usage = kind == KIND_MOUSE ? 2 : kind == KIND_KEYBOARD ? 6 : 5;
    if (kind == KIND_MOUSE) { instance = GUID_SysMouse; product = GUID_SysMouse; name = "Mouse"; }
    else if (kind == KIND_KEYBOARD) { instance = GUID_SysKeyboard; product = GUID_SysKeyboard; name = "Keyboard"; }
    else { pad_instance_guid(&instance, slot); pad_product_guid(&product, pad); name = pad_name(pad); }
    memset((char *)out + sizeof(DWORD), 0, size - sizeof(DWORD));
    if (wide) {
        DIDEVICEINSTANCEW *d = out;
        d->guidInstance = instance;
        d->guidProduct = product;
        d->dwDevType = type;
        put_w(d->tszInstanceName, name, MAX_PATH);
        put_w(d->tszProductName, name, MAX_PATH);
        if (size >= sizeof *d) { d->wUsagePage = page; d->wUsage = usage; }
    } else {
        DIDEVICEINSTANCEA *d = out;
        d->guidInstance = instance;
        d->guidProduct = product;
        d->dwDevType = type;
        put_a(d->tszInstanceName, name, MAX_PATH);
        put_a(d->tszProductName, name, MAX_PATH);
        if (size >= sizeof *d) { d->wUsagePage = page; d->wUsage = usage; }
    }
}

static int instance_size_ok(int wide, DWORD size)
{
    if (wide) return size == sizeof(DIDEVICEINSTANCEW) || size == offsetof(DIDEVICEINSTANCEW, guidFFDriver);
    return size == sizeof(DIDEVICEINSTANCEA) || size == offsetof(DIDEVICEINSTANCEA, guidFFDriver);
}

/* ---------------------------------------------------------------- objects */

static void add_object(di_device *d, const GUID *guid, DWORD kind, unsigned instance, DWORD native, WORD page, WORD usage, int src)
{
    di_object *o;
    if (d->objects >= MAX_OBJECTS) return;
    o = &d->obj[d->objects];
    o->guid = guid;
    o->type = kind | DIDFT_MAKEINSTANCE(instance);
    o->native = native;
    o->page = page;
    o->usage = usage;
    o->src = src;
    d->ofs[d->objects++] = -1;
}

static void build_objects(di_device *d)
{
    unsigned i;
    if (d->kind == KIND_PAD) {
        static const GUID *const guid[5] = {&GUID_XAxis, &GUID_YAxis, &GUID_ZAxis, &GUID_RxAxis, &GUID_RyAxis};
        static const WORD usage[5] = {0x30, 0x31, 0x32, 0x33, 0x34};
        static const DWORD native[5] = {0, 4, 8, 12, 16};
        for (i = 0; i < 5; ++i) add_object(d, guid[i], DIDFT_ABSAXIS, i, native[i], 1, usage[i], SRC_X + (int)i);
        add_object(d, &GUID_POV, DIDFT_POV, 0, 32, 1, 0x39, SRC_POV);
        for (i = 0; i < SHZ_PAD_BUTTONS; ++i)
            add_object(d, &GUID_Button, DIDFT_PSHBUTTON, i, 48 + i, 9, (WORD)(i + 1), SRC_BUTTON + (int)i);
    } else if (d->kind == KIND_MOUSE) {
        add_object(d, &GUID_XAxis, DIDFT_RELAXIS, 0, 0, 1, 0x30, SRC_X);
        add_object(d, &GUID_YAxis, DIDFT_RELAXIS, 1, 4, 1, 0x31, SRC_Y);
        add_object(d, &GUID_ZAxis, DIDFT_RELAXIS, 2, 8, 1, 0x38, SRC_Z);
        for (i = 0; i < 5; ++i) add_object(d, &GUID_Button, DIDFT_PSHBUTTON, i, 12 + i, 9, (WORD)(i + 1), SRC_BUTTON + (int)i);
    } else {
        /* the DIK codes are the set 1 scan codes, with 0x80 added to the E0-prefixed ones */
        for (i = 1; i < sizeof shz_kbd_set1; ++i)
            if (shz_kbd_set1[i]) {
                /* a keypad key is told from the navigation cluster by its NumLock virtual key */
                const int pad = i >= 0x47 && i < 0x54 && shz_kbd_numpad[i - 0x47];
                add_object(d, &GUID_Key, DIDFT_PSHBUTTON, i, i, 7, 0, pad ? shz_kbd_numpad[i - 0x47] : shz_kbd_set1[i]);
            }
        for (i = 1; i < 0x80; ++i)
            if (shz_kbd_e0((uint8_t)i))       /* keypad Enter has Enter's virtual key: it cannot be told apart */
                add_object(d, &GUID_Key, DIDFT_PSHBUTTON, i | 0x80, i | 0x80, 7, 0, i == 0x1C ? 0 : shz_kbd_e0((uint8_t)i));
    }
}

static void object_name(const di_device *d, const di_object *o, char *out, unsigned cap)
{
    static const char *const axis[5] = {"X Axis", "Y Axis", "Z Axis", "X Rotation", "Y Rotation"};
    const unsigned instance = DIDFT_GETINSTANCE(o->type);
    char digits[8];
    unsigned n = 0, v, len = 0;
    const char *prefix;
    if (o->type & DIDFT_AXIS) {
        put_a(out, d->kind == KIND_MOUSE && o->src == SRC_Z ? "Wheel" : axis[o->src - SRC_X], cap);
        return;
    }
    if (o->type & DIDFT_POV) { put_a(out, "Hat Switch", cap); return; }
    prefix = d->kind == KIND_KEYBOARD ? "Key " : "Button ";
    v = instance;
    do digits[n++] = (char)('0' + v % 10); while ((v /= 10) != 0);
    while (prefix[len] && len + 1 < cap) { out[len] = prefix[len]; ++len; }
    while (n && len + 1 < cap) out[len++] = digits[--n];
    out[len] = 0;
}

static int object_index(const di_device *d, DWORD how, DWORD obj)
{
    unsigned i;
    for (i = 0; i < d->objects; ++i) {
        const di_object *o = &d->obj[i];
        if (how == DIPH_BYOFFSET) {
            if (d->data_size ? d->ofs[i] == (int)obj : o->native == obj) return (int)i;
        } else if (how == DIPH_BYID) {
            if ((o->type & DIDFT_INSTANCEMASK) == (obj & DIDFT_INSTANCEMASK) && (DIDFT_GETTYPE(o->type) & DIDFT_GETTYPE(obj)))
                return (int)i;
        } else if (how == DIPH_BYUSAGE) {
            if (o->usage == LOWORD(obj) && o->page == HIWORD(obj)) return (int)i;
        }
    }
    return -1;
}

static void fill_object(const di_device *d, unsigned i, void *out)
{
    const di_object *o = &d->obj[i];
    const DWORD size = *(DWORD *)out;
    const DWORD ofs = d->data_size && d->ofs[i] >= 0 ? (DWORD)d->ofs[i] : o->native;
    const DWORD flags = (o->type & DIDFT_AXIS) ? DIDOI_ASPECTPOSITION : 0;
    char name[32];
    object_name(d, o, name, sizeof name);
    memset((char *)out + sizeof(DWORD), 0, size - sizeof(DWORD));
    if (d->wide) {
        DIDEVICEOBJECTINSTANCEW *w = out;
        w->guidType = *o->guid;
        w->dwOfs = ofs;
        w->dwType = o->type;
        w->dwFlags = flags;
        put_w(w->tszName, name, MAX_PATH);
        if (size >= sizeof *w) { w->wUsagePage = o->page; w->wUsage = o->usage; }
    } else {
        DIDEVICEOBJECTINSTANCEA *a = out;
        a->guidType = *o->guid;
        a->dwOfs = ofs;
        a->dwType = o->type;
        a->dwFlags = flags;
        put_a(a->tszName, name, MAX_PATH);
        if (size >= sizeof *a) { a->wUsagePage = o->page; a->wUsage = o->usage; }
    }
}

/* ---------------------------------------------------------------- sampling */

/* A pad axis on 0..65535 through dead zone, saturation and range. */
static LONG scale_axis(const di_axis *a, uint32_t raw)
{
    const LONG64 d = (LONG64)raw - 32768;
    const LONG64 centre = ((LONG64)a->lo + a->hi + 1) / 2;
    const LONG64 dead = (LONG64)a->dead * 100, sat = (LONG64)a->sat * 100;
    LONG64 f = (d < 0 ? -d : d) * 1000000 / (d < 0 ? 32768 : 32767);
    if (f <= dead) f = 0;
    else if (f >= sat) f = 1000000;
    else f = (f - dead) * 1000000 / (sat - dead);
    return (LONG)(d < 0 ? centre - (f * (centre - a->lo) + 500000) / 1000000
                        : centre + (f * (a->hi - centre) + 500000) / 1000000);
}

static int is_foreground(const di_device *d)
{
    return d->window && GetForegroundWindow() == d->window;
}

/* The device's current values by object. Returns 0 when the device is gone. */
static int sample(di_device *d, LONG *v)
{
    unsigned i;
    if (d->kind == KIND_PAD) {
        shz_pad_t p;
        uint32_t buttons;
        if (!shz_pad_read(d->slot, &p)) return 0;
        buttons = shz_pad_buttons(&p);
        for (i = 0; i < d->objects; ++i) {
            const int src = d->obj[i].src;
            switch (src) {
            case SRC_X: v[i] = scale_axis(&d->axis[0], shz_pad_x(&p)); break;
            case SRC_Y: v[i] = scale_axis(&d->axis[1], shz_pad_y(&p)); break;
            case SRC_Z: v[i] = scale_axis(&d->axis[2], shz_pad_z(&p)); break;
            case SRC_RX: v[i] = scale_axis(&d->axis[3], shz_pad_rx(&p)); break;
            case SRC_RY: v[i] = scale_axis(&d->axis[4], shz_pad_ry(&p)); break;
            case SRC_POV: v[i] = (LONG)shz_pad_pov(&p); break;
            default: v[i] = buttons >> (src - SRC_BUTTON) & 1 ? 0x80 : 0; break;
            }
        }
    } else if (d->kind == KIND_MOUSE) {
        static const int vk[5] = {VK_LBUTTON, VK_RBUTTON, VK_MBUTTON, VK_XBUTTON1, VK_XBUTTON2};
        POINT now = d->pointer;
        LONG dx, dy;
        GetCursorPos(&now);
        dx = now.x - d->pointer.x;
        dy = now.y - d->pointer.y;
        d->pointer = now;
        if ((d->coop & DISCL_EXCLUSIVE) && (d->coop & DISCL_FOREGROUND) && is_foreground(d)) {
            RECT r;
            if (GetWindowRect(d->window, &r)) {
                const int cx = (r.left + r.right) / 2, cy = (r.top + r.bottom) / 2;
                if ((now.x != cx || now.y != cy) && SetCursorPos(cx, cy)) GetCursorPos(&d->pointer);
            }
        }
        d->accum[0] += dx; d->accum[1] += dy;
        d->total[0] += dx; d->total[1] += dy;
        for (i = 0; i < d->objects; ++i) {
            const int src = d->obj[i].src;
            if (src == SRC_X) v[i] = dx;
            else if (src == SRC_Y) v[i] = dy;
            else if (src == SRC_Z) v[i] = 0;
            else v[i] = GetAsyncKeyState(vk[src - SRC_BUTTON]) & 0x8000 ? 0x80 : 0;
        }
    } else {
        for (i = 0; i < d->objects; ++i) {
            const SHORT s = d->obj[i].src ? GetAsyncKeyState(d->obj[i].src) : 0;
            /* bit 0: pressed since the previous call; a tap between two samples still shows once */
            v[i] = (s & 0x8000) || ((s & 1) && !d->last[i]) ? 0x80 : 0;
        }
    }
    return 1;
}

static void push_event(di_device *d, DWORD ofs, DWORD value)
{
    DIDEVICEOBJECTDATA *e;
    if (!d->queue_cap) return;
    if (d->queue_count == d->queue_cap) {           /* the oldest entry goes; GetDeviceData reports the overflow */
        d->queue_head = (d->queue_head + 1) % d->queue_cap;
        --d->queue_count;
        d->overflow = 1;
    }
    e = &d->queue[(d->queue_head + d->queue_count) % d->queue_cap];
    memset(e, 0, sizeof *e);
    e->dwOfs = ofs;
    e->dwData = value;
    e->dwTimeStamp = GetTickCount();
    e->dwSequence = ++d->sequence;
    ++d->queue_count;
}

/* Sample and record what changed. Lock held, device acquired. */
static int update(di_device *d, LONG *v)
{
    unsigned i;
    int changed = 0;
    if (!sample(d, v)) return 0;
    for (i = 0; i < d->objects; ++i) {
        const int relative = d->kind == KIND_MOUSE && (d->obj[i].type & DIDFT_AXIS);
        if (relative ? v[i] != 0 : v[i] != d->last[i]) {
            changed = 1;
            if (d->ofs[i] >= 0)
                push_event(d, (DWORD)d->ofs[i], (DWORD)(relative && !d->relative ? d->total[d->obj[i].src - SRC_X] : v[i]));
        }
        d->last[i] = v[i];
    }
    if (changed && d->event) SetEvent(d->event);
    return 1;
}

/* DI_OK when the device can be read now; otherwise the error, with a lost device released. */
static HRESULT readable(di_device *d)
{
    if (!d->acquired) return DIERR_NOTACQUIRED;
    if ((d->coop & DISCL_FOREGROUND) && !is_foreground(d)) {
        d->acquired = 0;
        return DIERR_INPUTLOST;
    }
    return DI_OK;
}

/* ---------------------------------------------------------------- IDirectInputDevice8 */

#define DEV(iface) ((di_device *)(iface))

static HRESULT WINAPI dev_query(IDirectInputDevice8W *iface, REFIID iid, void **out)
{
    di_device *d = DEV(iface);
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, d->wide ? &IID_IDirectInputDevice8W : &IID_IDirectInputDevice8A)) {
        InterlockedIncrement(&d->refs);
        *out = d;
        return S_OK;
    }
    *out = 0;
    return E_NOINTERFACE;
}

static ULONG WINAPI dev_addref(IDirectInputDevice8W *iface) { return (ULONG)InterlockedIncrement(&DEV(iface)->refs); }

static ULONG WINAPI dev_release(IDirectInputDevice8W *iface)
{
    di_device *d = DEV(iface);
    const LONG refs = InterlockedDecrement(&d->refs);
    if (!refs) {
        if (d->queue) HeapFree(GetProcessHeap(), 0, d->queue);
        HeapFree(GetProcessHeap(), 0, d);
    }
    return (ULONG)refs;
}

static HRESULT WINAPI dev_capabilities(IDirectInputDevice8W *iface, DIDEVCAPS *caps)
{
    di_device *d = DEV(iface);
    DWORD size, i, axes = 0, buttons = 0, povs = 0;
    shz_pad_t p;
    if (!caps) return E_POINTER;
    size = caps->dwSize;
    if (size != sizeof *caps && size != offsetof(DIDEVCAPS, dwFFSamplePeriod)) return DIERR_INVALIDPARAM;
    for (i = 0; i < d->objects; ++i) {
        if (d->obj[i].type & DIDFT_AXIS) ++axes;
        else if (d->obj[i].type & DIDFT_POV) ++povs;
        else ++buttons;
    }
    memset((char *)caps + sizeof(DWORD), 0, size - sizeof(DWORD));
    caps->dwFlags = DIDC_ATTACHED;
    if (d->kind == KIND_PAD) {
        caps->dwFlags |= DIDC_POLLEDDEVICE | DIDC_POLLEDDATAFORMAT;
        if (!shz_pad_read(d->slot, &p)) caps->dwFlags &= ~(DWORD)DIDC_ATTACHED;
    }
    caps->dwDevType = device_type(d->kind);
    caps->dwAxes = axes;
    caps->dwButtons = buttons;
    caps->dwPOVs = povs;
    return DI_OK;
}

static HRESULT WINAPI dev_enum_objects(IDirectInputDevice8W *iface, LPDIENUMDEVICEOBJECTSCALLBACKW cb, void *ref, DWORD flags)
{
    di_device *d = DEV(iface);
    unsigned i;
    DIDEVICEOBJECTINSTANCEW w;
    DIDEVICEOBJECTINSTANCEA a;
    if (!cb) return DIERR_INVALIDPARAM;
    if (flags & (DIDFT_FFACTUATOR | DIDFT_FFEFFECTTRIGGER)) return DI_OK;
    for (i = 0; i < d->objects; ++i) {
        void *item = d->wide ? (void *)&w : (void *)&a;
        if (DIDFT_GETTYPE(flags) && !(DIDFT_GETTYPE(d->obj[i].type) & DIDFT_GETTYPE(flags))) continue;
        *(DWORD *)item = d->wide ? sizeof w : sizeof a;
        fill_object(d, i, item);
        if (cb(item, ref) != DIENUM_CONTINUE) break;
    }
    return DI_OK;
}

static HRESULT check_header(const DIPROPHEADER *h, DWORD size)
{
    if (!h || h->dwHeaderSize != sizeof *h || h->dwSize != size) return DIERR_INVALIDPARAM;
    if (h->dwHow == DIPH_DEVICE && h->dwObj) return DIERR_INVALIDPARAM;
    if (h->dwHow > DIPH_BYUSAGE) return DIERR_INVALIDPARAM;
    return DI_OK;
}

static HRESULT WINAPI dev_get_property(IDirectInputDevice8W *iface, REFGUID prop, DIPROPHEADER *h)
{
    di_device *d = DEV(iface);
    shz_pad_t p;
    int i = -1;
    HRESULT hr;
    if (!h) return DIERR_INVALIDPARAM;
    if (h->dwHow != DIPH_DEVICE && (i = object_index(d, h->dwHow, h->dwObj)) < 0) return DIERR_OBJECTNOTFOUND;
    if (prop == DIPROP_RANGE) {
        DIPROPRANGE *r = (DIPROPRANGE *)h;
        if ((hr = check_header(h, sizeof *r)) != DI_OK) return hr;
        if (i < 0 || !(d->obj[i].type & DIDFT_AXIS)) return DIERR_UNSUPPORTED;
        if (d->kind != KIND_PAD) { r->lMin = DIPROPRANGE_NOMIN; r->lMax = DIPROPRANGE_NOMAX; return DI_OK; }
        r->lMin = d->axis[d->obj[i].src].lo;
        r->lMax = d->axis[d->obj[i].src].hi;
        return DI_OK;
    }
    if (prop == DIPROP_DEADZONE || prop == DIPROP_SATURATION || prop == DIPROP_BUFFERSIZE || prop == DIPROP_AXISMODE ||
        prop == DIPROP_GRANULARITY || prop == DIPROP_JOYSTICKID || prop == DIPROP_VIDPID) {
        DIPROPDWORD *v = (DIPROPDWORD *)h;
        if ((hr = check_header(h, sizeof *v)) != DI_OK) return hr;
        if (prop == DIPROP_BUFFERSIZE) v->dwData = d->buffer_size;
        else if (prop == DIPROP_AXISMODE) v->dwData = d->kind == KIND_MOUSE && d->relative ? DIPROPAXISMODE_REL : DIPROPAXISMODE_ABS;
        else if (prop == DIPROP_GRANULARITY) v->dwData = 1;
        else if (prop == DIPROP_DEADZONE || prop == DIPROP_SATURATION) {
            if (d->kind != KIND_PAD || i < 0 || !(d->obj[i].type & DIDFT_AXIS)) return DIERR_UNSUPPORTED;
            v->dwData = prop == DIPROP_DEADZONE ? d->axis[d->obj[i].src].dead : d->axis[d->obj[i].src].sat;
        } else {
            if (d->kind != KIND_PAD) return DIERR_UNSUPPORTED;
            if (!shz_pad_read(d->slot, &p)) return DIERR_UNPLUGGED;
            v->dwData = prop == DIPROP_JOYSTICKID ? d->slot : (DWORD)p.vendor | (DWORD)p.product << 16;
        }
        return DI_OK;
    }
    if (prop == DIPROP_INSTANCENAME || prop == DIPROP_PRODUCTNAME) {
        DIPROPSTRING *s = (DIPROPSTRING *)h;
        const char *name;
        if ((hr = check_header(h, sizeof *s)) != DI_OK) return hr;
        if (d->kind == KIND_PAD && !shz_pad_read(d->slot, &p)) return DIERR_UNPLUGGED;
        name = d->kind == KIND_MOUSE ? "Mouse" : d->kind == KIND_KEYBOARD ? "Keyboard" : pad_name(&p);
        put_w(s->wsz, name, MAX_PATH);
        return DI_OK;
    }
    if (prop == DIPROP_GUIDANDPATH) {
        /* Programs look for "IG_" in the path to tell a controller that XInput also drives. */
        static const char hex[] = "0123456789abcdef";
        DIPROPGUIDANDPATH *g = (DIPROPGUIDANDPATH *)h;
        char path[] = "\\\\?\\hid#vid_0000&pid_0000&ig_00#shzpad";
        unsigned k;
        if ((hr = check_header(h, sizeof *g)) != DI_OK) return hr;
        if (d->kind != KIND_PAD) return DIERR_UNSUPPORTED;
        if (!shz_pad_read(d->slot, &p)) return DIERR_UNPLUGGED;
        for (k = 0; k < 4; ++k) {
            path[12 + k] = hex[p.vendor >> (12 - 4 * k) & 15];
            path[21 + k] = hex[p.product >> (12 - 4 * k) & 15];
        }
        path[30] = (char)('0' + d->slot);
        memset(&g->guidClass, 0, sizeof g->guidClass);
        put_w(g->wszPath, path, MAX_PATH);
        return DI_OK;
    }
    return DIERR_UNSUPPORTED;
}

static HRESULT WINAPI dev_set_property(IDirectInputDevice8W *iface, REFGUID prop, const DIPROPHEADER *h)
{
    di_device *d = DEV(iface);
    int only = -1;
    unsigned i, applied = 0;
    HRESULT hr;
    if (!h) return DIERR_INVALIDPARAM;
    if (h->dwHow != DIPH_DEVICE && (only = object_index(d, h->dwHow, h->dwObj)) < 0) return DIERR_OBJECTNOTFOUND;
    if (prop == DIPROP_RANGE) {
        const DIPROPRANGE *r = (const DIPROPRANGE *)h;
        if ((hr = check_header(h, sizeof *r)) != DI_OK) return hr;
        if (r->lMin > r->lMax) return DIERR_INVALIDPARAM;
        if (d->kind != KIND_PAD) return DIERR_UNSUPPORTED;
    } else if (prop == DIPROP_DEADZONE || prop == DIPROP_SATURATION) {
        const DIPROPDWORD *v = (const DIPROPDWORD *)h;
        if ((hr = check_header(h, sizeof *v)) != DI_OK) return hr;
        if (v->dwData > 10000) return DIERR_INVALIDPARAM;
        if (d->kind != KIND_PAD) return DIERR_UNSUPPORTED;
    } else if (prop == DIPROP_BUFFERSIZE) {
        const DIPROPDWORD *v = (const DIPROPDWORD *)h;
        DIDEVICEOBJECTDATA *queue = 0;
        DWORD cap;
        if ((hr = check_header(h, sizeof *v)) != DI_OK) return hr;
        if (d->acquired) return DIERR_ACQUIRED;
        cap = v->dwData > MAX_BUFFER ? MAX_BUFFER : v->dwData;
        if (cap && !(queue = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cap * sizeof *queue))) return DIERR_OUTOFMEMORY;
        AcquireSRWLockExclusive(&d->lock);
        if (d->queue) HeapFree(GetProcessHeap(), 0, d->queue);
        d->queue = queue;
        d->queue_cap = cap;
        d->queue_head = d->queue_count = 0;
        d->overflow = 0;
        d->buffer_size = v->dwData;
        ReleaseSRWLockExclusive(&d->lock);
        return DI_OK;
    } else if (prop == DIPROP_AXISMODE) {
        const DIPROPDWORD *v = (const DIPROPDWORD *)h;
        if ((hr = check_header(h, sizeof *v)) != DI_OK) return hr;
        if (d->acquired) return DIERR_ACQUIRED;
        if (v->dwData != DIPROPAXISMODE_ABS && v->dwData != DIPROPAXISMODE_REL) return DIERR_INVALIDPARAM;
        if (d->kind == KIND_MOUSE) d->relative = v->dwData == DIPROPAXISMODE_REL;
        else if (v->dwData == DIPROPAXISMODE_REL) return DIERR_UNSUPPORTED;
        return DI_OK;
    } else
        return DIERR_UNSUPPORTED;
    AcquireSRWLockExclusive(&d->lock);
    for (i = 0; i < d->objects; ++i) {
        di_axis *a;
        if ((only >= 0 && i != (unsigned)only) || !(d->obj[i].type & DIDFT_AXIS)) continue;
        a = &d->axis[d->obj[i].src];
        if (prop == DIPROP_RANGE) {
            a->lo = ((const DIPROPRANGE *)h)->lMin;
            a->hi = ((const DIPROPRANGE *)h)->lMax;
        } else if (prop == DIPROP_DEADZONE)
            a->dead = ((const DIPROPDWORD *)h)->dwData;
        else
            a->sat = ((const DIPROPDWORD *)h)->dwData;
        ++applied;
    }
    ReleaseSRWLockExclusive(&d->lock);
    return applied ? DI_OK : DIERR_UNSUPPORTED;
}

static HRESULT WINAPI dev_acquire(IDirectInputDevice8W *iface)
{
    di_device *d = DEV(iface);
    LONG v[MAX_OBJECTS];
    HRESULT hr = DI_OK;
    AcquireSRWLockExclusive(&d->lock);
    if (!d->data_size) hr = DIERR_INVALIDPARAM;
    else if ((d->coop & DISCL_FOREGROUND) && !is_foreground(d)) hr = DIERR_OTHERAPPHASPRIO;
    else if (d->acquired) hr = DI_NOEFFECT;
    else {
        if (d->kind == KIND_MOUSE) GetCursorPos(&d->pointer);
        memset(d->last, 0, sizeof d->last);
        if (!sample(d, v)) hr = DIERR_UNPLUGGED;
        else {
            memcpy(d->last, v, d->objects * sizeof v[0]);      /* what is held now is not a new event */
            d->accum[0] = d->accum[1] = d->accum[2] = 0;
            d->queue_head = d->queue_count = 0;
            d->overflow = 0;
            d->acquired = 1;
        }
    }
    ReleaseSRWLockExclusive(&d->lock);
    return hr;
}

static HRESULT WINAPI dev_unacquire(IDirectInputDevice8W *iface)
{
    di_device *d = DEV(iface);
    HRESULT hr;
    AcquireSRWLockExclusive(&d->lock);
    hr = d->acquired ? DI_OK : DI_NOEFFECT;
    d->acquired = 0;
    ReleaseSRWLockExclusive(&d->lock);
    return hr;
}

static HRESULT WINAPI dev_get_state(IDirectInputDevice8W *iface, DWORD size, void *data)
{
    di_device *d = DEV(iface);
    LONG v[MAX_OBJECTS];
    HRESULT hr;
    unsigned i;
    if (!data) return DIERR_INVALIDPARAM;
    AcquireSRWLockExclusive(&d->lock);
    hr = readable(d);
    if (hr == DI_OK && size != d->data_size) hr = DIERR_INVALIDPARAM;
    if (hr == DI_OK && !update(d, v)) { d->acquired = 0; hr = DIERR_INPUTLOST; }
    if (hr == DI_OK) {
        memset(data, 0, size);
        for (i = 0; i < d->empty_povs; ++i) memset((char *)data + d->empty_pov[i], 0xFF, sizeof(DWORD));
        for (i = 0; i < d->objects; ++i) {
            LONG value = v[i];
            if (d->ofs[i] < 0) continue;
            if (d->kind == KIND_MOUSE && (d->obj[i].type & DIDFT_AXIS)) {
                const int axis = d->obj[i].src - SRC_X;
                value = d->relative ? d->accum[axis] : d->total[axis];
            }
            if (d->obj[i].type & DIDFT_BUTTON) *((BYTE *)data + d->ofs[i]) = (BYTE)value;
            else memcpy((char *)data + d->ofs[i], &value, sizeof value);
        }
        d->accum[0] = d->accum[1] = d->accum[2] = 0;
    }
    ReleaseSRWLockExclusive(&d->lock);
    return hr;
}

static HRESULT WINAPI dev_get_data(IDirectInputDevice8W *iface, DWORD cb, DIDEVICEOBJECTDATA *out, DWORD *count, DWORD flags)
{
    di_device *d = DEV(iface);
    LONG v[MAX_OBJECTS];
    HRESULT hr;
    DWORD i, take;
    if (!count || (cb != sizeof *out && cb != offsetof(DIDEVICEOBJECTDATA, uAppData))) return DIERR_INVALIDPARAM;
    AcquireSRWLockExclusive(&d->lock);
    hr = readable(d);
    if (hr == DI_OK && !d->queue_cap) hr = DIERR_NOTBUFFERED;
    if (hr == DI_OK && !update(d, v)) { d->acquired = 0; hr = DIERR_INPUTLOST; }
    if (hr == DI_OK) {
        take = *count < d->queue_count ? *count : d->queue_count;
        if (out)
            for (i = 0; i < take; ++i)
                memcpy((char *)out + (size_t)i * cb, &d->queue[(d->queue_head + i) % d->queue_cap], cb);
        if (d->overflow) hr = DI_BUFFEROVERFLOW;
        if (!(flags & DIGDD_PEEK)) {
            d->queue_head = (d->queue_head + take) % d->queue_cap;
            d->queue_count -= take;
            d->overflow = 0;
        }
        *count = take;
    } else
        *count = 0;
    ReleaseSRWLockExclusive(&d->lock);
    return hr;
}

static HRESULT WINAPI dev_set_data_format(IDirectInputDevice8W *iface, const DIDATAFORMAT *f)
{
    di_device *d = DEV(iface);
    int ofs[MAX_OBJECTS];
    DWORD empty[MAX_EMPTY_POVS];
    unsigned empties = 0, i;
    DWORD n;
    if (!f || f->dwSize != sizeof *f || f->dwObjSize != sizeof(DIOBJECTDATAFORMAT) || !f->rgodf || !f->dwDataSize ||
        f->dwDataSize > 0x10000 || (f->dwDataSize & 3))
        return DIERR_INVALIDPARAM;
    if (d->acquired) return DIERR_ACQUIRED;
    for (i = 0; i < MAX_OBJECTS; ++i) ofs[i] = -1;
    for (n = 0; n < f->dwNumObjs; ++n) {
        const DIOBJECTDATAFORMAT *e = &f->rgodf[n];
        const DWORD kind = DIDFT_GETTYPE(e->dwType), instance = e->dwType & DIDFT_INSTANCEMASK, aspect = e->dwFlags & ASPECT_MASK;
        int found = -1;
        DWORD width;
        for (i = 0; i < d->objects && found < 0; ++i) {
            const di_object *o = &d->obj[i];
            if (aspect && aspect != DIDOI_ASPECTPOSITION) break;       /* no velocity, acceleration or force */
            if (ofs[i] >= 0 || (e->pguid && !IsEqualGUID(e->pguid, o->guid))) continue;
            if (kind && !(DIDFT_GETTYPE(o->type) & kind)) continue;
            if (instance != DIDFT_ANYINSTANCE && instance != (o->type & DIDFT_INSTANCEMASK)) continue;
            found = (int)i;
        }
        if (found < 0 && !(e->dwType & DIDFT_OPTIONAL)) return DIERR_INVALIDPARAM;
        if (found >= 0) width = d->obj[found].type & DIDFT_BUTTON ? 1 : 4;
        else width = (kind & DIDFT_BUTTON) && !(kind & (DIDFT_AXIS | DIDFT_POV)) ? 1 : 4;
        if (e->dwOfs > f->dwDataSize || width > f->dwDataSize - e->dwOfs) return DIERR_INVALIDPARAM;
        if (found >= 0) ofs[found] = (int)e->dwOfs;
        else if (kind == DIDFT_POV && empties < MAX_EMPTY_POVS) empty[empties++] = e->dwOfs;
    }
    AcquireSRWLockExclusive(&d->lock);
    memcpy(d->ofs, ofs, sizeof ofs);
    memcpy(d->empty_pov, empty, empties * sizeof empty[0]);
    d->empty_povs = empties;
    d->data_size = f->dwDataSize;
    if (d->kind == KIND_MOUSE) d->relative = !(f->dwFlags & DIDF_ABSAXIS);
    ReleaseSRWLockExclusive(&d->lock);
    return DI_OK;
}

/* Every device here is sampled, so the event is signalled from the call that sees a change: DI_POLLEDDEVICE. */
static HRESULT WINAPI dev_set_event(IDirectInputDevice8W *iface, HANDLE event)
{
    di_device *d = DEV(iface);
    if (d->acquired) return DIERR_ACQUIRED;
    d->event = event;
    return event ? DI_POLLEDDEVICE : DI_OK;
}

static HRESULT WINAPI dev_set_cooperative_level(IDirectInputDevice8W *iface, HWND window, DWORD flags)
{
    di_device *d = DEV(iface);
    const DWORD share = flags & (DISCL_EXCLUSIVE | DISCL_NONEXCLUSIVE), when = flags & (DISCL_FOREGROUND | DISCL_BACKGROUND);
    if ((share != DISCL_EXCLUSIVE && share != DISCL_NONEXCLUSIVE) || (when != DISCL_FOREGROUND && when != DISCL_BACKGROUND))
        return DIERR_INVALIDPARAM;
    if (window ? !IsWindow(window) : when == DISCL_FOREGROUND) return E_HANDLE;
    if (d->acquired) return DIERR_ACQUIRED;
    d->window = window;
    d->coop = flags;
    return DI_OK;
}

static HRESULT WINAPI dev_get_object_info(IDirectInputDevice8W *iface, DIDEVICEOBJECTINSTANCEW *out, DWORD obj, DWORD how)
{
    di_device *d = DEV(iface);
    DWORD size;
    int i;
    if (!out) return E_POINTER;
    size = out->dwSize;
    if (d->wide ? size != sizeof(DIDEVICEOBJECTINSTANCEW) && size != offsetof(DIDEVICEOBJECTINSTANCEW, dwFFMaxForce)
                : size != sizeof(DIDEVICEOBJECTINSTANCEA) && size != offsetof(DIDEVICEOBJECTINSTANCEA, dwFFMaxForce))
        return DIERR_INVALIDPARAM;
    if (how != DIPH_BYOFFSET && how != DIPH_BYID && how != DIPH_BYUSAGE) return DIERR_INVALIDPARAM;
    if ((i = object_index(d, how, obj)) < 0) return DIERR_OBJECTNOTFOUND;
    fill_object(d, (unsigned)i, out);
    return DI_OK;
}

static HRESULT WINAPI dev_get_device_info(IDirectInputDevice8W *iface, DIDEVICEINSTANCEW *out)
{
    di_device *d = DEV(iface);
    shz_pad_t p;
    if (!out) return E_POINTER;
    if (!instance_size_ok(d->wide, out->dwSize)) return DIERR_INVALIDPARAM;
    memset(&p, 0, sizeof p);
    if (d->kind == KIND_PAD && !shz_pad_read(d->slot, &p)) return DIERR_UNPLUGGED;
    fill_instance(d->wide, out, d->kind, d->slot, &p);
    return DI_OK;
}

static HRESULT WINAPI dev_control_panel(IDirectInputDevice8W *iface, HWND owner, DWORD flags) { return DIERR_UNSUPPORTED; }
static HRESULT WINAPI dev_initialize(IDirectInputDevice8W *iface, HINSTANCE inst, DWORD version, REFGUID guid) { return DI_OK; }

static HRESULT WINAPI dev_create_effect(IDirectInputDevice8W *iface, REFGUID guid, const DIEFFECT *e, IDirectInputEffect **out,
                                        IUnknown *outer)
{
    if (out) *out = 0;
    return DIERR_UNSUPPORTED;
}
static HRESULT WINAPI dev_enum_effects(IDirectInputDevice8W *iface, LPDIENUMEFFECTSCALLBACKW cb, void *ref, DWORD type) { return DI_OK; }
static HRESULT WINAPI dev_effect_info(IDirectInputDevice8W *iface, DIEFFECTINFOW *info, REFGUID guid) { return DIERR_DEVICENOTREG; }
static HRESULT WINAPI dev_ff_state(IDirectInputDevice8W *iface, DWORD *out) { return DIERR_UNSUPPORTED; }
static HRESULT WINAPI dev_ff_command(IDirectInputDevice8W *iface, DWORD flags) { return DIERR_UNSUPPORTED; }
static HRESULT WINAPI dev_enum_created(IDirectInputDevice8W *iface, LPDIENUMCREATEDEFFECTOBJECTSCALLBACK cb, void *ref, DWORD flags)
{
    return DI_OK;
}
static HRESULT WINAPI dev_escape(IDirectInputDevice8W *iface, DIEFFESCAPE *e) { return DIERR_UNSUPPORTED; }

static HRESULT WINAPI dev_poll(IDirectInputDevice8W *iface)
{
    di_device *d = DEV(iface);
    LONG v[MAX_OBJECTS];
    HRESULT hr;
    AcquireSRWLockExclusive(&d->lock);
    hr = readable(d);
    if (hr == DI_OK && !update(d, v)) { d->acquired = 0; hr = DIERR_INPUTLOST; }
    ReleaseSRWLockExclusive(&d->lock);
    return hr;
}

static HRESULT WINAPI dev_send_data(IDirectInputDevice8W *iface, DWORD cb, const DIDEVICEOBJECTDATA *data, DWORD *count, DWORD flags)
{
    return DIERR_UNSUPPORTED;
}
static HRESULT WINAPI dev_enum_effect_file(IDirectInputDevice8W *iface, const WCHAR *file, LPDIENUMEFFECTSINFILECALLBACK cb, void *ref,
                                           DWORD flags)
{
    return DIERR_UNSUPPORTED;
}
static HRESULT WINAPI dev_write_effect_file(IDirectInputDevice8W *iface, const WCHAR *file, DWORD n, DIFILEEFFECT *fx, DWORD flags)
{
    return DIERR_UNSUPPORTED;
}
static HRESULT WINAPI dev_build_map(IDirectInputDevice8W *iface, DIACTIONFORMATW *f, const WCHAR *user, DWORD flags) { return DIERR_UNSUPPORTED; }
static HRESULT WINAPI dev_set_map(IDirectInputDevice8W *iface, DIACTIONFORMATW *f, const WCHAR *user, DWORD flags) { return DIERR_UNSUPPORTED; }
static HRESULT WINAPI dev_image_info(IDirectInputDevice8W *iface, DIDEVICEIMAGEINFOHEADERW *h) { return DIERR_UNSUPPORTED; }

static const IDirectInputDevice8WVtbl device_vtbl = {
    .QueryInterface = dev_query,
    .AddRef = dev_addref,
    .Release = dev_release,
    .GetCapabilities = dev_capabilities,
    .EnumObjects = dev_enum_objects,
    .GetProperty = dev_get_property,
    .SetProperty = dev_set_property,
    .Acquire = dev_acquire,
    .Unacquire = dev_unacquire,
    .GetDeviceState = dev_get_state,
    .GetDeviceData = dev_get_data,
    .SetDataFormat = dev_set_data_format,
    .SetEventNotification = dev_set_event,
    .SetCooperativeLevel = dev_set_cooperative_level,
    .GetObjectInfo = dev_get_object_info,
    .GetDeviceInfo = dev_get_device_info,
    .RunControlPanel = dev_control_panel,
    .Initialize = dev_initialize,
    .CreateEffect = dev_create_effect,
    .EnumEffects = dev_enum_effects,
    .GetEffectInfo = dev_effect_info,
    .GetForceFeedbackState = dev_ff_state,
    .SendForceFeedbackCommand = dev_ff_command,
    .EnumCreatedEffectObjects = dev_enum_created,
    .Escape = dev_escape,
    .Poll = dev_poll,
    .SendDeviceData = dev_send_data,
    .EnumEffectsInFile = dev_enum_effect_file,
    .WriteEffectToFile = dev_write_effect_file,
    .BuildActionMap = dev_build_map,
    .SetActionMap = dev_set_map,
    .GetImageInfo = dev_image_info,
};

/* ---------------------------------------------------------------- IDirectInput8 */

#define DI(iface) ((di_input *)(iface))

static HRESULT WINAPI input_query(IDirectInput8W *iface, REFIID iid, void **out)
{
    di_input *di = DI(iface);
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, di->wide ? &IID_IDirectInput8W : &IID_IDirectInput8A)) {
        InterlockedIncrement(&di->refs);
        *out = di;
        return S_OK;
    }
    *out = 0;
    return E_NOINTERFACE;
}

static ULONG WINAPI input_addref(IDirectInput8W *iface) { return (ULONG)InterlockedIncrement(&DI(iface)->refs); }

static ULONG WINAPI input_release(IDirectInput8W *iface)
{
    di_input *di = DI(iface);
    const LONG refs = InterlockedDecrement(&di->refs);
    if (!refs) HeapFree(GetProcessHeap(), 0, di);
    return (ULONG)refs;
}

/* Which device a GUID names: KIND_* and the slot, or -1. A pad that is not there is not registered. */
static int find_device(REFGUID guid, unsigned *slot)
{
    GUID g;
    shz_pad_t p;
    unsigned i;
    *slot = 0;
    if (IsEqualGUID(guid, &GUID_SysMouse) || IsEqualGUID(guid, &GUID_SysMouseEm) || IsEqualGUID(guid, &GUID_SysMouseEm2))
        return KIND_MOUSE;
    if (IsEqualGUID(guid, &GUID_SysKeyboard) || IsEqualGUID(guid, &GUID_SysKeyboardEm) || IsEqualGUID(guid, &GUID_SysKeyboardEm2))
        return KIND_KEYBOARD;
    for (i = 0; i < SHZ_PADS; ++i) {
        if (!shz_pad_read(i, &p)) continue;
        pad_instance_guid(&g, i);
        if (IsEqualGUID(guid, &g) || IsEqualGUID(guid, &GUID_Joystick)) { *slot = i; return KIND_PAD; }
        pad_product_guid(&g, &p);
        if (IsEqualGUID(guid, &g)) { *slot = i; return KIND_PAD; }
    }
    return -1;
}

static HRESULT WINAPI input_create_device(IDirectInput8W *iface, REFGUID guid, IDirectInputDevice8W **out, IUnknown *outer)
{
    di_device *d;
    unsigned slot, i;
    int kind;
    if (!out) return E_POINTER;
    *out = 0;
    if (!guid) return E_POINTER;
    if (outer) return CLASS_E_NOAGGREGATION;
    kind = find_device(guid, &slot);
    if (kind < 0) return DIERR_DEVICENOTREG;
    d = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *d);
    if (!d) return DIERR_OUTOFMEMORY;
    d->lpVtbl = &device_vtbl;
    d->refs = 1;
    d->wide = DI(iface)->wide;
    d->kind = kind;
    d->slot = slot;
    d->coop = DISCL_NONEXCLUSIVE | DISCL_BACKGROUND;
    d->relative = kind == KIND_MOUSE;
    InitializeSRWLock(&d->lock);
    for (i = 0; i < 5; ++i) { d->axis[i].lo = 0; d->axis[i].hi = 0xFFFF; d->axis[i].dead = 0; d->axis[i].sat = 10000; }
    build_objects(d);
    *out = (IDirectInputDevice8W *)d;
    return DI_OK;
}

static int class_matches(DWORD want, int kind)
{
    if (want == DI8DEVCLASS_ALL) return 1;
    if (want == DI8DEVCLASS_POINTER) return kind == KIND_MOUSE;
    if (want == DI8DEVCLASS_KEYBOARD) return kind == KIND_KEYBOARD;
    if (want == DI8DEVCLASS_GAMECTRL) return kind == KIND_PAD;
    if (want < DI8DEVTYPE_DEVICE) return 0;
    return (device_type(kind) & 0xFF) == want;
}

static HRESULT WINAPI input_enum_devices(IDirectInput8W *iface, DWORD want, LPDIENUMDEVICESCALLBACKW cb, void *ref, DWORD flags)
{
    di_input *di = DI(iface);
    DIDEVICEINSTANCEW w;
    DIDEVICEINSTANCEA a;
    void *item = di->wide ? (void *)&w : (void *)&a;
    unsigned n;
    if (!cb || (want > DI8DEVCLASS_GAMECTRL && want < DI8DEVTYPE_DEVICE) || want > DI8DEVTYPE_SUPPLEMENTAL)
        return DIERR_INVALIDPARAM;
    if (flags & ~(DWORD)(DIEDFL_ATTACHEDONLY | DIEDFL_FORCEFEEDBACK | DIEDFL_INCLUDEALIASES | DIEDFL_INCLUDEPHANTOMS |
                         DIEDFL_INCLUDEHIDDEN))
        return DIERR_INVALIDPARAM;
    if (flags & DIEDFL_FORCEFEEDBACK) return DI_OK;           /* none */
    for (n = 0; n < 2 + SHZ_PADS; ++n) {
        const int kind = n == 0 ? KIND_MOUSE : n == 1 ? KIND_KEYBOARD : KIND_PAD;
        shz_pad_t p;
        memset(&p, 0, sizeof p);
        if (!class_matches(want, kind) || (kind == KIND_PAD && !shz_pad_read(n - 2, &p))) continue;
        *(DWORD *)item = di->wide ? sizeof w : sizeof a;
        fill_instance(di->wide, item, kind, kind == KIND_PAD ? n - 2 : 0, &p);
        if (cb(item, ref) != DIENUM_CONTINUE) break;
    }
    return DI_OK;
}

static HRESULT WINAPI input_status(IDirectInput8W *iface, REFGUID guid)
{
    unsigned slot;
    GUID g;
    if (!guid) return E_POINTER;
    if (find_device(guid, &slot) >= 0) return DI_OK;
    for (slot = 0; slot < SHZ_PADS; ++slot) {                  /* a known slot with nothing in it */
        pad_instance_guid(&g, slot);
        if (IsEqualGUID(guid, &g)) return DI_NOTATTACHED;
    }
    return DIERR_DEVICENOTREG;
}

static HRESULT WINAPI input_control_panel(IDirectInput8W *iface, HWND owner, DWORD flags) { return DIERR_UNSUPPORTED; }

static HRESULT check_version(DWORD version)
{
    if (!version) return DIERR_NOTINITIALIZED;
    if (version < DIRECTINPUT_VERSION) return DIERR_BETADIRECTINPUTVERSION;
    if (version > DIRECTINPUT_VERSION) return DIERR_OLDDIRECTINPUTVERSION;
    return DI_OK;
}

static HRESULT WINAPI input_initialize(IDirectInput8W *iface, HINSTANCE inst, DWORD version)
{
    return inst ? check_version(version) : DIERR_INVALIDPARAM;
}

static HRESULT WINAPI input_find_device(IDirectInput8W *iface, REFGUID cls, const WCHAR *name, GUID *out) { return DIERR_DEVICENOTREG; }
static HRESULT WINAPI input_enum_semantics(IDirectInput8W *iface, const WCHAR *user, DIACTIONFORMATW *f,
                                           LPDIENUMDEVICESBYSEMANTICSCBW cb, void *ref, DWORD flags)
{
    return DIERR_UNSUPPORTED;
}
static HRESULT WINAPI input_configure(IDirectInput8W *iface, LPDICONFIGUREDEVICESCALLBACK cb, DICONFIGUREDEVICESPARAMSW *p,
                                      DWORD flags, void *ref)
{
    return DIERR_UNSUPPORTED;
}

static const IDirectInput8WVtbl input_vtbl = {
    .QueryInterface = input_query,
    .AddRef = input_addref,
    .Release = input_release,
    .CreateDevice = input_create_device,
    .EnumDevices = input_enum_devices,
    .GetDeviceStatus = input_status,
    .RunControlPanel = input_control_panel,
    .Initialize = input_initialize,
    .FindDevice = input_find_device,
    .EnumDevicesBySemantics = input_enum_semantics,
    .ConfigureDevices = input_configure,
};

static HRESULT create_input(REFIID iid, void **out)
{
    di_input *di;
    int wide;
    if (IsEqualGUID(iid, &IID_IDirectInput8W) || IsEqualGUID(iid, &IID_IUnknown)) wide = 1;
    else if (IsEqualGUID(iid, &IID_IDirectInput8A)) wide = 0;
    else return E_NOINTERFACE;
    di = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *di);
    if (!di) return DIERR_OUTOFMEMORY;
    di->lpVtbl = &input_vtbl;
    di->refs = 1;
    di->wide = wide;
    *out = di;
    return DI_OK;
}

DLLAPI HRESULT WINAPI DirectInput8Create(HINSTANCE inst, DWORD version, REFIID iid, LPVOID *out, LPUNKNOWN outer)
{
    HRESULT hr;
    if (!out) return E_POINTER;
    *out = 0;
    if (!inst) return DIERR_INVALIDPARAM;
    if ((hr = check_version(version)) != DI_OK) return hr;
    if (outer) return CLASS_E_NOAGGREGATION;
    if (!iid) return E_POINTER;
    return create_input(iid, out);
}

/* ---------------------------------------------------------------- CoCreateInstance(CLSID_DirectInput8) */

static HRESULT WINAPI factory_query(IClassFactory *iface, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IClassFactory)) { *out = iface; return S_OK; }
    *out = 0;
    return E_NOINTERFACE;
}
static ULONG WINAPI factory_addref(IClassFactory *iface) { return 2; }
static ULONG WINAPI factory_release(IClassFactory *iface) { return 1; }
static HRESULT WINAPI factory_create(IClassFactory *iface, IUnknown *outer, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = 0;
    if (outer) return CLASS_E_NOAGGREGATION;
    return create_input(iid, out);
}
static HRESULT WINAPI factory_lock(IClassFactory *iface, BOOL lock) { return S_OK; }

static IClassFactoryVtbl factory_vtbl = {factory_query, factory_addref, factory_release, factory_create, factory_lock};
static IClassFactory factory = {&factory_vtbl};

DLLAPI HRESULT WINAPI DllGetClassObject(REFCLSID cls, REFIID iid, LPVOID *out)
{
    if (!out) return E_POINTER;
    *out = 0;
    if (!IsEqualGUID(cls, &CLSID_DirectInput8)) return CLASS_E_CLASSNOTAVAILABLE;
    return factory_query(&factory, iid, out);
}

DLLAPI HRESULT WINAPI DllCanUnloadNow(void) { return S_FALSE; }
