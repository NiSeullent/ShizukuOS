/* SPDX-License-Identifier: GPL-2.0-only
 * mciSendString, mciSendCommand and friends: device ids and aliases, the command language, "wait" and "notify".
 * The device types are in the table below (mci.h); video and sound files are mci_media.c.
 * Commands: open, close, play, stop, pause, resume, seek, status, set, setaudio, window, put, where, capability, info.
 * Recording, editing commands and CD/videodisc devices are not implemented. */
#include "nt.h"
#include <string.h>
#define _WINMM_
#include <mmsystem.h>
#include <digitalv.h>
#include "mci.h"

#define MAX_DEVICES 32
#define MAX_WORDS 24

static const mci_driver *const drivers[] = { &shz_mci_waveaudio, &shz_mci_mpegvideo, &shz_mci_sequencer };

typedef struct device {
    const mci_driver *driver;           /* NULL = free */
    void *instance;
    WCHAR alias[64];
    WCHAR element[MAX_PATH];
    HWND notify;                        /* a "play ... notify" is pending */
    BOOL repeat;
    DWORD repeat_from;
} device;

static CRITICAL_SECTION g_mci_lock;
static device g_devices[MAX_DEVICES];   /* id = index + 1 */
static HANDLE g_monitor;
static BOOL g_monitor_running;
static volatile LONG g_mci_quit;

void shz_mci_attach(void) { InitializeCriticalSection(&g_mci_lock); }

void shz_mci_detach(int dynamic_unload)
{
    (void)dynamic_unload;
    InterlockedExchange(&g_mci_quit, 1);        /* the monitor polls; devices go with the process */
}

static void send_notify(HWND wnd, WPARAM status, UINT id) { if (wnd) PostMessageW(wnd, MM_MCINOTIFY, status, id); }

/* Watches devices with a pending notify or repeat; runs only while there is one. */
static DWORD WINAPI monitor(void *unused)
{
    (void)unused;
    while (!InterlockedCompareExchange(&g_mci_quit, 0, 0)) {
        int i, watching = 0;
        EnterCriticalSection(&g_mci_lock);
        for (i = 0; i < MAX_DEVICES; ++i) {
            device *d = &g_devices[i];
            DWORD mode;
            if (!d->driver || (!d->notify && !d->repeat)) continue;
            mode = d->driver->mode(d->instance);
            if (mode == MCI_MODE_STOP && d->repeat) d->driver->play(d->instance, d->repeat_from, MCI_POS_NONE);
            else if (mode == MCI_MODE_STOP) { send_notify(d->notify, MCI_NOTIFY_SUCCESSFUL, i + 1); d->notify = NULL; continue; }
            watching = 1;
        }
        if (!watching) g_monitor_running = FALSE;
        LeaveCriticalSection(&g_mci_lock);
        if (!watching) return 0;
        Sleep(30);
    }
    return 0;
}

static void start_monitor(void)                 /* lock held */
{
    if (g_monitor_running) return;
    if (g_monitor) CloseHandle(g_monitor);
    g_monitor = CreateThread(NULL, 0, monitor, NULL, 0, NULL);
    g_monitor_running = g_monitor != NULL;
}

static device *by_id(MCIDEVICEID id)
{
    return id >= 1 && id <= MAX_DEVICES && g_devices[id - 1].driver ? &g_devices[id - 1] : NULL;
}

static MCIDEVICEID by_name(const WCHAR *name)
{
    int i;
    if (!lstrcmpiW(name, L"all")) return MCI_ALL_DEVICE_ID;
    for (i = 0; i < MAX_DEVICES; ++i)
        if (g_devices[i].driver && !lstrcmpiW(g_devices[i].alias, name)) return i + 1;
    for (i = 0; i < MAX_DEVICES; ++i)
        if (g_devices[i].driver && !lstrcmpiW(g_devices[i].element, name)) return i + 1;
    return 0;
}

static const mci_driver *driver_for(const WCHAR *type, DWORD type_id, const WCHAR *element)
{
    const WCHAR *ext = NULL, *p;
    size_t i;
    int k;

    if (type) {
        for (i = 0; i < sizeof drivers / sizeof drivers[0]; ++i)
            if (!lstrcmpiW(drivers[i]->type, type)) return drivers[i];
        /* other names programs use for the same players */
        if (!lstrcmpiW(type, L"MPEGVideo2") || !lstrcmpiW(type, L"avivideo") || !lstrcmpiW(type, L"digitalvideo"))
            return &shz_mci_mpegvideo;
        return NULL;
    }
    if (type_id) {
        for (i = 0; i < sizeof drivers / sizeof drivers[0]; ++i)
            if (drivers[i]->device_type == type_id) return drivers[i];
        return NULL;
    }
    if (!element) return NULL;
    for (p = element; *p; ++p) if (*p == '.') ext = p; else if (*p == '\\' || *p == '/') ext = NULL;
    if (!ext) return NULL;
    for (i = 0; i < sizeof drivers / sizeof drivers[0]; ++i)
        for (k = 0; drivers[i]->extensions && drivers[i]->extensions[k]; ++k)
            if (!lstrcmpiW(drivers[i]->extensions[k], ext)) return drivers[i];
    return NULL;
}

/* ---- operations shared by the string and the message interface ---------------------------------------------- */

static MCIERROR dev_open(const WCHAR *type, DWORD type_id, const WCHAR *element, const WCHAR *alias, MCIDEVICEID *id)
{
    const mci_driver *driver = driver_for(type, type_id, element);
    void *instance = NULL;
    MCIERROR err;
    int i;

    if (!element || !*element) return type ? MCIERR_UNSUPPORTED_FUNCTION : MCIERR_MISSING_DEVICE_NAME;
    if (!driver) return MCIERR_INVALID_DEVICE_NAME;
    if (alias && by_name(alias)) return MCIERR_DUPLICATE_ALIAS;
    for (i = 0; i < MAX_DEVICES && g_devices[i].driver; ++i) { }
    if (i == MAX_DEVICES) return MCIERR_OUT_OF_MEMORY;
    if ((err = driver->open(element, &instance))) return err;
    memset(&g_devices[i], 0, sizeof g_devices[i]);
    g_devices[i].driver = driver;
    g_devices[i].instance = instance;
    lstrcpynW(g_devices[i].element, element, MAX_PATH);
    lstrcpynW(g_devices[i].alias, alias ? alias : element, 64);
    *id = i + 1;
    return 0;
}

static void dev_abort_notify(MCIDEVICEID id, WPARAM status)
{
    device *d = &g_devices[id - 1];
    send_notify(d->notify, status, id);
    d->notify = NULL;
    d->repeat = FALSE;
}

static MCIERROR dev_close(MCIDEVICEID id)
{
    int i;
    for (i = 0; i < MAX_DEVICES; ++i) {
        device *d = &g_devices[i];
        if (!d->driver || (id != MCI_ALL_DEVICE_ID && id != (MCIDEVICEID)(i + 1))) continue;
        dev_abort_notify(i + 1, MCI_NOTIFY_ABORTED);
        d->driver->close(d->instance);
        d->driver = NULL;
    }
    return 0;
}

static MCIERROR dev_play(MCIDEVICEID id, DWORD from, DWORD to, HWND notify, BOOL repeat)
{
    device *d = &g_devices[id - 1];
    MCIERROR err;

    dev_abort_notify(id, MCI_NOTIFY_SUPERSEDED);
    if ((err = d->driver->play(d->instance, from, to))) return err;
    d->notify = notify;
    d->repeat = repeat;
    d->repeat_from = from != MCI_POS_NONE ? from : 0;
    if (notify || repeat || to != MCI_POS_NONE) start_monitor();
    return 0;
}

/* "wait": the calling thread blocks while the device plays, still serving its own windows (the video) */
static void wait_done(MCIDEVICEID id)
{
    for (;;) {
        DWORD mode;
        device *d;
        MSG msg;
        EnterCriticalSection(&g_mci_lock);
        d = by_id(id);
        mode = d ? d->driver->mode(d->instance) : MCI_MODE_STOP;
        LeaveCriticalSection(&g_mci_lock);
        if (mode != MCI_MODE_PLAY) return;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) { PostQuitMessage((int)msg.wParam); return; }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        Sleep(10);
    }
}

/* ---- the command language ------------------------------------------------------------------------------------ */

typedef struct command {
    WCHAR text[1024];
    WCHAR *w[MAX_WORDS];
    int n;
} command;

static MCIERROR split(const WCHAR *s, command *c)
{
    WCHAR *p;
    if (lstrlenW(s) >= 1024) return MCIERR_PARAM_OVERFLOW;
    lstrcpyW(c->text, s);
    c->n = 0;
    for (p = c->text;;) {
        while (*p == ' ' || *p == '\t') ++p;
        if (!*p) return c->n ? 0 : MCIERR_MISSING_COMMAND_STRING;
        if (c->n == MAX_WORDS) return MCIERR_PARAM_OVERFLOW;
        if (*p == '"') {
            c->w[c->n++] = ++p;
            while (*p && *p != '"') ++p;
            if (!*p) return MCIERR_NO_CLOSING_QUOTE;
        } else {
            c->w[c->n++] = p;
            while (*p && *p != ' ' && *p != '\t') ++p;
            if (!*p) return 0;
        }
        *p++ = 0;
    }
}

static BOOL is(const command *c, int i, const WCHAR *word) { return i < c->n && !lstrcmpiW(c->w[i], word); }

static BOOL number(const WCHAR *s, DWORD *out)
{
    unsigned long long v = 0;
    if (!*s) return FALSE;
    for (; *s; ++s) {
        if (*s < '0' || *s > '9') return FALSE;
        v = v * 10 + (*s - '0');
        if (v > 0x7FFFFFFF) return FALSE;
    }
    *out = (DWORD)v;
    return TRUE;
}

static const WCHAR *mode_name(DWORD mode)
{
    return mode == MCI_MODE_PLAY ? L"playing" : mode == MCI_MODE_PAUSE ? L"paused" : mode == MCI_MODE_STOP ? L"stopped" :
           mode == MCI_MODE_SEEK ? L"seeking" : mode == MCI_MODE_OPEN ? L"open" : L"not ready";
}

static MCIERROR give(WCHAR *ret, UINT cch, const WCHAR *value)
{
    if (!ret || !cch) return 0;
    if ((UINT)lstrlenW(value) >= cch) { lstrcpynW(ret, value, cch); return MCIERR_PARAM_OVERFLOW; }
    lstrcpyW(ret, value);
    return 0;
}

static MCIERROR give_number(WCHAR *ret, UINT cch, DWORD value)
{
    WCHAR text[16];
    int i = 15;
    text[i] = 0;
    do { text[--i] = (WCHAR)('0' + value % 10); value /= 10; } while (value);
    return give(ret, cch, text + i);
}

static MCIERROR cmd_open(command *c, WCHAR *ret, UINT cch, MCIDEVICEID *id)
{
    const WCHAR *type = NULL, *alias = NULL, *element = NULL;
    HWND parent = NULL;
    MCIERROR err;
    DWORD v;
    WCHAR *bang;
    int i = 1;

    if (i >= c->n) return MCIERR_MISSING_DEVICE_NAME;
    element = c->w[i++];
    for (bang = c->w[1]; *bang && *bang != '!'; ++bang) { }
    if (*bang && GetFileAttributesW(element) == INVALID_FILE_ATTRIBUTES) {     /* type!element, unless it names a file */
        *bang = 0;
        if (driver_for(element, 0, NULL)) { type = element; element = bang + 1; }
        else *bang = '!';
    }
    for (; i < c->n; ++i) {
        if (is(c, i, L"type") && i + 1 < c->n) type = c->w[++i];
        else if (is(c, i, L"alias") && i + 1 < c->n) alias = c->w[++i];
        else if (is(c, i, L"parent") && i + 1 < c->n) { if (!number(c->w[++i], &v)) return MCIERR_BAD_INTEGER; parent = (HWND)(ULONG_PTR)v; }
        else if (is(c, i, L"style") && i + 1 < c->n) ++i;
        else if (is(c, i, L"shareable")) continue;
        else return MCIERR_UNRECOGNIZED_KEYWORD;
    }
    if ((err = dev_open(type, 0, element, alias, id))) return err;
    if (parent && g_devices[*id - 1].driver->window) g_devices[*id - 1].driver->window(g_devices[*id - 1].instance, parent, NULL);
    return give_number(ret, cch, *id);
}

static MCIERROR cmd_status(command *c, device *d, WCHAR *ret, UINT cch)
{
    const mci_driver *drv = d->driver;
    if (is(c, 2, L"length")) return give_number(ret, cch, drv->length(d->instance));
    if (is(c, 2, L"position")) return give_number(ret, cch, drv->position(d->instance));
    if (is(c, 2, L"mode")) return give(ret, cch, mode_name(drv->mode(d->instance)));
    if (is(c, 2, L"ready")) return give(ret, cch, L"true");
    if (is(c, 2, L"media") && is(c, 3, L"present")) return give(ret, cch, L"true");
    if (is(c, 2, L"number") && is(c, 3, L"of")) return give(ret, cch, L"1");
    if (is(c, 2, L"current") && is(c, 3, L"track")) return give(ret, cch, L"1");
    if (is(c, 2, L"time") && is(c, 3, L"format")) return give(ret, cch, L"milliseconds");
    if (is(c, 2, L"start") && is(c, 3, L"position")) return give(ret, cch, L"0");
    if (is(c, 2, L"volume") && drv->volume) return give_number(ret, cch, drv->volume(d->instance));
    if (is(c, 2, L"window") && is(c, 3, L"handle") && drv->window_handle)
        return give_number(ret, cch, (DWORD)(ULONG_PTR)drv->window_handle(d->instance));
    return c->n < 3 ? MCIERR_MISSING_PARAMETER : MCIERR_UNRECOGNIZED_KEYWORD;
}

static MCIERROR cmd_set(command *c, device *d, BOOL audio_command)
{
    DWORD v;
    int i = 2;
    if (audio_command && (is(c, 2, L"left") || is(c, 2, L"right"))) i = 3;      /* one volume for both channels */
    if (is(c, i, L"volume") && is(c, i + 1, L"to")) {
        if (i + 2 >= c->n || !number(c->w[i + 2], &v)) return MCIERR_BAD_INTEGER;
        return d->driver->set_volume ? d->driver->set_volume(d->instance, v, FALSE) : MCIERR_UNSUPPORTED_FUNCTION;
    }
    if ((audio_command && (is(c, i, L"off") || is(c, i, L"on"))) || (!audio_command && is(c, 2, L"audio") && c->n >= 4)) {
        BOOL off = is(c, c->n - 1, L"off");
        if (!d->driver->set_volume) return MCIERR_UNSUPPORTED_FUNCTION;
        return d->driver->set_volume(d->instance, d->driver->volume ? d->driver->volume(d->instance) : 1000, off);
    }
    if (is(c, 2, L"time") && is(c, 3, L"format")) {
        if (is(c, 4, L"ms") || is(c, 4, L"milliseconds"))
            return d->driver->set_time_format ? d->driver->set_time_format(d->instance, MCI_FORMAT_MILLISECONDS) : 0;
        if (is(c, 4, L"song") && is(c, 5, L"pointer"))
            return d->driver->set_time_format ? d->driver->set_time_format(d->instance, MCI_SEQ_FORMAT_SONGPTR)
                                              : MCIERR_UNSUPPORTED_FUNCTION;
        return MCIERR_BAD_TIME_FORMAT;
    }
    if (is(c, 2, L"seek") && is(c, 3, L"exactly")) return 0;          /* seeks are always exact */
    return MCIERR_UNRECOGNIZED_KEYWORD;
}

/* run one parsed command; *played = the device to wait for when the command said "wait" */
static MCIERROR run(command *c, WCHAR *ret, UINT cch, HWND cb, MCIDEVICEID *played)
{
    BOOL wait = FALSE, notify = FALSE;
    MCIDEVICEID id = 0;
    device *d;
    MCIERROR err = 0;
    DWORD v;
    int i, keep = 0;

    for (i = 1; i < c->n; ++i) {
        if (i > 1 && is(c, i, L"wait")) wait = TRUE;
        else if (i > 1 && is(c, i, L"notify")) notify = TRUE;
        else c->w[++keep] = c->w[i];
    }
    c->n = keep + 1;

    if (is(c, 0, L"open")) {
        err = cmd_open(c, ret, cch, &id);
        if (!err && notify) send_notify(cb, MCI_NOTIFY_SUCCESSFUL, id);
        return err;
    }
    if (c->n < 2) return MCIERR_MISSING_DEVICE_NAME;
    id = by_name(c->w[1]);
    if (!id) return MCIERR_INVALID_DEVICE_NAME;
    if (is(c, 0, L"close")) {
        dev_close(id);
        if (notify) send_notify(cb, MCI_NOTIFY_SUCCESSFUL, id);
        return 0;
    }
    if (id == MCI_ALL_DEVICE_ID) {
        if (!is(c, 0, L"stop") && !is(c, 0, L"pause") && !is(c, 0, L"resume")) return MCIERR_UNSUPPORTED_FUNCTION;
        for (i = 0; i < MAX_DEVICES; ++i) {
            d = &g_devices[i];
            if (!d->driver) continue;
            if (is(c, 0, L"stop")) { dev_abort_notify(i + 1, MCI_NOTIFY_ABORTED); d->driver->stop(d->instance); }
            else if (is(c, 0, L"pause")) d->driver->pause(d->instance);
            else d->driver->resume(d->instance);
        }
        return 0;
    }
    d = &g_devices[id - 1];

    if (is(c, 0, L"play")) {
        DWORD from = MCI_POS_NONE, to = MCI_POS_NONE;
        BOOL repeat = FALSE;
        for (i = 2; i < c->n; ++i) {
            if (is(c, i, L"from") && i + 1 < c->n) { if (!number(c->w[++i], &from)) return MCIERR_BAD_INTEGER; }
            else if (is(c, i, L"to") && i + 1 < c->n) { if (!number(c->w[++i], &to)) return MCIERR_BAD_INTEGER; }
            else if (is(c, i, L"repeat")) repeat = TRUE;
            else if (is(c, i, L"fullscreen")) continue;
            else return MCIERR_UNRECOGNIZED_KEYWORD;
        }
        if (repeat && wait) return MCIERR_FLAGS_NOT_COMPATIBLE;
        err = dev_play(id, from, to, notify ? cb : NULL, repeat);
        if (!err && wait) *played = id;
        return err;
    }
    if (is(c, 0, L"stop")) { dev_abort_notify(id, MCI_NOTIFY_ABORTED); err = d->driver->stop(d->instance); }
    else if (is(c, 0, L"pause")) err = d->driver->pause(d->instance);
    else if (is(c, 0, L"resume")) err = d->driver->resume(d->instance);
    else if (is(c, 0, L"seek")) {
        if (is(c, 2, L"to") && is(c, 3, L"start")) v = 0;
        else if (is(c, 2, L"to") && is(c, 3, L"end")) v = d->driver->length(d->instance);
        else if (!is(c, 2, L"to") || c->n < 4) return MCIERR_MISSING_PARAMETER;
        else if (!number(c->w[3], &v)) return MCIERR_BAD_INTEGER;
        dev_abort_notify(id, MCI_NOTIFY_ABORTED);
        err = d->driver->seek(d->instance, v);
    }
    else if (is(c, 0, L"status")) err = cmd_status(c, d, ret, cch);
    else if (is(c, 0, L"set")) err = cmd_set(c, d, FALSE);
    else if (is(c, 0, L"setaudio")) err = cmd_set(c, d, TRUE);
    else if (is(c, 0, L"window")) {
        if (!d->driver->window) return MCIERR_UNSUPPORTED_FUNCTION;
        if (is(c, 2, L"handle") && c->n >= 4) {
            if (!number(c->w[3], &v)) return MCIERR_BAD_INTEGER;
            err = d->driver->window(d->instance, (HWND)(ULONG_PTR)v, NULL);
        } else if (is(c, 2, L"state") && c->n >= 4 && d->driver->window_handle) {
            HWND wnd = d->driver->window_handle(d->instance);
            if (wnd) ShowWindow(wnd, is(c, 3, L"hide") ? SW_HIDE : is(c, 3, L"minimized") ? SW_MINIMIZE :
                                is(c, 3, L"maximized") ? SW_MAXIMIZE : SW_SHOW);
        } else if (!is(c, 2, L"text")) return MCIERR_UNRECOGNIZED_KEYWORD;
    }
    else if (is(c, 0, L"put")) {
        RECT r;
        LONG *out = &r.left;
        if (!d->driver->window) return MCIERR_UNSUPPORTED_FUNCTION;
        if (!is(c, 2, L"destination") && !is(c, 2, L"window")) return MCIERR_UNRECOGNIZED_KEYWORD;
        if (!is(c, 3, L"at")) return d->driver->window(d->instance, NULL, NULL);
        if (c->n < 8) return MCIERR_MISSING_PARAMETER;
        for (i = 0; i < 4; ++i) { if (!number(c->w[4 + i], &v)) return MCIERR_BAD_INTEGER; out[i] = (LONG)v; }
        err = d->driver->window(d->instance, NULL, &r);
    }
    else if (is(c, 0, L"where")) {
        SIZE size;
        WCHAR text[48];
        if (!d->driver->video_size || !d->driver->video_size(d->instance, &size)) return MCIERR_UNSUPPORTED_FUNCTION;
        wsprintfW(text, L"0 0 %d %d", (int)size.cx, (int)size.cy);
        err = give(ret, cch, text);
    }
    else if (is(c, 0, L"capability")) {
        SIZE size;
        BOOL video = d->driver->video_size && d->driver->video_size(d->instance, &size);
        if (is(c, 2, L"can") && is(c, 3, L"play")) err = give(ret, cch, L"true");
        else if (is(c, 2, L"has") && is(c, 3, L"video")) err = give(ret, cch, video ? L"true" : L"false");
        else if (is(c, 2, L"has") && is(c, 3, L"audio")) err = give(ret, cch, L"true");
        else if (is(c, 2, L"can") && (is(c, 3, L"record") || is(c, 3, L"save") || is(c, 3, L"eject"))) err = give(ret, cch, L"false");
        else return MCIERR_UNRECOGNIZED_KEYWORD;
    }
    else if (is(c, 0, L"info")) err = give(ret, cch, is(c, 2, L"file") ? d->element : d->driver->type);
    else return MCIERR_UNRECOGNIZED_COMMAND;

    if (!err && notify) send_notify(cb, MCI_NOTIFY_SUCCESSFUL, id);
    return err;
}

DLLAPI MCIERROR WINAPI mciSendStringW(LPCWSTR text, LPWSTR ret, UINT cch, HWND cb)
{
    command c;
    MCIDEVICEID played = 0;
    MCIERROR err;

    if (ret && cch) ret[0] = 0;
    if (!text) return MCIERR_MISSING_COMMAND_STRING;
    if ((err = split(text, &c))) return err;
    EnterCriticalSection(&g_mci_lock);
    err = run(&c, ret, cch, cb, &played);
    LeaveCriticalSection(&g_mci_lock);
    if (!err && played) wait_done(played);
    return err;
}

/* ANSI strings: the system code page is UTF-8 */
static WCHAR *wide(const char *s)
{
    WCHAR *w;
    int n;
    if (!s) return NULL;
    n = MultiByteToWideChar(CP_ACP, 0, s, -1, NULL, 0);
    if (n <= 0 || !(w = HeapAlloc(GetProcessHeap(), 0, (size_t)n * sizeof *w))) return NULL;
    MultiByteToWideChar(CP_ACP, 0, s, -1, w, n);
    return w;
}

static void narrow(const WCHAR *w, char *out, UINT cch)
{
    if (!out || !cch) return;
    if (!WideCharToMultiByte(CP_ACP, 0, w, -1, out, (int)cch, NULL, NULL)) out[cch - 1] = 0;
}

DLLAPI MCIERROR WINAPI mciSendStringA(LPCSTR text, LPSTR ret, UINT cch, HWND cb)
{
    WCHAR *wtext = wide(text), out[512];
    MCIERROR err;
    if (ret && cch) ret[0] = 0;
    if (text && !wtext) return MCIERR_OUT_OF_MEMORY;
    err = mciSendStringW(wtext, out, 512, cb);
    narrow(out, ret, cch);
    if (wtext) HeapFree(GetProcessHeap(), 0, wtext);
    return err;
}

/* ---- mciSendCommand ------------------------------------------------------------------------------------------ */

static MCIERROR command_open(DWORD_PTR flags, void *param, BOOL unicode)
{
    MCI_OPEN_PARMSW *p = param;
    const WCHAR *type = NULL, *element = NULL, *alias = NULL;
    WCHAR *wtype = NULL, *welement = NULL, *walias = NULL;
    DWORD type_id = 0;
    MCIERROR err;
    MCIDEVICEID id = 0;

    if (flags & MCI_OPEN_TYPE) {
        if (flags & MCI_OPEN_TYPE_ID) type_id = LOWORD((DWORD_PTR)p->lpstrDeviceType);
        else type = unicode ? p->lpstrDeviceType : (wtype = wide((const char *)p->lpstrDeviceType));
    }
    if (flags & MCI_OPEN_ELEMENT) element = unicode ? p->lpstrElementName : (welement = wide((const char *)p->lpstrElementName));
    if (flags & MCI_OPEN_ALIAS) alias = unicode ? p->lpstrAlias : (walias = wide((const char *)p->lpstrAlias));
    err = dev_open(type, type_id, element, alias, &id);
    if (!err) p->wDeviceID = id;
    HeapFree(GetProcessHeap(), 0, wtype);
    HeapFree(GetProcessHeap(), 0, welement);
    HeapFree(GetProcessHeap(), 0, walias);
    return err;
}

static MCIERROR command_locked(MCIDEVICEID id, UINT msg, DWORD_PTR flags, void *param, BOOL unicode, MCIDEVICEID *played)
{
    MCI_GENERIC_PARMS *generic = param;
    HWND cb;
    device *d;
    MCIERROR err = 0;
    DWORD v;

    if (flags & (MCI_NOTIFY) && !param) return MCIERR_NULL_PARAMETER_BLOCK;
    cb = flags & MCI_NOTIFY ? (HWND)generic->dwCallback : NULL;
    if (msg == MCI_OPEN) {
        if (!param) return MCIERR_NULL_PARAMETER_BLOCK;
        err = command_open(flags, param, unicode);
        if (!err && cb) send_notify(cb, MCI_NOTIFY_SUCCESSFUL, ((MCI_OPEN_PARMSW *)param)->wDeviceID);
        return err;
    }
    if (msg == MCI_CLOSE) {
        if (id != MCI_ALL_DEVICE_ID && !by_id(id)) return MCIERR_INVALID_DEVICE_ID;
        dev_close(id);
        if (cb) send_notify(cb, MCI_NOTIFY_SUCCESSFUL, id);
        return 0;
    }
    if (!(d = by_id(id))) return MCIERR_INVALID_DEVICE_ID;

    switch (msg) {
    case MCI_PLAY: {
        MCI_PLAY_PARMS *p = param;
        DWORD from = MCI_POS_NONE, to = MCI_POS_NONE;
        if (flags & (MCI_FROM | MCI_TO) && !p) return MCIERR_NULL_PARAMETER_BLOCK;
        if (flags & MCI_FROM) from = p->dwFrom;
        if (flags & MCI_TO) to = p->dwTo;
        err = dev_play(id, from, to, cb, (flags & MCI_DGV_PLAY_REPEAT) != 0);
        if (!err && (flags & MCI_WAIT) && !(flags & MCI_DGV_PLAY_REPEAT)) *played = id;
        return err;
    }
    case MCI_STOP: dev_abort_notify(id, MCI_NOTIFY_ABORTED); err = d->driver->stop(d->instance); break;
    case MCI_PAUSE: err = d->driver->pause(d->instance); break;
    case MCI_RESUME: err = d->driver->resume(d->instance); break;
    case MCI_SEEK:
        if (flags & MCI_SEEK_TO_START) v = 0;
        else if (flags & MCI_SEEK_TO_END) v = d->driver->length(d->instance);
        else if ((flags & MCI_TO) && param) v = ((MCI_SEEK_PARMS *)param)->dwTo;
        else return MCIERR_MISSING_PARAMETER;
        dev_abort_notify(id, MCI_NOTIFY_ABORTED);
        err = d->driver->seek(d->instance, v);
        break;
    case MCI_STATUS: {
        MCI_STATUS_PARMS *p = param;
        if (!p) return MCIERR_NULL_PARAMETER_BLOCK;
        if (!(flags & MCI_STATUS_ITEM)) return MCIERR_MISSING_PARAMETER;
        switch (p->dwItem) {
        case MCI_STATUS_LENGTH: p->dwReturn = d->driver->length(d->instance); break;
        case MCI_STATUS_POSITION: p->dwReturn = flags & MCI_STATUS_START ? 0 : d->driver->position(d->instance); break;
        case MCI_STATUS_MODE: p->dwReturn = d->driver->mode(d->instance); break;
        case MCI_STATUS_READY: case MCI_STATUS_MEDIA_PRESENT: p->dwReturn = TRUE; break;
        case MCI_STATUS_NUMBER_OF_TRACKS: case MCI_STATUS_CURRENT_TRACK: p->dwReturn = 1; break;
        case MCI_STATUS_TIME_FORMAT: p->dwReturn = MCI_FORMAT_MILLISECONDS; break;
        case MCI_DGV_STATUS_VOLUME: p->dwReturn = d->driver->volume ? d->driver->volume(d->instance) : 1000; break;
        case MCI_DGV_STATUS_HWND:
            p->dwReturn = d->driver->window_handle ? (DWORD_PTR)d->driver->window_handle(d->instance) : 0;
            break;
        default: return MCIERR_UNSUPPORTED_FUNCTION;
        }
        break;
    }
    case MCI_SET: {
        MCI_SET_PARMS *p = param;
        if (!p) return MCIERR_NULL_PARAMETER_BLOCK;
        if (flags & MCI_SET_TIME_FORMAT) {
            if (d->driver->set_time_format) err = d->driver->set_time_format(d->instance, p->dwTimeFormat);
            else if (p->dwTimeFormat != MCI_FORMAT_MILLISECONDS) err = MCIERR_BAD_TIME_FORMAT;
        }
        if (!err && (flags & MCI_SET_AUDIO) && d->driver->set_volume)
            err = d->driver->set_volume(d->instance, d->driver->volume ? d->driver->volume(d->instance) : 1000,
                                        (flags & MCI_SET_OFF) != 0);
        break;
    }
    case MCI_SETAUDIO: {
        MCI_DGV_SETAUDIO_PARMSW *p = param;
        if (!p) return MCIERR_NULL_PARAMETER_BLOCK;
        if ((flags & MCI_DGV_SETAUDIO_ITEM) && p->dwItem == MCI_DGV_SETAUDIO_VOLUME && (flags & MCI_DGV_SETAUDIO_VALUE) &&
            d->driver->set_volume)
            err = d->driver->set_volume(d->instance, p->dwValue, FALSE);
        else err = MCIERR_UNSUPPORTED_FUNCTION;
        break;
    }
    case MCI_WINDOW: {
        MCI_DGV_WINDOW_PARMSW *p = param;
        if (!p) return MCIERR_NULL_PARAMETER_BLOCK;
        if (!d->driver->window) return MCIERR_UNSUPPORTED_FUNCTION;
        if (flags & MCI_DGV_WINDOW_HWND) err = d->driver->window(d->instance, p->hWnd, NULL);
        break;
    }
    case MCI_PUT: {
        MCI_DGV_PUT_PARMS *p = param;
        if (!d->driver->window) return MCIERR_UNSUPPORTED_FUNCTION;
        if ((flags & MCI_DGV_PUT_DESTINATION || flags & MCI_DGV_PUT_WINDOW) && (flags & MCI_DGV_RECT) && p)
            err = d->driver->window(d->instance, NULL, &p->rc);
        break;
    }
    case MCI_GETDEVCAPS: {
        MCI_GETDEVCAPS_PARMS *p = param;
        SIZE size;
        BOOL video = d->driver->video_size && d->driver->video_size(d->instance, &size);
        if (!p || !(flags & MCI_GETDEVCAPS_ITEM)) return MCIERR_MISSING_PARAMETER;
        switch (p->dwItem) {
        case MCI_GETDEVCAPS_DEVICE_TYPE: p->dwReturn = d->driver->device_type; break;
        case MCI_GETDEVCAPS_CAN_PLAY: case MCI_GETDEVCAPS_HAS_AUDIO: case MCI_GETDEVCAPS_USES_FILES:
        case MCI_GETDEVCAPS_COMPOUND_DEVICE: p->dwReturn = TRUE; break;
        case MCI_GETDEVCAPS_HAS_VIDEO: p->dwReturn = video; break;
        default: p->dwReturn = FALSE; break;
        }
        break;
    }
    default:
        return MCIERR_UNSUPPORTED_FUNCTION;
    }
    if (!err && cb) send_notify(cb, MCI_NOTIFY_SUCCESSFUL, id);
    return err;
}

static MCIERROR send_command(MCIDEVICEID id, UINT msg, DWORD_PTR flags, DWORD_PTR param, BOOL unicode)
{
    MCIDEVICEID played = 0;
    MCIERROR err;
    EnterCriticalSection(&g_mci_lock);
    err = command_locked(id, msg, flags, (void *)param, unicode, &played);
    LeaveCriticalSection(&g_mci_lock);
    if (!err && played) wait_done(played);
    return err;
}

DLLAPI MCIERROR WINAPI mciSendCommandW(MCIDEVICEID id, UINT msg, DWORD_PTR flags, DWORD_PTR param)
{
    return send_command(id, msg, flags, param, TRUE);
}

DLLAPI MCIERROR WINAPI mciSendCommandA(MCIDEVICEID id, UINT msg, DWORD_PTR flags, DWORD_PTR param)
{
    return send_command(id, msg, flags, param, FALSE);
}

DLLAPI MCIDEVICEID WINAPI mciGetDeviceIDW(LPCWSTR name)
{
    MCIDEVICEID id;
    if (!name) return 0;
    EnterCriticalSection(&g_mci_lock);
    id = by_name(name);
    LeaveCriticalSection(&g_mci_lock);
    return id;
}

DLLAPI MCIDEVICEID WINAPI mciGetDeviceIDA(LPCSTR name)
{
    WCHAR *w = wide(name);
    MCIDEVICEID id = mciGetDeviceIDW(w);
    HeapFree(GetProcessHeap(), 0, w);
    return id;
}

static const struct { MCIERROR code; const WCHAR *text; } g_errors[] = {
    { MCIERR_INVALID_DEVICE_ID, L"Invalid MCI device ID." },
    { MCIERR_UNRECOGNIZED_KEYWORD, L"The driver cannot recognize the specified command parameter." },
    { MCIERR_UNRECOGNIZED_COMMAND, L"The driver cannot recognize the specified command." },
    { MCIERR_INVALID_DEVICE_NAME, L"The specified device is not open or is not recognized by MCI." },
    { MCIERR_OUT_OF_MEMORY, L"There is not enough memory available for this task." },
    { MCIERR_CANNOT_LOAD_DRIVER, L"There is a problem in initializing MCI." },
    { MCIERR_MISSING_COMMAND_STRING, L"No command was specified." },
    { MCIERR_PARAM_OVERFLOW, L"The output string was too large to fit in the return buffer." },
    { MCIERR_MISSING_PARAMETER, L"The specified command requires a parameter." },
    { MCIERR_UNSUPPORTED_FUNCTION, L"The MCI device you are using does not support the specified command." },
    { MCIERR_FILE_NOT_FOUND, L"Cannot find the specified file." },
    { MCIERR_MISSING_DEVICE_NAME, L"No open device name or driver was specified." },
    { MCIERR_DUPLICATE_ALIAS, L"The specified alias is already in use." },
    { MCIERR_BAD_INTEGER, L"A number was expected." },
    { MCIERR_BAD_TIME_FORMAT, L"The specified time format is not supported." },
    { MCIERR_NO_CLOSING_QUOTE, L"A quotation mark is missing." },
    { MCIERR_INVALID_FILE, L"The file cannot be played." },
    { MCIERR_NULL_PARAMETER_BLOCK, L"A null parameter block was passed." },
    { MCIERR_OUTOFRANGE, L"The position is out of range." },
    { MCIERR_FLAGS_NOT_COMPATIBLE, L"The parameters cannot be used together." },
    { MCIERR_CREATEWINDOW, L"Could not create the window for the video." },
};

DLLAPI BOOL WINAPI mciGetErrorStringW(MCIERROR code, LPWSTR out, UINT cch)
{
    size_t i;
    if (!out || !cch) return FALSE;
    for (i = 0; i < sizeof g_errors / sizeof g_errors[0]; ++i)
        if (g_errors[i].code == code) { lstrcpynW(out, g_errors[i].text, (int)cch); return TRUE; }
    out[0] = 0;
    return FALSE;
}

DLLAPI BOOL WINAPI mciGetErrorStringA(MCIERROR code, LPSTR out, UINT cch)
{
    WCHAR w[128];
    BOOL ok = mciGetErrorStringW(code, w, 128);
    narrow(w, out, cch);
    return ok;
}
