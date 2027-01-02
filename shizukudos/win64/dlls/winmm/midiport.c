/* SPDX-License-Identifier: GPL-2.0-only
 * USB MIDI ports as winmm devices, over the MIDI ops of NtShzSound (../../../abi/shz_audio.h). One program at a time
 * can open a port in each direction. A device id is the port's place in the current list, so it can change when devices
 * are plugged or unplugged, as on Windows. Each open input has one thread that reads the port and runs the callbacks.
 * Limits: 8 open ports per direction and process, 32 queued system exclusive buffers, no midiStream and no volume on
 * ports. */
#include "nt.h"
#define _WINMM_
#include <mmsystem.h>
#include <stddef.h>
#include <string.h>
#include "midiport.h"
#include "wavxp.h"
#include "../../../abi/shz_audio.h"
#include "../../midi/inparse.h"

#define SLOTS 8u
#define QMAX 32u
#define ST_TIMEOUT 0x00000102L
#define ST_BUSY ((long)0x80000011L)
#define ST_NOT_CONNECTED ((long)0xC000009DL)

long NTAPI NtShzSound(ULONG op, PVOID in, ULONG in_len, PVOID out, ULONG out_len, PULONG ret_len);

static long snd(ULONG op, const void *in, ULONG in_len, void *out, ULONG out_len)
{
    ULONG n = 0;
    return NtShzSound(op, (PVOID)in, in_len, out, out_len, &n);
}

/* ---------------------------------------------------------------- the ports there are */
/* The index-th port with this direction; 0 when there are fewer. `count` receives how many there are. */
static int port_at(uint32_t direction, uint32_t index, shz_midi_info *found, uint32_t *count)
{
    shz_midi_info o;
    uint32_t i, seen = 0;
    int got = 0;
    for (i = 0; i < 64; ++i) {
        const shz_midi_info_in in = { sizeof in, i };
        memset(&o, 0, sizeof o);
        if (snd(SHZ_SND_OP_MIDI_INFO, &in, sizeof in, &o, sizeof o) < 0 || !o.port) break;
        if (!(o.directions & direction)) continue;
        if (seen == index && found) { *found = o; got = 1; }
        ++seen;
    }
    if (count) *count = seen;
    return got;
}

static MMRESULT port_open(uint32_t port, uint32_t direction, uint64_t *handle)
{
    const shz_midi_open_in in = { sizeof in, port, direction, 0 };
    shz_midi_open_out o;
    long st;
    memset(&o, 0, sizeof o);
    st = snd(SHZ_SND_OP_MIDI_OPEN, &in, sizeof in, &o, sizeof o);
    if (st == ST_BUSY) return MMSYSERR_ALLOCATED;
    if (st < 0) return st == ST_NOT_CONNECTED ? MMSYSERR_BADDEVICEID : MMSYSERR_ERROR;
    *handle = o.handle;
    return MMSYSERR_NOERROR;
}

static void port_close(uint64_t handle)
{
    const shz_snd_handle_in in = { sizeof in, 0, handle };
    snd(SHZ_SND_OP_MIDI_CLOSE, &in, sizeof in, 0, 0);
}

/* The port takes the bytes as fast as the device does; two seconds without progress give up. */
static MMRESULT port_write(uint64_t handle, const uint8_t *data, uint32_t n)
{
    DWORD since = GetTickCount();
    while (n) {
        const shz_midi_write_in in = { sizeof in, n > SHZ_SND_MAX_WRITE_BYTES ? SHZ_SND_MAX_WRITE_BYTES : n, handle,
                                       (uint64_t)(uintptr_t)data };
        shz_midi_write_out o;
        long st;
        memset(&o, 0, sizeof o);
        st = snd(SHZ_SND_OP_MIDI_WRITE, &in, sizeof in, &o, sizeof o);
        if (st >= 0 && o.accepted <= n) {
            data += o.accepted;
            n -= o.accepted;
            if (o.accepted) since = GetTickCount();
        } else if (st != ST_BUSY) return st == ST_NOT_CONNECTED ? MMSYSERR_NODRIVER : MMSYSERR_ERROR;
        if (n) {
            if (GetTickCount() - since > 2000) return MIDIERR_NOTREADY;
            Sleep(1);
        }
    }
    return MMSYSERR_NOERROR;
}

/* ---------------------------------------------------------------- common */
typedef struct { DWORD cbtype; DWORD_PTR cb, inst; HANDLE h; } callee;

/* Called without locks. */
static void notify(const callee *c, UINT msg, DWORD_PTR p1, DWORD_PTR p2)
{
    switch (c->cbtype) {
    case CALLBACK_EVENT: SetEvent((HANDLE)c->cb); break;
    case CALLBACK_FUNCTION: ((void (CALLBACK *)(HANDLE, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR))c->cb)(c->h, msg, c->inst, p1, p2); break;
    case CALLBACK_THREAD:
    case CALLBACK_WINDOW: {
        HMODULE u = GetModuleHandleW(L"user32.dll");
        BOOL (WINAPI *post)(HWND, UINT, WPARAM, LPARAM) = u ? (void *)GetProcAddress(u, c->cbtype == CALLBACK_WINDOW ? "PostMessageW" : "PostThreadMessageW") : 0;
        if (post) post((HWND)c->cb, msg, (WPARAM)c->h, (LPARAM)p1);
        break; }
    default: break;
    }
}

static MMRESULT check_callback(DWORD_PTR cb, DWORD cbtype)
{
    if (cbtype == CALLBACK_WINDOW && !GetModuleHandleW(L"user32.dll")) return MMSYSERR_NOTSUPPORTED;
    if (cbtype != CALLBACK_NULL && !cb) return MMSYSERR_INVALPARAM;
    return MMSYSERR_NOERROR;
}

static void fill_name(const shz_midi_info *info, WCHAR *wide, char *ansi)
{
    uint32_t i;
    for (i = 0; i + 1 < MAXPNAMELEN && i < SHZ_MIDI_NAME && info->name[i]; ++i) {
        if (wide) wide[i] = (WCHAR)info->name[i];
        if (ansi) ansi[i] = info->name[i] < 128 ? (char)info->name[i] : '?';
    }
}

/* ---------------------------------------------------------------- the open ports */
typedef struct {
    int used;
    uint32_t gen;
    uint64_t handle;
    uint32_t port;
    callee c;
    uint8_t running;                    /* the last channel status sent */
    CRITICAL_SECTION lock;              /* writes and close */
} outport;

typedef struct {
    int used, closing, started;
    uint32_t gen;
    uint64_t handle;
    uint32_t port, start_ms;
    callee c;
    CRITICAL_SECTION lock;
    HANDLE thread;
    DWORD thread_id;
    HMODULE mod;
    volatile LONG quit;
    MIDIHDR *q[QMAX];                   /* buffers for system exclusive data */
    uint32_t head, count;
    shz_midiparse parse;
} inport;

static CRITICAL_SECTION g_pl;           /* the tables; taken before a port's lock */
static outport g_out[SLOTS];
static inport g_in[SLOTS];
static uint32_t g_gen = 1;

static HANDLE enc(uint32_t kind, uint32_t slot, uint32_t gen)
{
    return (HANDLE)(ULONG_PTR)(((ULONG_PTR)gen << 8) | kind | slot);
}
#define KIND_OUT 0xc0u                  /* midi.c's synthesizer handles are 0x80 | 0..7 */
#define KIND_IN  0x40u

static uint32_t next_gen(void)
{
    const uint32_t g = g_gen++;
    if (g_gen > 0xffffff) g_gen = 1;
    return g;
}

/* g_pl held */
static outport *out_lookup(const void *h)
{
    const ULONG_PTR v = (ULONG_PTR)h;
    const unsigned slot = (unsigned)(v & 0x3f);
    if ((v & 0xc0) != KIND_OUT || slot >= SLOTS || !g_out[slot].used || (v >> 8) != g_out[slot].gen) return 0;
    return &g_out[slot];
}
static inport *in_lookup(const void *h)
{
    const ULONG_PTR v = (ULONG_PTR)h;
    const unsigned slot = (unsigned)(v & 0x3f);
    if ((v & 0xc0) != KIND_IN || slot >= SLOTS || !g_in[slot].used || g_in[slot].closing || (v >> 8) != g_in[slot].gen) return 0;
    return &g_in[slot];
}

static outport *out_acquire(const void *h)
{
    outport *o;
    EnterCriticalSection(&g_pl);
    o = out_lookup(h);
    if (o) EnterCriticalSection(&o->lock);
    LeaveCriticalSection(&g_pl);
    return o;
}
static inport *in_acquire(const void *h)
{
    inport *p;
    EnterCriticalSection(&g_pl);
    p = in_lookup(h);
    if (p) EnterCriticalSection(&p->lock);
    LeaveCriticalSection(&g_pl);
    return p;
}

/* ---------------------------------------------------------------- output ports */
uint32_t shz_port_out_count(void)
{
    uint32_t n = 0;
    port_at(SHZ_MIDI_DIR_OUT, 0, 0, &n);
    return n;
}

int shz_port_out_is(const void *h)
{
    int ok;
    if (((ULONG_PTR)h & 0xc0) != KIND_OUT) return 0;
    EnterCriticalSection(&g_pl);
    ok = out_lookup(h) != 0;
    LeaveCriticalSection(&g_pl);
    return ok;
}

/* The index of an open port in the current list, or of the port with this id. */
static int find_port(uint32_t direction, uint32_t port, uint32_t *index, shz_midi_info *info)
{
    uint32_t i, n = 0;
    port_at(direction, 0, 0, &n);
    for (i = 0; i < n; ++i)
        if (port_at(direction, i, info, 0) && info->port == port) { if (index) *index = i; return 1; }
    return 0;
}

MMRESULT shz_port_out_caps(uint32_t index, const void *handle, void *out, UINT cb, int wide)
{
    shz_midi_info info;
    MIDIOUTCAPSW w;
    MIDIOUTCAPSA a;
    if (!out || !cb) return MMSYSERR_INVALPARAM;
    if (handle) {
        outport *o = out_acquire(handle);
        uint32_t port;
        if (!o) return MMSYSERR_INVALHANDLE;
        port = o->port;
        LeaveCriticalSection(&o->lock);
        if (!find_port(SHZ_MIDI_DIR_OUT, port, 0, &info)) return MMSYSERR_NODRIVER;
    } else if (!port_at(SHZ_MIDI_DIR_OUT, index, &info, 0)) return MMSYSERR_BADDEVICEID;
    memset(&w, 0, sizeof w);
    memset(&a, 0, sizeof a);
    w.wMid = a.wMid = info.vendor;
    w.wPid = a.wPid = info.product;
    w.vDriverVersion = a.vDriverVersion = 0x0100;
    w.wTechnology = a.wTechnology = MOD_MIDIPORT;
    w.wChannelMask = a.wChannelMask = 0xffff;
    fill_name(&info, w.szPname, a.szPname);
    if (wide) memcpy(out, &w, cb < sizeof w ? cb : sizeof w);
    else memcpy(out, &a, cb < sizeof a ? cb : sizeof a);
    return MMSYSERR_NOERROR;
}

MMRESULT shz_port_out_open(HMIDIOUT *out, uint32_t index, DWORD_PTR cb, DWORD_PTR inst, DWORD cbtype)
{
    shz_midi_info info;
    outport *o;
    uint32_t slot;
    callee c;
    MMRESULT mr = check_callback(cb, cbtype);
    if (mr) return mr;
    if (!port_at(SHZ_MIDI_DIR_OUT, index, &info, 0)) return MMSYSERR_BADDEVICEID;
    EnterCriticalSection(&g_pl);
    for (slot = 0; slot < SLOTS && g_out[slot].used; ++slot) ;
    if (slot == SLOTS) { LeaveCriticalSection(&g_pl); return MMSYSERR_ALLOCATED; }
    o = &g_out[slot];
    mr = port_open(info.port, SHZ_MIDI_DIR_OUT, &o->handle);
    if (mr) { LeaveCriticalSection(&g_pl); return mr; }
    o->used = 1;
    o->running = 0;
    o->gen = next_gen();
    o->port = info.port;
    o->c.cbtype = cbtype; o->c.cb = cb; o->c.inst = inst;
    o->c.h = enc(KIND_OUT, slot, o->gen);
    *out = (HMIDIOUT)o->c.h;
    c = o->c;
    LeaveCriticalSection(&g_pl);
    notify(&c, MOM_OPEN, 0, 0);
    return MMSYSERR_NOERROR;
}

MMRESULT shz_port_out_close(HMIDIOUT h)
{
    outport *o;
    callee c;
    EnterCriticalSection(&g_pl);
    o = out_lookup(h);
    if (!o) { LeaveCriticalSection(&g_pl); return MMSYSERR_INVALHANDLE; }
    EnterCriticalSection(&o->lock);                  /* a write in progress ends first */
    port_close(o->handle);
    c = o->c;
    o->used = 0;
    LeaveCriticalSection(&o->lock);
    LeaveCriticalSection(&g_pl);
    notify(&c, MOM_CLOSE, 0, 0);
    return MMSYSERR_NOERROR;
}

MMRESULT shz_port_out_short(HMIDIOUT h, DWORD msg)
{
    outport *o = out_acquire(h);
    uint8_t b[3];
    MMRESULT mr = MMSYSERR_NOERROR;
    if (!o) return MMSYSERR_INVALHANDLE;
    b[0] = (uint8_t)msg; b[1] = (uint8_t)(msg >> 8); b[2] = (uint8_t)(msg >> 16);
    /* a message without a status byte is data for the status sent before (running status) */
    if (!(b[0] & 0x80)) mr = o->running ? port_write(o->handle, b, shz_midi_data_bytes(o->running)) : MMSYSERR_NOERROR;
    else if (b[0] != 0xf0 && b[0] != 0xf7) {
        if (b[0] < 0xf8) o->running = b[0] < 0xf0 ? b[0] : 0;
        mr = port_write(o->handle, b, 1u + shz_midi_data_bytes(b[0]));
    }
    LeaveCriticalSection(&o->lock);
    return mr;
}

MMRESULT shz_port_out_long(HMIDIOUT h, LPMIDIHDR hdr, UINT cb)
{
    outport *o;
    MMRESULT mr;
    callee c;
    if (!hdr || cb < offsetof(MIDIHDR, dwOffset) || !hdr->lpData) return shz_port_out_is(h) ? MMSYSERR_INVALPARAM : MMSYSERR_INVALHANDLE;
    o = out_acquire(h);
    if (!o) return MMSYSERR_INVALHANDLE;
    if (!(hdr->dwFlags & MHDR_PREPARED)) { LeaveCriticalSection(&o->lock); return MIDIERR_UNPREPARED; }
    mr = port_write(o->handle, (const uint8_t *)hdr->lpData, hdr->dwBufferLength);
    o->running = 0;                                /* what the buffer left is not tracked: send full messages next */
    c = o->c;
    if (!mr) hdr->dwFlags |= MHDR_DONE;
    LeaveCriticalSection(&o->lock);
    if (!mr) notify(&c, MOM_DONE, (DWORD_PTR)hdr, 0);
    return mr;
}

MMRESULT shz_port_out_reset(HMIDIOUT h)
{
    outport *o = out_acquire(h);
    uint8_t b[16 * 6];
    uint32_t ch;
    MMRESULT mr;
    if (!o) return MMSYSERR_INVALHANDLE;
    for (ch = 0; ch < 16; ++ch) {                    /* sustain off, all notes off */
        uint8_t *p = b + ch * 6;
        p[0] = p[3] = (uint8_t)(0xb0 | ch);
        p[1] = 64; p[2] = 0; p[4] = 123; p[5] = 0;
    }
    mr = port_write(o->handle, b, sizeof b);
    o->running = 0;
    LeaveCriticalSection(&o->lock);
    return mr;
}

MMRESULT shz_port_out_index(HMIDIOUT h, uint32_t *index)
{
    shz_midi_info info;
    outport *o = out_acquire(h);
    uint32_t port;
    if (!o) return MMSYSERR_INVALHANDLE;
    port = o->port;
    LeaveCriticalSection(&o->lock);
    return find_port(SHZ_MIDI_DIR_OUT, port, index, &info) ? MMSYSERR_NOERROR : MMSYSERR_NODRIVER;
}

/* ---------------------------------------------------------------- input ports */
#define NOTES 256u
typedef struct { uint32_t msg_kind, time; DWORD_PTR value; } note_t;

/* lock held: the system exclusive buffer being filled goes back */
static void give_buffer(inport *p, note_t *notes, uint32_t *n, UINT msg, uint32_t time)
{
    MIDIHDR *h;
    if (!p->count) return;
    h = p->q[p->head];
    h->dwFlags = (h->dwFlags & ~(DWORD)MHDR_INQUEUE) | MHDR_DONE;
    p->head = (p->head + 1) % QMAX;
    --p->count;
    if (notes && *n < NOTES) { notes[*n].msg_kind = msg; notes[*n].time = time; notes[*n].value = (DWORD_PTR)h; ++*n; }
}

/* lock held: one byte from the port */
static void take_byte(inport *p, uint8_t byte, uint32_t time, note_t *notes, uint32_t *n)
{
    uint32_t msg = 0;
    const uint32_t what = shz_midiparse_byte(&p->parse, byte, &msg);
    if (what & SHZ_MIDIP_SYSEX_ABORT) give_buffer(p, notes, n, MIM_LONGERROR, time);
    if ((what & SHZ_MIDIP_SHORT) && *n < NOTES) {
        notes[*n].msg_kind = MIM_DATA; notes[*n].time = time; notes[*n].value = msg; ++*n;
    }
    if (what & (SHZ_MIDIP_SYSEX | SHZ_MIDIP_SYSEX_END)) {
        MIDIHDR *h = p->count ? p->q[p->head] : 0;          /* no buffer: the data is dropped, as on Windows */
        if (h && h->dwBytesRecorded < h->dwBufferLength) h->lpData[h->dwBytesRecorded++] = (char)byte;
        if (h && ((what & SHZ_MIDIP_SYSEX_END) || h->dwBytesRecorded == h->dwBufferLength))
            give_buffer(p, notes, n, MIM_LONGDATA, time);
    }
}

static DWORD WINAPI in_thread(LPVOID arg)
{
    inport *p = arg;
    note_t notes[NOTES];
    while (!p->quit) {
        const shz_midi_read_in in = { sizeof in, 20, p->handle };
        shz_midi_read_out o;
        uint32_t n = 0, i, k;
        callee c;
        long st;
        memset(&o, 0, sizeof o);
        st = snd(SHZ_SND_OP_MIDI_READ, &in, sizeof in, &o, sizeof o);
        if (st == ST_TIMEOUT) continue;
        if (st < 0 || o.count > SHZ_MIDI_EVENTS) { Sleep(20); continue; }      /* unplugged: waits to be closed */
        EnterCriticalSection(&p->lock);
        for (i = 0; p->started && i < o.count; ++i) {
            const int32_t ago = (int32_t)(o.events[i].time_ms - p->start_ms);
            for (k = 0; k < o.events[i].length && k < 3; ++k)
                take_byte(p, o.events[i].data[k], ago > 0 ? (uint32_t)ago : 0, notes, &n);
        }
        c = p->c;
        LeaveCriticalSection(&p->lock);
        for (i = 0; i < n; ++i) notify(&c, notes[i].msg_kind, notes[i].value, notes[i].time);
    }
    xp_modexit(p->mod);
}

DLLAPI UINT WINAPI midiInGetNumDevs(void)
{
    uint32_t n = 0;
    port_at(SHZ_MIDI_DIR_IN, 0, 0, &n);
    return n;
}

static MMRESULT in_caps(UINT_PTR id, void *out, UINT cb, int wide)
{
    shz_midi_info info;
    MIDIINCAPSW w;
    MIDIINCAPSA a;
    uint32_t port = 0;
    inport *p;
    if (!out || !cb) return MMSYSERR_INVALPARAM;
    p = id > 0xff ? in_acquire((const void *)id) : 0;                /* an open handle instead of an id */
    if (p) { port = p->port; LeaveCriticalSection(&p->lock); }
    if (p ? !find_port(SHZ_MIDI_DIR_IN, port, 0, &info) : id > 0xff || !port_at(SHZ_MIDI_DIR_IN, (uint32_t)id, &info, 0))
        return MMSYSERR_BADDEVICEID;
    memset(&w, 0, sizeof w);
    memset(&a, 0, sizeof a);
    w.wMid = a.wMid = info.vendor;
    w.wPid = a.wPid = info.product;
    w.vDriverVersion = a.vDriverVersion = 0x0100;
    fill_name(&info, w.szPname, a.szPname);
    if (wide) memcpy(out, &w, cb < sizeof w ? cb : sizeof w);
    else memcpy(out, &a, cb < sizeof a ? cb : sizeof a);
    return MMSYSERR_NOERROR;
}
DLLAPI MMRESULT WINAPI midiInGetDevCapsW(UINT_PTR id, LPMIDIINCAPSW caps, UINT cb) { return in_caps(id, caps, cb, 1); }
DLLAPI MMRESULT WINAPI midiInGetDevCapsA(UINT_PTR id, LPMIDIINCAPSA caps, UINT cb) { return in_caps(id, caps, cb, 0); }
/* MMSYSERR_* texts are those of waveOut; the MIDI errors have their own. */
static const WCHAR *midi_error(MMRESULT code)
{
    switch (code) {
    case MIDIERR_UNPREPARED: return L"The buffer is not prepared.";
    case MIDIERR_STILLPLAYING: return L"The device still holds buffers.";
    case MIDIERR_NOMAP: return L"No instrument map is set.";
    case MIDIERR_NOTREADY: return L"The device did not take the data.";
    case MIDIERR_NODEVICE: return L"There is no MIDI device.";
    default: return 0;
    }
}

DLLAPI MMRESULT WINAPI midiOutGetErrorTextW(MMRESULT code, LPWSTR buf, UINT cch)
{
    const WCHAR *s = midi_error(code);
    UINT i;
    if (!s) return waveOutGetErrorTextW(code, buf, cch);
    if (!buf || !cch) return MMSYSERR_NOERROR;
    for (i = 0; i + 1 < cch && s[i]; ++i) buf[i] = s[i];
    buf[i] = 0;
    return MMSYSERR_NOERROR;
}

DLLAPI MMRESULT WINAPI midiOutGetErrorTextA(MMRESULT code, LPSTR buf, UINT cch)
{
    const WCHAR *s = midi_error(code);
    UINT i;
    if (!s) return waveOutGetErrorTextA(code, buf, cch);
    if (!buf || !cch) return MMSYSERR_NOERROR;
    for (i = 0; i + 1 < cch && s[i]; ++i) buf[i] = (char)s[i];
    buf[i] = 0;
    return MMSYSERR_NOERROR;
}

DLLAPI MMRESULT WINAPI midiInGetErrorTextW(MMRESULT code, LPWSTR buf, UINT cch) { return midiOutGetErrorTextW(code, buf, cch); }
DLLAPI MMRESULT WINAPI midiInGetErrorTextA(MMRESULT code, LPSTR buf, UINT cch) { return midiOutGetErrorTextA(code, buf, cch); }

DLLAPI MMRESULT WINAPI midiInOpen(LPHMIDIIN phmi, UINT id, DWORD_PTR cb, DWORD_PTR inst, DWORD flags)
{
    const DWORD cbtype = flags & CALLBACK_TYPEMASK;
    shz_midi_info info;
    inport *p;
    uint32_t slot;
    callee c;
    MMRESULT mr;
    if (!phmi) return MMSYSERR_INVALPARAM;
    if (flags & ~(DWORD)(CALLBACK_TYPEMASK | MIDI_IO_STATUS)) return MMSYSERR_INVALFLAG;
    *phmi = 0;
    if ((mr = check_callback(cb, cbtype)) != 0) return mr;
    if (!port_at(SHZ_MIDI_DIR_IN, id, &info, 0)) return MMSYSERR_BADDEVICEID;   /* MIDI input has no mapper */
    EnterCriticalSection(&g_pl);
    for (slot = 0; slot < SLOTS && g_in[slot].used; ++slot) ;
    if (slot == SLOTS) { LeaveCriticalSection(&g_pl); return MMSYSERR_ALLOCATED; }
    p = &g_in[slot];
    mr = port_open(info.port, SHZ_MIDI_DIR_IN, &p->handle);
    if (mr) { LeaveCriticalSection(&g_pl); return mr; }
    p->closing = p->started = 0;
    p->quit = 0;
    p->head = p->count = 0;
    memset(&p->parse, 0, sizeof p->parse);
    p->gen = next_gen();
    p->port = info.port;
    p->c.cbtype = cbtype; p->c.cb = cb; p->c.inst = inst;
    p->c.h = enc(KIND_IN, slot, p->gen);
    p->mod = xp_modref();
    p->thread = p->mod ? CreateThread(0, 0, in_thread, p, CREATE_SUSPENDED, &p->thread_id) : 0;
    if (!p->thread) {
        if (p->mod) xp_modunref(p->mod);
        port_close(p->handle);
        LeaveCriticalSection(&g_pl);
        return MMSYSERR_NOMEM;
    }
    p->used = 1;
    *phmi = (HMIDIIN)p->c.h;
    c = p->c;
    LeaveCriticalSection(&g_pl);
    SetThreadPriority(p->thread, THREAD_PRIORITY_ABOVE_NORMAL);
    ResumeThread(p->thread);
    notify(&c, MIM_OPEN, 0, 0);
    return MMSYSERR_NOERROR;
}

DLLAPI MMRESULT WINAPI midiInClose(HMIDIIN h)
{
    inport *p;
    callee c;
    EnterCriticalSection(&g_pl);
    p = in_lookup(h);
    if (!p) { LeaveCriticalSection(&g_pl); return MMSYSERR_INVALHANDLE; }
    if (GetCurrentThreadId() == p->thread_id) { LeaveCriticalSection(&g_pl); return MMSYSERR_HANDLEBUSY; }
    EnterCriticalSection(&p->lock);
    if (p->count) { LeaveCriticalSection(&p->lock); LeaveCriticalSection(&g_pl); return MIDIERR_STILLPLAYING; }
    p->closing = 1;                  /* no new calls reach it; the slot stays taken until the thread is gone */
    c = p->c;
    LeaveCriticalSection(&p->lock);
    LeaveCriticalSection(&g_pl);
    InterlockedExchange(&p->quit, 1);
    WaitForSingleObject(p->thread, INFINITE);
    CloseHandle(p->thread);
    port_close(p->handle);
    EnterCriticalSection(&g_pl);
    p->used = 0;
    LeaveCriticalSection(&g_pl);
    notify(&c, MIM_CLOSE, 0, 0);
    return MMSYSERR_NOERROR;
}

DLLAPI MMRESULT WINAPI midiInStart(HMIDIIN h)
{
    inport *p = in_acquire(h);
    if (!p) return MMSYSERR_INVALHANDLE;
    if (!p->started) {
        p->started = 1;
        p->start_ms = GetTickCount();
        memset(&p->parse, 0, sizeof p->parse);
    }
    LeaveCriticalSection(&p->lock);
    return MMSYSERR_NOERROR;
}

/* Stop returns the buffer that holds part of a message; reset returns every buffer. */
static MMRESULT in_stop(HMIDIIN h, int all)
{
    note_t notes[QMAX];
    uint32_t n = 0, i, time;
    callee c;
    inport *p = in_acquire(h);
    if (!p) return MMSYSERR_INVALHANDLE;
    time = p->started ? GetTickCount() - p->start_ms : 0;
    p->started = 0;
    p->parse.sysex = 0;
    if (all)
        while (p->count) give_buffer(p, notes, &n, MIM_LONGDATA, time);
    else if (p->count && p->q[p->head]->dwBytesRecorded)
        give_buffer(p, notes, &n, MIM_LONGDATA, time);
    c = p->c;
    LeaveCriticalSection(&p->lock);
    for (i = 0; i < n; ++i) notify(&c, notes[i].msg_kind, notes[i].value, notes[i].time);
    return MMSYSERR_NOERROR;
}
DLLAPI MMRESULT WINAPI midiInStop(HMIDIIN h) { return in_stop(h, 0); }
DLLAPI MMRESULT WINAPI midiInReset(HMIDIIN h) { return in_stop(h, 1); }

DLLAPI MMRESULT WINAPI midiInPrepareHeader(HMIDIIN h, LPMIDIHDR hdr, UINT cb)
{
    inport *p = in_acquire(h);
    if (!p) return MMSYSERR_INVALHANDLE;
    LeaveCriticalSection(&p->lock);
    if (!hdr || cb < offsetof(MIDIHDR, dwOffset) || !hdr->lpData) return MMSYSERR_INVALPARAM;
    hdr->dwFlags = (hdr->dwFlags & ~(DWORD)MHDR_DONE) | MHDR_PREPARED;
    return MMSYSERR_NOERROR;
}

DLLAPI MMRESULT WINAPI midiInUnprepareHeader(HMIDIIN h, LPMIDIHDR hdr, UINT cb)
{
    inport *p = in_acquire(h);
    if (!p) return MMSYSERR_INVALHANDLE;
    LeaveCriticalSection(&p->lock);
    if (!hdr || cb < offsetof(MIDIHDR, dwOffset)) return MMSYSERR_INVALPARAM;
    if (hdr->dwFlags & MHDR_INQUEUE) return MIDIERR_STILLPLAYING;
    hdr->dwFlags &= ~(DWORD)MHDR_PREPARED;
    return MMSYSERR_NOERROR;
}

DLLAPI MMRESULT WINAPI midiInAddBuffer(HMIDIIN h, LPMIDIHDR hdr, UINT cb)
{
    MMRESULT mr = MMSYSERR_NOERROR;
    inport *p = in_acquire(h);
    if (!p) return MMSYSERR_INVALHANDLE;
    if (!hdr || cb < offsetof(MIDIHDR, dwOffset) || !hdr->lpData || !hdr->dwBufferLength) mr = MMSYSERR_INVALPARAM;
    else if (!(hdr->dwFlags & MHDR_PREPARED)) mr = MIDIERR_UNPREPARED;
    else if (hdr->dwFlags & MHDR_INQUEUE) mr = MIDIERR_STILLPLAYING;
    else if (p->count == QMAX) mr = MMSYSERR_NOMEM;
    else {
        hdr->dwBytesRecorded = 0;
        hdr->dwFlags = (hdr->dwFlags & ~(DWORD)MHDR_DONE) | MHDR_INQUEUE;
        p->q[(p->head + p->count++) % QMAX] = hdr;
    }
    LeaveCriticalSection(&p->lock);
    return mr;
}

DLLAPI MMRESULT WINAPI midiInGetID(HMIDIIN h, LPUINT id)
{
    shz_midi_info info;
    uint32_t port, index = 0;
    inport *p;
    if (!id) return MMSYSERR_INVALPARAM;
    p = in_acquire(h);
    if (!p) return MMSYSERR_INVALHANDLE;
    port = p->port;
    LeaveCriticalSection(&p->lock);
    if (!find_port(SHZ_MIDI_DIR_IN, port, &index, &info)) return MMSYSERR_NODRIVER;
    *id = index;
    return MMSYSERR_NOERROR;
}

DLLAPI MMRESULT WINAPI midiInMessage(HMIDIIN h, UINT msg, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)h; (void)msg; (void)p1; (void)p2;
    return MMSYSERR_NOTSUPPORTED;
}

void shz_midiport_attach(void)
{
    uint32_t i;
    InitializeCriticalSection(&g_pl);
    for (i = 0; i < SLOTS; ++i) {
        InitializeCriticalSection(&g_out[i].lock);
        InitializeCriticalSection(&g_in[i].lock);
    }
}
