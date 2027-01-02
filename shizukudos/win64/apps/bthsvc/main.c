/* SPDX-License-Identifier: GPL-2.0-only
 * BTHSVC.EXE: the Bluetooth service of the port "shz.bluetooth", started and restarted by shzlaunchd
 * (win64/services/bluetooth.ini). It owns the protocol stack (bt_*.c), moves HCI packets through NtShzBluetooth and
 * answers programs on its port (shzbt.h). Radio data is parsed only here, never in the kernel.
 */
#include <windows.h>
#include <bcrypt.h>
#include <string.h>
#include "shzcrt.h"
#include "shzport.h"
#include "shzbt.h"
#include "bt.h"
#include "../../audio/shza_client.h"
#include "../../../abi/shz_bt.h"

extern LONG NTAPI NtShzBluetooth(ULONG op, shz_bt_call *call);

#define SETTINGS_HEADER 8u                  /* 'S' 'H' 'Z' 'S', version 1, enabled, 0, 0 */
#define HID_MAP 8u
#define MIC_FRAMES 9600u                    /* 200 ms of the headset's microphone waiting for the mixer */

static CRITICAL_SECTION lock;               /* the stack is single threaded */
static struct bt_stack *stack;
static int present, enabled = 1, keys_dirty, keys_persist = 1;
static struct { uint32_t stack_id; int32_t kernel_id; } hid_map[HID_MAP];
static uint8_t settings[SETTINGS_HEADER + BT_KEYS_MAX];
static volatile uint32_t audio_id;          /* the stack's name for the headphones now playing, or 0; under lock */
static WCHAR audio_name[SHZA_NAME_CHARS];
static HANDLE audio_event;
static uint32_t voice_id;                   /* the stack's name for the headset with a microphone, or 0; under lock */
static WCHAR voice_name[SHZA_NAME_CHARS];
static HANDLE voice_event;
static int16_t mic[2 * MIC_FRAMES];         /* a ring, under lock */
static uint32_t mic_head, mic_count;

static LONG kernel_call(ULONG op, shz_bt_call *c)
{
    c->size = sizeof *c;
    c->version = SHZ_BT_ABI_VERSION;
    return NtShzBluetooth(op, c);
}

static LONG kernel_data(ULONG op, uint32_t type, int32_t id, const void *data, uint32_t length)
{
    shz_bt_call c;
    memset(&c, 0, sizeof c);
    c.type = type; c.id = id;
    c.data = (uint64_t)(uintptr_t)data; c.length = length;
    return kernel_call(op, &c);
}

/* ------------------------------------------------------------------------------------------------- stack port ---- */

static int port_send(void *context, uint8_t type, const uint8_t *packet, uint32_t length)
{
    (void)context;
    return kernel_data(SHZ_BT_SEND, type, 0, packet, length) < 0 ? -1 : 0;
}

static uint64_t port_now(void *context) { (void)context; return GetTickCount64(); }

static void port_random(void *context, uint8_t *out, uint32_t length)
{
    (void)context;
    /* Pairing keys without real randomness would be guessable: stop rather than continue. */
    if (BCryptGenRandom(0, out, length, BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) ExitProcess(3);
}

static void port_attach(void *context, uint32_t id, const uint8_t *descriptor, uint32_t length, uint16_t vendor,
                        uint16_t product)
{
    shz_bt_call c;
    unsigned i;
    (void)context;
    for (i = 0; i < HID_MAP && hid_map[i].kernel_id; ++i) {}
    if (i == HID_MAP) return;
    memset(&c, 0, sizeof c);
    c.data = (uint64_t)(uintptr_t)descriptor; c.length = length;
    c.vendor = vendor; c.product = product;
    if (kernel_call(SHZ_BT_HID_ATTACH, &c) >= 0 && c.id > 0) {
        hid_map[i].stack_id = id;
        hid_map[i].kernel_id = c.id;
    }
}

static void port_input(void *context, uint32_t id, const uint8_t *report, uint32_t length)
{
    unsigned i;
    (void)context;
    for (i = 0; i < HID_MAP; ++i)
        if (hid_map[i].kernel_id && hid_map[i].stack_id == id) {
            (void)kernel_data(SHZ_BT_HID_INPUT, 0, hid_map[i].kernel_id, report, length);
            return;
        }
}

static void port_detach(void *context, uint32_t id)
{
    unsigned i;
    (void)context;
    for (i = 0; i < HID_MAP; ++i)
        if (hid_map[i].kernel_id && hid_map[i].stack_id == id) {
            (void)kernel_data(SHZ_BT_HID_DETACH, 0, hid_map[i].kernel_id, 0, 0);
            hid_map[i].kernel_id = 0;
        }
}

static void port_keys(void *context) { (void)context; keys_dirty = 1; }
static void port_changed(void *context) { (void)context; }

/* ------------------------------------------------------------------------------------------------ headphones ------ */

static void device_name(WCHAR out[SHZA_NAME_CHARS], const char *name)
{
    memset(out, 0, SHZA_NAME_CHARS * sizeof *out);
    if (!name[0] || MultiByteToWideChar(CP_UTF8, 0, name, -1, out, SHZA_NAME_CHARS - 1) <= 0)
        lstrcpynW(out, L"Bluetooth", SHZA_NAME_CHARS);
}

static void port_audio_start(void *context, uint32_t id, const char *name)
{
    (void)context;
    device_name(audio_name, name);
    audio_id = id;
    SetEvent(audio_event);
}

static void port_audio_stop(void *context, uint32_t id)
{
    (void)context;
    if (audio_id == id) audio_id = 0;
}

/* While headphones play they are an output device of the mixer: what it mixes is read here at the speed it has to be
 * heard (that rate is the mixer's clock) and handed to the stack. */
static DWORD WINAPI audio_thread(void *arg)
{
    static int16_t pcm[2 * 480];
    (void)arg;
    for (;;) {
        WCHAR name[SHZA_NAME_CHARS];
        shza_output *out;
        uint64_t start, done = 0;
        uint32_t id;
        WaitForSingleObject(audio_event, INFINITE);
        EnterCriticalSection(&lock);
        id = audio_id;
        memcpy(name, audio_name, sizeof name);
        LeaveCriticalSection(&lock);
        if (!id) continue;
        out = shza_output_register(name);
        if (!out) {
            Sleep(1000);                        /* the mixer may still be starting */
            SetEvent(audio_event);
            continue;
        }
        shza_output_set_latency(out, 7200);     /* about what headphones buffer (150 ms), so video stays in step */
        start = GetTickCount64();
        while (audio_id == id) {
            const uint32_t n = shza_output_read(out, pcm, 480, 20);
            uint64_t due, now;
            if (!n) continue;
            EnterCriticalSection(&lock);
            (void)bt_audio_write(stack, id, pcm, n);
            LeaveCriticalSection(&lock);
            done += n;
            due = start + done * 1000u / 48000u;
            now = GetTickCount64();
            if (due > now) Sleep((DWORD)(due - now));
            else if (now - due > 200u) { start = now; done = 0; }     /* we stalled: do not race to catch up */
        }
        shza_output_close(out);
    }
    return 0;
}

/* ------------------------------------------------------------------------------------------------ microphone ------ */

static void port_voice_ready(void *context, uint32_t id, const char *name)
{
    (void)context;
    device_name(voice_name, name);
    voice_id = id;
    mic_head = mic_count = 0;
    SetEvent(voice_event);
}

static void port_voice_gone(void *context, uint32_t id)
{
    (void)context;
    if (voice_id == id) voice_id = 0;
    SetEvent(voice_event);
}

static void port_voice_input(void *context, uint32_t id, const int16_t *pcm, uint32_t frames)
{
    uint32_t i;
    (void)context;
    if (voice_id != id) return;
    for (i = 0; i < frames; ++i) {
        const uint32_t at = (mic_head + mic_count) % MIC_FRAMES;
        mic[2 * at] = pcm[2 * i];
        mic[2 * at + 1] = pcm[2 * i + 1];
        if (mic_count < MIC_FRAMES) ++mic_count;
        else mic_head = (mic_head + 1u) % MIC_FRAMES;       /* old sound is worth nothing */
    }
    SetEvent(voice_event);
}

static int port_voice_pipes(void *context, uint16_t handle, int on)
{
    (void)context;
    return kernel_data(SHZ_BT_SCO, on ? 1u : 0u, handle, 0, 0) < 0 ? -1 : 0;
}

/* A connected headset is the mixer's microphone. The voice link, which takes the radio away from music, is only set up
 * while a program records. */
static DWORD WINAPI voice_thread(void *arg)
{
    static int16_t pcm[2 * 960];
    shza_input *in = 0;
    uint32_t id = 0;
    int recording = 0;
    (void)arg;
    for (;;) {
        WCHAR name[SHZA_NAME_CHARS];
        uint32_t now, n, i;
        int wanted;
        WaitForSingleObject(voice_event, !id ? INFINITE : !in ? 1000 : recording ? 10 : 50);
        EnterCriticalSection(&lock);
        now = voice_id;
        memcpy(name, voice_name, sizeof name);
        LeaveCriticalSection(&lock);
        if (now != id) {
            if (in) shza_input_close(in);
            in = 0;
            id = now;
            recording = 0;
        }
        if (!id || (!in && !(in = shza_input_register(name)))) continue;
        wanted = shza_input_wanted(in);
        if (wanted != recording) {
            EnterCriticalSection(&lock);
            if (bt_voice_mic(stack, id, wanted) == BT_OK) recording = wanted;
            mic_head = mic_count = 0;
            LeaveCriticalSection(&lock);
        }
        do {
            EnterCriticalSection(&lock);
            n = mic_count < 960u ? mic_count : 960u;
            for (i = 0; i < n; ++i) {
                pcm[2 * i] = mic[2 * mic_head];
                pcm[2 * i + 1] = mic[2 * mic_head + 1];
                mic_head = (mic_head + 1u) % MIC_FRAMES;
            }
            mic_count -= n;
            LeaveCriticalSection(&lock);
            if (n) (void)shza_input_write(in, pcm, n);
        } while (n == 960u);
    }
    return 0;
}

/* -------------------------------------------------------------------------------------------- pairing record ----- */

static void load_settings(void)
{
    shz_bt_call c;
    memset(&c, 0, sizeof c);
    c.data = (uint64_t)(uintptr_t)settings; c.capacity = sizeof settings;
    if (kernel_call(SHZ_BT_KEYS_LOAD, &c) < 0 || c.length < SETTINGS_HEADER) return;
    if (memcmp(settings, "SHZS\1", 5)) return;
    enabled = settings[5] != 0;
    if (c.length > SETTINGS_HEADER)
        (void)bt_keys_import(stack, settings + SETTINGS_HEADER, c.length - SETTINGS_HEADER);
}

static void save_settings(void)
{
    size_t n;
    memcpy(settings, "SHZS\1", 5);
    settings[5] = (uint8_t)enabled; settings[6] = settings[7] = 0;
    n = bt_keys_export(stack, settings + SETTINGS_HEADER, sizeof settings - SETTINGS_HEADER);
    keys_persist = kernel_data(SHZ_BT_KEYS_SAVE, 0, 0, settings, (uint32_t)(SETTINGS_HEADER + n)) >= 0;
    keys_dirty = 0;
    memset(settings, 0, sizeof settings);
}

/* ------------------------------------------------------------------------------------------------- programs ------ */

static void fill_snapshot(shzbt_snapshot *s, int status)
{
    struct bt_adapter_info a;
    struct bt_device_info d;
    struct bt_prompt p;
    uint32_t i;
    memset(s, 0, sizeof *s);
    s->size = sizeof *s;
    s->protocol = SHZBT_PROTOCOL;
    s->status = status;
    s->present = (uint32_t)present;
    s->enabled = (uint32_t)enabled;
    s->keys_persist = (uint32_t)keys_persist;
    bt_get_adapter(stack, &a);
    s->state = present ? a.state : SHZBT_STATE_OFF;
    memcpy(s->address, a.address, 6);
    s->scanning = a.scanning;
    s->discoverable = a.discoverable;
    s->manufacturer = a.manufacturer;
    s->hci_version = a.hci_version;
    s->low_energy = a.le_supported;
    memcpy(s->name, a.name, SHZBT_NAME - 1);
    bt_get_prompt(stack, &p);
    s->prompt = p.kind;
    s->prompt_number = p.number;
    s->prompt_serial = p.serial;
    memcpy(s->prompt_address, p.addr.b, 6);
    for (i = 0; s->count < SHZBT_DEVICES && bt_get_device(stack, i, &d) == BT_OK; ++i) {
        shzbt_device *o = &s->device[s->count++];
        memcpy(o->address, d.addr.b, 6);
        o->address_type = d.addr.type;
        o->rssi = d.rssi;
        o->flags = d.flags;
        o->class_of_device = d.cod;
        o->appearance = d.appearance;
        o->last_error = (int16_t)bt_last_error(stack, &d.addr);
        memcpy(o->name, d.name, SHZBT_NAME - 1);
    }
}

static int perform(const shzbt_request *q)
{
    struct bt_addr a;
    memcpy(a.b, q->address, 6);
    a.type = q->address_type;
    if (q->op == SHZBT_OP_SNAPSHOT) return BT_OK;
    if (q->op == SHZBT_OP_POWER) {
        enabled = q->arg != 0;
        keys_dirty = 1;
        return present ? bt_power(stack, enabled) : BT_OK;
    }
    if (!present || !enabled) return BT_E_NOT_READY;
    switch (q->op) {
    case SHZBT_OP_SCAN: return bt_scan(stack, q->arg != 0);
    case SHZBT_OP_DISCOVERABLE: return bt_set_discoverable(stack, q->arg != 0);
    case SHZBT_OP_PAIR: return bt_pair(stack, &a);
    case SHZBT_OP_CONNECT: return bt_connect(stack, &a);
    case SHZBT_OP_DISCONNECT: return bt_disconnect(stack, &a);
    case SHZBT_OP_FORGET: return bt_forget(stack, &a);
    case SHZBT_OP_ANSWER: return bt_answer(stack, q->serial, q->arg != 0, q->passkey);
    default: return BT_E_INVALID;
    }
}

static void file_request(const shzbt_file_request *q, shzbt_file_reply *r)
{
    struct bt_file_info f;
    struct bt_addr a;
    int status = BT_OK;
    memset(r, 0, sizeof *r);
    r->size = sizeof *r;
    r->protocol = SHZBT_PROTOCOL;
    bt_get_file(stack, &f);
    memcpy(a.b, q->address, 6);
    a.type = q->address_type;
    if ((q->op == SHZBT_FILE_DATA || q->op == SHZBT_FILE_READ || q->op == SHZBT_FILE_CANCEL) && q->id != f.id)
        status = BT_E_NOT_FOUND;                            /* another program's transfer by now */
    else if (q->op != SHZBT_FILE_STATUS && (!present || !enabled))
        status = BT_E_NOT_READY;
    else
        switch (q->op) {
        case SHZBT_FILE_STATUS: break;
        case SHZBT_FILE_SEND:
            status = memchr(q->name, 0, sizeof q->name) ? bt_file_send(stack, &a, q->name, q->file_size)
                                                        : BT_E_INVALID;
            break;
        case SHZBT_FILE_DATA:
            if (q->length > SHZBT_FILE_CHUNK) status = BT_E_INVALID;
            else r->accepted = bt_file_write(stack, q->data, q->length);
            break;
        case SHZBT_FILE_RECEIVE: status = bt_file_receive(stack); break;
        case SHZBT_FILE_READ: r->length = bt_file_read(stack, r->data, SHZBT_FILE_CHUNK); break;
        case SHZBT_FILE_CANCEL: status = bt_file_cancel(stack); break;
        default: status = BT_E_INVALID; break;
        }
    bt_get_file(stack, &f);
    r->status = status;
    r->state = f.state;
    r->id = f.id;
    r->error = f.error;
    r->file_size = f.size;
    r->done = f.done;
    r->buffered = f.buffered;
    r->sending = f.sending;
    memcpy(r->address, f.peer.b, 6);
    memcpy(r->name, f.name, sizeof r->name);
}

static DWORD WINAPI port_thread(void *arg)
{
    const HANDLE port = arg;
    static shzbt_snapshot snapshot;         /* this thread only */
    static union { shzbt_request simple; shzbt_file_request file; } in;
    static shzbt_file_reply file_reply;
    for (;;) {
        shz_port_msg m, r;
        unsigned i;
        int ok;
        memset(&in, 0, sizeof in);
        memset(&m, 0, sizeof m);
        m.size = sizeof m;
        m.data = (uint64_t)(uintptr_t)&in;
        m.data_capacity = sizeof in;
        {
            const NTSTATUS st = NtShzPortReceive(port, &m, 0);
            if (st == (NTSTATUS)0xC0000023) {                  /* longer than any request: take it and drop it */
                static uint8_t bin[SHZ_PORT_MAX_DATA];
                m.data = (uint64_t)(uintptr_t)bin;
                m.data_capacity = sizeof bin;
                if (NtShzPortReceive(port, &m, 0) != 0) continue;
                m.type = 0;
            } else if (st != 0) {
                Sleep(100);
                continue;
            }
        }
        for (i = 0; i < m.handle_count; ++i) CloseHandle((HANDLE)(uintptr_t)m.handles[i]);
        if (!m.reply) continue;                    /* Kernel64 saying that an adapter appeared: we are running */
        memset(&r, 0, sizeof r);
        r.size = sizeof r;
        /* A sandboxed or unidentified sender may look at the devices but not change or transfer anything. */
        if (m.type == SHZBT_FILE_MSG) {
            ok = m.data_length == sizeof in.file && in.file.size == sizeof in.file &&
                 in.file.protocol == SHZBT_PROTOCOL &&
                 !(m.sender_flags & (SHZ_PORT_SENDER_SANDBOXED | SHZ_PORT_SENDER_UNKNOWN));
            if (ok) {
                EnterCriticalSection(&lock);
                file_request(&in.file, &file_reply);
                if (keys_dirty) save_settings();
                LeaveCriticalSection(&lock);
                r.data = (uint64_t)(uintptr_t)&file_reply;
                r.data_length = sizeof file_reply;
            }
            NtShzPortReply((HANDLE)(uintptr_t)m.reply, &r);
            continue;
        }
        ok = m.type == SHZBT_MSG && m.data_length == sizeof in.simple && in.simple.size == sizeof in.simple && in.simple.protocol == SHZBT_PROTOCOL;
        if (ok && in.simple.op != SHZBT_OP_SNAPSHOT && (m.sender_flags & (SHZ_PORT_SENDER_SANDBOXED | SHZ_PORT_SENDER_UNKNOWN)))
            ok = 0;
        if (ok) {
            EnterCriticalSection(&lock);
            {
                const int status = perform(&in.simple);    /* first, so the snapshot shows its effect */
                fill_snapshot(&snapshot, status);
            }
            if (keys_dirty) save_settings();
            LeaveCriticalSection(&lock);
            r.data = (uint64_t)(uintptr_t)&snapshot;
            r.data_length = sizeof snapshot;
        }
        NtShzPortReply((HANDLE)(uintptr_t)m.reply, &r);
    }
    return 0;
}

/* --------------------------------------------------------------------------------------------------- the loop ---- */

static void adapter_appeared(void)
{
    present = 1;
    bt_power(stack, 0);                     /* whatever was known about the previous adapter is stale */
    if (enabled) bt_power(stack, 1);
}

int main(int argc, char **argv)
{
    static uint8_t packet[SHZ_BT_DATA_MAX];
    struct bt_port port;
    HANDLE receive, thread;
    shz_bt_call open;
    char name[BT_NAME_MAX];
    WCHAR wide[32];
    DWORD chars = 32;
    (void)argc; (void)argv;

    if (shz_service_checkin(SHZBT_PORT, &receive) < 0) return 2;     /* not started by shzlaunchd */
    memset(&open, 0, sizeof open);
    open.data = (uint64_t)(uintptr_t)receive;
    if (kernel_call(SHZ_BT_OPEN, &open) < 0) return 2;
    InitializeCriticalSection(&lock);
    stack = shz_calloc(1, bt_stack_size());
    if (!stack) return 1;
    if (!GetComputerNameW(wide, &chars) ||
        WideCharToMultiByte(CP_UTF8, 0, wide, -1, name, sizeof name, 0, 0) <= 0)
        strcpy(name, "ShizukuOS");
    memset(&port, 0, sizeof port);
    port.send = port_send;
    port.now_ms = port_now;
    port.random = port_random;
    port.hid_attach = port_attach;
    port.hid_input = port_input;
    port.hid_detach = port_detach;
    port.keys_changed = port_keys;
    port.changed = port_changed;
    audio_event = CreateEventW(0, FALSE, FALSE, 0);
    if (!audio_event) return 1;
    port.audio_start = port_audio_start;
    port.audio_stop = port_audio_stop;
    voice_event = CreateEventW(0, FALSE, FALSE, 0);
    if (!voice_event) return 1;
    port.voice_ready = port_voice_ready;
    port.voice_gone = port_voice_gone;
    port.voice_input = port_voice_input;
    port.voice_pipes = port_voice_pipes;
    bt_init(stack, &port, name);
    load_settings();
    if (open.id) {
        EnterCriticalSection(&lock);
        adapter_appeared();
        LeaveCriticalSection(&lock);
    }
    thread = CreateThread(0, 0, port_thread, receive, 0, 0);
    if (!thread) return 1;
    CloseHandle(thread);
    thread = CreateThread(0, 0, audio_thread, 0, 0, 0);
    if (!thread) return 1;
    CloseHandle(thread);
    thread = CreateThread(0, 0, voice_thread, 0, 0, 0);
    if (!thread) return 1;
    CloseHandle(thread);
    for (;;) {
        shz_bt_call c;
        unsigned k;
        memset(&c, 0, sizeof c);
        c.timeout_ms = present ? 50 : SHZ_BT_WAIT_MAX_MS;
        c.data = (uint64_t)(uintptr_t)packet; c.capacity = sizeof packet;
        if (kernel_call(SHZ_BT_WAIT, &c) < 0) return 4;
        EnterCriticalSection(&lock);
        switch (c.kind) {
        case SHZ_BT_EVENT_PACKET:
            bt_receive(stack, (uint8_t)c.type, packet, c.length);
            break;
        case SHZ_BT_EVENT_ADAPTER:
            adapter_appeared();
            break;
        case SHZ_BT_EVENT_ADAPTER_GONE:
            present = 0;
            bt_power(stack, 0);
            break;
        case SHZ_BT_EVENT_HID_OUTPUT:
            for (k = 0; k < HID_MAP; ++k)
                if (hid_map[k].kernel_id == c.id) (void)bt_hid_output(stack, hid_map[k].stack_id, packet, c.length);
            break;
        default:
            break;
        }
        bt_tick(stack);
        if (keys_dirty) save_settings();
        LeaveCriticalSection(&lock);
    }
}
