/* SPDX-License-Identifier: GPL-2.0-only
 * shzwlan.exe, the WLAN service: the operating system half of wlan_svc.c. It owns the radio through NtShzWlan and
 * answers wlanapi.dll on the port shz.wlan. shzlaunchd starts it on the first message to that port
 * (win64/services/wlan.ini); the kernel sends one at boot when a radio exists. Without a radio it answers what is
 * queued with "service not active" and exits.
 *
 * Saved profiles are one record the kernel keeps for it on the installed system volume (NtShzWlan STORE_*), in a
 * directory no program can open. A WPA2 profile holds the derived PSK, a WPA3 profile the passphrase; neither is
 * encrypted on disk. Without an installed volume they live only as long as this process. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "shz_rand.h"
#include "shzcrt.h"
#include "shzport.h"
#include "wlan_svc.h"

long NtShzWlan(ULONG op, void *buffer, ULONG length, ULONG *returned);

#define ST_TIMEOUT 0x102
#define ST_NOT_SUPPORTED ((long)0xC00000BB)
#define ST_NAME_NOT_FOUND ((long)0xC0000034)
#define ST_PORT_DISCONNECTED ((NTSTATUS)0xC0000037)
#define EVENT_WAIT_MS 100u
#define SUBSCRIBERS 16

static CRITICAL_SECTION lock;                   /* the service state and the subscribers */
static wl_svc svc;
static HANDLE subs[SUBSCRIBERS];                /* send rights of the clients' notification ports */

/* Mbed TLS allocator (wlan_mbed_config.h) */
void *wl_mbed_calloc(size_t n, size_t m) { return shz_calloc(n, m); }
void wl_mbed_free(void *p) { shz_free(p); }

static void logline(const char *text)
{
    printf("%s\n", text);
}

/* ------------------------------------------------------------------ radio */
static int radio_op(void *ctx, uint32_t op, const void *in, uint32_t len)
{
    ULONG returned = 0;
    long st = NtShzWlan(op, (void *)in, len, &returned);
    (void)ctx;
    return st != 0;
}

static int radio_rng(void *ctx, unsigned char *buf, size_t n)
{
    (void)ctx;
    return shz_random_bytes(buf, n) ? 0 : -1;
}

/* ------------------------------------------------------------------ profile store (the lock is held, except at start) */
static int store_load(void *ctx, uint8_t *buf, size_t cap, size_t *len)
{
    ULONG got = 0;
    const long st = NtShzWlan(SHZ_WLAN_OP_STORE_LOAD, buf, (ULONG)cap, &got);
    (void)ctx;
    if (st) {
        if (st == ST_NOT_SUPPORTED) logline("shzwlan: no installed system volume: saved profiles do not survive a reboot");
        else if (st != ST_NAME_NOT_FOUND) logline("shzwlan: the saved profiles could not be read");
        return -1;
    }
    *len = got;
    return 0;
}

static int store_save(void *ctx, const uint8_t *buf, size_t len)
{
    ULONG got = 0;
    const long st = NtShzWlan(SHZ_WLAN_OP_STORE_SAVE, (void *)buf, (ULONG)len, &got);
    (void)ctx;
    if (st == ST_NOT_SUPPORTED) return 0;       /* a live system: kept in memory, which store_load has said */
    if (st) logline("shzwlan: the profiles could not be saved");
    return st ? -1 : 0;
}

/* ------------------------------------------------------------------ notifications (the lock is held) */
static void svc_notify(void *ctx, const wlipc_notify *n)
{
    shz_port_msg m;
    unsigned i;
    (void)ctx;
    memset(&m, 0, sizeof m);
    m.size = sizeof m;
    m.type = WLIPC_NOTIFY;
    m.data = (uint64_t)(uintptr_t)n;
    m.data_length = sizeof *n;
    for (i = 0; i < SUBSCRIBERS; ++i)           /* a send never blocks: a reader that lags loses notifications */
        if (subs[i] && NtShzPortSend(subs[i], &m) == ST_PORT_DISCONNECTED) {
            CloseHandle(subs[i]);
            subs[i] = 0;
        }
}

static void svc_log(void *ctx, const char *text)
{
    (void)ctx;
    logline(text);
}

/* The lock is held. Returns 0 when `h` was kept. */
static uint32_t subscribe(HANDLE h)
{
    static const wlipc_notify none;             /* source 0: no client acts on it, it only finds dead ports */
    unsigned i, pass;
    for (pass = 0; pass < 2; ++pass) {
        for (i = 0; i < SUBSCRIBERS; ++i)
            if (!subs[i]) { subs[i] = h; return ERROR_SUCCESS; }
        svc_notify(0, &none);
    }
    return ERROR_BUSY;
}

/* ------------------------------------------------------------------ the port */
static uint8_t request[WLIPC_MAX], response[WLIPC_MAX];

/* One message. `refuse`: the service cannot serve (no radio), so every request gets that error. 0 = nothing waited. */
static int serve(HANDLE port, const LARGE_INTEGER *timeout, DWORD refuse)
{
    shz_port_msg q, a;
    wlipc_hdr req, *rsp = (wlipc_hdr *)response;
    uint32_t outlen = 0, reason = 0, err, i;
    HANDLE handles[SHZ_PORT_MAX_HANDLES] = { 0 };
    shz_wlan_info info;
    ULONG returned = 0;
    char status[65], driver[25];

    memset(&q, 0, sizeof q);
    q.size = sizeof q;
    q.data = (uint64_t)(uintptr_t)request;
    q.data_capacity = sizeof request;
    if (NtShzPortReceive(port, &q, timeout) != 0) return 0;
    for (i = 0; i < q.handle_count && i < SHZ_PORT_MAX_HANDLES; ++i) handles[i] = (HANDLE)(uintptr_t)q.handles[i];
    if (!q.reply) goto done;                    /* the kernel's start message */

    memset(&req, 0, sizeof req);
    if (q.data_length >= sizeof req) memcpy(&req, request, sizeof req);
    if (refuse)
        err = refuse;
    else if (req.magic != WLIPC_MAGIC || req.length != q.data_length - sizeof req || req.op != q.type)
        err = ERROR_INVALID_DATA;
    else if (!wl_svc_allowed(req.op, q.sender_flags, q.sender_integrity))
        err = ERROR_ACCESS_DENIED;
    else if (req.op == WLIPC_SUBSCRIBE) {
        if (!handles[0])
            err = ERROR_INVALID_PARAMETER;
        else {
            EnterCriticalSection(&lock);
            err = subscribe(handles[0]);
            LeaveCriticalSection(&lock);
            if (!err) handles[0] = 0;
        }
    } else {
        memset(status, 0, sizeof status);
        memset(driver, 0, sizeof driver);
        if (!NtShzWlan(SHZ_WLAN_OP_INFO, &info, sizeof info, &returned)) {
            memcpy(status, info.status, sizeof info.status);
            memcpy(driver, info.driver, sizeof info.driver);
        }
        EnterCriticalSection(&lock);
        err = wl_svc_request(&svc, req.op, req.arg, request + sizeof req, req.length, response + sizeof *rsp,
                             (uint32_t)(WLIPC_MAX - sizeof *rsp), &outlen, &reason, status, driver, GetTickCount64());
        LeaveCriticalSection(&lock);
    }
    rsp->magic = WLIPC_MAGIC;
    rsp->op = err;
    rsp->length = outlen;
    rsp->arg = reason;
    memset(&a, 0, sizeof a);
    a.size = sizeof a;
    a.data = (uint64_t)(uintptr_t)response;
    a.data_length = (uint32_t)sizeof *rsp + outlen;
    NtShzPortReply((HANDLE)(uintptr_t)q.reply, &a);            /* closes the reply handle */
    wl_wipe(response, sizeof *rsp + outlen);
done:
    for (i = 0; i < SHZ_PORT_MAX_HANDLES; ++i)
        if (handles[i]) CloseHandle(handles[i]);
    wl_wipe(request, q.data_length <= sizeof request ? q.data_length : sizeof request);   /* it may hold a passphrase */
    return 1;
}

/* Answers what is queued, so that no caller waits and the service is not started again for it. */
static int refuse_all(HANDLE port)
{
    LARGE_INTEGER now;
    now.QuadPart = 0;
    while (serve(port, &now, ERROR_SERVICE_NOT_ACTIVE)) { }
    return 0;
}

static DWORD WINAPI port_thread(LPVOID arg)
{
    for (;;)
        if (!serve((HANDLE)arg, 0, 0)) Sleep(50);
    return 0;
}

/* ------------------------------------------------------------------ */
int main(void)
{
    static shz_wlan_event ev;
    const wl_svc_ops ops = { 0, store_load, store_save, svc_notify, svc_log };
    const wl_sta_ops radio = { 0, radio_op, radio_rng, 0 };
    shz_wlan_info info;
    ULONG returned = 0;
    HANDLE port, thread;
    long st;

    if (shz_service_checkin(WLIPC_PORT, &port) < 0)
        return 0;                                                        /* not started by shzlaunchd */
    if (NtShzWlan(SHZ_WLAN_OP_INFO, &info, sizeof info, &returned) || info.version != SHZ_WLAN_ABI_VERSION)
        return refuse_all(port);                                         /* no radio: nothing to do */
    st = NtShzWlan(SHZ_WLAN_OP_OPEN, 0, 0, &returned);
    if (st) {
        char line[96];
        snprintf(line, sizeof line, "shzwlan: cannot open the radio, status %x", (unsigned)st);
        logline(line);
        return refuse_all(port);
    }
    InitializeCriticalSection(&lock);
    wl_svc_init(&svc, &ops, &radio, info.mac, (int)info.radio_on, GetTickCount64());
    thread = CreateThread(0, 0, port_thread, port, 0, 0);
    if (!thread) return 1;
    CloseHandle(thread);
    logline("shzwlan: running");

    for (;;) {
        memcpy(&ev, &(uint32_t){ EVENT_WAIT_MS }, sizeof(uint32_t));       /* the input: a timeout at offset 0 */
        st = NtShzWlan(SHZ_WLAN_OP_EVENT, &ev, sizeof ev, &returned);
        EnterCriticalSection(&lock);
        if (!st) wl_svc_event(&svc, &ev, GetTickCount64());
        wl_svc_tick(&svc, GetTickCount64());
        LeaveCriticalSection(&lock);
        if (!st) wl_wipe(ev.data, ev.len <= sizeof ev.data ? ev.len : sizeof ev.data);
        else if (st != ST_TIMEOUT) {
            logline("shzwlan: lost the radio");
            return 1;
        }
    }
}
