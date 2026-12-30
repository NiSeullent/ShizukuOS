/* SPDX-License-Identifier: GPL-2.0-only
 * shzwlan.exe, the WLAN service: the operating system half of wlan_svc.c. It owns the radio through NtShzWlan, keeps the
 * saved profiles in a file and answers wlanapi.dll on a named pipe. The kernel starts it when a radio exists
 * (kernel64/autorun.c); without one it exits at once.
 *
 * Profile file: <installed system volume>\SHZ\WLAN\profiles.dat (or a fixed volume on which the directory \SHZ\WLAN was
 * created), else C:\SHZ\WLAN\profiles.dat, which is in RAM and lost at reboot. A WPA2 profile holds the derived PSK, a
 * WPA3 profile holds the passphrase. Neither is encrypted on disk. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "shz_rand.h"
#include "shzcrt.h"
#include "wlan_svc.h"

long NtShzWlan(ULONG op, void *buffer, ULONG length, ULONG *returned);

#define ST_TIMEOUT 0x102
#define EVENT_WAIT_MS 100u
#define SERVE_WAIT_MS 5000u
#define REQUEST_THREADS 4
#define SUBSCRIBERS 8
#define NOTIFY_QUEUE 32

typedef struct {
    int used;
    HANDLE wake;
    unsigned head, count;
    wlipc_notify q[NOTIFY_QUEUE];
} subscriber;

static CRITICAL_SECTION lock;                   /* the service state and the subscriber queues */
static wl_svc svc;
static subscriber subs[SUBSCRIBERS];
static WCHAR store_dir[32], store_path[64], store_tmp[64];

/* Mbed TLS allocator (wlan_mbed_config.h) */
void *wl_mbed_calloc(size_t n, size_t m) { return shz_calloc(n, m); }
void wl_mbed_free(void *p) { shz_free(p); }

static void logline(const char *text)
{
    OutputDebugStringA(text);
    OutputDebugStringA("\n");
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

/* ------------------------------------------------------------------ profile store */
static void set_store(WCHAR letter, const WCHAR *dir)
{
    unsigned n = 0, k;
    static const WCHAR file[] = L"\\profiles.dat", tmp[] = L"\\profiles.new";
    store_dir[n++] = letter;
    store_dir[n++] = ':';
    for (k = 0; dir[k]; ++k) store_dir[n++] = dir[k];
    store_dir[n] = 0;
    memcpy(store_path, store_dir, n * sizeof(WCHAR));
    memcpy(store_path + n, file, sizeof file);
    memcpy(store_tmp, store_dir, n * sizeof(WCHAR));
    memcpy(store_tmp + n, tmp, sizeof tmp);
}

static int is_dir(const WCHAR *path)
{
    const DWORD a = GetFileAttributesW(path);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

/* Credentials go only to the installed system volume or to a volume the user marked with \SHZ\WLAN, never to whatever
 * data disk or stick happens to be plugged in. */
static void find_store(void)
{
    const DWORD mask = GetLogicalDrives();
    WCHAR path[] = L"D:\\SHZ\\SETUP", root[] = L"D:\\", marked[] = L"D:\\SHZ\\WLAN";
    WCHAR l;
    for (l = 'D'; l <= 'Z'; ++l) {
        if (!(mask >> (l - 'A') & 1)) continue;
        path[0] = root[0] = marked[0] = l;
        if (GetDriveTypeW(root) != DRIVE_FIXED) continue;
        if (GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES || is_dir(marked)) {
            set_store(l, L"\\SHZ\\WLAN");
            return;
        }
    }
    set_store('C', L"\\SHZ\\WLAN");
}

static int store_load(void *ctx, uint8_t *buf, size_t cap, size_t *len)
{
    HANDLE f = CreateFileW(store_path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    DWORD got = 0;
    size_t total = 0;
    (void)ctx;
    if (f == INVALID_HANDLE_VALUE) return -1;
    while (total < cap && ReadFile(f, buf + total, (DWORD)(cap - total), &got, 0) && got) total += got;
    CloseHandle(f);
    *len = total;
    return 0;
}

static int store_save(void *ctx, const uint8_t *buf, size_t len)
{
    HANDLE f;
    DWORD put = 0;
    WCHAR parent[] = L"C:\\SHZ";
    int ok;
    (void)ctx;
    parent[0] = store_dir[0];
    CreateDirectoryW(parent, 0);
    CreateDirectoryW(store_dir, 0);
    f = CreateFileW(store_tmp, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (f == INVALID_HANDLE_VALUE) return -1;
    ok = WriteFile(f, buf, (DWORD)len, &put, 0) && put == (DWORD)len;
    FlushFileBuffers(f);
    CloseHandle(f);
    if (ok && !MoveFileExW(store_tmp, store_path, MOVEFILE_REPLACE_EXISTING)) ok = 0;
    if (!ok) DeleteFileW(store_tmp);
    return ok ? 0 : -1;
}

/* ------------------------------------------------------------------ notifications (the lock is held) */
static void svc_notify(void *ctx, const wlipc_notify *n)
{
    unsigned i;
    (void)ctx;
    for (i = 0; i < SUBSCRIBERS; ++i) {
        subscriber *s = &subs[i];
        if (!s->used) continue;
        if (s->count == NOTIFY_QUEUE) { s->head = (s->head + 1) % NOTIFY_QUEUE; --s->count; }   /* a slow reader loses the oldest */
        s->q[(s->head + s->count++) % NOTIFY_QUEUE] = *n;
        SetEvent(s->wake);
    }
}

static void svc_log(void *ctx, const char *text)
{
    (void)ctx;
    logline(text);
}

/* ------------------------------------------------------------------ the pipe */
static HANDLE new_instance(DWORD extra)
{
    return CreateNamedPipeW(WLIPC_PIPE, PIPE_ACCESS_DUPLEX | extra, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                            PIPE_UNLIMITED_INSTANCES, WLIPC_MAX, WLIPC_MAX, 0, 0);
}

/* Poll instead of blocking in ReadFile: a client that stalls must not keep a server thread for ever. */
static int wait_readable(HANDLE h, DWORD ms)
{
    const ULONGLONG end = GetTickCount64() + ms;
    for (;;) {
        DWORD avail = 0;
        if (!PeekNamedPipe(h, 0, 0, 0, &avail, 0)) return 0;
        if (avail) return 1;
        if (GetTickCount64() >= end) return 0;
        Sleep(10);
    }
}

static void pump(HANDLE h, subscriber *s)
{
    for (;;) {
        DWORD avail = 0, put = 0;
        wlipc_notify n;
        int have;
        WaitForSingleObject(s->wake, 500);
        for (;;) {
            EnterCriticalSection(&lock);
            have = s->count != 0;
            if (have) { n = s->q[s->head]; s->head = (s->head + 1) % NOTIFY_QUEUE; --s->count; }
            LeaveCriticalSection(&lock);
            if (!have) break;
            if (!WriteFile(h, &n, sizeof n, &put, 0)) return;
        }
        if (!PeekNamedPipe(h, 0, 0, 0, &avail, 0)) return;
    }
}

static DWORD WINAPI server_thread(LPVOID arg);

static int start_server(HANDLE h)
{
    HANDLE t = CreateThread(0, 0, server_thread, h, 0, 0);
    if (!t) return 0;
    CloseHandle(t);
    return 1;
}

/* One connection. Returns 1 when this thread's instance was used up by a subscription. */
static int serve(HANDLE h, uint8_t *in, uint8_t *out)
{
    wlipc_hdr req, *rsp = (wlipc_hdr *)out;
    DWORD got = 0, put = 0;
    uint32_t outlen = 0, reason = 0, err;
    shz_wlan_info info;
    ULONG returned = 0;
    char status[65], driver[25];

    if (!wait_readable(h, SERVE_WAIT_MS) || !ReadFile(h, in, WLIPC_MAX, &got, 0) || got < sizeof req)
        return 0;
    memcpy(&req, in, sizeof req);
    if (req.magic != WLIPC_MAGIC || req.length != got - sizeof req) {
        wl_wipe(in, got);
        return 0;
    }
    if (req.op == WLIPC_SUBSCRIBE) {
        subscriber *s = 0;
        unsigned i;
        EnterCriticalSection(&lock);
        for (i = 0; i < SUBSCRIBERS; ++i)
            if (!subs[i].used) { s = &subs[i]; s->used = 1; s->head = s->count = 0; break; }
        LeaveCriticalSection(&lock);
        rsp->magic = WLIPC_MAGIC;
        rsp->op = s ? 0 : ERROR_BUSY;
        rsp->length = 0;
        rsp->arg = 0;
        if (s && !start_server(new_instance(0))) rsp->op = ERROR_NOT_ENOUGH_MEMORY;
        WriteFile(h, out, sizeof *rsp, &put, 0);
        if (!s) return 0;
        if (!rsp->op) pump(h, s);
        EnterCriticalSection(&lock);
        s->used = 0;
        LeaveCriticalSection(&lock);
        return !rsp->op;
    }
    memset(status, 0, sizeof status);
    memset(driver, 0, sizeof driver);
    if (!NtShzWlan(SHZ_WLAN_OP_INFO, &info, sizeof info, &returned)) {
        memcpy(status, info.status, sizeof info.status);
        memcpy(driver, info.driver, sizeof info.driver);
    }
    EnterCriticalSection(&lock);
    err = wl_svc_request(&svc, req.op, req.arg, in + sizeof req, req.length, out + sizeof *rsp,
                         (uint32_t)(WLIPC_MAX - sizeof *rsp), &outlen, &reason, status, driver, GetTickCount64());
    LeaveCriticalSection(&lock);
    wl_wipe(in, got);                                                    /* the request may have carried a passphrase */
    rsp->magic = WLIPC_MAGIC;
    rsp->op = err;
    rsp->length = outlen;
    rsp->arg = reason;
    if (WriteFile(h, out, (DWORD)(sizeof *rsp + outlen), &put, 0)) {
        /* disconnecting discards unread data: let the client close first */
        const ULONGLONG end = GetTickCount64() + SERVE_WAIT_MS;
        DWORD avail = 0;
        while (PeekNamedPipe(h, 0, 0, 0, &avail, 0) && GetTickCount64() < end) Sleep(5);
    }
    wl_wipe(out, sizeof *rsp + outlen);
    return 0;
}

static DWORD WINAPI server_thread(LPVOID arg)
{
    HANDLE h = arg;
    uint8_t *in = shz_malloc(WLIPC_MAX), *out = shz_malloc(WLIPC_MAX);
    if (!in || !out || h == INVALID_HANDLE_VALUE) {
        logline("shzwlan: pipe server thread could not start");
        return 1;
    }
    for (;;) {
        if (!ConnectNamedPipe(h, 0) && GetLastError() != ERROR_PIPE_CONNECTED) {
            DisconnectNamedPipe(h);
            Sleep(10);
            continue;
        }
        if (serve(h, in, out)) break;                                    /* a replacement thread is already listening */
        DisconnectNamedPipe(h);
    }
    CloseHandle(h);
    shz_free(in);
    shz_free(out);
    return 0;
}

/* ------------------------------------------------------------------ */
int main(int argc, char **argv)
{
    static shz_wlan_event ev;
    const wl_svc_ops ops = { 0, store_load, store_save, svc_notify, svc_log };
    const wl_sta_ops radio = { 0, radio_op, radio_rng, 0 };
    shz_wlan_info info;
    ULONG returned = 0;
    HANDLE pipes[REQUEST_THREADS];
    unsigned i;
    long st;
    (void)argc;
    (void)argv;

    if (NtShzWlan(SHZ_WLAN_OP_INFO, &info, sizeof info, &returned) || info.version != SHZ_WLAN_ABI_VERSION)
        return 0;                                                        /* no radio: nothing to do */
    pipes[0] = new_instance(FILE_FLAG_FIRST_PIPE_INSTANCE);
    if (pipes[0] == INVALID_HANDLE_VALUE) {
        logline("shzwlan: no pipe (already running, or named pipes are not permitted)");
        return 0;
    }
    st = NtShzWlan(SHZ_WLAN_OP_OPEN, 0, 0, &returned);
    if (st) {
        char line[96];
        snprintf(line, sizeof line, "shzwlan: cannot open the radio, status %x", (unsigned)st);
        logline(line);
        return 1;
    }
    InitializeCriticalSection(&lock);
    for (i = 0; i < SUBSCRIBERS; ++i) subs[i].wake = CreateEventW(0, FALSE, FALSE, 0);
    find_store();
    wl_svc_init(&svc, &ops, &radio, info.mac, (int)info.radio_on, GetTickCount64());
    for (i = 1; i < REQUEST_THREADS; ++i) pipes[i] = new_instance(0);
    for (i = 0; i < REQUEST_THREADS; ++i) start_server(pipes[i]);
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
