/* SPDX-License-Identifier: GPL-2.0-only
 * shzlaunchd: the service supervisor (docs/SERVICES.md). The kernel starts it before the first program. For every
 * C:\SHZ\SERVICES\*.ini it creates the service's port and keeps the receive right, so messages sent before the service
 * runs, or while it restarts, wait there. It starts a service on demand or at boot, hands it the receive right when it
 * checks in, and restarts it when it dies, more slowly each time and not for ever. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "shzcrt.h"
#include "shzport.h"

#define SERVICES 31                    /* two wait handles per service at most, and MAXIMUM_WAIT_OBJECTS is 64 */
#define CRASH_WINDOW_MS 60000u
#define CRASH_LIMIT 5u

enum { RESTART_NEVER, RESTART_ON_FAILURE, RESTART_ALWAYS };

typedef struct {
    char port[SHZ_PORT_NAME_MAX + 1];
    char image[200], args[200];
    int boot, restart, sandbox;
    HANDLE receive, process;
    DWORD pid, starts, last_exit, checked_in;
    ULONGLONG start_at;                /* a restart is due then, 0 = none */
    ULONGLONG window;                  /* start of the current crash window */
    unsigned crashes;
    int stopped;                       /* too many crashes: its calls fail */
} service_t;

static service_t services[SERVICES];
static unsigned count;

static void value_of(char *out, size_t cap, const char *v)
{
    size_t n = 0;
    while (v[n] && v[n] != '\r' && v[n] != '\n' && n + 1 < cap) { out[n] = v[n]; ++n; }
    while (n && (out[n - 1] == ' ' || out[n - 1] == '\t')) --n;
    out[n] = 0;
}

static int word(const char *v, const char *w)
{
    const size_t n = strlen(w);
    return !strncmp(v, w, n) && (!v[n] || v[n] == '\r' || v[n] == '\n' || v[n] == ' ' || v[n] == ';');
}

static void load(const char *path)
{
    static char text[2048];
    service_t s;
    DWORD got = 0;
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    if (f == INVALID_HANDLE_VALUE) return;
    if (!ReadFile(f, text, sizeof text - 1, &got, 0)) got = 0;
    CloseHandle(f);
    text[got] = 0;
    memset(&s, 0, sizeof s);
    s.restart = RESTART_ON_FAILURE;
    for (char *line = text; line && *line;) {
        char *next = strchr(line, '\n');
        if (!strncmp(line, "port=", 5)) value_of(s.port, sizeof s.port, line + 5);
        else if (!strncmp(line, "image=", 6)) value_of(s.image, sizeof s.image, line + 6);
        else if (!strncmp(line, "args=", 5)) value_of(s.args, sizeof s.args, line + 5);
        else if (!strncmp(line, "start=", 6)) s.boot = word(line + 6, "boot");
        else if (!strncmp(line, "restart=", 8))
            s.restart = word(line + 8, "always") ? RESTART_ALWAYS : word(line + 8, "never") ? RESTART_NEVER : RESTART_ON_FAILURE;
        else if (!strncmp(line, "sandbox=", 8)) s.sandbox = word(line + 8, "allow");
        line = next ? next + 1 : 0;
    }
    if (!s.port[0] || !s.image[0]) { printf("shzlaunchd: %s: no port= or image=\n", path); return; }
    if (count == SERVICES) { printf("shzlaunchd: %s: too many services\n", path); return; }
    {
        const NTSTATUS st = NtShzPortCreate(&s.receive, s.port, 0, s.sandbox ? SHZ_PORT_ALLOW_SANDBOX : 0);
        if (st < 0) { printf("shzlaunchd: %s: port %s: %08x\n", path, s.port, (unsigned)st); return; }
    }
    if (s.boot) s.start_at = 1;
    services[count++] = s;
}

static void load_all(void)
{
    WIN32_FIND_DATAA d;
    HANDLE find = FindFirstFileA("C:\\SHZ\\SERVICES\\*.ini", &d);
    if (find == INVALID_HANDLE_VALUE) return;
    do {
        char path[320];
        snprintf(path, sizeof path, "C:\\SHZ\\SERVICES\\%s", d.cFileName);
        load(path);
    } while (FindNextFileA(find, &d));
    FindClose(find);
}

/* Calls wait on the port of a service that no longer starts: fail them. */
static void drain(service_t *s)
{
    static unsigned char data[SHZ_PORT_MAX_DATA];
    for (;;) {
        shz_port_msg m;
        LARGE_INTEGER now;
        now.QuadPart = 0;
        memset(&m, 0, sizeof m);
        m.size = sizeof m;
        m.data = (uint64_t)(uintptr_t)data;
        m.data_capacity = sizeof data;
        if (NtShzPortReceive(s->receive, &m, &now) != 0) return;       /* 0x102: empty */
        for (uint32_t i = 0; i < m.handle_count; ++i) CloseHandle((HANDLE)(uintptr_t)m.handles[i]);
        if (m.reply) CloseHandle((HANDLE)(uintptr_t)m.reply);         /* STATUS_PORT_DISCONNECTED for the caller */
    }
}

static void crashed(service_t *s)
{
    const ULONGLONG now = GetTickCount64();
    if (now - s->window > CRASH_WINDOW_MS) { s->window = now; s->crashes = 0; }
    if (++s->crashes > CRASH_LIMIT) {
        s->stopped = 1;
        s->start_at = 0;
        printf("shzlaunchd: %s died %u times in a minute: not starting it again\n", s->port, s->crashes);
    }
}

static void start(service_t *s)
{
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    char command[420], cwd[200];
    size_t cut = strlen(s->image);
    s->start_at = 0;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    snprintf(command, sizeof command, "\"%s\" %s", s->image, s->args);
    while (cut && s->image[cut - 1] != '\\') --cut;
    snprintf(cwd, sizeof cwd, "%.*s", (int)(cut ? cut - 1 : 0), s->image);
    ++s->starts;
    if (!CreateProcessA(s->image, command, 0, 0, FALSE, 0, 0, cwd[0] ? cwd : 0, &si, &pi)) {
        printf("shzlaunchd: %s: cannot start %s: error %u\n", s->port, s->image, (unsigned)GetLastError());
        crashed(s);
        if (!s->stopped) s->start_at = GetTickCount64() + (100u << s->crashes);
        return;
    }
    CloseHandle(pi.hThread);
    s->process = pi.hProcess;
    s->pid = pi.dwProcessId;
    s->checked_in = 0;
    printf("shzlaunchd: started %s, pid %u\n", s->port, (unsigned)s->pid);
}

static void exited(service_t *s)
{
    DWORD code = 1;
    GetExitCodeProcess(s->process, &code);
    CloseHandle(s->process);
    s->process = 0;
    s->pid = 0;
    s->last_exit = code;
    printf("shzlaunchd: %s exited with %u\n", s->port, (unsigned)code);
    if (code || !s->checked_in) crashed(s);       /* never checking in counts too: it would be started for ever */
    if (s->stopped) return;
    if (s->restart == RESTART_ALWAYS || (s->restart == RESTART_ON_FAILURE && code) || !s->checked_in)
        s->start_at = GetTickCount64() + (100u << s->crashes);
    /* otherwise a demand service starts again when the next message arrives */
}

static service_t *find(const char *name)
{
    for (unsigned i = 0; i < count; ++i)
        if (!strcmp(services[i].port, name)) return &services[i];
    return 0;
}

static void serve(HANDLE port)
{
    char name[SHZ_PORT_NAME_MAX + 1];
    shz_port_msg m, r;
    shz_service_status status;
    LARGE_INTEGER now;
    service_t *s;
    now.QuadPart = 0;
    memset(&m, 0, sizeof m);
    memset(name, 0, sizeof name);
    m.size = sizeof m;
    m.data = (uint64_t)(uintptr_t)name;
    m.data_capacity = sizeof name;
    {
        const NTSTATUS st = NtShzPortReceive(port, &m, &now);
        if (st == (NTSTATUS)0xC0000023) {                  /* larger than any request: throw it away */
            static unsigned char bin[SHZ_PORT_MAX_DATA];
            m.data = (uint64_t)(uintptr_t)bin;
            m.data_capacity = sizeof bin;
            if (NtShzPortReceive(port, &m, &now) != 0) return;
            m.type = 0;
        } else if (st != 0) return;
    }
    name[SHZ_PORT_NAME_MAX] = 0;
    for (uint32_t i = 0; i < m.handle_count; ++i) CloseHandle((HANDLE)(uintptr_t)m.handles[i]);
    if (!m.reply) return;
    memset(&r, 0, sizeof r);
    r.size = sizeof r;
    s = find(name);
    if (s && m.type == SHZ_LAUNCHD_CHECKIN && s->process && m.sender_pid == s->pid && !s->checked_in) {
        s->checked_in = 1;
        r.handle_count = 1;
        r.handles[0] = (uint64_t)(uintptr_t)s->receive;
    } else if (s && m.type == SHZ_LAUNCHD_STATUS) {
        status.running = s->process != 0;
        status.pid = s->pid;
        status.starts = s->starts;
        status.last_exit = s->last_exit;
        r.data = (uint64_t)(uintptr_t)&status;
        r.data_length = sizeof status;
    }
    NtShzPortReply((HANDLE)(uintptr_t)m.reply, &r);
}

int main(void)
{
    HANDLE control, wait[MAXIMUM_WAIT_OBJECTS];
    service_t *owner[MAXIMUM_WAIT_OBJECTS];
    NTSTATUS st;
    load_all();
    /* Last: the kernel starts other programs once this name exists, and by then every service port does. */
    st = NtShzPortCreate(&control, SHZ_LAUNCHD_PORT, 0, 0);
    if (st < 0) { printf("shzlaunchd: cannot create its own port: %08x\n", (unsigned)st); return 1; }
    printf("shzlaunchd: ready, %u service(s)\n", count);
    for (;;) {
        const ULONGLONG now = GetTickCount64();
        DWORD timeout = INFINITE, n = 1, r;
        wait[0] = control;
        owner[0] = 0;
        for (unsigned i = 0; i < count; ++i) {
            service_t *s = &services[i];
            if (s->start_at && s->start_at <= now) start(s);
            if (s->process) { owner[n] = s; wait[n++] = s->process; continue; }
            if (s->start_at) {
                const DWORD due = (DWORD)(s->start_at - now);
                if (due < timeout) timeout = due;
                continue;                  /* a restart is waiting: its queued messages wait with it */
            }
            owner[n] = s;
            wait[n++] = s->receive;        /* signalled while a message waits */
        }
        r = WaitForMultipleObjects(n, wait, FALSE, timeout);
        if (r == WAIT_TIMEOUT) continue;
        if (r >= WAIT_OBJECT_0 + n) { printf("shzlaunchd: wait failed: %u\n", (unsigned)GetLastError()); Sleep(1000); continue; }
        r -= WAIT_OBJECT_0;
        if (!r) serve(control);
        else if (owner[r]->process) exited(owner[r]);
        else if (owner[r]->stopped) drain(owner[r]);
        else start(owner[r]);
    }
}
