/* SPDX-License-Identifier: GPL-2.0-only
 * Ports and shzlaunchd (docs/SERVICES.md). The same program is the service "shz.test.echo" (win64/services/shzecho.ini
 * starts it with --service): the checks kill it, crash it inside a call and let it quit, and every time the next call
 * has to be answered by a new instance. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "shzcrt.h"
#include "shzport.h"

#define SERVICE "shz.test.echo"
#define ST_TIMEOUT ((NTSTATUS)0x102)
#define ST_ACCESS_DENIED ((NTSTATUS)0xC0000022)
#define ST_TOO_SMALL ((NTSTATUS)0xC0000023)
#define ST_COLLISION ((NTSTATUS)0xC0000035)
#define ST_DISCONNECTED ((NTSTATUS)0xC0000037)
#define ST_IO_TIMEOUT ((NTSTATUS)0xC00000B5)

enum { PING = 1, CRASH, QUIT };

static unsigned failures;
#define CHECK(name, ok) do { if (ok) printf("PASS: %s\n", name); else { printf("FAIL: %s\n", name); ++failures; } } while (0)

static shz_port_msg message(uint32_t type, const void *data, uint32_t length, uint32_t capacity)
{
    shz_port_msg m;
    memset(&m, 0, sizeof m);
    m.size = sizeof m;
    m.type = type;
    m.data = (uint64_t)(uintptr_t)data;
    m.data_length = length;
    m.data_capacity = capacity;
    return m;
}

static NTSTATUS receive(HANDLE port, shz_port_msg *m, void *data, uint32_t capacity, int ms)
{
    LARGE_INTEGER t;
    *m = message(0, data, 0, capacity);
    t.QuadPart = -(LONGLONG)ms * 10000;
    return NtShzPortReceive(port, m, ms < 0 ? 0 : &t);
}

static int service(void)
{
    HANDLE port;
    NTSTATUS st = shz_service_checkin(SERVICE, &port);
    if (st < 0) { printf("echo service: check-in failed %08x\n", (unsigned)st); return 2; }
    for (;;) {
        char data[64];
        shz_port_msg q, r;
        uint32_t pid = GetCurrentProcessId();
        if (receive(port, &q, data, sizeof data, -1) != 0) return 2;
        if (q.type == CRASH) ExitProcess(3);                     /* with the call unanswered */
        if (!q.reply) continue;
        r = message(q.type, &pid, sizeof pid, 0);
        NtShzPortReply((HANDLE)(uintptr_t)q.reply, &r);
        if (q.type == QUIT) return 0;
    }
}

/* The answering instance's pid, 0 if the call failed. */
static uint32_t call_service(HANDLE port, uint32_t type, NTSTATUS *status)
{
    uint32_t pid = 0, got = 0;
    const NTSTATUS st = shz_port_request(port, type, 0, 0, &pid, sizeof pid, &got, 20000);
    if (status) *status = st;
    return st == 0 && got == sizeof pid ? pid : 0;
}

static shz_service_status service_status(void)
{
    HANDLE launchd;
    shz_service_status s;
    uint32_t got = 0;
    memset(&s, 0, sizeof s);
    if (NtShzPortOpen(&launchd, SHZ_LAUNCHD_PORT, 0) < 0) return s;
    if (shz_port_request(launchd, SHZ_LAUNCHD_STATUS, SERVICE, sizeof SERVICE, &s, sizeof s, &got, 10000) != 0 ||
        got != sizeof s) memset(&s, 0, sizeof s);
    CloseHandle(launchd);
    return s;
}

static int kill_pid(uint32_t pid)
{
    HANDLE p = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pid);
    int ok;
    if (!p) { printf("open %u failed: %u\n", pid, (unsigned)GetLastError()); return 0; }
    ok = TerminateProcess(p, 9);
    if (!ok) printf("terminate failed: %u\n", (unsigned)GetLastError());
    else {
        const DWORD w = WaitForSingleObject(p, 10000);
        ok = w == WAIT_OBJECT_0;
        if (!ok) printf("wait: %u, error %u\n", (unsigned)w, (unsigned)GetLastError());
    }
    CloseHandle(p);
    return ok;
}

static DWORD WINAPI answer_thread(void *port)
{
    char data[64];
    shz_port_msg q, r;
    for (;;) {
        if (receive((HANDLE)port, &q, data, sizeof data, -1) != 0) return 1;
        if (q.type == 99) return 0;
        if (!q.reply) continue;
        if (q.type == 2) { CloseHandle((HANDLE)(uintptr_t)q.reply); continue; }    /* drop it unanswered */
        for (uint32_t i = 0; i < q.data_length; ++i) data[i] ^= 0x20;
        r = message(q.type, data, q.data_length, 0);
        if (NtShzPortReply((HANDLE)(uintptr_t)q.reply, &r) != 0) return 1;
        if (NtShzPortReply((HANDLE)(uintptr_t)q.reply, &r) >= 0) return 1;       /* one reply per call */
    }
}

static void ports(void)
{
    HANDLE rx = 0, tx = 0, tx2 = 0, rx2 = 0, event, thread;
    char in[256], out[256];
    shz_port_msg m, q;
    uint32_t got = 0;
    DWORD code = 1;
    NTSTATUS st;
    unsigned i;

    CHECK("create a port", NtShzPortCreate(&rx, 0, &tx, 0) == 0 && rx && tx);
    CHECK("receive on an empty port times out", receive(rx, &m, in, sizeof in, 0) == ST_TIMEOUT &&
          receive(rx, &m, in, sizeof in, 20) == ST_TIMEOUT && WaitForSingleObject(rx, 0) == WAIT_TIMEOUT);
    for (i = 0; i < 100; ++i) out[i] = (char)i;
    m = message(7, out, 100, 0);
    CHECK("send", NtShzPortSend(tx, &m) == 0 && WaitForSingleObject(rx, 0) == WAIT_OBJECT_0);
    st = receive(rx, &m, in, 10, 0);
    CHECK("a small buffer learns the size and the message stays", st == ST_TOO_SMALL && m.data_length == 100);
    st = receive(rx, &m, in, sizeof in, 0);
    CHECK("receive: payload, type and the sender's identity", st == 0 && m.type == 7 && m.data_length == 100 &&
          !memcmp(in, out, 100) && m.sender_pid == GetCurrentProcessId() && !m.reply && !m.handle_count &&
          !(m.sender_flags & SHZ_PORT_SENDER_SANDBOXED));
    CHECK("the port is quiet again", WaitForSingleObject(rx, 0) == WAIT_TIMEOUT);

    event = CreateEventA(0, TRUE, FALSE, 0);
    m = message(1, 0, 0, 0);
    m.handle_count = 1;
    m.handles[0] = (uint64_t)(uintptr_t)event;
    st = NtShzPortSend(tx, &m);
    CloseHandle(event);                                            /* the message keeps it */
    CHECK("a handle travels with a message", st == 0 && receive(rx, &m, in, sizeof in, 0) == 0 && m.handle_count == 1 &&
          SetEvent((HANDLE)(uintptr_t)m.handles[0]) &&
          WaitForSingleObject((HANDLE)(uintptr_t)m.handles[0], 0) == WAIT_OBJECT_0);
    if (m.handle_count == 1) CloseHandle((HANDLE)(uintptr_t)m.handles[0]);

    NtShzPortCreate(&rx2, 0, &tx2, 0);
    m = message(1, 0, 0, 0);
    m.handle_count = 1;
    m.handles[0] = (uint64_t)(uintptr_t)rx2;
    CHECK("a receive right does not travel in a request", NtShzPortSend(tx, &m) == ST_ACCESS_DENIED);
    m.handles[0] = (uint64_t)(uintptr_t)tx2;
    st = NtShzPortSend(tx, &m);
    CloseHandle(tx2);
    CHECK("a send right does", st == 0 && receive(rx, &q, in, sizeof in, 0) == 0 && q.handle_count == 1);
    if (q.handle_count == 1) {
        m = message(5, "x", 1, 0);
        CHECK("and works where it arrives", NtShzPortSend((HANDLE)(uintptr_t)q.handles[0], &m) == 0 &&
              receive(rx2, &q, in, sizeof in, 0) == 0 && q.type == 5);
    }
    CloseHandle(rx2);

    for (i = 0; i < SHZ_PORT_QUEUE_MAX; ++i) { m = message(1, "q", 1, 0); if (NtShzPortSend(tx, &m) != 0) break; }
    m = message(1, "q", 1, 0);
    CHECK("the queue is bounded", i == SHZ_PORT_QUEUE_MAX && NtShzPortSend(tx, &m) < 0);
    while (receive(rx, &m, in, sizeof in, 0) == 0) { }

    st = shz_port_request(tx, 1, "abc", 3, in, sizeof in, &got, 50);
    CHECK("a call nobody serves times out and leaves nothing queued",
          st == ST_IO_TIMEOUT && receive(rx, &m, in, sizeof in, 0) == ST_TIMEOUT);

    thread = CreateThread(0, 0, answer_thread, rx, 0, 0);
    st = shz_port_request(tx, 1, "abc", 3, in, sizeof in, &got, 10000);
    CHECK("call and reply", st == 0 && got == 3 && !memcmp(in, "ABC", 3));
    st = shz_port_request(tx, 2, "abc", 3, in, sizeof in, &got, 10000);
    CHECK("a reply right closed unanswered fails the call", st == ST_DISCONNECTED);
    m = message(99, 0, 0, 0);
    NtShzPortSend(tx, &m);
    CHECK("the server thread saw exactly one reply per call",
          WaitForSingleObject(thread, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(thread, &code) && code == 0);
    CloseHandle(thread);

    CloseHandle(rx);
    m = message(1, "q", 1, 0);
    CHECK("a closed receive right disconnects the port", NtShzPortSend(tx, &m) == ST_DISCONNECTED);
    CloseHandle(tx);

    CHECK("publish a name", NtShzPortCreate(&rx, "t_svc.a", 0, 0) == 0);
    CHECK("a name is taken once", NtShzPortCreate(&rx2, "t_svc.a", 0, 0) == ST_COLLISION);
    CHECK("open by name", NtShzPortOpen(&tx, "t_svc.a", 0) == 0);
    CloseHandle(rx);
    CHECK("the name is free after the port is gone", NtShzPortCreate(&rx, "t_svc.a", 0, 0) == 0);
    CloseHandle(rx);
    CloseHandle(tx);
    CHECK("only shzlaunchd creates shz. names", NtShzPortCreate(&rx, "shz.t_svc", 0, 0) == ST_ACCESS_DENIED);
}

static void services(void)
{
    HANDLE port, stolen;
    shz_service_status s;
    uint32_t first, second, third, fourth;
    NTSTATUS st = NtShzPortOpen(&port, SERVICE, 0);
    CHECK("shzlaunchd made the service's port before the service runs", st == 0);
    if (st) return;
    s = service_status();
    CHECK("a demand service is not running before its first message", !s.running && !s.starts);
    first = call_service(port, PING, 0);
    s = service_status();
    CHECK("the first call starts it", first && s.running && s.pid == first && s.starts == 1);
    CHECK("another process cannot take its receive right", shz_service_checkin(SERVICE, &stolen) == ST_ACCESS_DENIED);

    CHECK("force-kill the service", kill_pid(first));
    second = call_service(port, PING, 0);
    s = service_status();
    CHECK("it is restarted and answers", second && second != first && s.starts == 2 && s.last_exit == 9);

    call_service(port, CRASH, &st);
    CHECK("a service that dies inside a call fails that call", st == ST_DISCONNECTED);
    third = call_service(port, PING, 0);
    CHECK("and is restarted", third && third != second);

    fourth = call_service(port, QUIT, 0);
    CHECK("a service that quits", fourth == third);
    Sleep(500);
    s = service_status();
    CHECK("stays down until a message arrives", !s.running && s.starts == 3 && !s.last_exit);
    fourth = call_service(port, PING, 0);
    CHECK("which starts it again", fourth && fourth != third && service_status().starts == 4);
    CloseHandle(port);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "--service")) return service();
    ports();
    services();
    printf("T_SVC: %u failure(s)\n", failures);
    return failures ? 1 : 0;
}
