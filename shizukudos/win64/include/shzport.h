/* SPDX-License-Identifier: GPL-2.0-only
 * User-mode side of ports and of shzlaunchd (docs/SERVICES.md). Link with ntdll.
 *
 * A service:   shz_service_checkin("shz.audio", &port);
 *              for (;;) { NtShzPortReceive(port, &m, 0); ... NtShzPortReply((HANDLE)m.reply, &r); }
 * A client:    NtShzPortOpen(&port, "shz.audio", 0); shz_port_request(port, type, in, n, out, cap, &got, 0);
 */
#ifndef SHZPORT_H
#define SHZPORT_H
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include "../../abi/shz_port.h"

#ifndef NTSTATUS_DEFINED
#define NTSTATUS_DEFINED
typedef LONG NTSTATUS;
#endif

__declspec(dllimport) NTSTATUS NTAPI NtShzPortCreate(HANDLE *receive, const char *name, HANDLE *send, ULONG flags);
__declspec(dllimport) NTSTATUS NTAPI NtShzPortOpen(HANDLE *send, const char *name, ULONG flags);
__declspec(dllimport) NTSTATUS NTAPI NtShzPortSend(HANDLE send, const shz_port_msg *msg);
__declspec(dllimport) NTSTATUS NTAPI NtShzPortCall(HANDLE send, const shz_port_msg *request, shz_port_msg *reply,
                                                   const LARGE_INTEGER *timeout);
__declspec(dllimport) NTSTATUS NTAPI NtShzPortReceive(HANDLE receive, shz_port_msg *msg, const LARGE_INTEGER *timeout);
__declspec(dllimport) NTSTATUS NTAPI NtShzPortReply(HANDLE reply, const shz_port_msg *msg);

/* A receive handle is also waitable: it is signalled while a message is waiting (WaitForMultipleObjects).
 * A receive that times out returns STATUS_TIMEOUT (0x102, a success code); a call that times out STATUS_IO_TIMEOUT. */

/* A simple call: `in` goes out, the answer lands in `out`. timeout_ms INFINITE waits for ever. */
static inline NTSTATUS shz_port_request(HANDLE port, uint32_t type, const void *in, uint32_t n, void *out, uint32_t capacity,
                                        uint32_t *got, DWORD timeout_ms)
{
    shz_port_msg q, r;
    LARGE_INTEGER t;
    NTSTATUS st;
    memset(&q, 0, sizeof q);
    memset(&r, 0, sizeof r);
    q.size = r.size = sizeof q;
    q.type = type;
    q.data = (uint64_t)(uintptr_t)in;
    q.data_length = n;
    r.data = (uint64_t)(uintptr_t)out;
    r.data_capacity = capacity;
    t.QuadPart = -(LONGLONG)timeout_ms * 10000;
    st = NtShzPortCall(port, &q, &r, timeout_ms == INFINITE ? 0 : &t);
    if (got) *got = r.data_length;
    for (uint32_t i = 0; st >= 0 && i < r.handle_count; ++i) CloseHandle((HANDLE)(uintptr_t)r.handles[i]);
    return st;
}

/* ---- shzlaunchd ---------------------------------------------------------------------------------------------------
 * A service is declared by a file C:\SHZ\SERVICES\<name>.ini (in the source tree: win64/services/<name>.ini):
 *
 *   port=shz.audio                      the port clients open; shzlaunchd creates it at boot
 *   image=C:\SHZ\APPS\SHZAUDIOD.EXE
 *   args=
 *   start=demand                        demand: on the first message. boot: at once
 *   restart=on-failure                  always | on-failure | never
 *   sandbox=deny                        allow: sandboxed programs may open the port
 *
 * Messages sent before the service runs, or while it restarts, wait on the port. Names starting "shz." can only be
 * created by shzlaunchd. */
#define SHZ_LAUNCHD_PORT        "shz.launchd"
#define SHZ_LAUNCHD_CHECKIN     1u       /* data: the port name. reply: handles[0] = the receive right */
#define SHZ_LAUNCHD_STATUS      2u       /* data: the port name. reply: shz_service_status */

typedef struct shz_service_status {
    uint32_t running;           /* 0 or 1 */
    uint32_t pid;
    uint32_t starts;            /* how often shzlaunchd has started it */
    uint32_t last_exit;
} shz_service_status;

/* Called by the service that shzlaunchd started: takes over the receive right of its port. */
static inline NTSTATUS shz_service_checkin(const char *name, HANDLE *receive)
{
    HANDLE launchd;
    shz_port_msg q, r;
    LARGE_INTEGER t;
    NTSTATUS st = NtShzPortOpen(&launchd, SHZ_LAUNCHD_PORT, 0);
    *receive = 0;
    if (st < 0) return st;
    memset(&q, 0, sizeof q);
    memset(&r, 0, sizeof r);
    q.size = r.size = sizeof q;
    q.type = SHZ_LAUNCHD_CHECKIN;
    q.data = (uint64_t)(uintptr_t)name;
    q.data_length = (uint32_t)strlen(name) + 1;
    t.QuadPart = -100000000ll;                       /* 10 s */
    st = NtShzPortCall(launchd, &q, &r, &t);
    CloseHandle(launchd);
    if (st < 0) return st;
    if (r.handle_count != 1) return (NTSTATUS)0xC0000022;          /* STATUS_ACCESS_DENIED: not the service's process */
    *receive = (HANDLE)(uintptr_t)r.handles[0];
    return 0;
}
#endif
