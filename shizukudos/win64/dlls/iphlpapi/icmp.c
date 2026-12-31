/* SPDX-License-Identifier: GPL-2.0-only
 * The IcmpCreateFile / IcmpSendEcho functions of iphlpapi.dll over Kernel64's ICMP echo (NtShzNetPing).
 *
 * Differences from Windows: the kernel builds the echo payload itself (the bytes 'a' + i % 23), so RequestData only gives
 * the payload size and ICMP_ECHO_REPLY.Data holds the bytes that were really on the wire; TTL, type of service and IP
 * options of the request are not applied and the reply's TTL is not reported (0); the asynchronous forms (an event or APC
 * routine) are not supported. The Icmp6 functions use the extended form of NtShzNetPing (kernel64/net.h). */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <string.h>

#ifndef DLLAPI
#define DLLAPI __declspec(dllexport)
#endif

LONG __stdcall NtShzNetPing(ULONG_PTR dst_be, ULONG_PTR idseq, ULONG_PTR payload, ULONG_PTR timeout_ms, PULONG rtt);

#define ST_REQ_TIMED_OUT 11010
#define ST_BUF_TOO_SMALL 11001
#define ST_NET_UNREACHABLE 11002
#define ST_HOST_UNREACHABLE 11003
#define ST_PACKET_TOO_BIG 11009
#define ST_GENERAL_FAILURE 11050

DLLAPI HANDLE WINAPI IcmpCreateFile(void)
{
    HANDLE h = CreateEventW(0, TRUE, FALSE, 0);
    return h ? h : INVALID_HANDLE_VALUE;
}

DLLAPI HANDLE WINAPI Icmp6CreateFile(void) { return IcmpCreateFile(); }

DLLAPI BOOL WINAPI IcmpCloseHandle(HANDLE h)
{
    if (!h || h == INVALID_HANDLE_VALUE) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    return CloseHandle(h);
}

static DWORD ping_status(LONG st)
{
    if (((ULONG)st & 0xffff0000u) == 0xE0A00000u)
        switch ((ULONG)st & 0xffff) {
        case WSAETIMEDOUT: return ST_REQ_TIMED_OUT;
        case WSAENETUNREACH: return ST_NET_UNREACHABLE;
        case WSAEHOSTUNREACH: return ST_HOST_UNREACHABLE;
        case WSAEMSGSIZE: return ST_PACKET_TOO_BIG;
        }
    return ST_GENERAL_FAILURE;
}

static DWORD echo(HANDLE h, IPAddr dst, WORD size, void *reply, DWORD reply_size, DWORD timeout)
{
    static LONG sequence;
    ICMP_ECHO_REPLY *r = reply;
    ULONG rtt = 0;
    unsigned i;
    LONG st;
    ULONG_PTR idseq;
    if (!h || h == INVALID_HANDLE_VALUE || !reply) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    if (reply_size < sizeof *r + size) { SetLastError(ST_BUF_TOO_SMALL); return 0; }
    idseq = ((ULONG_PTR)(GetCurrentProcessId() & 0xffff) << 16) | (InterlockedIncrement(&sequence) & 0xffff);
    st = NtShzNetPing(dst, idseq, size, timeout ? timeout : 1, &rtt);
    if (st) { SetLastError(ping_status(st)); return 0; }
    memset(r, 0, sizeof *r);
    r->Address = dst;
    r->RoundTripTime = rtt;
    r->DataSize = size;
    r->Data = size ? r + 1 : 0;
    for (i = 0; i < size; ++i) ((BYTE *)(r + 1))[i] = (BYTE)('a' + i % 23);
    SetLastError(0);
    return 1;
}

DLLAPI DWORD WINAPI IcmpSendEcho(HANDLE h, IPAddr dst, LPVOID data, WORD size, PIP_OPTION_INFORMATION opt, LPVOID reply,
                                 DWORD reply_size, DWORD timeout)
{
    (void)data; (void)opt;
    return echo(h, dst, size, reply, reply_size, timeout);
}

DLLAPI DWORD WINAPI IcmpSendEcho2(HANDLE h, HANDLE event, FARPROC apc, PVOID apc_ctx, IPAddr dst, LPVOID data, WORD size,
                                  PIP_OPTION_INFORMATION opt, LPVOID reply, DWORD reply_size, DWORD timeout)
{
    (void)apc_ctx; (void)data; (void)opt;
    if (event || apc) { SetLastError(ERROR_NOT_SUPPORTED); return 0; }
    return echo(h, dst, size, reply, reply_size, timeout);
}

DLLAPI DWORD WINAPI IcmpSendEcho2Ex(HANDLE h, HANDLE event, FARPROC apc, PVOID apc_ctx, IPAddr src, IPAddr dst, LPVOID data,
                                    WORD size, PIP_OPTION_INFORMATION opt, LPVOID reply, DWORD reply_size, DWORD timeout)
{
    (void)apc_ctx; (void)src; (void)data; (void)opt;
    if (event || apc) { SetLastError(ERROR_NOT_SUPPORTED); return 0; }
    return echo(h, dst, size, reply, reply_size, timeout);
}

/* ---- ICMPv6 ---- */
/* IPV6_ADDRESS_EX is byte-packed in the Windows SDK (26 bytes); the MinGW header lacks the packing, so the reply layout is
 * spelled out here: port, flow information, address and scope packed, then Status at 28 and RoundTripTime at 32. */
#pragma pack(push, 1)
struct echo6_address { USHORT port; ULONG flowinfo; BYTE addr[16]; ULONG scope_id; };
#pragma pack(pop)
struct echo6_reply { struct echo6_address address; ULONG status; ULONG rtt; };
_Static_assert(sizeof(struct echo6_address) == 26 && sizeof(struct echo6_reply) == 36, "ICMPV6_ECHO_REPLY layout");

struct ping_addr { USHORT family, pad; ULONG scope_id; BYTE addr[16]; };    /* kernel64/net.h struct shz_addr */
#define PING_EX 0x80000000u                                                 /* kernel64/net.h SHZ_PING_EX */

DLLAPI DWORD WINAPI Icmp6SendEcho2(HANDLE h, HANDLE event, FARPROC apc, PVOID apc_ctx, struct sockaddr_in6 *src,
                                   struct sockaddr_in6 *dst, LPVOID data, WORD size, PIP_OPTION_INFORMATION opt,
                                   LPVOID reply, DWORD reply_size, DWORD timeout)
{
    static LONG sequence;
    struct echo6_reply *r = reply;
    struct ping_addr to;
    ULONG rtt = 0;
    unsigned i;
    LONG st;
    ULONG_PTR idseq;
    (void)apc_ctx; (void)src; (void)data; (void)opt;
    if (event || apc) { SetLastError(ERROR_NOT_SUPPORTED); return 0; }
    if (!h || h == INVALID_HANDLE_VALUE || !reply || !dst || dst->sin6_family != AF_INET6) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    if (reply_size < sizeof *r + size) { SetLastError(ST_BUF_TOO_SMALL); return 0; }
    memset(&to, 0, sizeof to);
    to.family = AF_INET6;
    to.scope_id = dst->sin6_scope_id;
    memcpy(to.addr, &dst->sin6_addr, 16);
    idseq = ((ULONG_PTR)(GetCurrentProcessId() & 0xffff) << 16) | (InterlockedIncrement(&sequence) & 0xffff);
    st = NtShzNetPing((ULONG_PTR)&to, idseq, size | PING_EX, timeout ? timeout : 1, &rtt);
    if (st) { SetLastError(ping_status(st)); return 0; }
    memset(r, 0, sizeof *r);
    memcpy(r->address.addr, &dst->sin6_addr, 16);
    r->address.scope_id = dst->sin6_scope_id;
    r->status = 0;
    r->rtt = rtt;
    for (i = 0; i < size; ++i) ((BYTE *)(r + 1))[i] = (BYTE)('a' + i % 23);
    SetLastError(0);
    return 1;
}

DLLAPI DWORD WINAPI IcmpParseReplies(LPVOID reply, DWORD reply_size)
{
    if (!reply || reply_size < sizeof(ICMP_ECHO_REPLY)) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    return 1;
}

DLLAPI DWORD WINAPI Icmp6ParseReplies(LPVOID reply, DWORD reply_size)
{
    if (!reply || reply_size < sizeof(struct echo6_reply)) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    return 1;
}
