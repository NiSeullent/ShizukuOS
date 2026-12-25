/* SPDX-License-Identifier: GPL-2.0-only
 * The IcmpCreateFile / IcmpSendEcho functions of iphlpapi.dll over Kernel64's ICMP echo (NtShzNetPing).
 *
 * Differences from Windows: the kernel builds the echo payload itself (the bytes 'a' + i % 23), so RequestData only gives
 * the payload size and ICMP_ECHO_REPLY.Data holds the bytes that were really on the wire; TTL, type of service and IP
 * options of the request are not applied and the reply's TTL is not reported (0); the asynchronous forms (an event or APC
 * routine) are not supported; IPv4 only. */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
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

DLLAPI BOOL WINAPI IcmpCloseHandle(HANDLE h)
{
    if (!h || h == INVALID_HANDLE_VALUE) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    return CloseHandle(h);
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
    if (st) {
        DWORD e = ST_GENERAL_FAILURE;
        if (((ULONG)st & 0xffff0000u) == 0xE0A00000u)
            switch ((ULONG)st & 0xffff) {
            case WSAETIMEDOUT: e = ST_REQ_TIMED_OUT; break;
            case WSAENETUNREACH: e = ST_NET_UNREACHABLE; break;
            case WSAEHOSTUNREACH: e = ST_HOST_UNREACHABLE; break;
            case WSAEMSGSIZE: e = ST_PACKET_TOO_BIG; break;
            }
        SetLastError(e);
        return 0;
    }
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
