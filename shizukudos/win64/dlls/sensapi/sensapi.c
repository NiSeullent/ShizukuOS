/* SPDX-License-Identifier: GPL-2.0-only
 * sensapi.dll: network reachability, answered from the real IP address table and name resolution. */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <sensapi.h>

#define DLLAPI __declspec(dllexport)

/* Is there an address other than 0.0.0.0 and loopback on any interface? */
static BOOL has_address(void)
{
    ULONG size = 0, i;
    MIB_IPADDRTABLE *t;
    BOOL found = FALSE;
    if (GetIpAddrTable(NULL, &size, FALSE) != ERROR_INSUFFICIENT_BUFFER) return FALSE;
    t = HeapAlloc(GetProcessHeap(), 0, size);
    if (!t) return FALSE;
    if (GetIpAddrTable(t, &size, FALSE) == NO_ERROR)
        for (i = 0; i < t->dwNumEntries; ++i) {
            const BYTE *a = (const BYTE *)&t->table[i].dwAddr;          /* network byte order */
            if (t->table[i].dwAddr && a[0] != 127) found = TRUE;
        }
    HeapFree(GetProcessHeap(), 0, t);
    return found;
}

DLLAPI BOOL WINAPI IsNetworkAlive(LPDWORD flags)
{
    if (!has_address()) {
        SetLastError(ERROR_SUCCESS);                        /* "no network" is not an error of the call */
        return FALSE;
    }
    if (flags) *flags = NETWORK_ALIVE_LAN;
    SetLastError(ERROR_SUCCESS);
    return TRUE;
}

DLLAPI BOOL WINAPI IsDestinationReachableW(LPCWSTR destination, LPQOCINFO info)
{
    ADDRINFOW *result = NULL;
    WSADATA wsa;
    BOOL ok;
    if (!destination) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (WSAStartup(MAKEWORD(2, 2), &wsa)) { SetLastError(ERROR_HOST_UNREACHABLE); return FALSE; }
    ok = has_address() && !GetAddrInfoW(destination, NULL, NULL, &result);
    if (result) FreeAddrInfoW(result);
    WSACleanup();
    if (info) { info->dwFlags = 0; info->dwInSpeed = 0; info->dwOutSpeed = 0; }
    SetLastError(ok ? ERROR_SUCCESS : ERROR_HOST_UNREACHABLE);
    return ok;
}

DLLAPI BOOL WINAPI IsDestinationReachableA(LPCSTR destination, LPQOCINFO info)
{
    WCHAR wide[256];
    if (!destination || !MultiByteToWideChar(CP_ACP, 0, destination, -1, wide, 256)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return IsDestinationReachableW(wide, info);
}
