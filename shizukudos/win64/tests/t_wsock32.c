/* SPDX-License-Identifier: GPL-2.0-only
 * Actual DLL loader checks legacy ordinals and forwards, and GetAcceptExSockaddrs on the output buffer of a real loopback
 * AcceptEx. The decoder only reads a buffer the kernel confirms a completed AcceptEx of this process wrote
 * (ntwin32/steam_socket/acceptex_sockaddrs.c); IPv6 block decoding is covered by ntwin32/steam_socket/host_test.c,
 * because this kernel's sockets are IPv4 only. */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <mswsock.h>
#include "k32test.h"

typedef VOID (WINAPI *decode_fn)(PVOID, DWORD, DWORD, DWORD, struct sockaddr **, LPINT, struct sockaddr **, LPINT);
typedef int (WINAPI *startup_fn)(WORD, LPWSADATA);
typedef int (WINAPI *cleanup_fn)(void);
typedef void (WINAPI *error_fn)(int);

int main(void)
{
    HMODULE old = LoadLibraryW(L"wsock32.dll"), modern = LoadLibraryW(L"ws2_32.dll");
    decode_fn decode;
    startup_fn startup;
    cleanup_fn cleanup;
    error_fn set_error;
    WSADATA data;
    unsigned char storage[96], *buffer = storage + 3, arbitrary[96];   /* deliberately unaligned provider buffer */
    struct sockaddr *local, *remote;
    struct sockaddr_in listen_name, client_name;
    int local_n, remote_n, bad_length = 29;
    DWORD decode_error;
    CHECK(old && modern, "real wsock32 and ws2_32 DLLs load");
    if (!old || !modern) return 1;
    decode = (decode_fn)GetProcAddress(old, MAKEINTRESOURCEA(1142));
    CHECK(decode && (FARPROC)decode == GetProcAddress(old, "GetAcceptExSockaddrs"), "ordinal 1142 and named decoder resolve to same real function");
    CHECK(GetProcAddress(old, MAKEINTRESOURCEA(10)) == GetProcAddress(modern, "inet_addr"), "Winsock 1 ordinal 10 forwards inet_addr");
    CHECK(GetProcAddress(old, MAKEINTRESOURCEA(11)) == GetProcAddress(modern, "inet_ntoa"), "Winsock 1 ordinal 11 forwards inet_ntoa");
    CHECK(GetProcAddress(old, MAKEINTRESOURCEA(12)) == GetProcAddress(modern, "ioctlsocket"), "Winsock 1 ordinal 12 forwards ioctlsocket");
    CHECK(!GetProcAddress(old, MAKEINTRESOURCEA(1141)), "unsupported AcceptEx is absent from export table");
    startup = (startup_fn)GetProcAddress(old, MAKEINTRESOURCEA(115));
    cleanup = (cleanup_fn)GetProcAddress(old, MAKEINTRESOURCEA(116));
    set_error = (error_fn)GetProcAddress(old, MAKEINTRESOURCEA(112));
    if (!decode || !startup || !cleanup || !set_error) return 1;
    CHECK(startup(MAKEWORD(1,1), &data) == 0 && data.wVersion == MAKEWORD(1,1), "legacy startup ordinal calls actual Winsock runtime");
    memset(storage, 0, sizeof storage);
    memset(arbitrary, 0, sizeof arbitrary);
    arbitrary[3] = 16; arbitrary[7] = AF_INET; arbitrary[35] = 16; arbitrary[39] = AF_INET;
    local = remote = (struct sockaddr *)arbitrary;
    local_n = remote_n = 9;
    set_error(1234);
    decode(arbitrary, 3, 32, 44, &local, &local_n, &remote, &remote_n);
    CHECK(!local && !remote && !local_n && !remote_n && GetLastError() == WSAEINVAL,
          "a buffer no AcceptEx wrote is refused with cleared outputs");
    {
        SOCKET listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP), accepted = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        SOCKET client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        GUID guid = WSAID_ACCEPTEX;
        LPFN_ACCEPTEX accept_ex = NULL;
        OVERLAPPED overlapped;
        HANDLE event = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD returned = 0, bytes = 0;
        int n = sizeof listen_name, ready;
        memset(&listen_name, 0, sizeof listen_name);
        listen_name.sin_family = AF_INET;
        listen_name.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        memset(&overlapped, 0, sizeof overlapped);
        overlapped.hEvent = event;
        ready = listener != INVALID_SOCKET && accepted != INVALID_SOCKET && client != INVALID_SOCKET && event &&
                !bind(listener, (struct sockaddr *)&listen_name, sizeof listen_name) && !listen(listener, 1) &&
                !getsockname(listener, (struct sockaddr *)&listen_name, &n) &&
                !WSAIoctl(listener, SIO_GET_EXTENSION_FUNCTION_POINTER, &guid, sizeof guid, &accept_ex, sizeof accept_ex,
                          &returned, NULL, NULL) && accept_ex;
        CHECK(ready, "loopback listener and the real AcceptEx pointer");
        if (ready) {
            ready = (accept_ex(listener, accepted, buffer, 0, 32, 44, &bytes, &overlapped) || WSAGetLastError() == WSA_IO_PENDING) &&
                    !connect(client, (struct sockaddr *)&listen_name, sizeof listen_name) &&
                    WaitForSingleObject(event, 5000) == WAIT_OBJECT_0;
            n = sizeof client_name;
            ready = ready && !getsockname(client, (struct sockaddr *)&client_name, &n);
            CHECK(ready, "AcceptEx completes for a real connection");
        }
        if (ready) {
            set_error(1234);
            decode(buffer, 0, 32, 44, &local, &local_n, &remote, &remote_n);
            decode_error = GetLastError();
            CHECK((void *)local == buffer + 4 && local_n == 16 && (void *)remote == buffer + 36 && remote_n == 16,
                  "unaligned provider buffer exposes both IPv4 addresses at correct offsets");
            CHECK(local && remote && !memcmp((char *)local + 2, &listen_name.sin_port, 2) &&
                  !memcmp((char *)local + 4, &listen_name.sin_addr, 4) && !memcmp((char *)remote + 2, &client_name.sin_port, 2) &&
                  !memcmp((char *)remote + 4, &client_name.sin_addr, 4) && decode_error == 1234,
                  "decoder preserves endpoint bytes and successful caller error");
            memcpy(buffer, &bad_length, sizeof bad_length);
            decode(buffer, 0, 32, 44, &local, &local_n, &remote, &remote_n);
            CHECK(!local && !remote && !local_n && !remote_n && GetLastError() == WSAEINVAL,
                  "out-of-segment provider length clears outputs and fails explicitly");
        }
        if (client != INVALID_SOCKET) closesocket(client);
        if (accepted != INVALID_SOCKET) closesocket(accepted);
        if (listener != INVALID_SOCKET) closesocket(listener);
        if (event) CloseHandle(event);
    }
    CHECK(cleanup() == 0, "legacy cleanup ordinal balances startup");
    FreeLibrary(old); FreeLibrary(modern);
    return k32t_finish("T_WSOCK32");
}
