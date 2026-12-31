/* SPDX-License-Identifier: GPL-2.0-only
 * wlanapi.dll - the Windows WLAN API subset of ShizukuOS, a client of the WLAN service (win64/apps/shzwlan).
 *
 * One Wi-Fi interface with a fixed GUID, infrastructure networks only, open / WPA2-Personal / WPA3-Personal.
 *   WlanOpenHandle WlanCloseHandle WlanEnumInterfaces WlanScan WlanGetAvailableNetworkList
 *   WlanGetProfileList WlanSetProfile WlanGetProfile WlanDeleteProfile WlanSetProfilePosition
 *   WlanConnect WlanDisconnect WlanQueryInterface WlanSetInterface
 *   WlanRegisterNotification WlanReasonCodeToString WlanAllocateMemory WlanFreeMemory
 * Every call is one request and one reply on the service's port, shz.wlan. Without a radio or without the service the
 * calls fail with ERROR_SERVICE_NOT_ACTIVE; sandboxed programs get ERROR_ACCESS_DENIED. WlanGetProfile never returns key material. See docs/WLAN_API.md. */
#include <windows.h>
#include <string.h>
#include <wlanapi.h>
#include "shzport.h"
#include "../../../abi/shz_wlan.h"
#include "wlan_ipc.h"
#include "wlan_reason.h"

#define DLLAPI __declspec(dllexport)

long NtShzWlan(ULONG op, void *buffer, ULONG length, ULONG *returned);

#define AUTH_OPEN 1
#define AUTH_RSNA_PSK 7
#define AUTH_WPA3_SAE 9                  /* DOT11_AUTH_ALGO_WPA3_SAE, newer than mingw's windot11.h */
#define CIPHER_NONE 0
#define CIPHER_CCMP 4
#define NET_CONNECTED 1u
#define NET_HAS_PROFILE 2u
#define NET_FLAG_CONNECTED 1u          /* WLAN_AVAILABLE_NETWORK_CONNECTED */
#define NET_FLAG_HAS_PROFILE 2u        /* WLAN_AVAILABLE_NETWORK_HAS_PROFILE */
#define ST_NAME_NOT_FOUND ((NTSTATUS)0xC0000034)
#define ST_DENIED ((NTSTATUS)0xC0000022)
#define CLIENTS 64
#define XML_MAX 8192

static const GUID interface_guid = { 0x7a5c1f2e, 0x5a31, 0x4b8e, { 0x9d, 0x10, 0x53, 0x48, 0x5a, 0x57, 0x4c, 0x41 } };

typedef struct {
    HANDLE port, thread;                 /* the receive right of this listener's notification port */
    DWORD thread_id;
    volatile LONG stop, refs;
    WLAN_NOTIFICATION_CALLBACK callback;
    void *context;
    DWORD source;
} listener;

typedef struct {
    int used;
    unsigned generation;
    listener *listen;
} client;

static CRITICAL_SECTION lock;
static client clients[CLIENTS];

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance;
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) InitializeCriticalSection(&lock);
    return TRUE;
}

static void *alloc(SIZE_T n) { return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n ? n : 1); }
static void release(void *p) { if (p) HeapFree(GetProcessHeap(), 0, p); }
static void wipe(void *p, size_t n) { volatile unsigned char *v = p; while (n--) *v++ = 0; }

DLLAPI PVOID WINAPI WlanAllocateMemory(DWORD size) { return alloc(size); }
DLLAPI VOID WINAPI WlanFreeMemory(PVOID p) { release(p); }

/* ------------------------------------------------------------------ handles: (generation << 8 | slot + 1) */
static client *lookup(HANDLE h)
{
    const ULONG_PTR v = (ULONG_PTR)h;
    const unsigned slot = (unsigned)(v & 0xff);
    if (!slot || slot > CLIENTS) return 0;
    if (!clients[slot - 1].used || clients[slot - 1].generation != (unsigned)(v >> 8)) return 0;
    return &clients[slot - 1];
}

static DWORD check(HANDLE h)
{
    client *c;
    EnterCriticalSection(&lock);
    c = lookup(h);
    LeaveCriticalSection(&lock);
    return c ? ERROR_SUCCESS : ERROR_INVALID_HANDLE;
}

static DWORD check_interface(HANDLE h, const GUID *guid)
{
    const DWORD r = check(h);
    if (r) return r;
    if (!guid) return ERROR_INVALID_PARAMETER;
    return memcmp(guid, &interface_guid, sizeof *guid) ? ERROR_NOT_FOUND : ERROR_SUCCESS;
}

/* ------------------------------------------------------------------ the port */
/* One request. *response receives the payload (caller frees; a NUL follows it). `give`: a handle sent along. */
static DWORD transact(uint32_t op, uint32_t arg, const void *in, uint32_t inlen, HANDLE give, uint8_t **response,
                      uint32_t *len, uint32_t *reason)
{
    shz_wlan_info info;
    ULONG returned = 0;
    shz_port_msg q, a;
    LARGE_INTEGER timeout;
    HANDLE port;
    uint8_t *buf;
    wlipc_hdr h;
    NTSTATUS st;
    DWORD r = ERROR_SERVICE_NOT_ACTIVE;
    if (inlen > WLIPC_MAX - sizeof h) return ERROR_INVALID_PARAMETER;
    if (NtShzWlan(SHZ_WLAN_OP_INFO, &info, sizeof info, &returned)) return ERROR_SERVICE_NOT_ACTIVE;   /* no radio */
    st = NtShzPortOpen(&port, WLIPC_PORT, 0);
    if (st < 0) return st == ST_DENIED ? ERROR_ACCESS_DENIED : ERROR_SERVICE_NOT_ACTIVE;
    buf = alloc(WLIPC_MAX + 1);
    if (!buf) { CloseHandle(port); return ERROR_NOT_ENOUGH_MEMORY; }
    h.magic = WLIPC_MAGIC;
    h.op = op;
    h.length = inlen;
    h.arg = arg;
    memcpy(buf, &h, sizeof h);
    if (inlen) memcpy(buf + sizeof h, in, inlen);
    memset(&q, 0, sizeof q);
    memset(&a, 0, sizeof a);
    q.size = a.size = sizeof q;
    q.type = op;
    q.data = (uint64_t)(uintptr_t)buf;
    q.data_length = (uint32_t)(sizeof h + inlen);
    if (give) { q.handles[0] = (uint64_t)(uintptr_t)give; q.handle_count = 1; }
    a.data = (uint64_t)(uintptr_t)buf;
    a.data_capacity = WLIPC_MAX;
    timeout.QuadPart = -(LONGLONG)WLIPC_TIMEOUT_MS * 10000;
    st = NtShzPortCall(port, &q, &a, &timeout);                 /* the request is read before the reply is written */
    CloseHandle(port);
    if (!st && a.data_length >= sizeof h) {
        memcpy(&h, buf, sizeof h);
        if (h.magic == WLIPC_MAGIC && h.length == a.data_length - sizeof h) {
            r = h.op;
            if (reason) *reason = h.arg;
            if (response && !r) {
                memmove(buf, buf + sizeof h, h.length);
                wipe(buf + h.length, sizeof h);
                buf[h.length] = 0;
                *response = buf;
                *len = h.length;
                return r;
            }
        }
    }
    wipe(buf, WLIPC_MAX);                                       /* a request may carry a passphrase */
    release(buf);
    return r;
}

static DWORD call(uint32_t op, uint32_t arg, const void *in, uint32_t inlen, uint8_t **response, uint32_t *len,
                  uint32_t *reason)
{
    return transact(op, arg, in, inlen, 0, response, len, reason);
}

/* Is the service there (starting it if need be)? */
static DWORD service_check(void)
{
    uint8_t *p = 0;
    uint32_t n = 0;
    const DWORD r = call(WLIPC_INFO, 0, 0, 0, &p, &n, 0);
    release(p);
    return r;
}

/* ------------------------------------------------------------------ strings */
static void to_wide(const char *s, WCHAR *out, int cap)
{
    if (!MultiByteToWideChar(CP_UTF8, 0, s, -1, out, cap)) out[0] = 0;
    out[cap - 1] = 0;
}

/* 0: did not fit or empty */
static int to_utf8(const WCHAR *s, char *out, int cap)
{
    const int n = WideCharToMultiByte(CP_UTF8, 0, s, -1, out, cap, 0, 0);
    if (n <= 1) { if (cap) out[0] = 0; return 0; }
    return n;
}

static void set_ssid(DOT11_SSID *d, const uint8_t *ssid, unsigned len)
{
    d->uSSIDLength = len > 32 ? 32 : len;
    memcpy(d->ucSSID, ssid, d->uSSIDLength);
}

/* ------------------------------------------------------------------ open and close */
DLLAPI DWORD WINAPI WlanOpenHandle(DWORD version, PVOID reserved, PDWORD negotiated, PHANDLE handle)
{
    DWORD r;
    unsigned i;
    if (reserved || !negotiated || !handle || !version) return ERROR_INVALID_PARAMETER;
    r = service_check();
    if (r) return r;
    EnterCriticalSection(&lock);
    for (i = 0; i < CLIENTS && clients[i].used; ++i) { }
    if (i == CLIENTS) {
        LeaveCriticalSection(&lock);
        return ERROR_REMOTE_SESSION_LIMIT_EXCEEDED;
    }
    clients[i].used = 1;
    clients[i].listen = 0;
    ++clients[i].generation;
    *handle = (HANDLE)(ULONG_PTR)((ULONG_PTR)clients[i].generation << 8 | (i + 1));
    LeaveCriticalSection(&lock);
    *negotiated = version >= 2 ? 2 : 1;
    return ERROR_SUCCESS;
}

static void listener_release(listener *l)
{
    if (InterlockedDecrement(&l->refs)) return;
    CloseHandle(l->port);
    if (l->thread) CloseHandle(l->thread);
    release(l);
}

/* No callback runs after this returns, except when called from the callback itself. */
static void listener_stop(listener *l)
{
    if (!l) return;
    InterlockedExchange(&l->stop, 1);
    if (GetCurrentThreadId() != l->thread_id) WaitForSingleObject(l->thread, INFINITE);
    listener_release(l);
}

DLLAPI DWORD WINAPI WlanCloseHandle(HANDLE handle, PVOID reserved)
{
    client *c;
    listener *l;
    if (reserved) return ERROR_INVALID_PARAMETER;
    EnterCriticalSection(&lock);
    c = lookup(handle);
    if (!c) { LeaveCriticalSection(&lock); return ERROR_INVALID_HANDLE; }
    l = c->listen;
    c->listen = 0;
    c->used = 0;
    LeaveCriticalSection(&lock);
    listener_stop(l);
    return ERROR_SUCCESS;
}

/* ------------------------------------------------------------------ interface */
static DWORD info_request(wlipc_info *out)
{
    uint8_t *p = 0;
    uint32_t n = 0;
    DWORD r = call(WLIPC_INFO, 0, 0, 0, &p, &n, 0);
    if (r) return r;
    if (n == sizeof *out) memcpy(out, p, sizeof *out); else r = ERROR_INVALID_DATA;
    release(p);
    return r;
}

DLLAPI DWORD WINAPI WlanEnumInterfaces(HANDLE handle, PVOID reserved, PWLAN_INTERFACE_INFO_LIST *list)
{
    static const char name[] = "Shizuku Wi-Fi";
    wlipc_info info;
    WLAN_INTERFACE_INFO_LIST *l;
    DWORD r = check(handle);
    char text[64];
    unsigned n = 0, k;
    if (r) return r;
    if (reserved || !list) return ERROR_INVALID_PARAMETER;
    r = info_request(&info);
    if (r) return r;
    l = alloc(sizeof *l + sizeof l->InterfaceInfo[0]);
    if (!l) return ERROR_NOT_ENOUGH_MEMORY;
    l->dwNumberOfItems = 1;
    l->InterfaceInfo[0].InterfaceGuid = interface_guid;
    for (k = 0; name[k]; ++k) text[n++] = name[k];
    text[n++] = ' ';
    text[n++] = '(';
    info.driver[sizeof info.driver - 1] = 0;
    for (k = 0; info.driver[k]; ++k) text[n++] = info.driver[k];
    text[n++] = ')';
    text[n] = 0;
    to_wide(text, l->InterfaceInfo[0].strInterfaceDescription, 256);
    l->InterfaceInfo[0].isState = (WLAN_INTERFACE_STATE)info.iface_state;
    *list = l;
    return ERROR_SUCCESS;
}

DLLAPI DWORD WINAPI WlanScan(HANDLE handle, const GUID *guid, const PDOT11_SSID ssid, const PWLAN_RAW_DATA ie,
                              PVOID reserved)
{
    wlipc_ssid s;
    DWORD r = check_interface(handle, guid);
    if (r) return r;
    if (reserved) return ERROR_INVALID_PARAMETER;
    if (ie && ie->dwDataSize) return ERROR_NOT_SUPPORTED;                  /* no extra probe request elements */
    memset(&s, 0, sizeof s);
    if (ssid) {
        if (ssid->uSSIDLength > 32) return ERROR_INVALID_PARAMETER;
        s.len = (uint8_t)ssid->uSSIDLength;
        memcpy(s.ssid, ssid->ucSSID, s.len);
    }
    return call(WLIPC_SCAN, 0, &s, sizeof s, 0, 0, 0);
}

DLLAPI DWORD WINAPI WlanGetAvailableNetworkList(HANDLE handle, const GUID *guid, DWORD flags, PVOID reserved,
                                                 PWLAN_AVAILABLE_NETWORK_LIST *list)
{
    WLAN_AVAILABLE_NETWORK_LIST *l;
    uint8_t *p = 0;
    uint32_t len = 0, n, i;
    DWORD r = check_interface(handle, guid);
    (void)flags;                                             /* the ad hoc and hidden profile flags add nothing here */
    if (r) return r;
    if (reserved || !list) return ERROR_INVALID_PARAMETER;
    r = call(WLIPC_NETWORKS, 0, 0, 0, &p, &len, 0);
    if (r) return r;
    n = len / (uint32_t)sizeof(wlipc_network);
    l = alloc(sizeof *l + n * sizeof l->Network[0]);
    if (!l) { release(p); return ERROR_NOT_ENOUGH_MEMORY; }
    l->dwNumberOfItems = n;
    for (i = 0; i < n; ++i) {
        WLAN_AVAILABLE_NETWORK *o = &l->Network[i];
        wlipc_network e;
        memcpy(&e, p + i * sizeof e, sizeof e);
        e.profile[WLIPC_NAME - 1] = 0;
        to_wide(e.profile, o->strProfileName, 256);
        set_ssid(&o->dot11Ssid, e.ssid, e.ssid_len);
        o->dot11BssType = dot11_BSS_type_infrastructure;
        o->uNumberOfBssids = e.bss_count;
        o->bNetworkConnectable = !e.reason;
        o->wlanNotConnectableReason = e.reason;
        o->uNumberOfPhyTypes = 1;
        o->dot11PhyTypes[0] = e.freq_mhz >= 5000 ? dot11_phy_type_ofdm : dot11_phy_type_erp;
        o->wlanSignalQuality = e.quality;
        o->bSecurityEnabled = e.security != 0;
        o->dot11DefaultAuthAlgorithm = (DOT11_AUTH_ALGORITHM)(e.security == 0 ? AUTH_OPEN : e.security == 2 ? AUTH_WPA3_SAE : AUTH_RSNA_PSK);
        o->dot11DefaultCipherAlgorithm = (DOT11_CIPHER_ALGORITHM)(e.security == 0 ? CIPHER_NONE : CIPHER_CCMP);
        o->dwFlags = ((e.flags & NET_CONNECTED) ? NET_FLAG_CONNECTED : 0) |
                     ((e.flags & NET_HAS_PROFILE) ? NET_FLAG_HAS_PROFILE : 0);
    }
    release(p);
    *list = l;
    return ERROR_SUCCESS;
}

/* ------------------------------------------------------------------ profiles */
DLLAPI DWORD WINAPI WlanGetProfileList(HANDLE handle, const GUID *guid, PVOID reserved, PWLAN_PROFILE_INFO_LIST *list)
{
    WLAN_PROFILE_INFO_LIST *l;
    uint8_t *p = 0;
    uint32_t len = 0, n, i;
    DWORD r = check_interface(handle, guid);
    if (r) return r;
    if (reserved || !list) return ERROR_INVALID_PARAMETER;
    r = call(WLIPC_PROFILE_LIST, 0, 0, 0, &p, &len, 0);
    if (r) return r;
    n = len / (uint32_t)sizeof(wlipc_profile_name);
    l = alloc(sizeof *l + n * sizeof l->ProfileInfo[0]);
    if (!l) { release(p); return ERROR_NOT_ENOUGH_MEMORY; }
    l->dwNumberOfItems = n;
    for (i = 0; i < n; ++i) {
        p[i * sizeof(wlipc_profile_name) + WLIPC_NAME - 1] = 0;
        to_wide((const char *)p + i * sizeof(wlipc_profile_name), l->ProfileInfo[i].strProfileName, 256);
    }
    release(p);
    *list = l;
    return ERROR_SUCCESS;
}

DLLAPI DWORD WINAPI WlanSetProfile(HANDLE handle, const GUID *guid, DWORD flags, LPCWSTR xml, LPCWSTR security,
                                    BOOL overwrite, PVOID reserved, DWORD *reason)
{
    char *utf8;
    int n;
    uint32_t why = 0;
    DWORD r = check_interface(handle, guid);
    if (r) return r;
    if (reserved || !xml || !reason) return ERROR_INVALID_PARAMETER;
    *reason = WL_REASON_SUCCESS;
    if (security || (flags & ~(DWORD)WLAN_PROFILE_USER)) return ERROR_NOT_SUPPORTED;     /* one store for all users */
    utf8 = alloc(XML_MAX + 1);
    if (!utf8) return ERROR_NOT_ENOUGH_MEMORY;
    n = to_utf8(xml, utf8, XML_MAX);
    if (!n) {
        *reason = WL_REASON_INVALID_PROFILE;
        r = ERROR_BAD_PROFILE;
    } else {
        r = call(WLIPC_PROFILE_SET, overwrite != 0, utf8, (uint32_t)n, 0, 0, &why);
        *reason = why;
    }
    wipe(utf8, XML_MAX);
    release(utf8);
    return r;
}

static DWORD name_request(uint32_t op, uint32_t arg, HANDLE handle, const GUID *guid, LPCWSTR name, uint8_t **rsp,
                          uint32_t *len)
{
    char utf8[WLIPC_NAME];
    int n;
    DWORD r = check_interface(handle, guid);
    if (r) return r;
    if (!name) return ERROR_INVALID_PARAMETER;
    n = to_utf8(name, utf8, WLIPC_NAME);
    if (!n) return ERROR_NOT_FOUND;                                       /* no profile has such a name */
    return call(op, arg, utf8, (uint32_t)n, rsp, len, 0);
}

DLLAPI DWORD WINAPI WlanGetProfile(HANDLE handle, const GUID *guid, LPCWSTR name, PVOID reserved, LPWSTR *xml,
                                    DWORD *flags, PDWORD access)
{
    uint8_t *p = 0;
    uint32_t len = 0;
    WCHAR *w;
    DWORD r;
    if (reserved || !xml) return ERROR_INVALID_PARAMETER;
    r = name_request(WLIPC_PROFILE_GET, 0, handle, guid, name, &p, &len);
    if (r) return r;
    w = alloc(((size_t)len + 1) * sizeof *w);
    if (!w) { release(p); return ERROR_NOT_ENOUGH_MEMORY; }
    to_wide((const char *)p, w, (int)len + 1);
    release(p);
    *xml = w;
    if (flags) *flags = 0;                                                /* the key is never handed out */
    if (access) *access = 0x00070023u;                                    /* read, write, execute, delete */
    return ERROR_SUCCESS;
}

DLLAPI DWORD WINAPI WlanDeleteProfile(HANDLE handle, const GUID *guid, LPCWSTR name, PVOID reserved)
{
    if (reserved) return ERROR_INVALID_PARAMETER;
    return name_request(WLIPC_PROFILE_DELETE, 0, handle, guid, name, 0, 0);
}

DLLAPI DWORD WINAPI WlanSetProfilePosition(HANDLE handle, const GUID *guid, LPCWSTR name, DWORD position, PVOID reserved)
{
    if (reserved) return ERROR_INVALID_PARAMETER;
    return name_request(WLIPC_PROFILE_POSITION, position, handle, guid, name, 0, 0);
}

/* ------------------------------------------------------------------ connections */
DLLAPI DWORD WINAPI WlanConnect(HANDLE handle, const GUID *guid, const PWLAN_CONNECTION_PARAMETERS params, PVOID reserved)
{
    wlipc_connect c;
    uint8_t *request;
    uint32_t len = sizeof c, reason = 0;
    DWORD r = check_interface(handle, guid);
    if (r) return r;
    if (reserved || !params) return ERROR_INVALID_PARAMETER;
    if (params->dot11BssType != dot11_BSS_type_infrastructure && params->dot11BssType != dot11_BSS_type_any)
        return ERROR_NOT_SUPPORTED;
    memset(&c, 0, sizeof c);
    c.mode = params->wlanConnectionMode;
    if (params->pDesiredBssidList) {
        if (params->pDesiredBssidList->uNumOfEntries > 1) return ERROR_NOT_SUPPORTED;
        if (params->pDesiredBssidList->uNumOfEntries == 1) {
            c.has_bssid = 1;
            memcpy(c.bssid, params->pDesiredBssidList->BSSIDs[0], 6);
        }
    }
    if (params->pDot11Ssid) {
        if (params->pDot11Ssid->uSSIDLength > 32) return ERROR_INVALID_PARAMETER;
        c.ssid.len = (uint8_t)params->pDot11Ssid->uSSIDLength;
        memcpy(c.ssid.ssid, params->pDot11Ssid->ucSSID, c.ssid.len);
    }
    request = alloc(sizeof c + XML_MAX);
    if (!request) return ERROR_NOT_ENOUGH_MEMORY;
    if (params->wlanConnectionMode == wlan_connection_mode_profile) {
        if (!params->strProfile || !to_utf8(params->strProfile, c.profile, WLIPC_NAME)) r = ERROR_INVALID_PARAMETER;
    } else if (params->wlanConnectionMode == wlan_connection_mode_temporary_profile) {
        const int n = params->strProfile ? to_utf8(params->strProfile, (char *)request + sizeof c, XML_MAX) : 0;
        if (!n) r = ERROR_INVALID_PARAMETER; else len += (uint32_t)n;
    } else if (params->wlanConnectionMode != wlan_connection_mode_discovery_unsecure) {
        r = ERROR_NOT_SUPPORTED;
    }
    if (!r) {
        memcpy(request, &c, sizeof c);
        r = call(WLIPC_CONNECT, 0, request, len, 0, 0, &reason);
    }
    wipe(request, sizeof c + XML_MAX);
    release(request);
    return r;
}

DLLAPI DWORD WINAPI WlanDisconnect(HANDLE handle, const GUID *guid, PVOID reserved)
{
    const DWORD r = check_interface(handle, guid);
    if (r) return r;
    if (reserved) return ERROR_INVALID_PARAMETER;
    return call(WLIPC_DISCONNECT, 0, 0, 0, 0, 0, 0);
}

static DWORD connection_request(wlipc_connection *out)
{
    uint8_t *p = 0;
    uint32_t n = 0;
    DWORD r = call(WLIPC_QUERY_CONNECTION, 0, 0, 0, &p, &n, 0);
    if (r) return r;
    if (n == sizeof *out) memcpy(out, p, sizeof *out); else r = ERROR_INVALID_DATA;
    out->profile[WLIPC_NAME - 1] = 0;
    release(p);
    return r;
}

DLLAPI DWORD WINAPI WlanQueryInterface(HANDLE handle, const GUID *guid, WLAN_INTF_OPCODE op, PVOID reserved, PDWORD size,
                                        PVOID *data, PWLAN_OPCODE_VALUE_TYPE type)
{
    wlipc_connection c;
    wlipc_info info;
    WLAN_OPCODE_VALUE_TYPE value = wlan_opcode_value_type_query_only;
    DWORD r = check_interface(handle, guid), n;
    void *out;
    if (r) return r;
    if (reserved || !size || !data) return ERROR_INVALID_PARAMETER;
    switch ((int)op) {
    case wlan_intf_opcode_autoconf_enabled:
        r = info_request(&info);
        if (r) return r;
        n = sizeof(BOOL);
        if (!(out = alloc(n))) return ERROR_NOT_ENOUGH_MEMORY;
        *(BOOL *)out = info.autoconf;
        value = wlan_opcode_value_type_set_by_user;
        break;
    case wlan_intf_opcode_interface_state:
        r = info_request(&info);
        if (r) return r;
        n = sizeof(WLAN_INTERFACE_STATE);
        if (!(out = alloc(n))) return ERROR_NOT_ENOUGH_MEMORY;
        *(WLAN_INTERFACE_STATE *)out = (WLAN_INTERFACE_STATE)info.iface_state;
        break;
    case wlan_intf_opcode_radio_state: {
        WLAN_RADIO_STATE *s;
        r = info_request(&info);
        if (r) return r;
        n = sizeof *s;
        if (!(out = alloc(n))) return ERROR_NOT_ENOUGH_MEMORY;
        s = out;
        s->dwNumberOfPhys = 1;
        s->PhyRadioState[0].dot11SoftwareRadioState = info.radio_on ? dot11_radio_state_on : dot11_radio_state_off;
        s->PhyRadioState[0].dot11HardwareRadioState = dot11_radio_state_on;
        value = wlan_opcode_value_type_set_by_user;
        break;
    }
    case wlan_intf_opcode_bss_type:
        n = sizeof(DOT11_BSS_TYPE);
        if (!(out = alloc(n))) return ERROR_NOT_ENOUGH_MEMORY;
        *(DOT11_BSS_TYPE *)out = dot11_BSS_type_infrastructure;
        break;
    case wlan_intf_opcode_current_connection: {
        WLAN_CONNECTION_ATTRIBUTES *a;
        r = connection_request(&c);
        if (r) return r;
        if (c.iface_state == wlan_interface_state_disconnected) return ERROR_INVALID_STATE;
        n = sizeof *a;
        if (!(out = alloc(n))) return ERROR_NOT_ENOUGH_MEMORY;
        a = out;
        a->isState = (WLAN_INTERFACE_STATE)c.iface_state;
        a->wlanConnectionMode = (WLAN_CONNECTION_MODE)c.mode;
        to_wide(c.profile, a->strProfileName, 256);
        set_ssid(&a->wlanAssociationAttributes.dot11Ssid, c.ssid.ssid, c.ssid.len);
        a->wlanAssociationAttributes.dot11BssType = dot11_BSS_type_infrastructure;
        memcpy(a->wlanAssociationAttributes.dot11Bssid, c.bssid, 6);
        a->wlanAssociationAttributes.dot11PhyType = c.freq_mhz >= 5000 ? dot11_phy_type_ofdm : dot11_phy_type_erp;
        a->wlanAssociationAttributes.wlanSignalQuality = c.quality;
        a->wlanSecurityAttributes.bSecurityEnabled = c.security != 0;
        a->wlanSecurityAttributes.dot11AuthAlgorithm =
            (DOT11_AUTH_ALGORITHM)(c.security == 0 ? AUTH_OPEN : c.security == 2 ? AUTH_WPA3_SAE : AUTH_RSNA_PSK);
        a->wlanSecurityAttributes.dot11CipherAlgorithm = (DOT11_CIPHER_ALGORITHM)(c.security == 0 ? CIPHER_NONE : CIPHER_CCMP);
        break;
    }
    case wlan_intf_opcode_rssi:
    case wlan_intf_opcode_channel_number: {
        r = connection_request(&c);
        if (r) return r;
        if (c.iface_state != wlan_interface_state_connected) return ERROR_INVALID_STATE;
        n = sizeof(ULONG);
        if (!(out = alloc(n))) return ERROR_NOT_ENOUGH_MEMORY;
        if ((int)op == wlan_intf_opcode_rssi)
            *(LONG *)out = c.rssi;
        else
            *(ULONG *)out = c.freq_mhz == 2484 ? 14 : c.freq_mhz < 3000 ? (c.freq_mhz - 2407) / 5 : (c.freq_mhz - 5000) / 5;
        break;
    }
    default:
        return ERROR_NOT_SUPPORTED;
    }
    *data = out;
    *size = n;
    if (type) *type = value;
    return ERROR_SUCCESS;
}

DLLAPI DWORD WINAPI WlanSetInterface(HANDLE handle, const GUID *guid, WLAN_INTF_OPCODE op, DWORD size, const PVOID data,
                                      PVOID reserved)
{
    const DWORD r = check_interface(handle, guid);
    if (r) return r;
    if (reserved || !data) return ERROR_INVALID_PARAMETER;
    switch ((int)op) {
    case wlan_intf_opcode_radio_state: {
        const WLAN_PHY_RADIO_STATE *s = data;
        if (size != sizeof *s || s->dwPhyIndex ||
            (s->dot11SoftwareRadioState != dot11_radio_state_on && s->dot11SoftwareRadioState != dot11_radio_state_off))
            return ERROR_INVALID_PARAMETER;
        return call(WLIPC_RADIO_SET, s->dot11SoftwareRadioState == dot11_radio_state_on, 0, 0, 0, 0, 0);
    }
    case wlan_intf_opcode_autoconf_enabled:
        if (size != sizeof(BOOL)) return ERROR_INVALID_PARAMETER;
        return call(WLIPC_AUTOCONF_SET, *(const BOOL *)data != 0, 0, 0, 0, 0, 0);
    default:
        return ERROR_NOT_SUPPORTED;
    }
}

/* ------------------------------------------------------------------ notifications */
static void deliver(listener *l, const wlipc_notify *n)
{
    WLAN_NOTIFICATION_DATA d;
    WLAN_CONNECTION_NOTIFICATION_DATA c;
    WLAN_PHY_RADIO_STATE radio;
    WLAN_REASON_CODE reason = n->reason;
    char profile[WLIPC_NAME];
    if (!(n->source & l->source) || !l->callback) return;
    memset(&d, 0, sizeof d);
    d.NotificationSource = n->source;
    d.NotificationCode = n->code;
    d.InterfaceGuid = interface_guid;
    if (n->source == WLAN_NOTIFICATION_SOURCE_ACM) {
        if (n->code == wlan_notification_acm_connection_start || n->code == wlan_notification_acm_connection_complete ||
            n->code == wlan_notification_acm_connection_attempt_fail || n->code == wlan_notification_acm_disconnecting ||
            n->code == wlan_notification_acm_disconnected) {
            memset(&c, 0, sizeof c);
            c.wlanConnectionMode = (WLAN_CONNECTION_MODE)n->mode;
            memcpy(profile, n->profile, WLIPC_NAME);
            profile[WLIPC_NAME - 1] = 0;
            to_wide(profile, c.strProfileName, WLAN_MAX_NAME_LENGTH);
            set_ssid(&c.dot11Ssid, n->ssid.ssid, n->ssid.len);
            c.dot11BssType = dot11_BSS_type_infrastructure;
            c.bSecurityEnabled = n->secure;
            c.wlanReasonCode = n->reason;
            d.pData = &c;
            d.dwDataSize = sizeof c;
        } else if (n->code == wlan_notification_acm_scan_fail) {
            d.pData = &reason;
            d.dwDataSize = sizeof reason;
        }
    } else if (n->source == WLAN_NOTIFICATION_SOURCE_MSM) {
        wlipc_info info;
        memset(&radio, 0, sizeof radio);
        radio.dot11SoftwareRadioState = info_request(&info) ? dot11_radio_state_unknown
                                        : info.radio_on ? dot11_radio_state_on : dot11_radio_state_off;
        radio.dot11HardwareRadioState = dot11_radio_state_on;
        d.pData = &radio;
        d.dwDataSize = sizeof radio;
    }
    l->callback(&d, l->context);
}

static DWORD WINAPI listen_thread(LPVOID arg)
{
    listener *l = arg;
    while (!l->stop) {
        wlipc_notify n;
        shz_port_msg m;
        LARGE_INTEGER wait;
        uint32_t i;
        memset(&m, 0, sizeof m);
        m.size = sizeof m;
        m.data = (uint64_t)(uintptr_t)&n;
        m.data_capacity = sizeof n;
        wait.QuadPart = -1000000;                               /* 100 ms, to see `stop` */
        if (WaitForSingleObject(l->port, 100) != WAIT_OBJECT_0) continue;
        wait.QuadPart = 0;
        if (NtShzPortReceive(l->port, &m, &wait) != 0) continue;
        for (i = 0; i < m.handle_count; ++i) CloseHandle((HANDLE)(uintptr_t)m.handles[i]);
        if (m.reply) CloseHandle((HANDLE)(uintptr_t)m.reply);
        else if (!l->stop && m.type == WLIPC_NOTIFY && m.data_length == sizeof n) deliver(l, &n);
    }
    listener_release(l);
    return 0;
}

DLLAPI DWORD WINAPI WlanRegisterNotification(HANDLE handle, DWORD source, BOOL ignore_duplicate,
                                              WLAN_NOTIFICATION_CALLBACK callback, PVOID context, PVOID reserved,
                                              PDWORD previous)
{
    client *c;
    listener *l = 0, *old = 0;
    DWORD r = check(handle);
    (void)ignore_duplicate;                                  /* every event is delivered once anyway */
    if (r) return r;
    if (reserved) return ERROR_INVALID_PARAMETER;
    if (source != WLAN_NOTIFICATION_SOURCE_NONE) {
        if (!callback) return ERROR_INVALID_PARAMETER;
        if (!(l = alloc(sizeof *l))) return ERROR_NOT_ENOUGH_MEMORY;
        {
            HANDLE send = 0;
            /* subscribed before this call returns: nothing that follows is missed */
            if (NtShzPortCreate(&l->port, 0, &send, 0) < 0) { release(l); return ERROR_NOT_ENOUGH_MEMORY; }
            r = transact(WLIPC_SUBSCRIBE, 0, 0, 0, send, 0, 0, 0);
            CloseHandle(send);
        }
        if (r) { CloseHandle(l->port); release(l); return r; }
        l->callback = callback;
        l->context = context;
        l->source = source;
        l->refs = 2;                                         /* the handle and the thread */
        l->thread = CreateThread(0, 0, listen_thread, l, CREATE_SUSPENDED, &l->thread_id);
        if (!l->thread) { CloseHandle(l->port); release(l); return ERROR_NOT_ENOUGH_MEMORY; }
    }
    EnterCriticalSection(&lock);
    c = lookup(handle);
    if (c) {
        old = c->listen;
        c->listen = l;
    }
    LeaveCriticalSection(&lock);
    if (previous) *previous = old ? old->source : WLAN_NOTIFICATION_SOURCE_NONE;
    if (l) ResumeThread(l->thread);
    listener_stop(old);
    if (!c) { listener_stop(l); return ERROR_INVALID_HANDLE; }
    return ERROR_SUCCESS;
}

/* ------------------------------------------------------------------ reason codes */
DLLAPI DWORD WINAPI WlanReasonCodeToString(DWORD code, DWORD size, PWCHAR text, PVOID reserved)
{
    static const struct { DWORD code; const char *text; } table[] = {
        { WL_REASON_SUCCESS, "The operation was successful." },
        { WL_REASON_UNKNOWN, "Unknown reason." },
        { WL_REASON_NETWORK_NOT_COMPATIBLE, "The network is not compatible: its security is not supported." },
        { WL_REASON_PROFILE_NOT_COMPATIBLE, "The profile is not compatible with this system or with the network." },
        { WL_REASON_NO_AUTO_CONNECTION, "The profile does not allow automatic connection." },
        { WL_REASON_NETWORK_NOT_AVAILABLE, "The network is not available." },
        { WL_REASON_KEY_MISMATCH, "The key does not match." },
        { WL_REASON_ASSOCIATION_FAILURE, "The access point refused the association." },
        { WL_REASON_ASSOCIATION_TIMEOUT, "The access point did not answer in time." },
        { WL_REASON_SECURITY_FAILURE, "The security handshake failed." },
        { WL_REASON_SECURITY_TIMEOUT, "The security handshake timed out." },
        { WL_REASON_DRIVER_DISCONNECTED, "The connection was lost." },
        { WL_REASON_DRIVER_OPERATION_FAILURE, "The wireless driver failed an operation." },
        { WL_REASON_PSK_MISMATCH_SUSPECTED, "The network security key is probably wrong." },
        { WL_REASON_INVALID_PROFILE, "The profile is not valid." },
    };
    const char *s = "Unknown reason.";
    unsigned i, k;
    if (reserved || !size || !text) return ERROR_INVALID_PARAMETER;
    for (i = 0; i < sizeof table / sizeof *table; ++i)
        if (table[i].code == code) s = table[i].text;
    for (k = 0; s[k] && k + 1 < size; ++k) text[k] = (WCHAR)(unsigned char)s[k];
    text[k] = 0;
    return ERROR_SUCCESS;
}
