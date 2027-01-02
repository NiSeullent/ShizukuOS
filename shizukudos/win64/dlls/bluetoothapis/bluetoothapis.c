/* SPDX-License-Identifier: GPL-2.0-only
 * bluetoothapis.dll: the Windows Bluetooth radio and device functions, answered by BTHSVC.EXE over its port, plus
 * the two ShizukuOS calls of shzbt.h that a settings page uses.
 *
 * Provided: radio enumeration and information, device enumeration (with inquiry), device information, removal,
 * discoverability and connectability. Not provided yet: the authentication callbacks and BluetoothAuthenticateDevice
 * (pairing is started and confirmed through ShzBluetoothControl), service enumeration and SDP, and RFCOMM sockets.
 */
#include <windows.h>
#include <bluetoothapis.h>
#include <string.h>
#include "shzport.h"
#include "shzbt.h"

#ifndef DLLAPI
#define DLLAPI __declspec(dllexport)
#endif

typedef struct {
    DWORD magic;
    DWORD next;
    BLUETOOTH_DEVICE_SEARCH_PARAMS want;
    shzbt_snapshot s;
} find_t;
#define FIND_DEVICE 0x44465442u     /* 'BTFD' */
#define FIND_RADIO 0x52465442u      /* 'BTFR' */

static DWORD exchange(const shzbt_request *q, shzbt_snapshot *out)
{
    HANDLE port;
    uint32_t got = 0;
    NTSTATUS st;
    if (NtShzPortOpen(&port, SHZBT_PORT, 0) < 0) return ERROR_DEVICE_NOT_CONNECTED;    /* no service manager */
    st = shz_port_request(port, SHZBT_MSG, q, sizeof *q, out, sizeof *out, &got, 5000);
    CloseHandle(port);
    if (st < 0 || got != sizeof *out || out->size != sizeof *out || out->protocol != SHZBT_PROTOCOL ||
        out->count > SHZBT_DEVICES)
        return ERROR_DEVICE_NOT_CONNECTED;
    return ERROR_SUCCESS;
}

DLLAPI DWORD WINAPI ShzBluetoothSnapshot(shzbt_snapshot *out)
{
    shzbt_request q;
    if (!out) return ERROR_INVALID_PARAMETER;
    memset(&q, 0, sizeof q);
    q.size = sizeof q; q.protocol = SHZBT_PROTOCOL; q.op = SHZBT_OP_SNAPSHOT;
    return exchange(&q, out);
}

DLLAPI DWORD WINAPI ShzBluetoothFile(shzbt_file_request *q, shzbt_file_reply *out)
{
    HANDLE port;
    uint32_t got = 0;
    NTSTATUS st;
    if (!q || !out) return ERROR_INVALID_PARAMETER;
    q->size = sizeof *q;
    q->protocol = SHZBT_PROTOCOL;
    if (NtShzPortOpen(&port, SHZBT_PORT, 0) < 0) return ERROR_DEVICE_NOT_CONNECTED;
    st = shz_port_request(port, SHZBT_FILE_MSG, q, sizeof *q, out, sizeof *out, &got, 5000);
    CloseHandle(port);
    if (st < 0 || got != sizeof *out || out->size != sizeof *out || out->protocol != SHZBT_PROTOCOL ||
        out->length > SHZBT_FILE_CHUNK)
        return ERROR_DEVICE_NOT_CONNECTED;
    out->name[SHZBT_FILE_NAME - 1] = 0;
    return ERROR_SUCCESS;
}

static DWORD error_of(int status)
{
    switch (status) {
    case 0: return ERROR_SUCCESS;
    case -1: return ERROR_INVALID_PARAMETER;
    case -2: return ERROR_BUSY;
    case -3: return ERROR_NOT_FOUND;
    case -4: return ERROR_NOT_READY;
    case -5: return ERROR_TIMEOUT;
    case -6: return ERROR_NOT_AUTHENTICATED;
    case -8: return ERROR_OUTOFMEMORY;
    case -10: return ERROR_NOT_SUPPORTED;
    default: return ERROR_GEN_FAILURE;
    }
}

DLLAPI DWORD WINAPI ShzBluetoothControl(uint32_t op, const uint8_t address[6], uint8_t address_type, uint32_t arg,
                                        uint32_t serial, uint32_t passkey, shzbt_snapshot *out)
{
    shzbt_request q;
    shzbt_snapshot *s = out;
    DWORD err;
    memset(&q, 0, sizeof q);
    q.size = sizeof q; q.protocol = SHZBT_PROTOCOL; q.op = op; q.arg = arg; q.serial = serial; q.passkey = passkey;
    q.address_type = address_type;
    if (address) memcpy(q.address, address, 6);
    if (!s) s = HeapAlloc(GetProcessHeap(), 0, sizeof *s);
    if (!s) return ERROR_OUTOFMEMORY;
    err = exchange(&q, s);
    if (!err) err = error_of(s->status);
    if (s != out) HeapFree(GetProcessHeap(), 0, s);
    return err;
}

static void wide_name(const char *utf8, WCHAR *out, int chars)
{
    if (MultiByteToWideChar(CP_UTF8, 0, utf8, -1, out, chars) <= 0) out[0] = 0;
    out[chars - 1] = 0;
}

/* A snapshot with a usable radio, or an error. */
static DWORD radio(shzbt_snapshot *s)
{
    const DWORD err = ShzBluetoothSnapshot(s);
    if (err) return err;
    return s->present && s->state == SHZBT_STATE_ON ? ERROR_SUCCESS : ERROR_DEVICE_NOT_CONNECTED;
}

static DWORD radio_status(shzbt_snapshot **out)
{
    shzbt_snapshot *s = HeapAlloc(GetProcessHeap(), 0, sizeof *s);
    DWORD err;
    if (!s) return ERROR_OUTOFMEMORY;
    err = radio(s);
    if (err) { HeapFree(GetProcessHeap(), 0, s); s = 0; }
    *out = s;
    return err;
}

/* ------------------------------------------------------------------------------------------------------ radios --- */

DLLAPI HBLUETOOTH_RADIO_FIND WINAPI BluetoothFindFirstRadio(BLUETOOTH_FIND_RADIO_PARAMS *params, HANDLE *out)
{
    shzbt_snapshot *s = 0;
    find_t *f;
    HANDLE h;
    if (!params || params->dwSize != sizeof *params || !out) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    if (radio_status(&s)) { SetLastError(ERROR_NO_MORE_ITEMS); return 0; }
    HeapFree(GetProcessHeap(), 0, s);
    f = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *f);
    h = CreateEventW(0, TRUE, FALSE, 0);        /* the radio handle: programs close it with CloseHandle */
    if (!f || !h) {
        if (f) HeapFree(GetProcessHeap(), 0, f);
        if (h) CloseHandle(h);
        SetLastError(ERROR_OUTOFMEMORY);
        return 0;
    }
    f->magic = FIND_RADIO;
    *out = h;
    return (HBLUETOOTH_RADIO_FIND)f;
}

DLLAPI BOOL WINAPI BluetoothFindNextRadio(HBLUETOOTH_RADIO_FIND find, HANDLE *out)
{
    (void)out;
    SetLastError(find && ((find_t *)find)->magic == FIND_RADIO ? ERROR_NO_MORE_ITEMS : ERROR_INVALID_HANDLE);
    return FALSE;
}

DLLAPI BOOL WINAPI BluetoothFindRadioClose(HBLUETOOTH_RADIO_FIND find)
{
    if (!find || ((find_t *)find)->magic != FIND_RADIO) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    ((find_t *)find)->magic = 0;
    HeapFree(GetProcessHeap(), 0, find);
    return TRUE;
}

DLLAPI DWORD WINAPI BluetoothGetRadioInfo(HANDLE hradio, PBLUETOOTH_RADIO_INFO info)
{
    shzbt_snapshot *s = 0;
    DWORD err;
    if (!hradio || !info) return ERROR_INVALID_PARAMETER;
    if (info->dwSize != sizeof *info) return ERROR_REVISION_MISMATCH;
    err = radio_status(&s);
    if (err) return err;
    memset(&info->address, 0, sizeof info->address);
    memcpy(info->address.rgBytes, s->address, 6);
    wide_name(s->name, info->szName, BLUETOOTH_MAX_NAME_SIZE);
    info->ulClassofDevice = 0x000104;           /* computer, desktop */
    info->lmpSubversion = 0;
    info->manufacturer = s->manufacturer;
    HeapFree(GetProcessHeap(), 0, s);
    return ERROR_SUCCESS;
}

static BOOL radio_flag(int discoverable)
{
    shzbt_snapshot *s = 0;
    BOOL value;
    if (radio_status(&s)) return FALSE;
    value = discoverable ? s->discoverable : TRUE;     /* a powered radio accepts bonded devices */
    HeapFree(GetProcessHeap(), 0, s);
    return value;
}

DLLAPI BOOL WINAPI BluetoothIsDiscoverable(HANDLE hradio) { (void)hradio; return radio_flag(1); }
DLLAPI BOOL WINAPI BluetoothIsConnectable(HANDLE hradio) { (void)hradio; return radio_flag(0); }

DLLAPI BOOL WINAPI BluetoothEnableDiscovery(HANDLE hradio, BOOL on)
{
    const DWORD err = ShzBluetoothControl(SHZBT_OP_DISCOVERABLE, 0, 0, on != 0, 0, 0, 0);
    (void)hradio;
    if (err) SetLastError(err);
    return !err;
}

DLLAPI BOOL WINAPI BluetoothEnableIncomingConnections(HANDLE hradio, BOOL on)
{
    (void)hradio;
    /* Bonded devices can always connect while the radio is on; turning that off alone is not supported. */
    if (on) return radio_flag(0);
    SetLastError(ERROR_NOT_SUPPORTED);
    return FALSE;
}

/* ----------------------------------------------------------------------------------------------------- devices --- */

static void device_info(const shzbt_device *d, BLUETOOTH_DEVICE_INFO *info)
{
    const DWORD size = info->dwSize;
    memset(info, 0, size);
    info->dwSize = size;
    memcpy(info->Address.rgBytes, d->address, 6);
    info->ulClassofDevice = d->class_of_device;
    info->fConnected = (d->flags & SHZBT_CONNECTED) != 0;
    info->fRemembered = (d->flags & SHZBT_PAIRED) != 0;
    info->fAuthenticated = (d->flags & SHZBT_PAIRED) != 0;
    wide_name(d->name, info->szName, BLUETOOTH_MAX_NAME_SIZE);
}

static int wanted(const BLUETOOTH_DEVICE_SEARCH_PARAMS *w, const shzbt_device *d)
{
    if (w->fReturnConnected && (d->flags & SHZBT_CONNECTED)) return 1;
    if (w->fReturnAuthenticated && (d->flags & SHZBT_PAIRED)) return 1;
    if (w->fReturnRemembered && (d->flags & SHZBT_PAIRED)) return 1;
    return w->fReturnUnknown && !(d->flags & SHZBT_PAIRED);
}

static BOOL next_device(find_t *f, BLUETOOTH_DEVICE_INFO *info)
{
    while (f->next < f->s.count) {
        const shzbt_device *d = &f->s.device[f->next++];
        if (!wanted(&f->want, d)) continue;
        device_info(d, info);
        return TRUE;
    }
    SetLastError(ERROR_NO_MORE_ITEMS);
    return FALSE;
}

DLLAPI HBLUETOOTH_DEVICE_FIND WINAPI BluetoothFindFirstDevice(BLUETOOTH_DEVICE_SEARCH_PARAMS *params,
                                                             BLUETOOTH_DEVICE_INFO *info)
{
    find_t *f;
    DWORD err;
    if (!params || !info) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    if (params->dwSize != sizeof *params || info->dwSize != sizeof *info) {
        SetLastError(ERROR_REVISION_MISMATCH);
        return 0;
    }
    if (params->fIssueInquiry && params->cTimeoutMultiplier > 48) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    f = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *f);
    if (!f) { SetLastError(ERROR_OUTOFMEMORY); return 0; }
    f->magic = FIND_DEVICE;
    f->want = *params;
    if (params->fIssueInquiry && !ShzBluetoothControl(SHZBT_OP_SCAN, 0, 0, 1, 0, 0, 0)) {
        Sleep(params->cTimeoutMultiplier * 1280u);
        ShzBluetoothControl(SHZBT_OP_SCAN, 0, 0, 0, 0, 0, 0);
    }
    err = radio(&f->s);
    if (err || !next_device(f, info)) {
        HeapFree(GetProcessHeap(), 0, f);
        SetLastError(ERROR_NO_MORE_ITEMS);
        return 0;
    }
    return (HBLUETOOTH_DEVICE_FIND)f;
}

DLLAPI BOOL WINAPI BluetoothFindNextDevice(HBLUETOOTH_DEVICE_FIND find, BLUETOOTH_DEVICE_INFO *info)
{
    find_t *f = (find_t *)find;
    if (!f || f->magic != FIND_DEVICE) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    if (!info || info->dwSize != sizeof *info) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    return next_device(f, info);
}

DLLAPI BOOL WINAPI BluetoothFindDeviceClose(HBLUETOOTH_DEVICE_FIND find)
{
    if (!find || ((find_t *)find)->magic != FIND_DEVICE) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    ((find_t *)find)->magic = 0;
    HeapFree(GetProcessHeap(), 0, find);
    return TRUE;
}

static const shzbt_device *lookup(const shzbt_snapshot *s, const BYTE address[6])
{
    DWORD i;
    for (i = 0; i < s->count; ++i) if (!memcmp(s->device[i].address, address, 6)) return &s->device[i];
    return 0;
}

DLLAPI DWORD WINAPI BluetoothGetDeviceInfo(HANDLE hradio, BLUETOOTH_DEVICE_INFO *info)
{
    shzbt_snapshot *s = 0;
    const shzbt_device *d;
    DWORD err;
    (void)hradio;
    if (!info) return ERROR_INVALID_PARAMETER;
    if (info->dwSize != sizeof *info) return ERROR_REVISION_MISMATCH;
    err = radio_status(&s);
    if (err) return err;
    d = lookup(s, info->Address.rgBytes);
    if (d) device_info(d, info);
    else err = ERROR_NOT_FOUND;
    HeapFree(GetProcessHeap(), 0, s);
    return err;
}

DLLAPI DWORD WINAPI BluetoothRemoveDevice(BLUETOOTH_ADDRESS *address)
{
    shzbt_snapshot *s = 0;
    const shzbt_device *d;
    DWORD err;
    if (!address) return ERROR_INVALID_PARAMETER;
    err = radio_status(&s);
    if (err) return ERROR_NOT_FOUND;
    d = lookup(s, address->rgBytes);
    err = d && (d->flags & SHZBT_PAIRED)
        ? ShzBluetoothControl(SHZBT_OP_FORGET, d->address, d->address_type, 0, 0, 0, 0) : ERROR_NOT_FOUND;
    HeapFree(GetProcessHeap(), 0, s);
    return err;
}

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance; (void)reason; (void)reserved;
    return TRUE;
}
