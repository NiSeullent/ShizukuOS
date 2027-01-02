/* SPDX-License-Identifier: GPL-2.0-only
 * The "A" forms and the few cfgmgr32 calls that programs import from setupapi.dll, built only on the public wide
 * functions of setupapi_catalog.c, so they report the same registered devices and nothing else.
 */
#define _SETUPAPI_
#include "nt.h"
#include <windows.h>
#include <setupapi.h>
#include <string.h>

#define CR_SUCCESS              0x00u
#define CR_INVALID_POINTER      0x03u
#define CR_INVALID_FLAG         0x04u
#define CR_INVALID_DEVNODE      0x05u
#define CR_NO_SUCH_DEVNODE      0x0du
#define CR_FAILURE              0x13u
#define CR_BUFFER_SMALL         0x1au

static const DEVPROPKEY instance_key = {{0x78c34fc8,0x104a,0x4aca,{0x9e,0xa4,0x52,0x4d,0x52,0x99,0x6e,0x57}}, 256};
#define DEVICE_KEY(pid) {{0xa45c254e,0xdf1c,0x4efd,{0x80,0x20,0x67,0xd1,0x46,0xa8,0x50,0xe0}}, pid}

static BOOL failure(DWORD error) { SetLastError(error); return FALSE; }

static int narrow(const WCHAR *from, int chars, char *to, int size)
{
    return WideCharToMultiByte(CP_ACP, 0, from, chars, to, size, NULL, NULL);
}

DLLAPI HDEVINFO WINAPI SetupDiGetClassDevsA(const GUID *guid, PCSTR enumerator, HWND parent, DWORD flags)
{
    WCHAR wide[260];
    if (enumerator && !MultiByteToWideChar(CP_ACP, 0, enumerator, -1, wide, 260)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    return SetupDiGetClassDevsW(guid, enumerator ? wide : NULL, parent, flags);
}

DLLAPI BOOL WINAPI SetupDiGetDeviceInterfaceDetailA(HDEVINFO handle, PSP_DEVICE_INTERFACE_DATA data,
    PSP_DEVICE_INTERFACE_DETAIL_DATA_A detail, DWORD size, PDWORD required, PSP_DEVINFO_DATA device)
{
    union { SP_DEVICE_INTERFACE_DETAIL_DATA_W w; BYTE room[sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W) + 320 * sizeof(WCHAR)]; } wide;
    DWORD need;
    int bytes;
    if ((!detail && size) || (detail && (size < sizeof *detail || detail->cbSize != sizeof *detail)))
        return failure(ERROR_INVALID_USER_BUFFER);
    wide.w.cbSize = sizeof wide.w;
    if (!SetupDiGetDeviceInterfaceDetailW(handle, data, &wide.w, sizeof wide, NULL, device)) return FALSE;
    bytes = narrow(wide.w.DevicePath, -1, NULL, 0);
    need = (DWORD)offsetof(SP_DEVICE_INTERFACE_DETAIL_DATA_A, DevicePath) + (DWORD)bytes;
    if (required) *required = need;
    if (!detail || size < need) return failure(ERROR_INSUFFICIENT_BUFFER);
    narrow(wide.w.DevicePath, -1, detail->DevicePath, bytes);
    return TRUE;
}

/* The SPDRP_ registry property as the matching device property key. */
static int property_key(DWORD property, DEVPROPKEY *key)
{
    static const struct { DWORD spdrp, pid; } map[] = {
        {SPDRP_DEVICEDESC, 2}, {SPDRP_HARDWAREID, 3}, {SPDRP_COMPATIBLEIDS, 4}, {SPDRP_SERVICE, 6},
        {SPDRP_CLASS, 9}, {SPDRP_CLASSGUID, 10}, {SPDRP_DRIVER, 11}, {SPDRP_MFG, 13}, {SPDRP_FRIENDLYNAME, 14},
    };
    unsigned i;
    for (i = 0; i < sizeof map / sizeof *map; ++i)
        if (map[i].spdrp == property) {
            const DEVPROPKEY found = DEVICE_KEY(map[i].pid);
            *key = found;
            return 1;
        }
    return 0;
}

static void guid_text(const GUID *g, WCHAR *out)
{
    static const char digits[] = "0123456789abcdef";
    const BYTE order[] = {3,2,1,0, 0xff, 5,4, 0xff, 7,6, 0xff, 8,9, 0xff, 10,11,12,13,14,15};
    const BYTE *bytes = (const BYTE *)g;
    unsigned i, n = 0;
    out[n++] = '{';
    for (i = 0; i < sizeof order; ++i) {
        if (order[i] == 0xff) { out[n++] = '-'; continue; }
        out[n++] = digits[bytes[order[i]] >> 4];
        out[n++] = digits[bytes[order[i]] & 15];
    }
    out[n++] = '}';
    out[n] = 0;
}

static BOOL registry_value(HDEVINFO handle, PSP_DEVINFO_DATA data, DWORD property, PDWORD type, PBYTE buffer, DWORD size,
                           PDWORD required, int ansi)
{
    WCHAR value[1024];
    DEVPROPKEY key;
    DEVPROPTYPE found;
    DWORD bytes = 0, need;
    const void *from = value;
    if (!property_key(property, &key)) return failure(ERROR_INVALID_DATA);     /* not a property these devices have */
    if (!SetupDiGetDevicePropertyW(handle, data, &key, &found, (PBYTE)value, sizeof value - 2 * sizeof(WCHAR), &bytes, 0)) {
        if (GetLastError() == ERROR_NOT_FOUND) SetLastError(ERROR_INVALID_DATA);
        return FALSE;
    }
    if (found == DEVPROP_TYPE_GUID) {
        const GUID guid = *(const GUID *)value;
        guid_text(&guid, value);
        bytes = 39 * sizeof(WCHAR);
    }
    if (type) *type = found == DEVPROP_TYPE_STRING_LIST ? REG_MULTI_SZ : REG_SZ;
    need = ansi ? (DWORD)narrow(value, (int)(bytes / sizeof(WCHAR)), NULL, 0) : bytes;
    if (required) *required = need;
    if (!buffer || size < need) return failure(ERROR_INSUFFICIENT_BUFFER);
    if (ansi) narrow((const WCHAR *)from, (int)(bytes / sizeof(WCHAR)), (char *)buffer, (int)size);
    else memcpy(buffer, from, bytes);
    return TRUE;
}

DLLAPI BOOL WINAPI SetupDiGetDeviceRegistryPropertyW(HDEVINFO handle, PSP_DEVINFO_DATA data, DWORD property, PDWORD type,
                                                     PBYTE buffer, DWORD size, PDWORD required)
{
    return registry_value(handle, data, property, type, buffer, size, required, 0);
}

DLLAPI BOOL WINAPI SetupDiGetDeviceRegistryPropertyA(HDEVINFO handle, PSP_DEVINFO_DATA data, DWORD property, PDWORD type,
                                                     PBYTE buffer, DWORD size, PDWORD required)
{
    return registry_value(handle, data, property, type, buffer, size, required, 1);
}

/* ---------------------------------------------------------------- the configuration manager calls */
/* The catalog has devnodes but no device tree: DEVINST is the devnode number that SetupDiEnumDeviceInfo reports. */
static DWORD find_node(DWORD wanted, const char *instance, DWORD *node, char *name, int name_size)
{
    const HDEVINFO set = SetupDiGetClassDevsW(NULL, NULL, NULL, DIGCF_ALLCLASSES);
    SP_DEVINFO_DATA data;
    DWORD i, result = CR_NO_SUCH_DEVNODE;
    if (set == INVALID_HANDLE_VALUE) return CR_FAILURE;
    data.cbSize = sizeof data;
    for (i = 0; SetupDiEnumDeviceInfo(set, i, &data); ++i) {
        WCHAR wide[128];
        char text[256];
        DEVPROPTYPE type;
        if (!instance && data.DevInst != wanted) continue;
        if (!SetupDiGetDevicePropertyW(set, &data, &instance_key, &type, (PBYTE)wide, sizeof wide, NULL, 0)) continue;
        if (!narrow(wide, -1, text, sizeof text)) continue;
        if (instance && lstrcmpiA(instance, text)) continue;
        if (node) *node = data.DevInst;
        if (name && name_size) lstrcpynA(name, text, name_size);
        result = name && (int)strlen(text) >= name_size ? CR_BUFFER_SMALL : CR_SUCCESS;
        break;
    }
    SetupDiDestroyDeviceInfoList(set);
    return result;
}

DLLAPI DWORD WINAPI CM_Get_Device_IDA(DWORD node, PSTR buffer, ULONG size, ULONG flags)
{
    if (flags) return CR_INVALID_FLAG;
    if (!buffer) return CR_INVALID_POINTER;
    return find_node(node, NULL, NULL, buffer, (int)size);
}

DLLAPI DWORD WINAPI CM_Locate_DevNodeA(DWORD *node, PSTR instance, ULONG flags)
{
    (void)flags;                                                   /* only present devices are listed */
    if (!node) return CR_INVALID_POINTER;
    if (!instance || !*instance) return CR_INVALID_DEVNODE;        /* no root devnode is kept */
    return find_node(0, instance, node, NULL, 0);
}

DLLAPI DWORD WINAPI CM_Get_Parent(DWORD *parent, DWORD node, ULONG flags)
{
    (void)node;
    if (flags) return CR_INVALID_FLAG;
    if (!parent) return CR_INVALID_POINTER;
    return CR_NO_SUCH_DEVNODE;                                     /* parents are not recorded */
}
