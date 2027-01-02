/* SPDX-License-Identifier: GPL-2.0-only
 * The MPR network provider entry points of shzsmb.dll (WNetAddConnection2W / CancelConnection2W / EnumResourceW reach these
 * once ShzSmbRegisterProvider has run). Connections are the remembered ones of shzsmb.c; drive letters and print shares are
 * not supported.
 */
#include "shzsmb_int.h"
#include <winnetwk.h>
#include "smb_port.h"

#define MY_SPEC_VERSION 0x00050001u
#define MY_NET_TYPE 0x00020000u                       /* WNNC_NET_LANMAN */
static const WCHAR provider_name[] = L"ShizukuOS SMB Network";

DLLAPI DWORD WINAPI NPGetCaps(DWORD index)
{
    switch (index) {
    case 0x01: return MY_SPEC_VERSION;                /* WNNC_SPEC_VERSION */
    case 0x02: return MY_NET_TYPE;                    /* WNNC_NET_TYPE */
    case 0x06: return 1 | 2 | 4;                      /* WNNC_CONNECTION: add, cancel, get */
    case 0x0b: return 1 | 2;                          /* WNNC_ENUMERATION: global, local */
    case 0x0c: return 1;                              /* WNNC_START */
    default: return 0;
    }
}

DLLAPI DWORD WINAPI NPAddConnection(LPNETRESOURCEW r, LPWSTR password, LPWSTR user)
{
    SHZSMB_OPTIONS o;
    if (!r || !r->lpRemoteName) return WN_BAD_NETNAME;
    if (r->lpLocalName && r->lpLocalName[0]) return WN_BAD_LOCALNAME;       /* no drive letters */
    if (r->dwType != RESOURCETYPE_ANY && r->dwType != RESOURCETYPE_DISK) return ERROR_BAD_DEV_TYPE;
    memset(&o, 0, sizeof o);
    o.user = user;
    o.password = password;
    return ShzSmbUseAdd(r->lpRemoteName, &o);
}

DLLAPI DWORD WINAPI NPCancelConnection(LPWSTR name, BOOL force)
{
    (void)force;                                      /* open files live in their own connection objects */
    if (!name) return WN_BAD_POINTER;
    if (name[0] != '\\') return WN_NOT_CONNECTED;
    return ShzSmbUseDelete(name);
}

DLLAPI DWORD WINAPI NPGetConnection(LPWSTR local, LPWSTR remote, LPDWORD size)
{
    (void)local; (void)remote; (void)size;
    return WN_NOT_CONNECTED;
}

/* ---------------------------------------------------------------- enumeration: a snapshot taken at open */
typedef struct item { struct item *next; DWORD display, usage; WCHAR *remote, *comment; } item_t;
typedef struct { uint32_t magic; DWORD scope; item_t *first, **last, *at; WCHAR server[2 * SMB_NAME_MAX]; int failed; } enum_t;
#define ENUM_MAGIC 0x4d4e4553u

static WCHAR *dup_w(const WCHAR *s)
{
    const size_t n = smb_wlen((const uint16_t *)s) + 1;
    WCHAR *d = (WCHAR *)smb_alloc(n * sizeof(WCHAR));
    if (d) memcpy(d, s, n * sizeof(WCHAR));
    return d;
}

static void add_item(enum_t *e, const WCHAR *remote, const WCHAR *comment, DWORD display, DWORD usage)
{
    item_t *i = (item_t *)smb_alloc(sizeof *i);
    if (!i) { e->failed = 1; return; }
    i->remote = dup_w(remote);
    i->comment = dup_w(comment);
    i->display = display;
    i->usage = usage;
    if (!i->remote || !i->comment) { smb_free(i->remote); smb_free(i->comment); smb_free(i); e->failed = 1; return; }
    *e->last = i;
    e->last = &i->next;
}

static void CALLBACK connected_item(LPCWSTR remote, LPCWSTR user, void *context)
{
    (void)user;
    add_item((enum_t *)context, remote, L"", RESOURCEDISPLAYTYPE_SHARE, RESOURCEUSAGE_CONNECTABLE);
}

static void CALLBACK share_item(LPCWSTR name, DWORD type, LPCWSTR remark, void *context)
{
    enum_t *e = (enum_t *)context;
    WCHAR remote[2 * SMB_NAME_MAX + 8];
    size_t n;
    if ((type & 0xffff) != 0 || (type & 0x80000000u)) return;          /* disk shares, not hidden or administrative */
    if (name[0] && name[smb_wlen((const uint16_t *)name) - 1] == '$') return;
    n = smb_wcopy(remote, sizeof remote / 2, e->server);
    n += smb_wcopy(remote + n, sizeof remote / 2 - n, L"\\");
    smb_wcopy(remote + n, sizeof remote / 2 - n, name);
    add_item(e, remote, remark, RESOURCEDISPLAYTYPE_SHARE, RESOURCEUSAGE_CONNECTABLE);
}

static void enum_free(enum_t *e)
{
    item_t *i = e->first;
    while (i) {
        item_t *next = i->next;
        smb_free(i->remote);
        smb_free(i->comment);
        smb_free(i);
        i = next;
    }
    e->magic = 0;
    smb_free(e);
}

DLLAPI DWORD WINAPI NPOpenEnum(DWORD scope, DWORD type, DWORD usage, LPNETRESOURCEW r, LPHANDLE out)
{
    enum_t *e;
    DWORD err = WN_SUCCESS;
    (void)usage;
    if (!out) return WN_BAD_POINTER;
    *out = 0;
    if (scope != RESOURCE_CONNECTED && scope != RESOURCE_GLOBALNET) return WN_NOT_SUPPORTED;
    e = (enum_t *)smb_alloc(sizeof *e);
    if (!e) return WN_OUT_OF_MEMORY;
    e->magic = ENUM_MAGIC;
    e->scope = scope;
    e->last = &e->first;
    if (type == RESOURCETYPE_PRINT) { /* none */ }
    else if (scope == RESOURCE_CONNECTED) err = ShzSmbUseEnum(connected_item, e);
    else if (r && r->lpRemoteName) {                  /* shares of one server; browsing for servers is not implemented */
        smb_unc u;
        err = smb_parse_unc(r->lpRemoteName, &u, 0);
        if (!err && !u.share[0]) {
            smb_wcopy(e->server, sizeof e->server / 2, u.remote);
            err = ShzSmbEnumShares(u.remote, 0, share_item, e);
        }
    }
    if (!err && e->failed) err = WN_OUT_OF_MEMORY;
    if (err) { enum_free(e); return err; }
    e->at = e->first;
    *out = e;
    return WN_SUCCESS;
}

DLLAPI DWORD WINAPI NPEnumResource(HANDLE h, LPDWORD count, LPVOID buffer, LPDWORD size)
{
    enum_t *e = (enum_t *)h;
    NETRESOURCEW *out = (NETRESOURCEW *)buffer;
    BYTE *end;
    DWORD n = 0, want;
    if (!e || e->magic != ENUM_MAGIC) return WN_BAD_HANDLE;
    if (!count || !buffer || !size) return WN_BAD_POINTER;
    want = *count;
    end = (BYTE *)buffer + (*size & ~1u);
    while (e->at && n < want) {
        const size_t remote = (smb_wlen((const uint16_t *)e->at->remote) + 1) * 2;
        const size_t comment = (smb_wlen((const uint16_t *)e->at->comment) + 1) * 2;
        /* Wine's mpr copies lpLocalName of a connected entry without a NULL check and does not copy lpComment */
        const int connected = e->scope == RESOURCE_CONNECTED;
        const size_t need = remote + comment + sizeof provider_name + sizeof(WCHAR);
        NETRESOURCEW *r = out + n;
        if ((BYTE *)(r + 1) > end || (size_t)(end - (BYTE *)(r + 1)) < need) break;
        memset(r, 0, sizeof *r);
        r->dwScope = e->scope;
        r->dwType = RESOURCETYPE_DISK;
        r->dwDisplayType = e->at->display;
        r->dwUsage = e->at->usage;
        end -= remote; r->lpRemoteName = (LPWSTR)end; memcpy(end, e->at->remote, remote);
        if (!connected) { end -= comment; r->lpComment = (LPWSTR)end; memcpy(end, e->at->comment, comment); }
        else { end -= sizeof(WCHAR); r->lpLocalName = (LPWSTR)end; memset(end, 0, sizeof(WCHAR)); }
        end -= sizeof provider_name; r->lpProvider = (LPWSTR)end; memcpy(end, provider_name, sizeof provider_name);
        ++n;
        e->at = e->at->next;
    }
    *count = n;
    if (n) return WN_SUCCESS;
    if (!e->at) return WN_NO_MORE_ENTRIES;
    *size = (DWORD)(sizeof(NETRESOURCEW) + sizeof provider_name + sizeof(WCHAR) +
                    (smb_wlen((const uint16_t *)e->at->remote) + smb_wlen((const uint16_t *)e->at->comment) + 2) * 2);
    return WN_MORE_DATA;
}

DLLAPI DWORD WINAPI NPCloseEnum(HANDLE h)
{
    enum_t *e = (enum_t *)h;
    if (!e || e->magic != ENUM_MAGIC) return WN_BAD_HANDLE;
    enum_free(e);
    return WN_SUCCESS;
}
