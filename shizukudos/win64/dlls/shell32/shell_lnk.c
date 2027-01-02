/* SPDX-License-Identifier: GPL-2.0-only
 * shell32.dll - shell links (.lnk): the CLSID_ShellLink object (IShellLinkW and IPersistFile) over the MS-SHLLINK file
 * format, and the resolution ShellExecute uses. ole32's CoCreateInstance reaches it through DllGetClassObject here.
 * Written: the header, a LinkInfo block with the local path (ANSI and Unicode), the name, working folder, arguments
 * and icon strings. Read: the same, also from files Windows wrote (the item ID list is skipped; the path comes from
 * LinkInfo or the relative path). IShellLinkA and network targets are not supported.
 */
#pragma GCC diagnostic ignored "-Wattributes"
#define _SHELL32_
#include "nt.h"
#include <string.h>
#define COBJMACROS
#include <objbase.h>
#include <shlobj.h>
#include "shz_lnk.h"

#define E_INVALIDARG_ ((HRESULT)0x80070057)
#define E_OUTOFMEMORY_ ((HRESULT)0x8007000E)
#define E_NOINTERFACE_ ((HRESULT)0x80004002)
#define E_POINTER_ ((HRESULT)0x80004003)
#define E_NOTIMPL_ ((HRESULT)0x80004001)
#define E_FAIL_ ((HRESULT)0x80004005)
#define CLASS_E_NOAGGREGATION_ ((HRESULT)0x80040110)
#define CLASS_E_CLASSNOTAVAILABLE_ ((HRESULT)0x80040111)

enum { HAS_IDLIST = 1, HAS_LINKINFO = 2, HAS_NAME = 4, HAS_RELATIVE = 8, HAS_WORKDIR = 0x10, HAS_ARGS = 0x20,
       HAS_ICON = 0x40, IS_UNICODE = 0x80 };

static const GUID clsid_link = { 0x00021401, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID iid_unknown = { 0x00000000, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID iid_factory = { 0x00000001, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID iid_linkw = { 0x000214F9, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID iid_persist = { 0x0000010c, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID iid_persistfile = { 0x0000010b, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };

static int same(const GUID *a, const GUID *b) { return !memcmp(a, b, sizeof *a); }
static int wlen_(const WCHAR *s) { int n = 0; while (s[n]) ++n; return n; }

static void wcpy_n(WCHAR *d, const WCHAR *s, int cap)
{
    int i = 0;
    if (cap <= 0) return;
    if (s) for (; i + 1 < cap && s[i]; ++i) d[i] = s[i];
    d[i] = 0;
}

/* ---------------------------------------------------------------- the file format */
static void put16(BYTE *p, unsigned v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void put32(BYTE *p, DWORD v) { put16(p, v & 0xffff); put16(p + 2, v >> 16); }
static unsigned get16(const BYTE *p) { return p[0] | (p[1] << 8); }
static DWORD get32(const BYTE *p) { return get16(p) | ((DWORD)get16(p + 2) << 16); }

#define LNK_MAX (64 * 1024)

static DWORD put_string(BYTE *b, DWORD at, const WCHAR *s)
{
    const int n = wlen_(s);
    int i;
    put16(b + at, (unsigned)n);
    for (i = 0; i < n; ++i) put16(b + at + 2 + 2 * i, s[i]);
    return at + 2 + 2 * (DWORD)n;
}

HRESULT shz_lnk_write(const WCHAR *path, const shz_lnk *l)
{
    BYTE *b;
    char ansi[2 * MAX_PATH];
    DWORD flags = HAS_LINKINFO | IS_UNICODE, at = 0x4C, li, base, ubase, i, w;
    WIN32_FILE_ATTRIBUTE_DATA info;
    HANDLE f;
    int n, un = wlen_(l->target);
    if (!l->target[0]) return E_FAIL_;
    b = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, LNK_MAX);
    if (!b) return E_OUTOFMEMORY_;
    n = WideCharToMultiByte(CP_ACP, 0, l->target, -1, ansi, sizeof ansi, 0, 0);
    if (n <= 0) { ansi[0] = 0; n = 1; }
    if (l->name[0]) flags |= HAS_NAME;
    if (l->workdir[0]) flags |= HAS_WORKDIR;
    if (l->args[0]) flags |= HAS_ARGS;
    if (l->icon[0]) flags |= HAS_ICON;
    put32(b, 0x4C);
    memcpy(b + 4, &clsid_link, 16);
    put32(b + 20, flags);
    if (GetFileAttributesExW(l->target, GetFileExInfoStandard, &info)) {
        put32(b + 24, info.dwFileAttributes);
        memcpy(b + 28, &info.ftCreationTime, 8);
        memcpy(b + 36, &info.ftLastAccessTime, 8);
        memcpy(b + 44, &info.ftLastWriteTime, 8);
        put32(b + 52, info.nFileSizeLow);
    }
    put32(b + 56, (DWORD)l->icon_index);
    put32(b + 60, l->show ? (DWORD)l->show : SW_SHOWNORMAL);
    put16(b + 64, l->hotkey);
    /* LinkInfo: header 0x24, a VolumeID, then the path twice (ANSI, Unicode) each with an empty suffix */
    li = at;
    put32(b + li + 4, 0x24);
    put32(b + li + 8, 1);                                /* VolumeIDAndLocalBasePath */
    put32(b + li + 12, 0x24);
    put32(b + li + 0x24, 0x11);                          /* VolumeID: size, fixed drive, no serial, empty label */
    put32(b + li + 0x24 + 4, 3);
    put32(b + li + 0x24 + 12, 0x10);
    base = 0x24 + 0x11;
    put32(b + li + 16, base);
    memcpy(b + li + base, ansi, (size_t)n);
    put32(b + li + 24, base + (DWORD)n);                 /* CommonPathSuffix: "" */
    ubase = base + (DWORD)n + 1;
    ubase += ubase & 1;
    put32(b + li + 28, ubase);
    for (i = 0; i <= (DWORD)un; ++i) put16(b + li + ubase + 2 * i, l->target[i]);
    put32(b + li + 32, ubase + 2 * ((DWORD)un + 1));
    at = li + ubase + 2 * ((DWORD)un + 1) + 2;
    put32(b + li, at - li);
    if (flags & HAS_NAME) at = put_string(b, at, l->name);
    if (flags & HAS_WORKDIR) at = put_string(b, at, l->workdir);
    if (flags & HAS_ARGS) at = put_string(b, at, l->args);
    if (flags & HAS_ICON) at = put_string(b, at, l->icon);
    at += 4;                                             /* no ExtraData: the terminating block */
    f = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (f == INVALID_HANDLE_VALUE) { HeapFree(GetProcessHeap(), 0, b); return HRESULT_FROM_WIN32(GetLastError()); }
    if (!WriteFile(f, b, at, &w, 0) || w != at) {
        const DWORD err = GetLastError();
        CloseHandle(f);
        DeleteFileW(path);
        HeapFree(GetProcessHeap(), 0, b);
        return HRESULT_FROM_WIN32(err);
    }
    CloseHandle(f);
    HeapFree(GetProcessHeap(), 0, b);
    return S_OK;
}

static int read_string(const BYTE *b, DWORD size, DWORD *at, int unicode, WCHAR *out, int cap)
{
    DWORD n, i;
    if (*at + 2 > size) return 0;
    n = get16(b + *at);
    *at += 2;
    if (*at + n * (unicode ? 2u : 1u) > size) return 0;
    for (i = 0; i < n && (int)i < cap - 1; ++i) out[i] = unicode ? (WCHAR)get16(b + *at + 2 * i) : (WCHAR)b[*at + i];
    out[i] = 0;
    *at += n * (unicode ? 2u : 1u);
    return 1;
}

/* A NUL-terminated string at b+off, within [0,end). */
static void cstr_at(const BYTE *b, DWORD end, DWORD off, int unicode, WCHAR *out, int cap)
{
    char tmp[2 * MAX_PATH];
    int i = 0;
    out[0] = 0;
    if (unicode) {
        for (; off + 2 <= end && i < cap - 1; off += 2) {
            const WCHAR c = (WCHAR)get16(b + off);
            if (!c) break;
            out[i++] = c;
        }
        out[i] = 0;
        return;
    }
    for (; off < end && i < (int)sizeof tmp - 1 && b[off]; ++off) tmp[i++] = (char)b[off];
    tmp[i] = 0;
    if (i && !MultiByteToWideChar(CP_ACP, 0, tmp, -1, out, cap)) out[0] = 0;
}

static int parse(const BYTE *b, DWORD size, const WCHAR *link_path, shz_lnk *l)
{
    DWORD flags, at = 0x4C;
    WCHAR relative[MAX_PATH];
    int unicode;
    if (size < 0x4C || get32(b) != 0x4C || memcmp(b + 4, &clsid_link, 16)) return 0;
    flags = get32(b + 20);
    unicode = (flags & IS_UNICODE) != 0;
    l->icon_index = (int)get32(b + 56);
    l->show = (int)get32(b + 60);
    l->hotkey = (WORD)get16(b + 64);
    if (flags & HAS_IDLIST) {
        if (at + 2 > size) return 0;
        at += 2 + get16(b + at);
    }
    if (flags & HAS_LINKINFO) {
        DWORD li = at, len, hdr;
        if (li + 0x1C > size) return 0;
        len = get32(b + li);
        hdr = get32(b + li + 4);
        if (len < 0x1C || len > size - li) return 0;
        if (get32(b + li + 8) & 1) {
            WCHAR suffix[MAX_PATH];
            const DWORD end = li + len;
            const int wide = hdr >= 0x24 && get32(b + li + 28) && get32(b + li + 28) < len;
            const DWORD base = get32(b + li + (wide ? 28 : 16));
            const DWORD suf = get32(b + li + (wide ? 32 : 24));
            if (base < len) cstr_at(b, end, li + base, wide, l->target, MAX_PATH);
            if (suf < len) {
                int n = wlen_(l->target);
                cstr_at(b, end, li + suf, wide, suffix, MAX_PATH);
                if (suffix[0] && n && n < MAX_PATH - 2) {
                    if (l->target[n - 1] != '\\') l->target[n++] = '\\';
                    wcpy_n(l->target + n, suffix, MAX_PATH - n);
                }
            }
        }
        at = li + len;
    }
    relative[0] = 0;
    if ((flags & HAS_NAME) && !read_string(b, size, &at, unicode, l->name, SHZ_LNK_TEXT)) return 0;
    if ((flags & HAS_RELATIVE) && !read_string(b, size, &at, unicode, relative, MAX_PATH)) return 0;
    if ((flags & HAS_WORKDIR) && !read_string(b, size, &at, unicode, l->workdir, MAX_PATH)) return 0;
    if ((flags & HAS_ARGS) && !read_string(b, size, &at, unicode, l->args, SHZ_LNK_TEXT)) return 0;
    if ((flags & HAS_ICON) && !read_string(b, size, &at, unicode, l->icon, MAX_PATH)) return 0;
    if (!l->target[0] && relative[0]) {
        WCHAR joined[2 * MAX_PATH];
        int n;
        wcpy_n(joined, link_path, MAX_PATH);
        for (n = wlen_(joined); n && joined[n - 1] != '\\' && joined[n - 1] != '/'; --n) {}
        wcpy_n(joined + n, relative, 2 * MAX_PATH - n);
        if (!GetFullPathNameW(joined, MAX_PATH, l->target, 0)) l->target[0] = 0;
    }
    return 1;
}

HRESULT shz_lnk_read(const WCHAR *path, shz_lnk *l)
{
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    BYTE *b;
    DWORD size, got = 0;
    HRESULT hr = E_FAIL_;
    memset(l, 0, sizeof *l);
    l->show = SW_SHOWNORMAL;
    if (f == INVALID_HANDLE_VALUE) return HRESULT_FROM_WIN32(GetLastError());
    size = GetFileSize(f, 0);
    if (size == INVALID_FILE_SIZE || size > LNK_MAX) { CloseHandle(f); return E_FAIL_; }
    b = HeapAlloc(GetProcessHeap(), 0, size ? size : 1);
    if (!b) { CloseHandle(f); return E_OUTOFMEMORY_; }
    if (ReadFile(f, b, size, &got, 0) && got == size && parse(b, size, path, l)) hr = S_OK;
    HeapFree(GetProcessHeap(), 0, b);
    CloseHandle(f);
    return hr;
}

/* ---------------------------------------------------------------- the COM object */
typedef struct link_obj {
    IShellLinkW link;
    IPersistFile file;
    LONG refs;
    int dirty;
    WCHAR path[MAX_PATH];                                /* the .lnk loaded or saved last */
    shz_lnk data;
} link_obj;

static link_obj *from_link(IShellLinkW *p) { return (link_obj *)p; }
static link_obj *from_file(IPersistFile *p) { return (link_obj *)((char *)p - offsetof(link_obj, file)); }

static HRESULT WINAPI link_QueryInterface(IShellLinkW *p, REFIID iid, void **out)
{
    link_obj *o = from_link(p);
    if (!out) return E_POINTER_;
    if (same(iid, &iid_unknown) || same(iid, &iid_linkw)) *out = &o->link;
    else if (same(iid, &iid_persist) || same(iid, &iid_persistfile)) *out = &o->file;
    else { *out = 0; return E_NOINTERFACE_; }
    InterlockedIncrement(&o->refs);
    return S_OK;
}

static ULONG WINAPI link_AddRef(IShellLinkW *p) { return (ULONG)InterlockedIncrement(&from_link(p)->refs); }

static ULONG WINAPI link_Release(IShellLinkW *p)
{
    link_obj *o = from_link(p);
    const LONG n = InterlockedDecrement(&o->refs);
    if (!n) HeapFree(GetProcessHeap(), 0, o);
    return (ULONG)n;
}

static HRESULT get_text(const WCHAR *s, LPWSTR out, int cap)
{
    if (!out || cap <= 0) return E_INVALIDARG_;
    wcpy_n(out, s, cap);
    return S_OK;
}

static HRESULT set_text(link_obj *o, WCHAR *d, const WCHAR *s, int cap)
{
    wcpy_n(d, s, cap);
    o->dirty = 1;
    return S_OK;
}

static HRESULT WINAPI link_GetPath(IShellLinkW *p, LPWSTR out, int cap, WIN32_FIND_DATAW *fd, DWORD flags)
{
    link_obj *o = from_link(p);
    (void)flags;
    if (fd) {
        HANDLE h;
        memset(fd, 0, sizeof *fd);
        h = o->data.target[0] ? FindFirstFileW(o->data.target, fd) : INVALID_HANDLE_VALUE;
        if (h != INVALID_HANDLE_VALUE) FindClose(h);
    }
    if (!o->data.target[0]) { if (out && cap > 0) out[0] = 0; return S_FALSE; }
    return get_text(o->data.target, out, cap);
}

static HRESULT WINAPI link_GetIDList(IShellLinkW *p, LPITEMIDLIST *out)
{
    link_obj *o = from_link(p);
    if (!out) return E_POINTER_;
    *out = o->data.target[0] ? ILCreateFromPathW(o->data.target) : 0;
    return *out ? S_OK : S_FALSE;
}

static HRESULT WINAPI link_SetIDList(IShellLinkW *p, LPCITEMIDLIST pidl)
{
    link_obj *o = from_link(p);
    WCHAR path[MAX_PATH];
    if (!pidl || !SHGetPathFromIDListW(pidl, path)) return E_INVALIDARG_;
    return set_text(o, o->data.target, path, MAX_PATH);
}

static HRESULT WINAPI link_GetDescription(IShellLinkW *p, LPWSTR out, int cap) { return get_text(from_link(p)->data.name, out, cap); }
static HRESULT WINAPI link_SetDescription(IShellLinkW *p, LPCWSTR s) { return set_text(from_link(p), from_link(p)->data.name, s, SHZ_LNK_TEXT); }
static HRESULT WINAPI link_GetWorkingDirectory(IShellLinkW *p, LPWSTR out, int cap) { return get_text(from_link(p)->data.workdir, out, cap); }
static HRESULT WINAPI link_SetWorkingDirectory(IShellLinkW *p, LPCWSTR s) { return set_text(from_link(p), from_link(p)->data.workdir, s, MAX_PATH); }
static HRESULT WINAPI link_GetArguments(IShellLinkW *p, LPWSTR out, int cap) { return get_text(from_link(p)->data.args, out, cap); }
static HRESULT WINAPI link_SetArguments(IShellLinkW *p, LPCWSTR s) { return set_text(from_link(p), from_link(p)->data.args, s, SHZ_LNK_TEXT); }

static HRESULT WINAPI link_GetHotkey(IShellLinkW *p, WORD *out)
{
    if (!out) return E_POINTER_;
    *out = from_link(p)->data.hotkey;
    return S_OK;
}

static HRESULT WINAPI link_SetHotkey(IShellLinkW *p, WORD k) { from_link(p)->data.hotkey = k; from_link(p)->dirty = 1; return S_OK; }

static HRESULT WINAPI link_GetShowCmd(IShellLinkW *p, int *out)
{
    if (!out) return E_POINTER_;
    *out = from_link(p)->data.show;
    return S_OK;
}

static HRESULT WINAPI link_SetShowCmd(IShellLinkW *p, int show) { from_link(p)->data.show = show; from_link(p)->dirty = 1; return S_OK; }

static HRESULT WINAPI link_GetIconLocation(IShellLinkW *p, LPWSTR out, int cap, int *index)
{
    if (index) *index = from_link(p)->data.icon_index;
    return get_text(from_link(p)->data.icon, out, cap);
}

static HRESULT WINAPI link_SetIconLocation(IShellLinkW *p, LPCWSTR s, int index)
{
    from_link(p)->data.icon_index = index;
    return set_text(from_link(p), from_link(p)->data.icon, s, MAX_PATH);
}

static HRESULT WINAPI link_SetRelativePath(IShellLinkW *p, LPCWSTR s, DWORD reserved)
{
    (void)p; (void)s; (void)reserved;
    return S_OK;                                          /* the absolute path in LinkInfo is what gets used */
}

static HRESULT WINAPI link_Resolve(IShellLinkW *p, HWND owner, DWORD flags)
{
    link_obj *o = from_link(p);
    (void)owner; (void)flags;
    return GetFileAttributesW(o->data.target) != INVALID_FILE_ATTRIBUTES ? S_OK : HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
}

static HRESULT WINAPI link_SetPath(IShellLinkW *p, LPCWSTR s)
{
    if (!s) return E_INVALIDARG_;
    return set_text(from_link(p), from_link(p)->data.target, s, MAX_PATH);
}

static const IShellLinkWVtbl link_vtbl = {
    link_QueryInterface, link_AddRef, link_Release, link_GetPath, link_GetIDList, link_SetIDList, link_GetDescription,
    link_SetDescription, link_GetWorkingDirectory, link_SetWorkingDirectory, link_GetArguments, link_SetArguments,
    link_GetHotkey, link_SetHotkey, link_GetShowCmd, link_SetShowCmd, link_GetIconLocation, link_SetIconLocation,
    link_SetRelativePath, link_Resolve, link_SetPath
};

static HRESULT WINAPI file_QueryInterface(IPersistFile *p, REFIID iid, void **out) { return link_QueryInterface(&from_file(p)->link, iid, out); }
static ULONG WINAPI file_AddRef(IPersistFile *p) { return link_AddRef(&from_file(p)->link); }
static ULONG WINAPI file_Release(IPersistFile *p) { return link_Release(&from_file(p)->link); }

static HRESULT WINAPI file_GetClassID(IPersistFile *p, CLSID *out)
{
    (void)p;
    if (!out) return E_POINTER_;
    *out = clsid_link;
    return S_OK;
}

static HRESULT WINAPI file_IsDirty(IPersistFile *p) { return from_file(p)->dirty ? S_OK : S_FALSE; }

static HRESULT WINAPI file_Load(IPersistFile *p, LPCOLESTR name, DWORD mode)
{
    link_obj *o = from_file(p);
    HRESULT hr;
    (void)mode;
    if (!name) return E_INVALIDARG_;
    hr = shz_lnk_read(name, &o->data);
    if (SUCCEEDED(hr)) {
        wcpy_n(o->path, name, MAX_PATH);
        o->dirty = 0;
    }
    return hr;
}

static HRESULT WINAPI file_Save(IPersistFile *p, LPCOLESTR name, BOOL remember)
{
    link_obj *o = from_file(p);
    const WCHAR *to = name ? name : o->path;
    HRESULT hr;
    if (!to[0]) return E_FAIL_;
    hr = shz_lnk_write(to, &o->data);
    if (SUCCEEDED(hr) && remember) {
        if (name) wcpy_n(o->path, name, MAX_PATH);
        o->dirty = 0;
    }
    return hr;
}

static HRESULT WINAPI file_SaveCompleted(IPersistFile *p, LPCOLESTR name) { (void)p; (void)name; return S_OK; }

static HRESULT WINAPI file_GetCurFile(IPersistFile *p, LPOLESTR *out)
{
    link_obj *o = from_file(p);
    const int n = wlen_(o->path);
    if (!out) return E_POINTER_;
    *out = 0;
    if (!n) return S_FALSE;
    *out = CoTaskMemAlloc(((SIZE_T)n + 1) * sizeof(WCHAR));
    if (!*out) return E_OUTOFMEMORY_;
    memcpy(*out, o->path, ((size_t)n + 1) * sizeof(WCHAR));
    return S_OK;
}

static const IPersistFileVtbl file_vtbl = {
    file_QueryInterface, file_AddRef, file_Release, file_GetClassID, file_IsDirty, file_Load, file_Save,
    file_SaveCompleted, file_GetCurFile
};

/* ---------------------------------------------------------------- the class factory */
static HRESULT WINAPI factory_QueryInterface(IClassFactory *p, REFIID iid, void **out)
{
    if (!out) return E_POINTER_;
    if (same(iid, &iid_unknown) || same(iid, &iid_factory)) { *out = p; return S_OK; }
    *out = 0;
    return E_NOINTERFACE_;
}

static ULONG WINAPI factory_AddRef(IClassFactory *p) { (void)p; return 2; }   /* static: never freed */
static ULONG WINAPI factory_Release(IClassFactory *p) { (void)p; return 1; }

static HRESULT WINAPI factory_CreateInstance(IClassFactory *p, IUnknown *outer, REFIID iid, void **out)
{
    link_obj *o;
    HRESULT hr;
    (void)p;
    if (!out) return E_POINTER_;
    *out = 0;
    if (outer) return CLASS_E_NOAGGREGATION_;
    o = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *o);
    if (!o) return E_OUTOFMEMORY_;
    o->link.lpVtbl = (IShellLinkWVtbl *)&link_vtbl;
    o->file.lpVtbl = (IPersistFileVtbl *)&file_vtbl;
    o->data.show = SW_SHOWNORMAL;
    o->refs = 1;
    hr = link_QueryInterface(&o->link, iid, out);
    link_Release(&o->link);
    return hr;
}

static HRESULT WINAPI factory_LockServer(IClassFactory *p, BOOL lock) { (void)p; (void)lock; return S_OK; }

static const IClassFactoryVtbl factory_vtbl = {
    factory_QueryInterface, factory_AddRef, factory_Release, factory_CreateInstance, factory_LockServer
};
static IClassFactory factory = { (IClassFactoryVtbl *)&factory_vtbl };

DLLAPI HRESULT WINAPI DllGetClassObject(REFCLSID clsid, REFIID iid, LPVOID *out)
{
    if (!out) return E_POINTER_;
    *out = 0;
    if (!clsid || !same(clsid, &clsid_link)) return CLASS_E_CLASSNOTAVAILABLE_;
    return factory_QueryInterface(&factory, iid, out);
}
