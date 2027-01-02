/* SPDX-License-Identifier: GPL-2.0-only
 * kernel32.dll: file mappings (CreateFileMapping / OpenFileMapping / MapViewOfFile(Ex) / UnmapViewOfFile /
 * FlushViewOfFile) over Kernel64 sections (kernel64/ipc_section.c). A mapping object is shared by every process that opens
 * it by name, inherits it or receives a duplicated handle; all their views see the same pages.
 */
#include "k32_ipc.h"

static ACCESS_MASK section_access_for(DWORD protect)
{
    ACCESS_MASK a = STANDARD_RIGHTS_REQUIRED | SECTION_QUERY | SECTION_MAP_READ;
    switch (protect & 0xff) {
    case PAGE_READWRITE: a |= SECTION_MAP_WRITE; break;
    case PAGE_EXECUTE_READ: case PAGE_EXECUTE_WRITECOPY: a |= SECTION_MAP_EXECUTE; break;
    case PAGE_EXECUTE_READWRITE: a |= SECTION_MAP_WRITE | SECTION_MAP_EXECUTE; break;
    default: break;
    }
    return a;
}

/* CreateFileMapping(SEC_IMAGE): the kernel has no image sections, and user mode can build the view programs read
 * from one (headers at 0, every section at its VirtualAddress, the gaps zero) in a paging-file section. Programs use
 * it to look at a DLL without loading it (Notepad++ reads each plugin's machine type this way). Differences from
 * Windows: the view is not relocated and not per-section protected, so it is for reading, not for running. */
#define K32_SEC_IMAGE 0x1000000u
#define K32_IMAGE_MAX 0x20000000u                                                    /* 512 MiB */
static BOOL image_read(HANDLE file, ULONGLONG off, void *buf, DWORD n)
{
    LARGE_INTEGER at;
    DWORD got = 0;
    at.QuadPart = (LONGLONG)off;
    return SetFilePointerEx(file, at, 0, FILE_BEGIN) && ReadFile(file, buf, n, &got, 0) && got == n;
}

static WORD u16le(const BYTE *p) { return (WORD)(p[0] | p[1] << 8); }
static DWORD u32le(const BYTE *p) { return (DWORD)u16le(p) | (DWORD)u16le(p + 2) << 16; }

static DWORD image_fill(HANDLE file, ULONGLONG file_size, BYTE *view, DWORD image_size, DWORD headers)
{
    const BYTE *nt, *sec;
    DWORD lfanew, i, count, opt;
    if (!image_read(file, 0, view, headers)) return ERROR_BAD_EXE_FORMAT;
    lfanew = u32le(view + 60);
    nt = view + lfanew;
    count = u16le(nt + 6);
    opt = u16le(nt + 20);
    if (count > 96 || (ULONGLONG)lfanew + 24 + opt + (ULONGLONG)count * 40 > headers) return ERROR_BAD_EXE_FORMAT;
    sec = nt + 24 + opt;
    for (i = 0; i < count; ++i, sec += 40) {
        const DWORD vsize = u32le(sec + 8), va = u32le(sec + 12), raw = u32le(sec + 16), ptr = u32le(sec + 20);
        DWORD n = raw;
        if (vsize && vsize < n) n = vsize;
        if (!ptr || !n) continue;
        if (va >= image_size || n > image_size - va || (ULONGLONG)ptr + n > file_size) return ERROR_BAD_EXE_FORMAT;
        if (!image_read(file, ptr, view + va, n)) return ERROR_BAD_EXE_FORMAT;
    }
    return 0;
}

static HANDLE image_mapping(HANDLE file, LPSECURITY_ATTRIBUTES sa, DWORD prot, LPCWSTR name)
{
    BYTE head[4096];
    LARGE_INTEGER size, zero, pos;
    DWORD got = 0, lfanew, image_size, headers, err;
    HANDLE h, narrow = 0;
    BYTE *view;
    if (file == INVALID_HANDLE_VALUE || !file) { shz_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (!GetFileSizeEx(file, &size)) return 0;
    zero.QuadPart = 0;
    if (!SetFilePointerEx(file, zero, &pos, FILE_CURRENT)) return 0;           /* the caller's file pointer stays */
    err = ERROR_BAD_EXE_FORMAT;
    h = 0;
    if (!SetFilePointerEx(file, zero, 0, FILE_BEGIN) || !ReadFile(file, head, sizeof head, &got, 0)) goto done;
    if (got < 64 || u16le(head) != 0x5a4d) goto done;
    lfanew = u32le(head + 60);
    if (lfanew > got || got - lfanew < 24 + 64 || u32le(head + lfanew) != 0x4550) goto done;
    image_size = u32le(head + lfanew + 24 + 56);
    headers = u32le(head + lfanew + 24 + 60);
    if (!image_size || image_size > K32_IMAGE_MAX || headers > image_size || headers < lfanew + 24 + 64 ||
        headers > (ULONGLONG)size.QuadPart) goto done;
    h = CreateFileMappingW(INVALID_HANDLE_VALUE, sa, PAGE_READWRITE, 0, image_size, name);
    if (!h) { err = GetLastError(); goto done; }
    if (GetLastError() == ERROR_ALREADY_EXISTS) { err = ERROR_ALREADY_EXISTS; goto done; }
    view = MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, 0);
    if (!view) { err = GetLastError(); CloseHandle(h); h = 0; goto done; }
    err = image_fill(file, (ULONGLONG)size.QuadPart, view, image_size, headers);
    UnmapViewOfFile(view);
    if (!err && !DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &narrow, section_access_for(prot),
                                 sa && sa->bInheritHandle, 0))
        err = GetLastError();
    CloseHandle(h);
    h = narrow;
done:
    SetFilePointerEx(file, pos, 0, FILE_BEGIN);
    shz_set_last_error(err);
    return h;
}

K32API HANDLE WINAPI CreateFileMappingW(HANDLE file, LPSECURITY_ATTRIBUTES sa, DWORD protect, DWORD max_hi, DWORD max_lo,
                                        LPCWSTR name)
{
    SHZ_OBJECT_ATTRIBUTES oa;
    SHZ_UNICODE_STRING us;
    LARGE_INTEGER size;
    HANDLE h = 0;
    NTSTATUS st;
    const DWORD attrs = protect & 0xffffff00u, prot = protect & 0xff;
    DWORD e;
    if (attrs & K32_SEC_IMAGE) return image_mapping(file, sa, prot, name);
    e = k32_ipc_oa(name, sa && sa->bInheritHandle, TRUE, &oa, &us);
    if (e) { shz_set_last_error(e); return 0; }
    oa.SecurityDescriptor = sa ? sa->lpSecurityDescriptor : 0;
    size.QuadPart = ((LONGLONG)max_hi << 32) | max_lo;
    if (file == INVALID_HANDLE_VALUE) {
        file = 0;                                               /* backed by the paging file */
        if (!size.QuadPart) { shz_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    }
    st = NtCreateSection(&h, section_access_for(prot), &oa, size.QuadPart ? &size : 0, prot, attrs ? attrs : SEC_COMMIT, file);
    if (st == STATUS_OBJECT_NAME_EXISTS) { shz_set_last_error(ERROR_ALREADY_EXISTS); return h; }
    if (st) { k32_nt_error(st); return 0; }
    shz_set_last_error(0);
    return h;
}

K32API HANDLE WINAPI CreateFileMappingA(HANDLE file, LPSECURITY_ATTRIBUTES sa, DWORD protect, DWORD max_hi, DWORD max_lo,
                                        LPCSTR name)
{
    WCHAR w[128];
    if (name && k32_utf8_to_wide(name, -1, w, 128) <= 0) { shz_set_last_error(ERROR_INVALID_NAME); return 0; }
    return CreateFileMappingW(file, sa, protect, max_hi, max_lo, name ? w : 0);
}

K32API HANDLE WINAPI OpenFileMappingW(DWORD access, BOOL inherit, LPCWSTR name)
{
    SHZ_OBJECT_ATTRIBUTES oa;
    SHZ_UNICODE_STRING us;
    HANDLE h = 0;
    NTSTATUS st;
    DWORD e;
    if (!name) { shz_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    e = k32_ipc_oa(name, inherit, FALSE, &oa, &us);
    if (e) { shz_set_last_error(e); return 0; }
    if (access == FILE_MAP_COPY) access = SECTION_MAP_READ;     /* copy-on-write views need read access only */
    st = NtOpenSection(&h, access, &oa);
    if (st) { k32_nt_error(st); return 0; }
    return h;
}

K32API HANDLE WINAPI OpenFileMappingA(DWORD access, BOOL inherit, LPCSTR name)
{
    WCHAR w[128];
    if (!name || k32_utf8_to_wide(name, -1, w, 128) <= 0) { shz_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    return OpenFileMappingW(access, inherit, w);
}

K32API LPVOID WINAPI MapViewOfFileEx(HANDLE h, DWORD access, DWORD off_hi, DWORD off_lo, SIZE_T bytes, LPVOID base)
{
    LARGE_INTEGER off;
    PVOID addr = base;
    SIZE_T size = bytes;
    ULONG prot;
    NTSTATUS st;
    off.QuadPart = ((LONGLONG)off_hi << 32) | off_lo;
    if (off.QuadPart & 0xffff) { shz_set_last_error(ERROR_MAPPED_ALIGNMENT); return 0; }   /* allocation granularity */
    if (access & FILE_MAP_COPY && !(access & ~(FILE_MAP_COPY | FILE_MAP_EXECUTE)))
        prot = (access & FILE_MAP_EXECUTE) ? PAGE_EXECUTE_WRITECOPY : PAGE_WRITECOPY;
    else if (access & FILE_MAP_WRITE)
        prot = (access & FILE_MAP_EXECUTE) ? PAGE_EXECUTE_READWRITE : PAGE_READWRITE;
    else if (access & (FILE_MAP_READ | FILE_MAP_EXECUTE))
        prot = (access & FILE_MAP_EXECUTE) ? PAGE_EXECUTE_READ : PAGE_READONLY;
    else { shz_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    st = NtMapViewOfSection(h, CURRENT_PROCESS, &addr, 0, 0, &off, &size, 1 /* ViewShare */, 0, prot);
    if (st) { k32_nt_error(st); return 0; }
    return addr;
}

K32API LPVOID WINAPI MapViewOfFile(HANDLE h, DWORD access, DWORD off_hi, DWORD off_lo, SIZE_T bytes)
{
    return MapViewOfFileEx(h, access, off_hi, off_lo, bytes, 0);
}

K32API BOOL WINAPI UnmapViewOfFile(LPCVOID base)
{
    NTSTATUS st = NtUnmapViewOfSection(CURRENT_PROCESS, (PVOID)base);
    return st ? k32_ipc_fail(st) : TRUE;
}

K32API BOOL WINAPI UnmapViewOfFileEx(PVOID base, ULONG flags)
{
    (void)flags;                                                /* MEM_UNMAP_WITH_TRANSIENT_BOOST: a scheduling hint */
    return UnmapViewOfFile(base);
}

K32API BOOL WINAPI FlushViewOfFile(LPCVOID base, SIZE_T bytes)
{
    PVOID b = (PVOID)base;
    SIZE_T n = bytes;
    SHZ_IO_STATUS_BLOCK iosb;
    NTSTATUS st = NtFlushVirtualMemory(CURRENT_PROCESS, &b, &n, &iosb);
    return st ? k32_ipc_fail(st) : TRUE;
}
