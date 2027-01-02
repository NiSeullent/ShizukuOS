/* SPDX-License-Identifier: GPL-2.0-only
 * Hands a signed update package to the kernel (NtShzUpdate), shared by shzupdate and the recovery program. The kernel
 * checks the signature and every hash; this only reads the file. */
#ifndef SHZ_UPDATE_CLIENT_H
#define SHZ_UPDATE_CLIENT_H
#include <windows.h>
#include "../../../abi/shz_slot.h"

#ifndef NTAPI
#define NTAPI __stdcall
#endif
LONG NTAPI NtShzUpdate(ULONG op, ULONG64 arg, void *buffer, ULONG64 length);

#define UPD_CHUNK (1u << 20)
#define UPD_E_OPEN ((LONG)0xC000000F)          /* no such file */
#define UPD_E_DAMAGED ((LONG)0xC0000221)

typedef void (*upd_progress_fn)(void *ctx, unsigned part, unsigned long long done, unsigned long long total);

static int upd_read_at(HANDLE f, unsigned long long off, void *buf, DWORD n)
{
    LARGE_INTEGER at;
    DWORD got = 0;
    at.QuadPart = (LONGLONG)off;
    return SetFilePointerEx(f, at, 0, FILE_BEGIN) && ReadFile(f, buf, n, &got, 0) && got == n;
}

/* Reads the header of the package at f; 0 when it is not an update package. */
static int upd_header(HANDLE f, unsigned char head[sizeof(shz_update_header_t) + SHZ_UPDATE_SIG_BYTES], shz_update_header_t *h)
{
    unsigned i;
    if (!upd_read_at(f, 0, head, (DWORD)(sizeof(shz_update_header_t) + SHZ_UPDATE_SIG_BYTES))) return 0;
    for (i = 0; i < sizeof *h; ++i) ((unsigned char *)h)[i] = head[i];
    return shz_update_header_ok(h);
}

static LONG upd_send(HANDLE f, upd_progress_fn progress, void *ctx)
{
    unsigned char head[sizeof(shz_update_header_t) + SHZ_UPDATE_SIG_BYTES], *buf;
    shz_update_header_t h;
    unsigned long long bytes[3], total, sent = 0, off = SHZ_UPDATE_PAYLOAD_OFFSET, done;
    unsigned k;
    LONG st;
    if (!upd_header(f, head, &h)) return UPD_E_DAMAGED;
    st = NtShzUpdate(SHZ_UPDATE_BEGIN, 0, head, sizeof head);
    if (st) return st;
    buf = VirtualAlloc(0, UPD_CHUNK, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buf) return (LONG)0xC0000017;
    bytes[0] = h.kernel_bytes;
    bytes[1] = h.initrd_bytes;
    bytes[2] = h.manifest_bytes;
    total = bytes[0] + bytes[1] + bytes[2];
    for (k = 0; k < 3 && !st; ++k) {
        for (done = 0; done < bytes[k] && !st;) {
            const DWORD n = bytes[k] - done > UPD_CHUNK ? UPD_CHUNK : (DWORD)(bytes[k] - done);
            if (!upd_read_at(f, off + done, buf, n)) { st = UPD_E_DAMAGED; break; }
            st = NtShzUpdate(SHZ_UPDATE_WRITE, SHZ_UPDATE_PART(k, done), buf, n);
            done += n;
            sent += n;
            if (progress) progress(ctx, k, sent, total);
        }
        off += (bytes[k] + 511) & ~511ull;
    }
    VirtualFree(buf, 0, MEM_RELEASE);
    if (!st) st = NtShzUpdate(SHZ_UPDATE_COMMIT, 0, 0, 0);
    return st;
}
#endif
