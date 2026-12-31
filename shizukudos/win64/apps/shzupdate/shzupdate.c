/* SPDX-License-Identifier: GPL-2.0-only
 * shzupdate: installs a signed update package into the unused A/B system slot, shows the slot state, and rolls back
 * (format: abi/shz_slot.h, built by tools/make_update.py). The kernel checks the signature and every hash itself;
 * this program only reads the file and hands its parts over. */
#include "nt.h"
#include "shzcrt.h"
#include "../../../abi/shz_slot.h"
#include <string.h>

#define CHUNK (1u << 20)

NTSTATUS NTAPI NtShzUpdate(ULONG op, ULONG64 arg, void *buffer, ULONG64 length);

static const char *slot_name(unsigned s) { return s == SHZ_SLOT_A ? "slot A" : s == SHZ_SLOT_B ? "slot B" : "factory"; }

static const char *refusal(NTSTATUS st)
{
    switch ((ULONG)st) {
    case 0xC0000022: return "an administrator must do this (try: elevate ADMIN C:\\SHZ\\SYS64\\SHZUPDATE.EXE ...)";
    case 0xC00000BB: return "this installation has no update slots (it needs a UEFI install from this release or newer)";
    case 0xC000A000: return "the package is not signed with this system's update key";
    case 0xC0000059: return "the package is not newer than the running system";
    case 0x80000011: return "the previous update is still being tried; restart once, or roll it back first";
    case 0xC000007F: return "the update is larger than the update slot";
    case 0xC0000221: return "the package is damaged";
    case 0xC000000D: return "the package header is not valid";
    case 0xC0000185: return "the disk could not be read or written";
    case 0xC0000225: return "there is no earlier system to return to";
    default: return "the system refused the request";
    }
}

static int fail(const char *what, NTSTATUS st)
{
    printf("%s: %s (%08x)\n", what, refusal(st), (unsigned)st);
    return 1;
}

static int status(void)
{
    shz_update_status_t s;
    NTSTATUS st = NtShzUpdate(SHZ_UPDATE_QUERY, 0, &s, sizeof s);
    if (st) return fail("Update status", st);
    printf("running release %llu from %s%s\n", (unsigned long long)s.release, slot_name(s.booted),
           s.flags & SHZ_UPDATE_F_TRIAL ? " (on trial)" : "");
    if (!(s.flags & SHZ_UPDATE_F_KEY)) printf("updates: this build has no update key\n");
    if (!(s.flags & SHZ_UPDATE_F_SLOTS)) {
        printf("updates: no update slots on this installation\n");
        return 0;
    }
    printf("confirmed system: %s\n", slot_name(s.active));
    if (s.pending && s.tries) printf("ready to try at next start: %s (%u attempts left)\n", slot_name(s.pending), s.tries);
    else if (s.pending) printf("failed to start, not used: %s\n", slot_name(s.pending));
    printf("rollback returns to: %s\n", slot_name(s.previous));
    printf("slot A release %llu, slot B release %llu\n", (unsigned long long)s.release_a, (unsigned long long)s.release_b);
    return 0;
}

static int read_at(HANDLE f, ULONG64 off, void *buf, DWORD n)
{
    LARGE_INTEGER at;
    DWORD got = 0;
    at.QuadPart = (LONGLONG)off;
    return SetFilePointerEx(f, at, 0, FILE_BEGIN) && ReadFile(f, buf, n, &got, 0) && got == n ? 0 : -1;
}

static int install(const char *path)
{
    static const char *const part[3] = { "kernel", "runtime", "boot manifest" };
    UCHAR head[sizeof(shz_update_header_t) + SHZ_UPDATE_SIG_BYTES], *buf;
    shz_update_header_t h;
    ULONG64 bytes[3], off = SHZ_UPDATE_PAYLOAD_OFFSET, done;
    unsigned k;
    NTSTATUS st;
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (f == INVALID_HANDLE_VALUE) {
        printf("%s: cannot open (error %lu)\n", path, GetLastError());
        return 1;
    }
    buf = VirtualAlloc(0, CHUNK, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buf || read_at(f, 0, head, sizeof head)) {
        printf("%s: not an update package\n", path);
        goto bad;
    }
    memcpy(&h, head, sizeof h);
    if (!shz_update_header_ok(&h)) {
        printf("%s: not an update package\n", path);
        goto bad;
    }
    printf("update %.32s, release %llu\n", h.version_name, (unsigned long long)h.release);
    st = NtShzUpdate(SHZ_UPDATE_BEGIN, 0, head, sizeof head);
    if (st) {
        fail("Update refused", st);
        goto bad;
    }
    bytes[0] = h.kernel_bytes;
    bytes[1] = h.initrd_bytes;
    bytes[2] = h.manifest_bytes;
    for (k = 0; k < 3; ++k) {
        printf("writing %s (%llu bytes)\n", part[k], (unsigned long long)bytes[k]);
        for (done = 0; done < bytes[k];) {
            const DWORD n = bytes[k] - done > CHUNK ? CHUNK : (DWORD)(bytes[k] - done);
            if (read_at(f, off + done, buf, n)) {
                printf("%s: the package is truncated\n", path);
                goto bad;
            }
            st = NtShzUpdate(SHZ_UPDATE_WRITE, SHZ_UPDATE_PART(k, done), buf, n);
            if (st) {
                fail("Writing the update failed", st);
                goto bad;
            }
            done += n;
        }
        off += (bytes[k] + 511) & ~511ull;
    }
    printf("checking what was written\n");
    st = NtShzUpdate(SHZ_UPDATE_COMMIT, 0, 0, 0);
    if (st) {
        fail("The update was not accepted", st);
        goto bad;
    }
    CloseHandle(f);
    printf("The update is ready. Restart to use it; if it does not come up, the current system returns by itself.\n");
    return 0;
bad:
    CloseHandle(f);
    return 1;
}

int main(int argc, char **argv)
{
    NTSTATUS st;
    if (argc == 1 || (argc == 2 && !strcmp(argv[1], "status"))) return status();
    if (argc == 3 && !strcmp(argv[1], "install")) return install(argv[2]);
    if (argc == 2 && !strcmp(argv[1], "rollback")) {
        st = NtShzUpdate(SHZ_UPDATE_ROLLBACK, 0, 0, 0);
        if (st) return fail("Rollback", st);
        printf("Done. The earlier system is used from the next start.\n");
        return 0;
    }
    if (argc == 2 && !strcmp(argv[1], "confirm")) {
        st = NtShzUpdate(SHZ_UPDATE_CONFIRM, 0, 0, 0);
        if (st) return fail("Confirm", st);
        printf("The running update is now the confirmed system.\n");
        return 0;
    }
    printf("shzupdate [status]\nshzupdate install PACKAGE.shzup\nshzupdate rollback\nshzupdate confirm\n");
    return 2;
}
