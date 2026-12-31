/* SPDX-License-Identifier: GPL-2.0-only
 * Copy-on-write image pages: two processes running the same programs share unmodified image pages, and a write by either
 * one (its own, or WriteProcessMemory from outside) is seen by that process only. */
#include "k32test.h"
#include <psapi.h>

/* Read-only data on its own page, identical in every instance of this program. */
static const volatile DWORD marker[1024] __attribute__((aligned(4096))) = { 0x11111111 };
static volatile DWORD writable[1024] __attribute__((aligned(4096))) = { 0x33333333 };

static int share_count(const void *address)
{
    PSAPI_WORKING_SET_EX_INFORMATION w;
    w.VirtualAddress = (PVOID)address;
    if (!K32QueryWorkingSetEx(GetCurrentProcess(), &w, sizeof w) || !w.VirtualAttributes.Valid)
        return -1;
    return w.VirtualAttributes.Shared ? (int)w.VirtualAttributes.ShareCount : 1;
}

static int child(void)
{
    HANDLE ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, L"shz.cow.ready");
    HANDLE go = OpenEventW(SYNCHRONIZE, FALSE, L"shz.cow.go");
    DWORD first = marker[0];
    int bad = 0;
    writable[1] = 7;                                    /* a write of its own */
    if (!ready || !go || !SetEvent(ready) || WaitForSingleObject(go, 30000) != WAIT_OBJECT_0)
        return 100;
    if (first != 0x11111111) bad |= 1;
    if (marker[0] != 0x11111111) bad |= 2;              /* the parent's write must not show here */
    if (marker[1] != 0x55555555) bad |= 4;              /* the parent's WriteProcessMemory must */
    if (writable[0] != 0x33333333 || writable[1] != 7) bad |= 8;
    return bad;
}

int main(int argc, char **argv)
{
    HANDLE ready, go;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    WCHAR cmd[MAX_PATH + 16], *p;
    DWORD old, code = 999, value = 0x55555555;
    SIZE_T done = 0;
    const void *sleep_page = (const void *)((ULONG_PTR)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "Sleep"));

    if (argc > 1)
        return child();
    ready = CreateEventW(0, TRUE, FALSE, L"shz.cow.ready");
    go = CreateEventW(0, TRUE, FALSE, L"shz.cow.go");
    CHECK(ready && go, "events created");
    cmd[0] = '"';
    GetModuleFileNameW(0, cmd + 1, MAX_PATH);
    for (p = cmd; *p; ++p) {}
    *p++ = '"'; *p++ = ' '; *p++ = 'c'; *p = 0;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    CHECK(marker[0] == 0x11111111 && writable[0] == 0x33333333, "initial values");
    CHECK(CreateProcessW(0, cmd, 0, 0, FALSE, 0, 0, 0, &si, &pi), "second instance started");
    CHECK(WaitForSingleObject(ready, 30000) == WAIT_OBJECT_0, "second instance ready");
    CHECKV(share_count(sleep_page) >= 2, "kernel32 code page is shared between the processes", "count %d",
           share_count(sleep_page));
    CHECKV(share_count((const void *)marker) >= 2, "the program's read-only page is shared", "count %d",
           share_count((const void *)marker));

    CHECK(VirtualProtect((void *)marker, 4096, PAGE_READWRITE, &old), "read-only page made writable");
    *(volatile DWORD *)&marker[0] = 0x22222222;
    CHECK(marker[0] == 0x22222222, "write reads back");
    CHECKV(share_count((const void *)marker) == 1, "written page is private again", "count %d",
           share_count((const void *)marker));
    CHECK(VirtualProtect((void *)marker, 4096, old, &old), "protection restored");
    CHECK(marker[0] == 0x22222222, "private copy survives the protection change");

    CHECK(VirtualProtectEx(pi.hProcess, (void *)marker, 4096, PAGE_READWRITE, &old), "protect in the other process");
    CHECK(WriteProcessMemory(pi.hProcess, (void *)&marker[1], &value, sizeof value, &done) && done == sizeof value,
          "WriteProcessMemory into the other process");
    CHECK(marker[1] == 0, "that write does not show here");
    writable[1] = 9;

    CHECK(SetEvent(go), "second instance released");
    CHECK(WaitForSingleObject(pi.hProcess, 30000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code),
          "second instance finished");
    CHECKV(code == 0, "each process kept its own writes", "child reported %lu", (unsigned long)code);
    CHECK(writable[1] == 9, "own data kept");
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    printf("T_COW done, %d checks, %d failed\n", k32t_checks, k32t_failed);
    return k32t_failed ? 1 : 0;
}
