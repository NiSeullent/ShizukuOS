/* SPDX-License-Identifier: GPL-2.0-only
 * Guest half of run_k64_writeback.py: makes a directory and a file on E: without ever flushing them, then either
 * waits (the host cuts the power) or asks Windows' ExitWindowsEx to power off or restart.
 */
#include <windows.h>
#include "shzcrt.h"

static int has(const char *s, const char *word)
{
    for (; *s; ++s) {
        const char *a = s, *b = word;
        while (*b && *a == *b) { ++a; ++b; }
        if (!*b) return 1;
    }
    return 0;
}

int main(void)
{
    static unsigned char block[65536];
    const char *cmd = GetCommandLineA();
    HANDLE h;
    DWORD put, i, n;
    if (!CreateDirectoryW(L"E:\\WB", NULL)) { printf("WB-FAIL mkdir %u\n", (unsigned)GetLastError()); return 1; }
    h = CreateFileW(L"E:\\WB\\data.bin", GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { printf("WB-FAIL create %u\n", (unsigned)GetLastError()); return 1; }
    for (n = 0; n < 16; ++n) {
        for (i = 0; i < sizeof block; ++i) block[i] = (unsigned char)(i * 7u + n);
        if (!WriteFile(h, block, sizeof block, &put, NULL) || put != sizeof block) { printf("WB-FAIL write\n"); return 1; }
    }
    CloseHandle(h);
    printf("WB-WRITTEN bytes=%u\n", (unsigned)(16 * sizeof block));
    if (has(cmd, " off") || has(cmd, " restart")) {
        if (!ExitWindowsEx(has(cmd, " off") ? EWX_POWEROFF : EWX_REBOOT, 0))
            { printf("WB-FAIL exit %u\n", (unsigned)GetLastError()); return 1; }
    }
    Sleep(120000);
    printf("WB-FAIL still running\n");
    return 1;
}
