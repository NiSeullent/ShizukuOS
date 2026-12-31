/* SPDX-License-Identifier: GPL-2.0-only
 * Threads that create, delete and look up files in one directory at the same time. The kernel is preemptible, so a
 * lookup can be interrupted half way down the directory while another thread removes the entry it stands on.
 *   T_FSRACE.EXE [seconds]          default 2, so the ordinary suite stays short */
#include "k32test.h"

#define THREADS 4
#define NAMES 96

static volatile LONG stop_flag, operations, errors;

static unsigned next(unsigned *x) { *x = *x * 1103515245u + 12345u; return *x >> 8; }

static DWORD WINAPI churn(LPVOID arg)
{
    unsigned x = 0x9e3779b9u * (unsigned)((ULONG_PTR)arg + 1);
    while (!stop_flag) {
        char name[64];
        const unsigned which = next(&x) % NAMES;
        snprintf(name, sizeof name, "C:\\SHZ\\fsrace\\entry_%u.bin", which);
        switch (next(&x) % 3) {
        case 0: {
            HANDLE h = CreateFileA(name, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0,
                                   CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
            if (h != INVALID_HANDLE_VALUE) {
                char data[700];
                DWORD done;
                memset(data, (int)which, sizeof data);
                WriteFile(h, data, 1 + next(&x) % sizeof data, &done, 0);      /* the heap block of a freed node is reused */
                CloseHandle(h);
            } else if (GetLastError() != ERROR_ACCESS_DENIED) {                /* denied: another thread is deleting it */
                InterlockedIncrement(&errors);
            }
            break;
        }
        case 1:
            DeleteFileA(name);
            break;
        default:
            GetFileAttributesA(name);
            break;
        }
        InterlockedIncrement(&operations);
    }
    return 0;
}

int main(int argc, char **argv)
{
    HANDLE threads[THREADS];
    unsigned seconds = 0, i;
    const char *s = argc > 1 ? argv[1] : "2";
    while (*s >= '0' && *s <= '9') seconds = seconds * 10 + (unsigned)(*s++ - '0');
    CreateDirectoryA("C:\\SHZ\\fsrace", 0);
    for (i = 0; i < THREADS; ++i) {
        threads[i] = CreateThread(0, 0, churn, (LPVOID)(ULONG_PTR)i, 0, 0);
        CHECK(threads[i] != 0, "thread started");
    }
    Sleep(seconds * 1000u);
    stop_flag = 1;
    CHECK(WaitForMultipleObjects(THREADS, threads, TRUE, 60000) == WAIT_OBJECT_0, "every thread ended");
    CHECKV(operations > 0 && !errors, "files created, deleted and looked up together", "%ld operations, %ld errors",
           (long)operations, (long)errors);
    for (i = 0; i < NAMES; ++i) {
        char name[64];
        snprintf(name, sizeof name, "C:\\SHZ\\fsrace\\entry_%u.bin", i);
        DeleteFileA(name);
    }
    CHECK(RemoveDirectoryA("C:\\SHZ\\fsrace"), "the directory is empty again");
    printf("T_FSRACE done, %d checks, %d failed, %ld operations\n", k32t_checks, k32t_failed, (long)operations);
    return k32t_failed ? 1 : 0;
}
