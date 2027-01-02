/* SPDX-License-Identifier: GPL-2.0-only
 * Threads that create, delete, rename and look up files in one directory at the same time. The kernel is preemptible, so
 * a lookup can be interrupted half way down the directory while another thread removes the entry it stands on. Before
 * that: a handle stays usable when its file is renamed, or replaced by a rename, through another handle.
 *   T_FSRACE.EXE [seconds]          default 2, so the ordinary suite stays short */
#include "k32test.h"

#define THREADS 4
#define NAMES 96

static volatile LONG stop_flag, operations, errors;

static unsigned next(unsigned *x) { *x = *x * 1103515245u + 12345u; return *x >> 8; }

static DWORD read_text(HANDLE h, char *buf, DWORD cap)
{
    DWORD got = 0;
    SetFilePointer(h, 0, 0, FILE_BEGIN);
    if (!ReadFile(h, buf, cap - 1, &got, 0)) got = 0;
    buf[got] = 0;
    return got;
}

static HANDLE open_file(const char *name, DWORD disposition)
{
    return CreateFileA(name, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0,
                       disposition, FILE_ATTRIBUTE_NORMAL, 0);
}

/* A file renamed, and one replaced, while a second handle is open on it. */
static void renames_with_open_handles(void)
{
    static const char a[] = "C:\\SHZ\\fsrace\\a.txt", b[] = "C:\\SHZ\\fsrace\\b.txt", c[] = "C:\\SHZ\\fsrace\\c.txt";
    char text[64];
    DWORD done;
    HANDLE first = open_file(a, CREATE_ALWAYS), second, target;
    CHECK(first != INVALID_HANDLE_VALUE && WriteFile(first, "moved", 5, &done, 0), "a.txt written");
    second = open_file(a, OPEN_EXISTING);
    CHECK(second != INVALID_HANDLE_VALUE, "a second handle on a.txt");
    CHECK(MoveFileA(a, b), "a.txt renamed to b.txt while open");
    CHECK(read_text(first, text, sizeof text) == 5 && !strcmp(text, "moved"), "the first handle still reads it");
    CHECK(read_text(second, text, sizeof text) == 5 && !strcmp(text, "moved"), "the second handle still reads it");
    CHECK(WriteFile(second, "!", 1, &done, 0) && read_text(first, text, sizeof text) == 6, "both handles are the same file");
    CloseHandle(first);
    CloseHandle(second);
    target = open_file(c, CREATE_ALWAYS);
    CHECK(target != INVALID_HANDLE_VALUE && WriteFile(target, "old", 3, &done, 0), "c.txt written");
    CHECK(MoveFileExA(b, c, MOVEFILE_REPLACE_EXISTING), "b.txt renamed over the open c.txt");
    CHECK(read_text(target, text, sizeof text) == 3 && !strcmp(text, "old"), "the open handle still reads the replaced file");
    CloseHandle(target);
    second = open_file(c, OPEN_EXISTING);
    CHECK(second != INVALID_HANDLE_VALUE && read_text(second, text, sizeof text) == 6 && !strcmp(text, "moved!"),
          "c.txt is the renamed file");
    CloseHandle(second);
    CHECK(DeleteFileA(c), "c.txt deleted");
}

static DWORD WINAPI churn(LPVOID arg)
{
    unsigned x = 0x9e3779b9u * (unsigned)((ULONG_PTR)arg + 1);
    while (!stop_flag) {
        char name[64];
        const unsigned which = next(&x) % NAMES;
        snprintf(name, sizeof name, "C:\\SHZ\\fsrace\\entry_%u.bin", which);
        switch (next(&x) % 4) {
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
        case 2: {
            char other[64];
            snprintf(other, sizeof other, "C:\\SHZ\\fsrace\\entry_%u.bin", next(&x) % NAMES);
            MoveFileExA(name, other, MOVEFILE_REPLACE_EXISTING);     /* may fail: gone, or being deleted */
            break;
        }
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
    renames_with_open_handles();
    for (i = 0; i < THREADS; ++i) {
        threads[i] = CreateThread(0, 0, churn, (LPVOID)(ULONG_PTR)i, 0, 0);
        CHECK(threads[i] != 0, "thread started");
    }
    Sleep(seconds * 1000u);
    stop_flag = 1;
    CHECK(WaitForMultipleObjects(THREADS, threads, TRUE, 60000) == WAIT_OBJECT_0, "every thread ended");
    CHECKV(operations > 0 && !errors, "files created, deleted, renamed and looked up together", "%ld operations, %ld errors",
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
