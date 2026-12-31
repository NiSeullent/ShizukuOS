/* SPDX-License-Identifier: GPL-2.0-only
 * USB storage as programs see it: drive letters, DRIVE_REMOVABLE, files, unplug and replug.
 *
 * Without arguments (the self-check run, no stick) it only checks that the fixed volume is not called removable.
 * With the argument "hotplug" it works with a host driver (tests/run_k64_usb_storage.py) that owns a FAT32 stick with
 * \HELLO.TXT on it: the program prints "USBDISK: pull" and "USBDISK: plug" when the host should unplug and replug. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "u_check.h"

#define CHECK(name, cond) U_CHECK(name, cond)
#define BIG (300u * 1024u + 123u)

static unsigned char big[BIG], back[BIG];
static char path[64];

static const char *on(char letter, const char *name)
{
    unsigned i = 0, n = 0;
    path[n++] = letter; path[n++] = ':'; path[n++] = '\\';
    while (name[i] && n + 1 < sizeof path) path[n++] = name[i++];
    path[n] = 0;
    return path;
}

/* The letter of a removable drive, waiting up to `ms`; 0 when none appears. */
static char wait_removable(DWORD ms)
{
    const DWORD start = GetTickCount();
    do {
        const DWORD mask = GetLogicalDrives();
        int i;
        for (i = 3; i < 26; ++i) {
            char root[4] = { (char)('A' + i), ':', '\\', 0 };
            if ((mask & (1u << i)) && GetDriveTypeA(root) == DRIVE_REMOVABLE) return root[0];
        }
        Sleep(200);
    } while (GetTickCount() - start < ms);
    return 0;
}

static int same(const void *a, const void *b, unsigned n)
{
    const unsigned char *x = a, *y = b;
    while (n--) if (*x++ != *y++) return 0;
    return 1;
}

static int read_whole(const char *name, void *buf, DWORD cap, DWORD *size)
{
    HANDLE h = CreateFileA(name, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    DWORD got = 0, n;
    if (h == INVALID_HANDLE_VALUE) return 0;
    while (got < cap && ReadFile(h, (char *)buf + got, cap - got, &n, 0) && n) got += n;
    CloseHandle(h);
    *size = got;
    return 1;
}

static int write_whole(const char *name, const void *buf, DWORD size)
{
    HANDLE h = CreateFileA(name, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    DWORD n = 0, at = 0;
    int ok;
    if (h == INVALID_HANDLE_VALUE) return 0;
    ok = 1;
    while (ok && at < size) {                       /* uneven pieces, across cluster and transfer boundaries */
        const DWORD step = size - at > 70001 ? 70001 : size - at;
        ok = WriteFile(h, (const char *)buf + at, step, &n, 0) && n == step;
        at += step;
    }
    ok = ok && FlushFileBuffers(h);
    CloseHandle(h);
    return ok;
}

static void hotplug(void)
{
    char letter, label[32] = { 0 }, fs[16] = { 0 }, root[4] = "?:\\";
    DWORD size = 0, serial = 0, spc, bps, free0 = 0, free1 = 0, total, n, i, start;
    HANDLE held;
    char one;
    (void)GetAsyncKeyState(VK_SHIFT);       /* input devices, the USB host among them, start with the first GUI call */
    letter = wait_removable(60000);
    CHECK("a removable drive appears", letter != 0);
    if (!letter) return;
    printf("USBDISK: drive %c\n", letter);
    root[0] = letter;
    CHECK("its file system is FAT32 and its label SHZUSB",
          GetVolumeInformationA(root, label, sizeof label, &serial, 0, 0, fs, sizeof fs) &&
          !lstrcmpA(fs, "FAT32") && !lstrcmpA(label, "SHZUSB"));
    CHECK("the file the host put there reads back", read_whole(on(letter, "HELLO.TXT"), back, sizeof back, &size) &&
          size == 22 && same(back, "hello from the host!\r\n", 22));
    CHECK("free space is reported", GetDiskFreeSpaceA(root, &spc, &bps, &free0, &total) && free0 && free0 <= total);
    for (i = 0; i < BIG; ++i) big[i] = (unsigned char)(i * 31u + (i >> 11));
    CHECK("a 300 KB file is written and flushed", write_whole(on(letter, "GUEST.BIN"), big, BIG));
    CHECK("it reads back identically", read_whole(on(letter, "GUEST.BIN"), back, sizeof back, &size) && size == BIG &&
          same(back, big, BIG));
    CHECK("free space went down", GetDiskFreeSpaceA(root, &spc, &bps, &free1, &total) && free1 < free0);
    CHECK("a directory with a long name can be made", CreateDirectoryA(on(letter, "A folder from the guest"), 0));
    CHECK("a file goes into it", write_whole(on(letter, "A folder from the guest\\note.txt"), "note", 4));
    CHECK("a file can be deleted", write_whole(on(letter, "GONE.TMP"), "x", 1) && DeleteFileA(on(letter, "GONE.TMP")) &&
          GetFileAttributesA(on(letter, "GONE.TMP")) == INVALID_FILE_ATTRIBUTES);
    held = CreateFileA(on(letter, "HELLO.TXT"), GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    CHECK("a handle is held open across the unplug", held != INVALID_HANDLE_VALUE);

    printf("USBDISK: pull\n");
    start = GetTickCount();
    while ((GetLogicalDrives() & (1u << (letter - 'A'))) && GetTickCount() - start < 30000) Sleep(200);
    CHECK("the drive letter goes away", !(GetLogicalDrives() & (1u << (letter - 'A'))));
    CHECK("reading through the old handle fails", !ReadFile(held, &one, 1, &n, 0) || n == 0);
    CHECK("opening a file there fails", GetFileAttributesA(on(letter, "HELLO.TXT")) == INVALID_FILE_ATTRIBUTES);
    CloseHandle(held);

    printf("USBDISK: plug\n");
    letter = wait_removable(60000);
    CHECK("the drive comes back", letter != 0);
    if (!letter) return;
    printf("USBDISK: drive %c\n", letter);
    CHECK("the file written before is still there", read_whole(on(letter, "GUEST.BIN"), back, sizeof back, &size) &&
          size == BIG && same(back, big, BIG));
    CHECK("and can be written again", write_whole(on(letter, "AGAIN.TXT"), "second time", 11));
}

int main(int argc, char **argv)
{
    if (argc > 1 && !lstrcmpA(argv[1], "hotplug")) hotplug();
    else CHECK("C: is not a removable drive", GetDriveTypeA("C:\\") != DRIVE_REMOVABLE);
    return u_finish("USBDISK");
}
