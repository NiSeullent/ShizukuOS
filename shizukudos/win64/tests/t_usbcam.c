/* SPDX-License-Identifier: GPL-2.0-only
 * NtShzCamera and the camera app against the emulated USB webcam of tests/run_k64_usb_camera.py. The webcam offers
 * 160x120 YUY2 (top half luma 200, bottom half luma 50, gray) and 320x240 Motion-JPEG without Huffman tables.
 * With the argument "run" it checks the system call, then runs CAMERA.EXE and takes a photo, then waits for the unplug.
 * Without arguments it does nothing: the self-check run has no webcam. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "u_check.h"
#include "../../abi/shz_camera.h"

typedef LONG (NTAPI *cam_fn)(ULONG, const void *, ULONG, void *, ULONG, ULONG *);
static cam_fn g_cam;
#define NOT_CONNECTED 0xC000009Du
#define TIMED_OUT 0x00000102u
#define BUSY 0x80000011u
#define BAD_HANDLE 0xC0000008u

static unsigned call(ULONG op, const void *in, ULONG in_len, void *out, ULONG out_len)
{
    ULONG n = 0;
    return (unsigned)g_cam(op, in, in_len, out, out_len, &n);
}
static unsigned info(uint32_t index, shz_cam_info *o)
{
    shz_cam_info_in in = { sizeof in, index };
    ZeroMemory(o, sizeof *o);
    return call(SHZ_CAM_OP_INFO, &in, sizeof in, o, sizeof *o);
}
static unsigned open_mode(uint32_t id, uint32_t mode, shz_cam_open_out *o)
{
    shz_cam_open_in in = { sizeof in, id, mode, 0 };
    ZeroMemory(o, sizeof *o);
    return call(SHZ_CAM_OP_OPEN, &in, sizeof in, o, sizeof *o);
}
static unsigned close_camera(uint64_t handle)
{
    shz_cam_handle_in in = { sizeof in, 0, handle };
    return call(SHZ_CAM_OP_CLOSE, &in, sizeof in, 0, 0);
}
static unsigned read_frame(uint64_t handle, void *data, uint32_t capacity, shz_cam_read_out *o)
{
    shz_cam_read_in in = { sizeof in, 1000, handle, (uint64_t)(uintptr_t)data, capacity, 0 };
    ZeroMemory(o, sizeof *o);
    return call(SHZ_CAM_OP_READ, &in, sizeof in, o, sizeof *o);
}

static unsigned char g_frame[200000];

static int yuy2_right(const unsigned char *f)
{
    unsigned i;
    for (i = 0; i < 160u * 120u; ++i)
        if (f[i * 2] != (i < 160u * 60u ? 200 : 50) || f[i * 2 + 1] != 128) return 0;
    return 1;
}

static int run(void)
{
    static shz_cam_info a;
    shz_cam_open_out o, o2;
    shz_cam_read_out r;
    uint32_t i, yuy2 = 99, mjpeg = 99, last = 0, good = 0, s, bytes = 0;
    DWORD start;
    PROCESS_INFORMATION pi;
    STARTUPINFOW si;
    static WCHAR cmd[] = L"C:\\SHZ\\SYS64\\CAMERA.EXE";
    WIN32_FIND_DATAW found;
    WCHAR pattern[MAX_PATH];
    HWND window = 0;
    HANDLE find;

    g_cam = (cam_fn)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtShzCamera");
    U_CHECK("NtShzCamera is exported", g_cam != 0);
    if (!g_cam) return u_finish("USBCAM");
    (void)GetAsyncKeyState(VK_SHIFT);               /* input, and with it USB, starts with the first GUI call */
    for (start = GetTickCount(); GetTickCount() - start < 15000; Sleep(100)) if (!info(0, &a) && a.id) break;
    U_CHECKF("a camera appears", a.id != 0 && a.count == 1, "id=%u count=%u", (unsigned)a.id, (unsigned)a.count);
    if (!a.id) return u_finish("USBCAM");
    U_CHECK("it has its product name", a.name[0] == 'S' && a.name[1] == 'H' && a.name[2] == 'Z');
    for (i = 0; i < a.mode_count && i < SHZ_CAM_MODES; ++i) {
        if (a.mode[i].fourcc == SHZ_CAM_YUY2 && a.mode[i].width == 160 && a.mode[i].height == 120) yuy2 = i;
        if (a.mode[i].fourcc == SHZ_CAM_MJPEG && a.mode[i].width == 320 && a.mode[i].height == 240) mjpeg = i;
    }
    U_CHECKF("both modes are listed", a.mode_count == 2 && yuy2 != 99 && mjpeg != 99, "modes=%u", (unsigned)a.mode_count);
    if (yuy2 == 99 || mjpeg == 99) return u_finish("USBCAM");

    s = open_mode(a.id, 7, &o);
    U_CHECKF("an unknown mode is refused", s == 0xC000000Du, "%x", s);
    s = open_mode(a.id, yuy2, &o);
    U_CHECKF("the uncompressed mode opens", s == 0 && o.handle && o.max_frame == 38400, "%x %u", s, (unsigned)o.max_frame);
    s = open_mode(a.id, mjpeg, &o2);
    U_CHECKF("a second open is refused", s == BUSY, "%x", s);
    s = read_frame(o.handle, g_frame, 100, &r);
    U_CHECKF("a short buffer is refused", s == 0xC0000023u, "%x", s);
    for (i = 0; i < 10 && good < 3; ++i) {
        s = read_frame(o.handle, g_frame, sizeof g_frame, &r);
        if (s == TIMED_OUT) continue;
        if (s) break;
        if (r.length == 38400 && yuy2_right(g_frame) && r.sequence != last) { ++good; last = r.sequence; }
    }
    U_CHECKF("three uncompressed pictures arrive with the right bytes", good == 3, "good=%u status=%x length=%u",
             (unsigned)good, s, (unsigned)r.length);
    U_CHECK("the camera closes", close_camera(o.handle) == 0);
    U_CHECKF("a closed handle is refused", read_frame(o.handle, g_frame, sizeof g_frame, &r) == BAD_HANDLE, "read");

    s = open_mode(a.id, mjpeg, &o);
    for (i = 0; i < 100 && s == BUSY; ++i) { Sleep(20); s = open_mode(a.id, mjpeg, &o); }
    U_CHECKF("the Motion-JPEG mode opens", s == 0 && o.mode.fourcc == SHZ_CAM_MJPEG, "%x", s);
    for (i = 0, good = 0; i < 10 && good < 3; ++i) {
        s = read_frame(o.handle, g_frame, sizeof g_frame, &r);
        if (s == TIMED_OUT) continue;
        if (s) break;
        bytes = r.length;
        if (r.length > 4 && g_frame[0] == 0xff && g_frame[1] == 0xd8 && g_frame[r.length - 2] == 0xff &&
            g_frame[r.length - 1] == 0xd9) ++good;
    }
    U_CHECKF("three whole JPEG pictures arrive", good == 3, "good=%u status=%x length=%u", (unsigned)good, s,
             (unsigned)bytes);
    U_CHECK("the camera closes again", close_camera(o.handle) == 0);

    ZeroMemory(&si, sizeof si);
    si.cb = sizeof si;
    U_CHECK("the camera app starts",
            CreateProcessW(cmd, 0, 0, 0, FALSE, 0, 0, 0, &si, &pi) != 0);
    for (start = GetTickCount(); !window && GetTickCount() - start < 15000; Sleep(200))
        window = FindWindowW(L"ShzCamera", 0);
    U_CHECK("the camera window appears", window != 0);
    Sleep(5000);
    printf("USBCAM: app showing\n");
    Sleep(5000);
    if (window) PostMessageW(window, WM_KEYDOWN, VK_SPACE, 0);
    Sleep(2000);
    {
        DWORD n = GetEnvironmentVariableW(L"USERPROFILE", pattern, MAX_PATH - 64);
        unsigned k = 0;
        const WCHAR *tail = L"\\Pictures\\Camera\\photo-*.bmp";
        if (!n || n >= MAX_PATH - 64) { const WCHAR *d = L"C:\\SHZ"; for (n = 0; d[n]; ++n) pattern[n] = d[n]; }
        while (tail[k]) pattern[n++] = tail[k++];
        pattern[n] = 0;
        find = FindFirstFileW(pattern, &found);
        U_CHECKF("the space bar saves a photo", find != INVALID_HANDLE_VALUE &&
                 found.nFileSizeLow == 54u + 320u * 240u * 4u, "size=%u",
                 find != INVALID_HANDLE_VALUE ? (unsigned)found.nFileSizeLow : 0u);
        if (find != INVALID_HANDLE_VALUE) FindClose(find);
    }
    if (window) PostMessageW(window, WM_CLOSE, 0, 0);
    U_CHECK("the app closes", WaitForSingleObject(pi.hProcess, 8000) == WAIT_OBJECT_0);

    s = open_mode(a.id, yuy2, &o);
    for (i = 0; i < 100 && s == BUSY; ++i) { Sleep(20); s = open_mode(a.id, yuy2, &o); }
    U_CHECKF("the camera opens again after the app", s == 0, "%x", s);
    printf("USBCAM: unplug now\n");
    for (start = GetTickCount(); GetTickCount() - start < 15000;) {
        s = read_frame(o.handle, g_frame, sizeof g_frame, &r);
        if (s == NOT_CONNECTED) break;
    }
    U_CHECKF("after the unplug a read says so", s == NOT_CONNECTED, "%x", s);
    U_CHECK("and the handle still closes", close_camera(o.handle) == 0);
    U_CHECK("no camera is listed", !info(0, &a) && a.count == 0 && a.id == 0);
    return u_finish("USBCAM");
}

int main(int argc, char **argv)
{
    if (argc > 1 && !lstrcmpA(argv[1], "run")) return run();
    return 0;
}
