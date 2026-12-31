/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS 카메라: the picture of a USB webcam, and photos to Pictures\Camera (space bar or a click on the button).
 * A reader thread takes frames from NtShzCamera and converts them; the window only draws. */
#include "appkit.h"
#include "../../../abi/shz_camera.h"
#include "mjpeg.h"
#define STBI_NO_STDIO
#define STBI_ONLY_JPEG
#define STBI_NO_THREAD_LOCALS
#define STBI_ASSERT(x) ((void)0)
#define STBI_MALLOC(n) HeapAlloc(GetProcessHeap(), 0, (n))
#define STBI_FREE(p) ((p) ? (void)HeapFree(GetProcessHeap(), 0, (p)) : (void)0)
#define STBI_REALLOC(p, n) ((p) ? HeapReAlloc(GetProcessHeap(), 0, (p), (n)) : HeapAlloc(GetProcessHeap(), 0, (n)))
#define STB_IMAGE_IMPLEMENTATION
#define STB_IMAGE_STATIC
#include "stb_image.h"

typedef LONG (NTAPI *camera_fn)(ULONG, const void *, ULONG, void *, ULONG, ULONG *);
static camera_fn camera;
#define NOT_CONNECTED ((LONG)0xC000009D)
#define TIMED_OUT ((LONG)0x00000102)

static HWND window;
static CRITICAL_SECTION lock;
static uint32_t *picture;               /* top-down 0x00RRGGBB; guarded by lock, as are its size and the texts */
static int picture_w, picture_h;
static WCHAR camera_name[SHZ_CAM_NAME], note[MAX_PATH + 32];
static const WCHAR *status = L"카메라를 찾는 중입니다";
static volatile LONG quitting, frames;
static ak_buttons buttons;
#define ID_SHOT 1

static void say(const WCHAR *s)
{
    EnterCriticalSection(&lock);
    status = s;
    picture_w = picture_h = 0;
    LeaveCriticalSection(&lock);
    InvalidateRect(window, NULL, FALSE);
}
static int clamp(int v) { return v < 0 ? 0 : v > 255 ? 255 : v; }
/* BT.601 video range, the YUY2 default of UVC cameras. */
static void yuy2_to_bgra(const uint8_t *in, uint32_t *out, int w, int h)
{
    int i;
    for (i = 0; i < w * h; i += 2, in += 4) {
        const int u = in[1] - 128, v = in[3] - 128;
        const int r = 409 * v + 128, g = -100 * u - 208 * v + 128, b = 516 * u + 128;
        const int y0 = 298 * (in[0] - 16), y1 = 298 * (in[2] - 16);
        out[i] = (uint32_t)clamp((y0 + r) >> 8) << 16 | (uint32_t)clamp((y0 + g) >> 8) << 8 | (uint32_t)clamp((y0 + b) >> 8);
        out[i + 1] = (uint32_t)clamp((y1 + r) >> 8) << 16 | (uint32_t)clamp((y1 + g) >> 8) << 8 |
                     (uint32_t)clamp((y1 + b) >> 8);
    }
}
static void publish(const uint32_t *frame, int w, int h)
{
    EnterCriticalSection(&lock);
    if (w != picture_w || h != picture_h) {
        if (picture) HeapFree(GetProcessHeap(), 0, picture);
        picture = HeapAlloc(GetProcessHeap(), 0, (SIZE_T)w * h * 4);
        picture_w = picture ? w : 0;
        picture_h = picture ? h : 0;
    }
    if (picture) memcpy(picture, frame, (size_t)w * h * 4);
    status = NULL;
    LeaveCriticalSection(&lock);
    InterlockedIncrement(&frames);
    InvalidateRect(window, NULL, FALSE);
}
/* The largest mode up to 1280x720 that gives at least 10 pictures a second; uncompressed before Motion-JPEG. */
static int choose_mode(const shz_cam_info *c)
{
    int best = -1;
    uint32_t i, best_score = 0;
    for (i = 0; i < c->mode_count && i < SHZ_CAM_MODES; ++i) {
        const shz_cam_mode *m = &c->mode[i];
        uint32_t score = (uint32_t)m->width * m->height;
        if (m->width > 1280 || m->height > 720) score = 1;
        score = score * 2 + (m->fourcc == SHZ_CAM_YUY2);
        if (m->fps >= 10) score |= 0x80000000u;
        if (best < 0 || score > best_score) { best = (int)i; best_score = score; }
    }
    return best;
}
static void stream(const shz_cam_info *c)
{
    shz_cam_open_in oi = { sizeof oi, c->id, 0, 0 };
    shz_cam_open_out oo;
    ULONG n;
    uint8_t *raw = NULL, *jpeg = NULL;
    uint32_t *out = NULL;
    const int mode = choose_mode(c);
    LONG s;
    if (mode < 0) { say(L"이 카메라의 영상 형식은 지원하지 않습니다"); return; }
    oi.mode = (uint32_t)mode;
    ZeroMemory(&oo, sizeof oo);
    s = camera(SHZ_CAM_OP_OPEN, &oi, sizeof oi, &oo, sizeof oo, &n);
    if (s) {
        say(s == (LONG)0x80000011 ? L"다른 프로그램이 카메라를 쓰고 있습니다" : L"카메라를 켤 수 없습니다");
        return;
    }
    raw = HeapAlloc(GetProcessHeap(), 0, oo.max_frame);
    jpeg = HeapAlloc(GetProcessHeap(), 0, (SIZE_T)oo.max_frame + MJPEG_DHT_BYTES);
    out = HeapAlloc(GetProcessHeap(), 0, (SIZE_T)oo.mode.width * oo.mode.height * 4);
    say(L"영상을 기다리는 중입니다");
    while (raw && jpeg && out && !quitting) {
        shz_cam_read_in ri = { sizeof ri, 500, oo.handle, (uint64_t)(uintptr_t)raw, oo.max_frame, 0 };
        shz_cam_read_out ro;
        s = camera(SHZ_CAM_OP_READ, &ri, sizeof ri, &ro, sizeof ro, &n);
        if (s == TIMED_OUT) continue;
        if (s) break;
        if (oo.mode.fourcc == SHZ_CAM_YUY2) {
            if (ro.length != (uint32_t)oo.mode.width * oo.mode.height * 2) continue;
            yuy2_to_bgra(raw, out, oo.mode.width, oo.mode.height);
            publish(out, oo.mode.width, oo.mode.height);
        } else {
            int w, h, comp, i;
            const uint32_t length = mj_complete(raw, ro.length, jpeg);
            unsigned char *rgb = stbi_load_from_memory(jpeg, (int)length, &w, &h, &comp, 3);
            if (!rgb) continue;
            if (w <= oo.mode.width && h <= oo.mode.height) {
                for (i = 0; i < w * h; ++i)
                    out[i] = (uint32_t)rgb[i * 3] << 16 | (uint32_t)rgb[i * 3 + 1] << 8 | rgb[i * 3 + 2];
                publish(out, w, h);
            }
            stbi_image_free(rgb);
        }
    }
    {
        shz_cam_handle_in ci = { sizeof ci, 0, oo.handle };
        camera(SHZ_CAM_OP_CLOSE, &ci, sizeof ci, NULL, 0, &n);
    }
    if (raw) HeapFree(GetProcessHeap(), 0, raw);
    if (jpeg) HeapFree(GetProcessHeap(), 0, jpeg);
    if (out) HeapFree(GetProcessHeap(), 0, out);
}
static DWORD WINAPI reader(void *arg)
{
    static shz_cam_info info;
    (void)arg;
    while (!quitting) {
        shz_cam_info_in in = { sizeof in, 0 };
        ULONG n;
        ZeroMemory(&info, sizeof info);
        if (camera && !camera(SHZ_CAM_OP_INFO, &in, sizeof in, &info, sizeof info, &n) && info.id) {
            EnterCriticalSection(&lock);
            memcpy(camera_name, info.name, sizeof camera_name);
            camera_name[SHZ_CAM_NAME - 1] = 0;
            LeaveCriticalSection(&lock);
            stream(&info);
            if (quitting) break;
            Sleep(1000);
        } else {
            say(L"카메라가 없습니다. USB 카메라를 연결해 주세요");
            Sleep(1000);
        }
    }
    return 0;
}

/* <profile>\Pictures\Camera\photo-YYYYMMDD-HHMMSS.bmp */
static void take_photo(void)
{
    static const WCHAR *const part[] = {L"\\Pictures", L"\\Camera"};
    WCHAR path[MAX_PATH];
    BITMAPFILEHEADER fh;
    BITMAPINFOHEADER ih;
    SYSTEMTIME t;
    HANDLE f;
    DWORD n, done = 0;
    int i, y, w = 0, h = 0, ok = 0;
    uint32_t *copy = NULL;
    EnterCriticalSection(&lock);
    if (picture_w && picture_h && (copy = HeapAlloc(GetProcessHeap(), 0, (SIZE_T)picture_w * picture_h * 4)) != NULL) {
        w = picture_w;
        h = picture_h;
        memcpy(copy, picture, (size_t)w * h * 4);
    }
    LeaveCriticalSection(&lock);
    if (!copy) return;
    n = GetEnvironmentVariableW(L"USERPROFILE", path, MAX_PATH - 64);
    if (!n || n >= MAX_PATH - 64) ak_copy(path, MAX_PATH, L"C:\\SHZ");
    for (i = 0; i < 2; ++i) {
        ak_cat(path, MAX_PATH, part[i]);
        CreateDirectoryW(path, NULL);
    }
    GetLocalTime(&t);
    ak_cat(path, MAX_PATH, L"\\photo-");
    ak_cat_u(path, MAX_PATH, t.wYear, 4);
    ak_cat_u(path, MAX_PATH, t.wMonth, 2);
    ak_cat_u(path, MAX_PATH, t.wDay, 2);
    ak_cat(path, MAX_PATH, L"-");
    ak_cat_u(path, MAX_PATH, t.wHour, 2);
    ak_cat_u(path, MAX_PATH, t.wMinute, 2);
    ak_cat_u(path, MAX_PATH, t.wSecond, 2);
    ak_cat(path, MAX_PATH, L".bmp");
    ZeroMemory(&fh, sizeof fh);
    ZeroMemory(&ih, sizeof ih);
    ih.biSize = sizeof ih;
    ih.biWidth = w;
    ih.biHeight = h;
    ih.biPlanes = 1;
    ih.biBitCount = 32;
    fh.bfType = 0x4d42;
    fh.bfOffBits = sizeof fh + sizeof ih;
    fh.bfSize = fh.bfOffBits + (DWORD)w * h * 4;
    f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        ok = WriteFile(f, &fh, sizeof fh, &done, NULL) && WriteFile(f, &ih, sizeof ih, &done, NULL);
        for (y = h - 1; ok && y >= 0; --y) ok = WriteFile(f, copy + (size_t)y * w, (DWORD)w * 4, &done, NULL) && done == (DWORD)w * 4;
        CloseHandle(f);
    }
    HeapFree(GetProcessHeap(), 0, copy);
    ak_copy(note, MAX_PATH + 32, ok ? L"저장했습니다: " : L"저장하지 못했습니다: ");
    ak_cat(note, MAX_PATH + 32, path);
    InvalidateRect(window, NULL, FALSE);
}

static void draw(HWND w, HDC dc)
{
    static ak_canvas canvas;
    RECT rc;
    int width, height, bar = 64, area;
    BITMAPINFO bi;
    GetClientRect(w, &rc);
    width = rc.right;
    height = rc.bottom;
    area = height - bar;
    if (width <= 0 || area <= 0 || !ak_canvas_size(&canvas, width, height)) return;
    ak_clear(&canvas, 0x101014);
    ak_buttons_reset(&buttons);
    ak_button_add(&canvas, &buttons, width / 2 - 70, area + 12, 140, 40, ID_SHOT, L"사진 찍기", 1, 10);
    ak_text(&canvas, 16, area, width / 2 - 100, bar, camera_name, 14, 400, 0xb0b0b8, DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS);
    ak_text(&canvas, width / 2 + 86, area, width / 2 - 100, bar, note, 12, 400, 0xb0b0b8, DT_WORDBREAK);
    EnterCriticalSection(&lock);
    if (status) ak_text(&canvas, 16, 0, width - 32, area, status, 16, 400, 0xd8d8e0, DT_SINGLELINE | DT_CENTER | DT_VCENTER);
    ak_present(&canvas, canvas.dc);
    if (picture_w) {
        int pw = width, ph = (int)((long long)picture_h * width / picture_w);
        if (ph > area) {
            ph = area;
            pw = (int)((long long)picture_w * area / picture_h);
        }
        ZeroMemory(&bi, sizeof bi);
        bi.bmiHeader.biSize = sizeof bi.bmiHeader;
        bi.bmiHeader.biWidth = picture_w;
        bi.bmiHeader.biHeight = -picture_h;
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        SetStretchBltMode(canvas.dc, HALFTONE);
        StretchDIBits(canvas.dc, (width - pw) / 2, (area - ph) / 2, pw, ph, 0, 0, picture_w, picture_h, picture, &bi,
                      DIB_RGB_COLORS, SRCCOPY);
    }
    LeaveCriticalSection(&lock);
    ak_present(&canvas, dc);
}
static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    switch (m) {
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(w, &ps);
        draw(w, dc);
        EndPaint(w, &ps);
        return 0;
    }
    case WM_ERASEBKGND: return 1;
    case WM_KEYDOWN:
        if (wp == VK_SPACE || wp == VK_RETURN) take_photo();
        return 0;
    case WM_MOUSEMOVE: case WM_MOUSELEAVE: case WM_LBUTTONDOWN: case WM_LBUTTONUP:
        if (ak_mouse(&buttons, w, m, lp) == ID_SHOT) take_photo();
        return 0;
    case WM_DESTROY:
        InterlockedExchange(&quitting, 1);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

int main(void)
{
    HANDLE thread;
    InitializeCriticalSection(&lock);
    camera = (camera_fn)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtShzCamera");
    ak_look();
    window = ak_window(L"ShzCamera", L"카메라", proc, 720, 600, WS_OVERLAPPEDWINDOW);
    if (!window) return 1;
    thread = CreateThread(NULL, 0, reader, NULL, 0, NULL);
    ak_run();
    InterlockedExchange(&quitting, 1);
    if (thread) WaitForSingleObject(thread, 3000);
    return 0;
}
