/* SPDX-License-Identifier: GPL-2.0-only
 * Sapphire: the ShizukuOS photo viewer and editor (native Win64 GUI application).
 *
 * Viewing: fit, zoom and pan; previous/next through the folder; thumbnails; slideshow; full screen; animated GIF; the
 * camera data of a JPEG (EXIF) with its orientation applied. Editing works on the pixels in ONE 32 bpp top-down GDI DIB
 * section (CreateDIBSection) selected into a memory DC: drawing, crop, rotate, mirror, filters, brightness / contrast /
 * saturation, resize, with multi-level undo. Saving never overwrites anything but a BMP source (and a file the user
 * named in "save as"); every write goes to a temporary file that is read back before it takes the destination name.
 * Formats: BMP and PNG through sapphire_img.c (vendored LodePNG); JPEG, GIF, TGA, PSD, WebP, QOI and SVG through the
 * runtime's codec DLLs (appkit/image.h; transparency is shown over white). Everything else is refused with a reason.
 *
 * Keys: Ctrl+O open, Ctrl+L type a path; Left/Right or PageUp/PageDown previous/next, Home/End first/last;
 * + - wheel zoom, Ctrl+0 fit, Ctrl+1 actual size, arrows pan when zoomed; T thumbnails, F5 slideshow, F11 full screen,
 * Ctrl+I information, Ctrl+E edit panel; P L R E F tools, C crop (Enter applies), 1-8 colour, [ ] pen width;
 * Ctrl+R / Ctrl+Shift+R rotate, H V mirror, I invert, G grey, S sepia, B blur, N sharpen; Ctrl+Z / Ctrl+Y undo and redo,
 * Ctrl+D discard edits, Ctrl+S save, Ctrl+Shift+S save as, Ctrl+B convert the folder, Ctrl+G make a GIF of the folder.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <png.h>
#include <stb_image_write.h>
#include "image.h"
#include "appkit.h"
#include "shzcrt.h"
#include "sapphire_img.h"
#include "sapphire_ops.h"
#include "sapphire_exif.h"
#include "sapphire_gif.h"

#define PATH_CAP 260
#define TOOL_H 52
#define STATUS_H 28
#define PANEL_W 236
#define MAX_LIST 2000
#define UNDO_STEPS 24
#define UNDO_PIXELS (64u * 1024u * 1024u)      /* memory the undo and redo snapshots may hold together, in pixels */
#define GIF_PIXELS (32u * 1024u * 1024u)       /* decoded animation limit: width * height * frames */
#define GIFMAKE_DIM 480
#define GIFMAKE_FRAMES 60
#define CONVERT_DIM 2048
#define THUMB 128
#define CELL_W 152
#define CELL_H 168
#define THUMB_CACHE 160

enum {
    B_OPEN = 1, B_SAVE, B_SAVEAS, B_UNDO, B_REDO, B_PREV, B_NEXT, B_ZOOMOUT, B_FIT, B_ZOOMIN, B_GRID, B_SLIDE, B_FULL,
    B_INFO, B_EDIT, B_ROTL, B_ROTR, B_FLIPH, B_FLIPV, B_GRAY, B_INVERT, B_SEPIA, B_BLUR, B_SHARPEN, B_APPLY, B_RESET,
    B_SIZE25, B_SIZE50, B_SIZE75, B_SIZE200, B_CONVERT, B_GIFMAKE, B_THINNER, B_THICKER, B_BRIGHT, B_CONTRAST, B_SAT,
    B_TOOL = 60, B_COLOR = 80, B_THUMB = 1000
};
enum tool { T_PEN, T_LINE, T_RECT, T_ELLIPSE, T_FILL, T_CROP, T_COUNT };
enum panel { P_NONE, P_EDIT, P_INFO };
enum { TIMER_SLIDE = 1, TIMER_ANIM, TIMER_WORK };
enum work { W_NONE, W_CONVERT, W_GIF };

typedef struct snapshot { uint32_t *px; int w, h; } snapshot;

static HINSTANCE g_inst;
static HWND g_wnd;
static ak_canvas g_cv;
static ak_buttons g_bs;
static WCHAR g_path[PATH_CAP], g_input[PATH_CAP];
static WCHAR g_status[220] = L"그림을 열거나 Ctrl+L로 경로를 입력하세요.";
static int g_input_mode;

/* the picture: the DIB section, its memory DC and the originally selected bitmap are released together */
static HBITMAP g_dib;
static HDC g_mem;
static HGDIOBJ g_mem_old;
static uint32_t *g_bits;
static int g_w, g_h, g_kind;                    /* g_kind: 'b' BMP, 'j' JPEG, 'p' PNG, 'o' other */
static unsigned long long g_file_size;
static sap_exif g_exif;

static snapshot g_undo[UNDO_STEPS], g_redo[UNDO_STEPS];
static int g_nundo, g_nredo, g_dirty;

static int g_tool = T_PEN, g_penw = 4, g_color = 2, g_panel = P_NONE;
static int g_adj[3];                            /* brightness, contrast, saturation not applied yet */
static uint32_t *g_adj_base;                    /* the pixels the sliders work from */
static int g_zoom;                              /* per mille; 0 = fit */
static int g_sx, g_sy;                          /* pan, in shown pixels */
static int g_drag, g_x0, g_y0, g_x1, g_y1, g_px, g_py, g_crop;
static int g_full, g_slide, g_grid;
static RECT g_restore;
static const COLORREF g_palette[8] = {RGB(0, 0, 0), RGB(255, 255, 255), RGB(220, 30, 30), RGB(30, 160, 40),
                                      RGB(30, 70, 220), RGB(240, 220, 30), RGB(160, 40, 200), RGB(120, 120, 120)};

/* the pictures of the current folder */
static WCHAR g_dir[PATH_CAP];
static WCHAR (*g_list)[MAX_PATH];
static int g_nlist, g_index = -1;

/* animated GIF */
static unsigned char *g_anim;                   /* RGBA frames, from stb */
static int *g_delays;
static int g_nframes, g_frame;

/* thumbnails */
static struct thumb { int index; uint32_t *px; int w, h; } g_thumbs[THUMB_CACHE];
static int g_thumb_next, g_grid_top, g_grid_sel;

/* background work, one picture per timer tick so the window keeps answering */
static int g_work, g_work_at, g_work_done, g_work_failed;
static sgif g_enc;
typedef struct membuf { uint8_t *p; size_t n, cap; } membuf;
static membuf g_gifbuf;
static uint32_t *g_gif_frame;
static int g_gif_w, g_gif_h;

static void repaint(void) { if (g_wnd) InvalidateRect(g_wnd, 0, FALSE); }

static void say(const WCHAR *a, const WCHAR *b)
{
    ak_copy(g_status, 220, a);
    if (b) ak_cat(g_status, 220, b);
    repaint();
}

static void say_n(const WCHAR *a, unsigned long long n, const WCHAR *b)
{
    ak_copy(g_status, 220, a);
    ak_cat_u(g_status, 220, n, 1);
    if (b) ak_cat(g_status, 220, b);
    repaint();
}

static void narrow(char *dst, unsigned cap, const WCHAR *src)
{
    if (!WideCharToMultiByte(CP_UTF8, 0, src, -1, dst, (int)cap, 0, 0)) dst[0] = 0;
    dst[cap - 1] = 0;
}

static const WCHAR *base_name(const WCHAR *p)
{
    const WCHAR *n = p;
    for (; *p; ++p) if (*p == L'\\' || *p == L'/') n = p + 1;
    return n;
}

/* "C:\a\b.jpg" -> "C:\a" (a drive root keeps its backslash) */
static void dir_of(const WCHAR *path, WCHAR *out)
{
    int n = (int)(base_name(path) - path);
    if (n > 3) --n;
    ak_copy(out, n + 1 > PATH_CAP ? PATH_CAP : n + 1, path);
}

static int exists(const WCHAR *path) { return GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES; }

/* <stem of source><suffix><ext> in dir, with " 2", " 3"... added until the name is free. */
static int free_name(WCHAR *out, const WCHAR *dir, const WCHAR *source, const WCHAR *suffix, const WCHAR *ext)
{
    WCHAR stem[MAX_PATH], name[MAX_PATH];
    int i, n;
    ak_copy(stem, MAX_PATH, base_name(source));
    for (n = ak_len(stem) - 1; n > 0; --n) if (stem[n] == L'.') { stem[n] = 0; break; }
    for (i = 1; i < 1000; ++i) {
        ak_copy(name, MAX_PATH, stem);
        ak_cat(name, MAX_PATH, suffix);
        if (i > 1) { ak_cat(name, MAX_PATH, L" "); ak_cat_u(name, MAX_PATH, (unsigned)i, 1); }
        ak_cat(name, MAX_PATH, ext);
        if (ak_len(dir) + ak_len(name) + 2 >= PATH_CAP) return 0;
        ak_path_join(out, PATH_CAP, dir, name);
        if (!exists(out)) return 1;
    }
    return 0;
}

/* ---------------------------------------------------------------- files */

/* Reads a whole file with an explicit size cap; on failure *err holds the Win32 error or 0 for "too large". */
static uint8_t *read_file(const WCHAR *path, size_t *len, DWORD *err)
{
    LARGE_INTEGER size;
    uint8_t *buf;
    DWORD off = 0, got;
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    *err = 0;
    if (f == INVALID_HANDLE_VALUE) { *err = GetLastError(); return 0; }
    if (!GetFileSizeEx(f, &size)) { *err = GetLastError(); CloseHandle(f); return 0; }
    if (size.QuadPart <= 0 || size.QuadPart > (LONGLONG)SAP_MAX_FILE * 4) {
        CloseHandle(f);
        *err = size.QuadPart <= 0 ? ERROR_FILE_INVALID : 0;
        return 0;
    }
    buf = (uint8_t *)sap_alloc((size_t)size.QuadPart);
    if (!buf) { CloseHandle(f); *err = ERROR_NOT_ENOUGH_MEMORY; return 0; }
    while (off < (DWORD)size.QuadPart) {
        if (!ReadFile(f, buf + off, (DWORD)size.QuadPart - off, &got, 0) || !got) {
            *err = GetLastError(); if (!*err) *err = ERROR_HANDLE_EOF;
            CloseHandle(f); sap_free(buf); return 0;
        }
        off += got;
    }
    CloseHandle(f);
    *len = (size_t)size.QuadPart;
    return buf;
}

/* Writes buf beside `out`, reads it back, and only then gives it the name. */
static int write_file(const WCHAR *out, const uint8_t *buf, size_t blen)
{
    WCHAR tmp[PATH_CAP + 32];
    uint8_t *back;
    size_t rlen = 0;
    DWORD off = 0, wrote, err;
    HANDLE f = INVALID_HANDLE_VALUE;
    unsigned attempt;
    int ok;
    for (attempt = 0; attempt < 32 && f == INVALID_HANDLE_VALUE; ++attempt) {
        ak_copy(tmp, PATH_CAP + 32, out);
        ak_cat(tmp, PATH_CAP + 32, L".");
        ak_cat_u(tmp, PATH_CAP + 32, GetCurrentProcessId(), 1);
        ak_cat(tmp, PATH_CAP + 32, L"-");
        ak_cat_u(tmp, PATH_CAP + 32, attempt, 1);
        ak_cat(tmp, PATH_CAP + 32, L".tmp");
        f = CreateFileW(tmp, GENERIC_WRITE, 0, 0, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, 0);
        if (f == INVALID_HANDLE_VALUE && GetLastError() != ERROR_FILE_EXISTS && GetLastError() != ERROR_ALREADY_EXISTS) break;
    }
    if (f == INVALID_HANDLE_VALUE) { say_n(L"임시 파일을 만들 수 없습니다. 오류 ", GetLastError(), 0); return 0; }
    ok = blen <= 0x7FFFFFFF;
    while (ok && off < blen) {
        if (!WriteFile(f, buf + off, (DWORD)(blen - off), &wrote, 0) || !wrote) ok = 0;
        else off += wrote;
    }
    if (ok && !FlushFileBuffers(f)) ok = 0;
    if (!CloseHandle(f)) ok = 0;
    if (ok) {
        back = read_file(tmp, &rlen, &err);
        ok = back && rlen == blen && !memcmp(back, buf, blen);
        if (back) sap_free(back);
    }
    if (ok) ok = MoveFileExW(tmp, out, MOVEFILE_REPLACE_EXISTING) != 0;
    if (!ok) {
        err = GetLastError();
        DeleteFileW(tmp);
        say_n(L"저장하지 못했습니다. 원본은 그대로입니다. 오류 ", err, 0);
    }
    return ok;
}

static void mem_write(void *ctx, void *data, int n)
{
    membuf *m = ctx;
    if (n <= 0 || !m->cap) return;                /* cap 0 marks an earlier failure */
    if (m->n + (size_t)n > m->cap) {
        size_t cap = (m->n + (size_t)n) * 2;
        uint8_t *p = cap < (256u << 20) ? HeapReAlloc(GetProcessHeap(), 0, m->p, cap) : NULL;
        if (!p) { m->cap = 0; return; }
        m->p = p;
        m->cap = cap;
    }
    memcpy(m->p + m->n, data, (size_t)n);
    m->n += (size_t)n;
}

static int mem_put(void *ctx, const uint8_t *p, size_t n)
{
    mem_write(ctx, (void *)p, (int)n);
    return ((membuf *)ctx)->cap != 0;
}

static int mem_open(membuf *m)
{
    m->n = 0;
    m->cap = 65536;
    m->p = HeapAlloc(GetProcessHeap(), 0, m->cap);
    if (!m->p) m->cap = 0;
    return m->p != 0;
}

static void mem_close(membuf *m)
{
    if (m->p) HeapFree(GetProcessHeap(), 0, m->p);
    m->p = 0;
    m->n = m->cap = 0;
}

/* Encodes w x h 0x00RRGGBB pixels as ext says (.png, .jpg/.jpeg, .bmp) and writes them safely. */
static int save_pixels(const WCHAR *out, const uint32_t *px, int w, int h)
{
    int ok = 0;
    size_t i, n = (size_t)w * h;
    if (ak_ext_match(out, L";.bmp;")) {
        uint8_t *buf = 0;
        size_t blen = 0;
        enum sap_status st = sap_encode_bmp24(px, (uint32_t)w, (uint32_t)h, &buf, &blen);
        if (st != SAP_OK) { say(L"이 크기는 BMP로 저장할 수 없습니다.", 0); return 0; }
        ok = write_file(out, buf, blen);
        sap_free(buf);
    } else if (ak_ext_match(out, L";.jpg;.jpeg;")) {
        unsigned char *rgb = HeapAlloc(GetProcessHeap(), 0, n * 3);
        membuf m;
        if (!rgb || !mem_open(&m)) { if (rgb) HeapFree(GetProcessHeap(), 0, rgb); say(L"메모리가 부족합니다.", 0); return 0; }
        for (i = 0; i < n; ++i) {
            rgb[3 * i] = (unsigned char)(px[i] >> 16);
            rgb[3 * i + 1] = (unsigned char)(px[i] >> 8);
            rgb[3 * i + 2] = (unsigned char)px[i];
        }
        ok = stbi_write_jpg_to_func(mem_write, &m, w, h, 3, rgb, 92) && m.cap && write_file(out, m.p, m.n);
        mem_close(&m);
        HeapFree(GetProcessHeap(), 0, rgb);
    } else if (ak_ext_match(out, L";.png;")) {
        unsigned char *rgb = HeapAlloc(GetProcessHeap(), 0, n * 3);
        png_image p;
        png_alloc_size_t size = 0;
        void *buf = 0;
        if (!rgb) { say(L"메모리가 부족합니다.", 0); return 0; }
        for (i = 0; i < n; ++i) {
            rgb[3 * i] = (unsigned char)(px[i] >> 16);
            rgb[3 * i + 1] = (unsigned char)(px[i] >> 8);
            rgb[3 * i + 2] = (unsigned char)px[i];
        }
        ZeroMemory(&p, sizeof p);
        p.version = PNG_IMAGE_VERSION;
        p.width = (png_uint_32)w;
        p.height = (png_uint_32)h;
        p.format = PNG_FORMAT_RGB;
        if (png_image_write_to_memory(&p, NULL, &size, 0, rgb, 0, NULL) && size &&
            (buf = HeapAlloc(GetProcessHeap(), 0, size)) != NULL &&
            png_image_write_to_memory(&p, buf, &size, 0, rgb, 0, NULL))
            ok = write_file(out, buf, size);
        else
            say(L"PNG로 만들지 못했습니다.", 0);
        if (buf) HeapFree(GetProcessHeap(), 0, buf);
        HeapFree(GetProcessHeap(), 0, rgb);
    } else
        say(L"확장자는 .png, .jpg, .bmp 중 하나여야 합니다.", 0);
    return ok;
}

/* ---------------------------------------------------------------- decoding */

typedef struct decoded {
    uint32_t *px;                 /* 0x00RRGGBB, sap_alloc */
    int w, h, kind;
    unsigned long long size;
    sap_exif exif;
} decoded;

static void orient(decoded *d)
{
    int turns, mirror;
    sop_orientation(d->exif.orientation, &turns, &mirror);
    if (turns == 2) {
        sop_flip(d->px, d->w, d->h, 0);
        sop_flip(d->px, d->w, d->h, 1);
    } else if (turns) {
        uint32_t *r = sap_alloc((size_t)d->w * d->h * 4);
        int t;
        if (!r) return;
        sop_rotate90(d->px, d->w, d->h, r, turns == 1);
        sap_free(d->px);
        d->px = r;
        t = d->w; d->w = d->h; d->h = t;
    }
    if (mirror) sop_flip(d->px, d->w, d->h, 0);
}

/* Decodes a file into d. why receives the reason on failure. */
static int decode_path(const WCHAR *path, decoded *d, const WCHAR **why)
{
    size_t len = 0, i, n;
    DWORD err;
    uint8_t *file;
    sap_info info;
    enum sap_status st;
    ak_image other = {0, 0, 0};
    ZeroMemory(d, sizeof *d);
    d->exif.orientation = 1;
    file = read_file(path, &len, &err);
    if (!file) { *why = err ? L"파일을 읽을 수 없습니다." : L"파일이 너무 큽니다."; return 0; }
    d->size = len;
    st = sap_probe(file, len, &info);            /* every dimension is validated before the pixel allocation below */
    if (st == SAP_E_FORMAT && len <= SAP_MAX_FILE && ak_image_decode(&other, file, (DWORD)len)) {
        if ((size_t)other.w * (size_t)other.h <= SAP_MAX_PIXELS) {
            info.width = (uint32_t)other.w; info.height = (uint32_t)other.h;
            st = SAP_OK;
        } else
            st = SAP_E_TOO_BIG;
    }
    if (st != SAP_OK) {
        *why = st == SAP_E_TOO_BIG ? L"그림이 너무 큽니다." : L"열 수 없는 그림이거나 손상된 파일입니다.";
        ak_image_free(&other);
        sap_free(file);
        return 0;
    }
    n = (size_t)info.width * info.height;
    d->px = sap_alloc(n * 4);
    if (!d->px) { *why = L"메모리가 부족합니다."; ak_image_free(&other); sap_free(file); return 0; }
    d->w = (int)info.width; d->h = (int)info.height;
    d->kind = 'o';
    if (other.px) {
        for (i = 0; i < n; ++i) {                /* flatten on white into 0x00RRGGBB */
            uint32_t c = other.px[i], a = c >> 24;
            d->px[i] = (((((c >> 16) & 255) * a + 255 * (255 - a)) / 255) << 16) |
                       (((((c >> 8) & 255) * a + 255 * (255 - a)) / 255) << 8) |
                       (((c & 255) * a + 255 * (255 - a)) / 255);
        }
        ak_image_free(&other);
        if (len > 3 && file[0] == 0xFF && file[1] == 0xD8) d->kind = 'j';
        if (len > 8 && file[0] == 0x89 && file[1] == 'P') d->kind = 'p';
    } else {
        st = sap_decode(file, len, &info, d->px, n);
        if (st != SAP_OK) { *why = L"그림 데이터가 손상되었습니다."; sap_free(d->px); d->px = 0; sap_free(file); return 0; }
        d->kind = info.kind == SAP_BMP ? 'b' : 'p';
    }
    if (d->kind == 'j' && sap_exif_parse(file, len, &d->exif)) orient(d);
    sap_free(file);
    return 1;
}

/* ---------------------------------------------------------------- the picture surface and its history */

static void release_surface(void)
{
    if (g_mem && g_mem_old) SelectObject(g_mem, g_mem_old);
    if (g_dib) DeleteObject(g_dib);          /* frees the pixel memory g_bits points into */
    if (g_mem) DeleteDC(g_mem);
    g_dib = 0; g_mem = 0; g_mem_old = 0; g_bits = 0; g_w = g_h = 0;
}

/* Replaces the surface by one of w x h holding px. The old picture stays when this fails. */
static int set_surface(const uint32_t *px, int w, int h)
{
    BITMAPINFO bi;
    HDC wdc, mem;
    HBITMAP dib;
    HGDIOBJ old;
    void *bits = 0;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader; bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    wdc = GetDC(g_wnd);
    dib = CreateDIBSection(wdc, &bi, DIB_RGB_COLORS, &bits, 0, 0);
    mem = dib ? CreateCompatibleDC(wdc) : 0;
    if (wdc) ReleaseDC(g_wnd, wdc);
    if (!dib || !bits || !mem) {
        if (mem) DeleteDC(mem);
        if (dib) DeleteObject(dib);
        say(L"그림을 담을 메모리가 부족합니다.", 0);
        return 0;
    }
    old = SelectObject(mem, dib);
    if (!old || old == HGDI_ERROR) { DeleteDC(mem); DeleteObject(dib); say(L"그림을 준비하지 못했습니다.", 0); return 0; }
    memcpy(bits, px, (size_t)w * h * 4);
    release_surface();
    g_dib = dib; g_mem = mem; g_mem_old = old; g_bits = bits; g_w = w; g_h = h;
    return 1;
}

static void drop_snapshots(snapshot *s, int *n)
{
    while (*n) sap_free(s[--*n].px);
}

static size_t history_pixels(void)
{
    size_t total = 0;
    int i;
    for (i = 0; i < g_nundo; ++i) total += (size_t)g_undo[i].w * g_undo[i].h;
    for (i = 0; i < g_nredo; ++i) total += (size_t)g_redo[i].w * g_redo[i].h;
    return total;
}

static int push_snapshot(snapshot *s, int *n)
{
    uint32_t *copy;
    size_t px = (size_t)g_w * g_h;
    GdiFlush();
    while (g_nundo && (*n == UNDO_STEPS || history_pixels() + px > UNDO_PIXELS)) {      /* forget the oldest */
        sap_free(g_undo[0].px);
        memmove(g_undo, g_undo + 1, (size_t)(--g_nundo) * sizeof g_undo[0]);
    }
    if (*n == UNDO_STEPS) return 0;
    copy = sap_alloc(px * 4);
    if (!copy) return 0;
    memcpy(copy, g_bits, px * 4);
    s[*n].px = copy; s[*n].w = g_w; s[*n].h = g_h;
    ++*n;
    return 1;
}

static void stop_animation(void)
{
    if (!g_anim) return;
    KillTimer(g_wnd, TIMER_ANIM);
    stbi_image_free(g_anim);
    stbi_image_free(g_delays);
    g_anim = 0; g_delays = 0; g_nframes = 0;
}

static void end_adjust(void)
{
    if (g_adj_base) sap_free(g_adj_base);
    g_adj_base = 0;
    g_adj[0] = g_adj[1] = g_adj[2] = 0;
}

/* Called before every change of the pixels. A running animation stops on the frame shown: edits are of one frame. */
static int edit_begin(void)
{
    if (!g_bits) return 0;
    stop_animation();
    if (!push_snapshot(g_undo, &g_nundo)) { say(L"되돌리기 기록을 만들 메모리가 부족합니다.", 0); return 0; }
    drop_snapshots(g_redo, &g_nredo);
    g_dirty = 1;
    return 1;
}

static void adjust_commit(void)
{
    if (!g_adj_base) return;
    end_adjust();                              /* the adjusted pixels are already the picture */
}

static void adjust_cancel(void)
{
    if (!g_adj_base) return;
    memcpy(g_bits, g_adj_base, (size_t)g_w * g_h * 4);
    end_adjust();
    if (g_nundo) {                             /* the step recorded when the sliders started changed nothing */
        sap_free(g_undo[--g_nundo].px);
        g_dirty = g_nundo > 0;
    }
    repaint();
}

static void history_step(int redo)
{
    snapshot *from = redo ? g_redo : g_undo, *to = redo ? g_undo : g_redo, step;
    int *nfrom = redo ? &g_nredo : &g_nundo, *nto = redo ? &g_nundo : &g_nredo;
    adjust_commit();
    if (!*nfrom) { say(redo ? L"다시 실행할 것이 없습니다." : L"되돌릴 것이 없습니다.", 0); return; }
    step = from[--*nfrom];
    if (!push_snapshot(to, nto) || !set_surface(step.px, step.w, step.h)) { ++*nfrom; return; }
    sap_free(step.px);
    g_dirty = 1;
    g_sx = g_sy = 0;
    say(redo ? L"다시 실행했습니다." : L"되돌렸습니다.", 0);
    printf("SAPPHIRE %s w=%d h=%d\n", redo ? "REDO" : "UNDO", g_w, g_h);
}

/* ---------------------------------------------------------------- the folder */

/* Case-insensitive, with runs of digits compared as numbers: img2 before img10. */
static int natural_cmp(const WCHAR *a, const WCHAR *b)
{
    while (*a && *b) {
        if (*a >= L'0' && *a <= L'9' && *b >= L'0' && *b <= L'9') {
            int na = 0, nb = 0;
            while (*a == L'0') ++a;
            while (*b == L'0') ++b;
            while (a[na] >= L'0' && a[na] <= L'9') ++na;
            while (b[nb] >= L'0' && b[nb] <= L'9') ++nb;
            if (na != nb) return na - nb;
            for (; na; --na, ++a, ++b) if (*a != *b) return *a - *b;
        } else {
            WCHAR x = *a >= L'A' && *a <= L'Z' ? (WCHAR)(*a + 32) : *a;
            WCHAR y = *b >= L'A' && *b <= L'Z' ? (WCHAR)(*b + 32) : *b;
            if (x != y) return x - y;
            ++a;
            ++b;
        }
    }
    return (int)*a - (int)*b;
}

static void clear_thumbs(void)
{
    int i;
    for (i = 0; i < THUMB_CACHE; ++i) {
        if (g_thumbs[i].px) sap_free(g_thumbs[i].px);
        g_thumbs[i].px = 0;
        g_thumbs[i].index = -1;
    }
}

static void scan_folder(const WCHAR *path)
{
    WIN32_FIND_DATAW fd;
    WCHAR pattern[PATH_CAP], full[PATH_CAP];
    HANDLE h;
    int i, lo, hi;
    if (!g_list) g_list = HeapAlloc(GetProcessHeap(), 0, (size_t)MAX_LIST * sizeof *g_list);
    if (!g_list) return;
    dir_of(path, g_dir);
    g_nlist = 0;
    g_index = -1;
    clear_thumbs();
    ak_path_join(pattern, PATH_CAP, g_dir, L"*");
    h = FindFirstFileW(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY || !ak_ext_match(fd.cFileName, AK_IMAGE_EXTS)) continue;
        if (g_nlist == MAX_LIST || ak_len(g_dir) + ak_len(fd.cFileName) + 2 >= PATH_CAP) continue;
        lo = 0; hi = g_nlist;                    /* insert in order */
        while (lo < hi) {
            int mid = (lo + hi) / 2;
            if (natural_cmp(g_list[mid], fd.cFileName) < 0) lo = mid + 1; else hi = mid;
        }
        memmove(g_list + lo + 1, g_list + lo, (size_t)(g_nlist - lo) * sizeof *g_list);
        ak_copy(g_list[lo], MAX_PATH, fd.cFileName);
        ++g_nlist;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    for (i = 0; i < g_nlist; ++i) {
        ak_path_join(full, PATH_CAP, g_dir, g_list[i]);
        if (!lstrcmpiW(full, path)) { g_index = i; break; }
    }
}

/* ---------------------------------------------------------------- opening */

static void set_title(void)
{
    WCHAR t[PATH_CAP + 24];
    ak_copy(t, PATH_CAP + 24, g_path[0] ? base_name(g_path) : L"");
    if (g_dirty) ak_cat(t, PATH_CAP + 24, L" *");
    if (g_path[0]) ak_cat(t, PATH_CAP + 24, L" - ");
    ak_cat(t, PATH_CAP + 24, L"Sapphire");
    SetWindowTextW(g_wnd, t);
}

/* Starts the animation of a GIF with more than one frame; a broken or huge one simply stays a still picture. */
static void load_animation(const WCHAR *path)
{
    size_t len = 0;
    DWORD err;
    uint32_t w, h, frames;
    uint8_t *file;
    int x = 0, y = 0, z = 0, comp = 0, *delays = 0;
    unsigned char *all;
    if (!ak_ext_match(path, L";.gif;")) return;
    file = read_file(path, &len, &err);
    if (!file) return;
    if (len <= SAP_MAX_FILE && sap_gif_scan(file, len, &w, &h, &frames) && frames > 1 && w && h &&
        (unsigned long long)w * h * frames <= GIF_PIXELS) {
        all = stbi_load_gif_from_memory(file, (int)len, &delays, &x, &y, &z, &comp, 4);
        if (all && delays && z > 1 && x == g_w && y == g_h) {
            g_anim = all; g_delays = delays; g_nframes = z; g_frame = 0;
            SetTimer(g_wnd, TIMER_ANIM, (UINT)(delays[0] > 20 ? delays[0] : 100), NULL);
            printf("SAPPHIRE ANIMATION frames=%d\n", z);
        } else {
            if (all) stbi_image_free(all);
            if (delays) stbi_image_free(delays);
        }
    }
    sap_free(file);
}

static void show_frame(void)
{
    const unsigned char *src = g_anim + (size_t)g_frame * g_w * g_h * 4;
    size_t i, n = (size_t)g_w * g_h;
    GdiFlush();
    for (i = 0; i < n; ++i, src += 4) {
        uint32_t a = src[3];
        g_bits[i] = ((src[0] * a + 255 * (255 - a)) / 255) << 16 | ((src[1] * a + 255 * (255 - a)) / 255) << 8 |
                    ((src[2] * a + 255 * (255 - a)) / 255);
    }
    repaint();
}

static int open_image(const WCHAR *path, int discard)
{
    decoded d;
    const WCHAR *why = L"";
    char shown[PATH_CAP * 3];
    WCHAR full[PATH_CAP], old_dir[PATH_CAP];
    narrow(shown, sizeof shown, path);
    if (g_dirty && !discard) {
        say(L"저장하지 않은 편집이 있습니다. Ctrl+S로 저장하거나 Ctrl+D로 버리세요.", 0);
        printf("SAPPHIRE REFUSED op=open path=%s reason=unsaved-edits\n", shown);
        return 0;
    }
    if (!GetFullPathNameW(path, PATH_CAP, full, NULL) || !full[0]) ak_copy(full, PATH_CAP, path);
    if (!decode_path(full, &d, &why)) {
        say(why, 0);
        printf("SAPPHIRE REFUSED op=open path=%s reason=undecodable\n", shown);
        return 0;
    }
    stop_animation();
    end_adjust();
    if (!set_surface(d.px, d.w, d.h)) { sap_free(d.px); return 0; }
    sap_free(d.px);
    drop_snapshots(g_undo, &g_nundo);
    drop_snapshots(g_redo, &g_nredo);
    g_dirty = 0; g_drag = 0; g_crop = 0; g_sx = g_sy = 0; g_zoom = 0;
    g_kind = d.kind;
    g_file_size = d.size;
    g_exif = d.exif;
    ak_copy(g_path, PATH_CAP, full);
    dir_of(full, old_dir);
    if (lstrcmpiW(old_dir, g_dir) || !g_nlist) scan_folder(full);
    else {
        int i;
        const WCHAR *name = base_name(full);
        for (i = 0; i < g_nlist && lstrcmpiW(g_list[i], name); ++i) {}
        if (i < g_nlist) g_index = i; else scan_folder(full);
    }
    load_animation(full);
    g_status[0] = 0;
    ak_cat(g_status, 220, base_name(full));
    ak_cat(g_status, 220, L"  ·  ");
    ak_cat_u(g_status, 220, (unsigned)g_w, 1);
    ak_cat(g_status, 220, L" × ");
    ak_cat_u(g_status, 220, (unsigned)g_h, 1);
    if (g_index >= 0) {
        ak_cat(g_status, 220, L"  ·  ");
        ak_cat_u(g_status, 220, (unsigned)g_index + 1, 1);
        ak_cat(g_status, 220, L" / ");
        ak_cat_u(g_status, 220, (unsigned)g_nlist, 1);
    }
    set_title();
    repaint();
    printf("SAPPHIRE OPENED path=%s format=%s width=%d height=%d index=%d count=%d orientation=%d\n", shown,
           g_kind == 'p' ? "png" : g_kind == 'b' ? "bmp" : g_kind == 'j' ? "jpeg" : "codec", g_w, g_h, g_index, g_nlist,
           g_exif.orientation);
    return 1;
}

/* step through the folder; files that cannot be decoded are passed over */
static void browse(int to, int direction)
{
    WCHAR path[PATH_CAP];
    int tries;
    if (g_nlist < 1) { say(L"먼저 그림을 여세요.", 0); return; }
    for (tries = 0; tries < g_nlist; ++tries) {
        to = (to % g_nlist + g_nlist) % g_nlist;
        ak_path_join(path, PATH_CAP, g_dir, g_list[to]);
        if (open_image(path, 0) || g_dirty) return;
        to += direction;
    }
}

/* ---------------------------------------------------------------- editing */

static void filter(int id)
{
    size_t n = (size_t)g_w * g_h, i;
    const char *name = "";
    adjust_commit();
    if (!edit_begin()) return;
    if (id == B_INVERT) { for (i = 0; i < n; ++i) g_bits[i] ^= 0x00ffffffu; name = "invert"; }
    else if (id == B_GRAY) { sop_adjust(g_bits, n, 0, 0, -100); name = "gray"; }
    else if (id == B_SEPIA) { sop_sepia(g_bits, n); name = "sepia"; }
    else if (id == B_FLIPH) { sop_flip(g_bits, g_w, g_h, 0); name = "fliph"; }
    else if (id == B_FLIPV) { sop_flip(g_bits, g_w, g_h, 1); name = "flipv"; }
    else if (id == B_BLUR) {
        uint32_t *line = sap_alloc((size_t)(g_w > g_h ? g_w : g_h) * 4);
        int radius = 1 + (g_w > g_h ? g_w : g_h) / 800;
        if (line) { sop_blur(g_bits, g_w, g_h, radius, line); sap_free(line); }
        name = "blur";
    } else if (id == B_SHARPEN) {
        uint32_t *copy = sap_alloc(n * 4);
        if (copy) { memcpy(copy, g_bits, n * 4); sop_sharpen(copy, g_bits, g_w, g_h); sap_free(copy); }
        name = "sharpen";
    }
    say(L"적용했습니다. Ctrl+Z로 되돌립니다.", 0);
    set_title();
    printf("SAPPHIRE EDIT op=%s\n", name);
}

/* Replace the picture by a new buffer of another size (crop, rotate, resize). */
static void replace_pixels(uint32_t *px, int w, int h, const char *op)
{
    if (!px) { say(L"메모리가 부족합니다.", 0); return; }
    if (edit_begin()) {
        if (set_surface(px, w, h)) {
            g_sx = g_sy = 0;
            say(L"적용했습니다. Ctrl+Z로 되돌립니다.", 0);
            set_title();
            printf("SAPPHIRE EDIT op=%s w=%d h=%d\n", op, g_w, g_h);
        }
    }
    sap_free(px);
}

static void rotate(int cw)
{
    uint32_t *r;
    adjust_commit();
    if (!g_bits) return;
    r = sap_alloc((size_t)g_w * g_h * 4);
    if (r) { GdiFlush(); sop_rotate90(g_bits, g_w, g_h, r, cw); }
    replace_pixels(r, g_h, g_w, "rotate");
}

static void resize_percent(int percent)
{
    int nw, nh;
    uint32_t *r;
    adjust_commit();
    if (!g_bits) return;
    nw = (int)((long long)g_w * percent / 100);
    nh = (int)((long long)g_h * percent / 100);
    if (nw < 1) nw = 1;
    if (nh < 1) nh = 1;
    if (nw > (int)SAP_MAX_DIM || nh > (int)SAP_MAX_DIM || (size_t)nw * nh > SAP_MAX_PIXELS) { say(L"너무 큰 크기입니다.", 0); return; }
    r = sap_alloc((size_t)nw * nh * 4);
    if (r) { GdiFlush(); sop_resize(g_bits, g_w, g_h, r, nw, nh); }
    replace_pixels(r, nw, nh, "resize");
}

static void apply_crop(void)
{
    int x0 = g_x0 < g_x1 ? g_x0 : g_x1, y0 = g_y0 < g_y1 ? g_y0 : g_y1;
    int x1 = g_x0 < g_x1 ? g_x1 : g_x0, y1 = g_y0 < g_y1 ? g_y1 : g_y0;
    uint32_t *r;
    if (!g_crop || !g_bits) { say(L"자를 영역을 끌어서 고르세요.", 0); return; }
    if (x0 < 0) x0 = 0;
    if (y0 < 0) y0 = 0;
    if (x1 > g_w) x1 = g_w;
    if (y1 > g_h) y1 = g_h;
    g_crop = 0;
    if (x1 - x0 < 1 || y1 - y0 < 1) { say(L"자를 영역이 너무 작습니다.", 0); return; }
    r = sap_alloc((size_t)(x1 - x0) * (y1 - y0) * 4);
    if (r) { GdiFlush(); sop_crop(g_bits, g_w, x0, y0, x1 - x0, y1 - y0, r); }
    replace_pixels(r, x1 - x0, y1 - y0, "crop");
    g_tool = T_PEN;
}

static void adjust_set(int which, int value)
{
    size_t n = (size_t)g_w * g_h;
    if (!g_bits) return;
    if (value < -100) value = -100;
    if (value > 100) value = 100;
    if (!g_adj_base) {
        uint32_t *base = sap_alloc(n * 4);
        if (!base) { say(L"메모리가 부족합니다.", 0); return; }
        if (!edit_begin()) { sap_free(base); return; }
        memcpy(base, g_bits, n * 4);
        g_adj_base = base;
    }
    g_adj[which] = value;
    memcpy(g_bits, g_adj_base, n * 4);
    sop_adjust(g_bits, n, g_adj[0], g_adj[1], g_adj[2]);
    set_title();
    repaint();
}

/* ---------------------------------------------------------------- saving */

static void after_save(const WCHAR *out)
{
    char shown[PATH_CAP * 3];
    WCHAR dir[PATH_CAP];
    g_dirty = 0;
    ak_copy(g_path, PATH_CAP, out);
    g_kind = ak_ext_match(out, L";.bmp;") ? 'b' : ak_ext_match(out, L";.png;") ? 'p' : 'j';
    g_exif.orientation = 1;
    g_exif.found = 0;
    dir_of(out, dir);
    scan_folder(out);
    set_title();
    say(L"저장했습니다: ", base_name(out));
    narrow(shown, sizeof shown, out);
    printf("SAPPHIRE SAVED path=%s verified=1\n", shown);
}

/* Ctrl+S: a BMP source is rewritten; any other source keeps its file and the edit goes to a new one beside it. */
static void save_edit(void)
{
    WCHAR out[PATH_CAP], dir[PATH_CAP];
    if (!g_bits) { say(L"저장할 그림이 없습니다.", 0); return; }
    adjust_commit();
    if (g_kind == 'b') ak_copy(out, PATH_CAP, g_path);
    else {
        dir_of(g_path, dir);
        if (!free_name(out, dir, g_path, L" (편집)", g_kind == 'j' ? L".jpg" : L".png")) { say(L"새 파일 이름을 만들 수 없습니다.", 0); return; }
    }
    GdiFlush();
    if (save_pixels(out, g_bits, g_w, g_h)) after_save(out);
}

static void save_as(void)
{
    WCHAR out[PATH_CAP], suggest[MAX_PATH];
    int n;
    if (!g_bits) { say(L"저장할 그림이 없습니다.", 0); return; }
    adjust_commit();
    ak_copy(suggest, MAX_PATH, g_path[0] ? base_name(g_path) : L"그림.png");
    for (n = ak_len(suggest) - 1; n > 0; --n) if (suggest[n] == L'.') { suggest[n] = 0; break; }
    ak_cat(suggest, MAX_PATH, g_kind == 'j' ? L".png" : L".jpg");
    if (!ak_pick_file(g_wnd, L"다른 이름으로 저장", L";.png;.jpg;.jpeg;.bmp;", 1, suggest, out, PATH_CAP)) return;
    if (!ak_ext_match(out, L";.png;.jpg;.jpeg;.bmp;")) ak_cat(out, PATH_CAP, L".png");
    if (exists(out) && MessageBoxW(g_wnd, L"같은 이름의 파일이 있습니다. 바꿀까요?", L"Sapphire", MB_YESNO | MB_ICONWARNING) != IDYES)
        return;
    GdiFlush();
    if (save_pixels(out, g_bits, g_w, g_h)) after_save(out);
}

/* ---------------------------------------------------------------- folder work: convert, make a GIF */

static void work_stop(void)
{
    KillTimer(g_wnd, TIMER_WORK);
    g_work = W_NONE;
    mem_close(&g_gifbuf);
    if (g_gif_frame) sap_free(g_gif_frame);
    g_gif_frame = 0;
}

static void work_start(int kind)
{
    WCHAR q[PATH_CAP + 160];
    if (g_work) { work_stop(); say(L"작업을 멈췄습니다.", 0); return; }
    if (g_nlist < 1) { say(L"먼저 폴더의 그림 하나를 여세요.", 0); return; }
    ak_copy(q, PATH_CAP + 160, kind == W_CONVERT ? L"이 폴더의 그림을 모두 JPEG(긴 변 2048 이하)로 바꿔 '변환' 폴더에 저장할까요?\n"
                                                 : L"이 폴더의 그림(최대 60장)으로 움직이는 GIF를 만들까요?\n");
    ak_cat(q, PATH_CAP + 160, g_dir);
    if (MessageBoxW(g_wnd, q, L"Sapphire", MB_YESNO | MB_ICONQUESTION) != IDYES) return;
    g_work = kind;
    g_work_at = g_work_done = g_work_failed = 0;
    SetTimer(g_wnd, TIMER_WORK, 10, NULL);
}

static void convert_one(const WCHAR *path)
{
    decoded d;
    const WCHAR *why;
    WCHAR dir[PATH_CAP], out[PATH_CAP];
    int longest;
    ak_path_join(dir, PATH_CAP, g_dir, L"변환");
    CreateDirectoryW(dir, NULL);
    if (!free_name(out, dir, path, L"", L".jpg") || !decode_path(path, &d, &why)) { ++g_work_failed; return; }
    longest = d.w > d.h ? d.w : d.h;
    if (longest > CONVERT_DIM) {
        int nw = (int)((long long)d.w * CONVERT_DIM / longest), nh = (int)((long long)d.h * CONVERT_DIM / longest);
        uint32_t *r;
        if (nw < 1) nw = 1;
        if (nh < 1) nh = 1;
        r = sap_alloc((size_t)nw * nh * 4);
        if (r) { sop_resize(d.px, d.w, d.h, r, nw, nh); sap_free(d.px); d.px = r; d.w = nw; d.h = nh; }
    }
    if (save_pixels(out, d.px, d.w, d.h)) ++g_work_done; else ++g_work_failed;
    sap_free(d.px);
}

/* The picture scaled into the GIF's canvas, centred on black. */
static void gif_add(const WCHAR *path)
{
    decoded d;
    const WCHAR *why;
    uint32_t *scaled;
    int longest, w, h, x, y;
    if (!decode_path(path, &d, &why)) { ++g_work_failed; return; }
    if (!g_gif_frame) {                               /* the first picture decides the canvas */
        longest = d.w > d.h ? d.w : d.h;
        g_gif_w = longest > GIFMAKE_DIM ? (int)((long long)d.w * GIFMAKE_DIM / longest) : d.w;
        g_gif_h = longest > GIFMAKE_DIM ? (int)((long long)d.h * GIFMAKE_DIM / longest) : d.h;
        if (g_gif_w < 1) g_gif_w = 1;
        if (g_gif_h < 1) g_gif_h = 1;
        g_gif_frame = sap_alloc((size_t)g_gif_w * g_gif_h * 4);
        if (!g_gif_frame || !mem_open(&g_gifbuf)) { ++g_work_failed; sap_free(d.px); return; }
        sgif_begin(&g_enc, mem_put, &g_gifbuf, g_gif_w, g_gif_h);
    }
    w = g_gif_w;
    h = (int)((long long)d.h * w / d.w);
    if (h > g_gif_h) { h = g_gif_h; w = (int)((long long)d.w * h / d.h); }
    if (w < 1) w = 1;
    if (h < 1) h = 1;
    scaled = sap_alloc((size_t)w * h * 4);
    if (scaled) {
        sop_resize(d.px, d.w, d.h, scaled, w, h);
        memset(g_gif_frame, 0, (size_t)g_gif_w * g_gif_h * 4);
        for (y = 0; y < h; ++y)
            for (x = 0; x < w; ++x)
                g_gif_frame[(size_t)(y + (g_gif_h - h) / 2) * g_gif_w + x + (g_gif_w - w) / 2] = scaled[(size_t)y * w + x];
        sgif_frame(&g_enc, g_gif_frame, 100);
        sap_free(scaled);
        ++g_work_done;
    } else
        ++g_work_failed;
    sap_free(d.px);
}

static void work_tick(void)
{
    WCHAR path[PATH_CAP], out[PATH_CAP];
    int limit = g_work == W_GIF && g_nlist > GIFMAKE_FRAMES ? GIFMAKE_FRAMES : g_nlist;
    if (g_work_at < limit) {
        ak_path_join(path, PATH_CAP, g_dir, g_list[g_work_at++]);
        if (g_work == W_CONVERT) convert_one(path); else gif_add(path);
        say_n(g_work == W_CONVERT ? L"변환 중 " : L"GIF 만드는 중 ", (unsigned)g_work_at, 0);
        return;
    }
    if (g_work == W_GIF) {
        if (g_work_done && sgif_end(&g_enc) && free_name(out, g_dir, L"모음", L"", L".gif") &&
            write_file(out, g_gifbuf.p, g_gifbuf.n)) {
            say(L"GIF를 만들었습니다: ", base_name(out));
            printf("SAPPHIRE GIF frames=%d bytes=%lu w=%d h=%d\n", g_work_done, (unsigned long)g_gifbuf.n, g_gif_w, g_gif_h);
            work_stop();
            scan_folder(g_path);
            return;
        }
        say(L"GIF를 만들지 못했습니다.", 0);
    } else {
        say_n(L"변환을 마쳤습니다. 저장 ", (unsigned)g_work_done, L"개");
        if (g_work_failed) { ak_cat(g_status, 220, L", 실패 "); ak_cat_u(g_status, 220, (unsigned)g_work_failed, 1); ak_cat(g_status, 220, L"개"); }
        printf("SAPPHIRE CONVERTED saved=%d failed=%d\n", g_work_done, g_work_failed);
    }
    work_stop();
}

/* ---------------------------------------------------------------- thumbnails */

static struct thumb *thumb_of(int index)
{
    int i;
    for (i = 0; i < THUMB_CACHE; ++i)
        if (g_thumbs[i].index == index) return &g_thumbs[i];
    return 0;
}

static void thumb_make(int index)
{
    struct thumb *t = &g_thumbs[g_thumb_next];
    decoded d;
    const WCHAR *why;
    WCHAR path[PATH_CAP];
    g_thumb_next = (g_thumb_next + 1) % THUMB_CACHE;
    if (t->px) sap_free(t->px);
    t->px = 0;
    t->index = index;                                 /* an unreadable file stays an empty tile */
    ak_path_join(path, PATH_CAP, g_dir, g_list[index]);
    if (!decode_path(path, &d, &why)) return;
    if (d.w >= d.h) { t->w = d.w > THUMB ? THUMB : d.w; t->h = (int)((long long)d.h * t->w / d.w); }
    else { t->h = d.h > THUMB ? THUMB : d.h; t->w = (int)((long long)d.w * t->h / d.h); }
    if (t->w < 1) t->w = 1;
    if (t->h < 1) t->h = 1;
    t->px = sap_alloc((size_t)t->w * t->h * 4);
    if (t->px) sop_resize(d.px, d.w, d.h, t->px, t->w, t->h);
    sap_free(d.px);
}

/* ---------------------------------------------------------------- the view */

typedef struct view { int left, top, w, h, ox, oy, dw, dh, scale; } view;   /* scale in per mille */

static void view_of(const RECT *c, view *v)
{
    v->left = 0;
    v->top = g_full ? 0 : TOOL_H;
    v->w = c->right - (g_full || g_panel == P_NONE ? 0 : PANEL_W);
    v->h = c->bottom - (g_full ? 0 : TOOL_H + STATUS_H);
    if (v->w < 1) v->w = 1;
    if (v->h < 1) v->h = 1;
    v->scale = g_zoom;
    if (!v->scale) {                                   /* fit, never enlarging except in full screen */
        long long sx = (long long)v->w * 1000 / (g_w ? g_w : 1), sy = (long long)v->h * 1000 / (g_h ? g_h : 1);
        long long s = sx < sy ? sx : sy;
        if (!g_full && s > 1000) s = 1000;
        v->scale = s < 1 ? 1 : (int)s;
    }
    v->dw = (int)((long long)g_w * v->scale / 1000);
    v->dh = (int)((long long)g_h * v->scale / 1000);
    if (v->dw < 1) v->dw = 1;
    if (v->dh < 1) v->dh = 1;
    if (g_sx > v->dw - v->w) g_sx = v->dw - v->w;
    if (g_sy > v->dh - v->h) g_sy = v->dh - v->h;
    if (g_sx < 0) g_sx = 0;
    if (g_sy < 0) g_sy = 0;
    v->ox = v->dw <= v->w ? v->left + (v->w - v->dw) / 2 : v->left - g_sx;
    v->oy = v->dh <= v->h ? v->top + (v->h - v->dh) / 2 : v->top - g_sy;
}

static void current_view(view *v)
{
    RECT c;
    GetClientRect(g_wnd, &c);
    view_of(&c, v);
}

static void to_image(int mx, int my, int *ix, int *iy)
{
    view v;
    current_view(&v);
    *ix = (int)((long long)(mx - v.ox) * g_w / v.dw);
    *iy = (int)((long long)(my - v.oy) * g_h / v.dh);
}

static void zoom_by(int up)
{
    static const int steps[] = {50, 100, 150, 200, 250, 333, 500, 667, 750, 1000, 1250, 1500, 2000, 3000, 4000, 6000, 8000, 12000, 16000};
    view v;
    int i, n = (int)(sizeof steps / sizeof steps[0]), next;
    if (!g_bits) return;
    current_view(&v);
    next = v.scale;
    if (up) { for (i = 0; i < n && steps[i] <= v.scale; ++i) {} next = steps[i < n ? i : n - 1]; }
    else { for (i = n - 1; i >= 0 && steps[i] >= v.scale; --i) {} next = steps[i >= 0 ? i : 0]; }
    /* keep the middle of the view in place */
    g_sx = (int)((long long)(g_sx + v.w / 2) * next / v.scale) - v.w / 2;
    g_sy = (int)((long long)(g_sy + v.h / 2) * next / v.scale) - v.h / 2;
    g_zoom = next;
    say_n(L"확대 ", (unsigned)next / 10, L"%");
    printf("SAPPHIRE ZOOM permille=%d\n", next);
}

static void draw_picture(const view *v)
{
    int x, y, x0 = v->ox > v->left ? v->ox : v->left, y0 = v->oy > v->top ? v->oy : v->top;
    int x1 = v->ox + v->dw < v->left + v->w ? v->ox + v->dw : v->left + v->w;
    int y1 = v->oy + v->dh < v->top + v->h ? v->oy + v->dh : v->top + v->h;
    int samples = 1;
    if (x0 < 0) x0 = 0;
    if (y0 < 0) y0 = 0;
    if (x1 > g_cv.w) x1 = g_cv.w;
    if (y1 > g_cv.h) y1 = g_cv.h;
    if (v->scale < 750 && !g_drag) samples = v->scale < 300 ? 3 : 2;   /* average a few source pixels when shrinking */
    GdiFlush();
    for (y = y0; y < y1; ++y) {
        uint32_t *row = g_cv.px + (size_t)y * g_cv.w;
        long long fy = (long long)(y - v->oy) * g_h;
        for (x = x0; x < x1; ++x) {
            long long fx = (long long)(x - v->ox) * g_w;
            if (samples == 1) {
                row[x] = 0xFF000000u | g_bits[(size_t)(fy / v->dh) * g_w + (size_t)(fx / v->dw)];
            } else {
                unsigned r = 0, g = 0, b = 0, i, j, n = (unsigned)(samples * samples);
                for (j = 0; j < (unsigned)samples; ++j)
                    for (i = 0; i < (unsigned)samples; ++i) {
                        size_t sx = (size_t)((fx * samples + (long long)i * g_w) / ((long long)v->dw * samples));
                        size_t sy = (size_t)((fy * samples + (long long)j * g_h) / ((long long)v->dh * samples));
                        uint32_t c = g_bits[sy * g_w + sx];
                        r += (c >> 16) & 255; g += (c >> 8) & 255; b += c & 255;
                    }
                row[x] = 0xFF000000u | (r / n) << 16 | (g / n) << 8 | (b / n);
            }
        }
    }
}

static void draw_crop(const view *v)
{
    int x0 = v->ox + (int)((long long)g_x0 * v->dw / g_w), x1 = v->ox + (int)((long long)g_x1 * v->dw / g_w);
    int y0 = v->oy + (int)((long long)g_y0 * v->dh / g_h), y1 = v->oy + (int)((long long)g_y1 * v->dh / g_h);
    int t;
    if (x0 > x1) { t = x0; x0 = x1; x1 = t; }
    if (y0 > y1) { t = y0; y0 = y1; y1 = t; }
    ak_frame(&g_cv, x0, y0, x1 - x0 + 1, y1 - y0 + 1, 0, 0xFFFFFF);
    ak_frame(&g_cv, x0 - 1, y0 - 1, x1 - x0 + 3, y1 - y0 + 3, 0, AK_ACCENT);
}

static void draw_toolbar(int w)
{
    static const struct { int id, sym, gap; } items[] = {
        {B_OPEN, AK_SYM_OPEN, 0}, {B_SAVE, AK_SYM_SAVE, 0}, {B_UNDO, AK_SYM_UNDO, 10}, {B_REDO, AK_SYM_REDO, 0},
        {B_PREV, AK_SYM_LEFT, 10}, {B_NEXT, AK_SYM_RIGHT, 0}, {B_ZOOMOUT, AK_SYM_ZOOM_OUT, 10}, {B_FIT, AK_SYM_FIT, 0},
        {B_ZOOMIN, AK_SYM_ZOOM_IN, 0}, {B_GRID, AK_SYM_LIBRARY, 10}, {B_SLIDE, AK_SYM_PLAY, 0}, {B_FULL, AK_SYM_MONITOR, 0}};
    int i, x = 8;
    ak_toolbar(&g_cv, TOOL_H);
    for (i = 0; i < (int)(sizeof items / sizeof items[0]); ++i) {
        int on = (items[i].id == B_GRID && g_grid) || (items[i].id == B_FIT && !g_zoom);
        x += items[i].gap;
        ak_tool(&g_cv, &g_bs, x, 10, 34, 32, items[i].id, items[i].sym, NULL, on ? AK_SELECTED : AK_FLAT);
        x += 36;
    }
    ak_tool(&g_cv, &g_bs, w - 130, 10, 46, 32, B_INFO, AK_SYM_INFO, NULL, g_panel == P_INFO ? AK_SELECTED : AK_FLAT);
    ak_button_add(&g_cv, &g_bs, w - 80, 11, 72, 30, B_EDIT, L"편집", g_panel == P_EDIT ? AK_PRIMARY : AK_NORMAL, 13);
}

static void slider(int x, int y, int w, int id, const WCHAR *label, int value)
{
    WCHAR t[16] = L"";
    int track_x = x + 44, track_w = w - 80, at = track_x + (value + 100) * track_w / 200;
    ak_text(&g_cv, x, y, 44, 24, label, 12, AK_REGULAR, AK_TEXT, DT_LEFT);
    ak_rect(&g_cv, track_x, y + 10, track_w, 4, 2, ak_dark ? 0x46464Eu : 0xD6DAE4u);
    ak_circle(&g_cv, (float)at, y + 12.0f, 7, AK_ACCENT);
    if (value < 0) ak_cat(t, 16, L"-");
    ak_cat_u(t, 16, (unsigned)(value < 0 ? -value : value), 1);
    ak_text(&g_cv, track_x + track_w + 6, y, 30, 24, t, 11, AK_REGULAR, AK_MUTED, DT_RIGHT);
    ak_hotspot(&g_bs, track_x - 8, y, track_w + 16, 24, id);
}

static void section(int x, int y, const WCHAR *label)
{
    ak_text(&g_cv, x, y, PANEL_W - 24, 18, label, 11, AK_SEMIBOLD, AK_MUTED, DT_LEFT);
}

static void small_button(int x, int y, int w, int id, const WCHAR *label, int on)
{
    ak_button_add(&g_cv, &g_bs, x, y, w, 28, id, label, on ? AK_SELECTED : AK_NORMAL, 12);
}

static void draw_edit_panel(int left, int height)
{
    static const int tool_sym[T_COUNT] = {AK_SYM_PENCIL, AK_SYM_LINE, AK_SYM_RECT, AK_SYM_ELLIPSE, AK_SYM_FILL, AK_SYM_FIT};
    int x = left + 12, y = TOOL_H + 8, i;
    WCHAR t[24] = L"";
    ak_rect(&g_cv, left, TOOL_H, PANEL_W, height, 0, AK_SIDEBAR);
    ak_rect(&g_cv, left, TOOL_H, 1, height, 0, AK_LINE);
    section(x, y, L"그리기와 자르기");
    y += 20;
    for (i = 0; i < T_COUNT; ++i)
        ak_tool(&g_cv, &g_bs, x + i * 35, y, 34, 30, B_TOOL + i, tool_sym[i], NULL, g_tool == i ? AK_SELECTED : AK_FLAT);
    y += 36;
    for (i = 0; i < 8; ++i) {
        COLORREF c = g_palette[i];
        float cx = x + 10.0f + i * 26, cy = y + 10.0f;
        ak_hotspot(&g_bs, x + i * 26, y, 22, 22, B_COLOR + i);
        if (g_color == i) { ak_circle(&g_cv, cx, cy, 12, AK_ACCENT); ak_circle(&g_cv, cx, cy, 10, AK_SURFACE); }
        ak_circle(&g_cv, cx, cy, 8, (uint32_t)(GetRValue(c) << 16 | GetGValue(c) << 8 | GetBValue(c)));
    }
    y += 28;
    small_button(x, y, 30, B_THINNER, L"−", 0);
    ak_cat_u(t, 24, (unsigned)g_penw, 1);
    ak_cat(t, 24, L"px");
    ak_text(&g_cv, x + 32, y, 44, 28, t, 12, AK_MEDIUM, AK_TEXT, DT_CENTER);
    small_button(x + 78, y, 30, B_THICKER, L"+", 0);
    if (g_tool == T_CROP) small_button(x + 118, y, 94, B_APPLY, L"자르기 적용", g_crop);
    y += 34;
    section(x, y, L"회전과 반전");
    y += 20;
    small_button(x, y, 52, B_ROTL, L"좌 90°", 0);
    small_button(x + 54, y, 52, B_ROTR, L"우 90°", 0);
    small_button(x + 108, y, 52, B_FLIPH, L"좌우", 0);
    small_button(x + 162, y, 50, B_FLIPV, L"상하", 0);
    y += 34;
    section(x, y, L"필터");
    y += 20;
    small_button(x, y, 68, B_GRAY, L"흑백", 0);
    small_button(x + 72, y, 68, B_SEPIA, L"세피아", 0);
    small_button(x + 144, y, 68, B_INVERT, L"반전", 0);
    y += 30;
    small_button(x, y, 104, B_BLUR, L"흐리게", 0);
    small_button(x + 108, y, 104, B_SHARPEN, L"선명하게", 0);
    y += 34;
    section(x, y, L"밝기 · 대비 · 채도");
    y += 20;
    slider(x, y, PANEL_W - 24, B_BRIGHT, L"밝기", g_adj[0]);
    slider(x, y + 24, PANEL_W - 24, B_CONTRAST, L"대비", g_adj[1]);
    slider(x, y + 48, PANEL_W - 24, B_SAT, L"채도", g_adj[2]);
    y += 76;
    small_button(x + 108, y, 104, B_RESET, L"조절 취소", 0);
    y += 32;
    section(x, y, L"크기 바꾸기");
    y += 20;
    small_button(x, y, 50, B_SIZE25, L"25%", 0);
    small_button(x + 54, y, 50, B_SIZE50, L"50%", 0);
    small_button(x + 108, y, 50, B_SIZE75, L"75%", 0);
    small_button(x + 162, y, 50, B_SIZE200, L"200%", 0);
    y += 34;
    section(x, y, L"저장과 폴더 작업");
    y += 20;
    small_button(x, y, 212, B_SAVEAS, L"다른 이름·형식으로 저장", 0);
    y += 30;
    small_button(x, y, 104, B_CONVERT, L"일괄 변환", g_work == W_CONVERT);
    small_button(x + 108, y, 104, B_GIFMAKE, L"GIF 만들기", g_work == W_GIF);
}

static void info_line(int x, int *y, const WCHAR *label, const WCHAR *value)
{
    if (!value[0]) return;
    ak_text(&g_cv, x, *y, 64, 20, label, 11, AK_REGULAR, AK_MUTED, DT_LEFT);
    ak_text(&g_cv, x + 66, *y, PANEL_W - 90, 20, value, 12, AK_MEDIUM, AK_TEXT, DT_LEFT | DT_END_ELLIPSIS);
    *y += 22;
}

static void cat_ascii(WCHAR *t, int cap, const char *s)
{
    int n = ak_len(t);
    while (*s && n + 1 < cap) t[n++] = (WCHAR)(unsigned char)*s++;
    t[n] = 0;
}

static void cat_ratio(WCHAR *t, int cap, uint32_t num, uint32_t den)    /* one decimal */
{
    unsigned long long v = den ? (unsigned long long)num * 10 / den : 0;
    ak_cat_u(t, cap, v / 10, 1);
    if (v % 10) { ak_cat(t, cap, L"."); ak_cat_u(t, cap, v % 10, 1); }
}

static void cat_coord(WCHAR *t, int cap, int32_t e6)
{
    uint32_t v = (uint32_t)(e6 < 0 ? -e6 : e6);
    if (e6 < 0) ak_cat(t, cap, L"-");
    ak_cat_u(t, cap, v / 1000000u, 1);
    ak_cat(t, cap, L".");
    ak_cat_u(t, cap, v % 1000000u / 100u, 4);
}

static void draw_info_panel(int left, int height)
{
    int x = left + 14, y = TOOL_H + 10;
    WCHAR t[PATH_CAP];
    ak_rect(&g_cv, left, TOOL_H, PANEL_W, height, 0, AK_SIDEBAR);
    ak_rect(&g_cv, left, TOOL_H, 1, height, 0, AK_LINE);
    section(x, y, L"정보");
    y += 24;
    if (!g_bits) return;
    info_line(x, &y, L"이름", base_name(g_path));
    info_line(x, &y, L"폴더", g_dir);
    t[0] = 0; ak_cat_u(t, PATH_CAP, (unsigned)g_w, 1); ak_cat(t, PATH_CAP, L" × "); ak_cat_u(t, PATH_CAP, (unsigned)g_h, 1);
    info_line(x, &y, L"크기", t);
    t[0] = 0; ak_cat_size(t, PATH_CAP, g_file_size);
    info_line(x, &y, L"파일", t);
    if (!g_exif.found) { ak_text(&g_cv, x, y + 6, PANEL_W - 28, 40, L"촬영 정보가 없는 파일입니다.", 12, AK_REGULAR, AK_MUTED, DT_WORDBREAK); return; }
    t[0] = 0; cat_ascii(t, PATH_CAP, g_exif.taken); info_line(x, &y, L"찍은 때", t);
    t[0] = 0; cat_ascii(t, PATH_CAP, g_exif.make); info_line(x, &y, L"제조사", t);
    t[0] = 0; cat_ascii(t, PATH_CAP, g_exif.model); info_line(x, &y, L"카메라", t);
    t[0] = 0;
    if (g_exif.exp_num && g_exif.exp_den) {
        if (g_exif.exp_num < g_exif.exp_den) { ak_cat(t, PATH_CAP, L"1/"); cat_ratio(t, PATH_CAP, g_exif.exp_den, g_exif.exp_num); }
        else cat_ratio(t, PATH_CAP, g_exif.exp_num, g_exif.exp_den);
        ak_cat(t, PATH_CAP, L"초");
    }
    info_line(x, &y, L"셔터", t);
    t[0] = 0;
    if (g_exif.f_num && g_exif.f_den) { ak_cat(t, PATH_CAP, L"f/"); cat_ratio(t, PATH_CAP, g_exif.f_num, g_exif.f_den); }
    info_line(x, &y, L"조리개", t);
    t[0] = 0;
    if (g_exif.iso) ak_cat_u(t, PATH_CAP, g_exif.iso, 1);
    info_line(x, &y, L"ISO", t);
    t[0] = 0;
    if (g_exif.focal_num && g_exif.focal_den) { cat_ratio(t, PATH_CAP, g_exif.focal_num, g_exif.focal_den); ak_cat(t, PATH_CAP, L" mm"); }
    info_line(x, &y, L"초점", t);
    if (g_exif.has_gps) {
        t[0] = 0; cat_coord(t, PATH_CAP, g_exif.lat_e6); info_line(x, &y, L"위도", t);
        t[0] = 0; cat_coord(t, PATH_CAP, g_exif.lon_e6); info_line(x, &y, L"경도", t);
    }
}

static int grid_columns(int w) { int c = (w - 16) / CELL_W; return c < 1 ? 1 : c; }

static void grid_show_selection(void)
{
    RECT c;
    view v;
    int cols, rows, row;
    GetClientRect(g_wnd, &c);
    view_of(&c, &v);
    cols = grid_columns(v.w);
    rows = v.h / CELL_H < 1 ? 1 : v.h / CELL_H;
    row = g_grid_sel / cols;
    if (row < g_grid_top) g_grid_top = row;
    if (row >= g_grid_top + rows) g_grid_top = row - rows + 1;
}

static void draw_grid(const view *v)
{
    int cols = grid_columns(v->w), i, first = g_grid_top * cols, missing = -1;
    int left = v->left + (v->w - cols * CELL_W) / 2;
    for (i = first; i < g_nlist; ++i) {
        int col = (i - first) % cols, row = (i - first) / cols, x = left + col * CELL_W, y = v->top + 6 + row * CELL_H;
        struct thumb *t = thumb_of(i);
        if (y >= v->top + v->h || (i - first) >= THUMB_CACHE) break;
        if (i == g_grid_sel) ak_rect(&g_cv, x + 4, y, CELL_W - 8, CELL_H - 6, 10, AK_HOVER);
        ak_hotspot(&g_bs, x + 4, y, CELL_W - 8, CELL_H - 6, B_THUMB + i);
        if (!t) { if (missing < 0) missing = i; }
        else if (t->px) {
            int tx = x + (CELL_W - t->w) / 2, ty = y + 6 + (THUMB - t->h) / 2, px, py;
            for (py = 0; py < t->h; ++py) {
                if (ty + py < v->top || ty + py >= g_cv.h) continue;
                for (px = 0; px < t->w; ++px)
                    if (tx + px >= 0 && tx + px < g_cv.w)
                        g_cv.px[(size_t)(ty + py) * g_cv.w + tx + px] = 0xFF000000u | t->px[(size_t)py * t->w + px];
            }
        } else
            ak_app_icon(&g_cv, "file-image", x + CELL_W / 2 - 24, y + 46, 48);
        ak_text(&g_cv, x + 6, y + THUMB + 10, CELL_W - 12, 20, g_list[i], 11, AK_REGULAR, AK_TEXT, DT_CENTER | DT_END_ELLIPSIS);
    }
    if (missing >= 0) { thumb_make(missing); repaint(); }          /* one per paint */
}

static void paint(HWND hwnd)
{
    PAINTSTRUCT ps;
    RECT c;
    view v;
    HDC dc = BeginPaint(hwnd, &ps);
    GetClientRect(hwnd, &c);
    if (!ak_canvas_size(&g_cv, c.right, c.bottom)) { EndPaint(hwnd, &ps); return; }
    ak_buttons_reset(&g_bs);
    ak_clear(&g_cv, g_full ? 0x000000u : ak_dark ? 0x141417u : 0xE7E9EFu);
    view_of(&c, &v);
    if (g_grid && g_nlist) draw_grid(&v);
    else if (g_bits) {
        draw_picture(&v);
        if (g_tool == T_CROP && g_crop) draw_crop(&v);
    } else {
        int cy = v.top + v.h / 2;
        ak_app_icon(&g_cv, "file-image", v.w / 2 - 40, cy - 70, 80);
        ak_text(&g_cv, 0, cy + 18, v.w, 24, L"열기 단추나 Ctrl+O로 그림을 여세요", 14, AK_MEDIUM, AK_MUTED, DT_CENTER);
    }
    if (!g_full) {
        int top = c.bottom - STATUS_H;
        draw_toolbar(c.right);
        if (g_panel == P_EDIT) draw_edit_panel(c.right - PANEL_W, c.bottom - TOOL_H - STATUS_H);
        else if (g_panel == P_INFO) draw_info_panel(c.right - PANEL_W, c.bottom - TOOL_H - STATUS_H);
        ak_rect(&g_cv, 0, top, c.right, STATUS_H, 0, ak_dark ? SHZ_DARK_SURFACE : 0xF6F7FAu);
        ak_rect(&g_cv, 0, top, c.right, 1, 0, AK_LINE);
        if (g_input_mode) {
            WCHAR line[PATH_CAP + 8] = L"경로: ";
            ak_cat(line, PATH_CAP + 8, g_input);
            ak_cat(line, PATH_CAP + 8, L"|");
            ak_text(&g_cv, 12, top, c.right - 24, STATUS_H, line, 13, AK_MEDIUM, AK_TEXT, DT_LEFT | DT_PATH_ELLIPSIS);
        } else
            ak_text(&g_cv, 12, top, c.right - 24, STATUS_H, g_status, 12, AK_REGULAR, AK_MUTED, DT_LEFT | DT_END_ELLIPSIS);
    }
    ak_present(&g_cv, dc);
    EndPaint(hwnd, &ps);
}

/* ---------------------------------------------------------------- modes */

static void set_full(int on)
{
    if (on == g_full) return;
    g_full = on;
    if (on) {
        GetWindowRect(g_wnd, &g_restore);
        SetWindowLongW(g_wnd, GWL_STYLE, (LONG)(WS_POPUP | WS_VISIBLE));
        SetWindowPos(g_wnd, HWND_TOPMOST, 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN), SWP_FRAMECHANGED);
    } else {
        SetWindowLongW(g_wnd, GWL_STYLE, (LONG)(WS_OVERLAPPEDWINDOW | WS_VISIBLE));
        SetWindowPos(g_wnd, HWND_NOTOPMOST, g_restore.left, g_restore.top, g_restore.right - g_restore.left,
                     g_restore.bottom - g_restore.top, SWP_FRAMECHANGED);
    }
    g_zoom = 0;
    repaint();
    printf("SAPPHIRE FULLSCREEN on=%d\n", on);
}

static void set_slide(int on)
{
    if (on && (g_nlist < 2 || g_dirty)) { say(g_dirty ? L"편집을 저장하거나 버린 뒤에 시작하세요." : L"슬라이드쇼를 할 그림이 더 없습니다.", 0); return; }
    g_slide = on;
    if (on) { g_grid = 0; set_full(1); SetTimer(g_wnd, TIMER_SLIDE, 3000, NULL); }
    else { KillTimer(g_wnd, TIMER_SLIDE); set_full(0); }
    printf("SAPPHIRE SLIDESHOW on=%d\n", on);
}

static void set_grid(int on)
{
    if (on && !g_nlist) { say(L"먼저 그림을 여세요.", 0); return; }
    g_grid = on;
    if (on) { g_grid_sel = g_index < 0 ? 0 : g_index; g_grid_top = 0; grid_show_selection(); printf("SAPPHIRE GRID count=%d\n", g_nlist); }
    repaint();
}

static void set_panel(int panel)
{
    if (g_panel == P_EDIT && panel != P_EDIT) { adjust_commit(); g_crop = 0; g_tool = T_PEN; }
    g_panel = g_panel == panel ? P_NONE : panel;
    g_sx = g_sy = 0;
    repaint();
    if (g_panel == P_INFO) printf("SAPPHIRE INFO exif=%d make=%s model=%s iso=%u gps=%d\n", g_exif.found, g_exif.make,
                                  g_exif.model, (unsigned)g_exif.iso, g_exif.has_gps);
}

static void draw_shape(int tool, int x0, int y0, int x1, int y1)
{
    HPEN pen = CreatePen(PS_SOLID, g_penw, g_palette[g_color]);
    HGDIOBJ op, ob;
    if (!pen) { say(L"그리기 도구를 만들지 못했습니다.", 0); return; }
    op = SelectObject(g_mem, pen);
    ob = SelectObject(g_mem, GetStockObject(NULL_BRUSH));
    if (tool == T_LINE || tool == T_PEN) { MoveToEx(g_mem, x0, y0, 0); LineTo(g_mem, x1, y1); }
    else if (tool == T_ELLIPSE) Ellipse(g_mem, x0, y0, x1 + 1, y1 + 1);
    else Rectangle(g_mem, x0 < x1 ? x0 : x1, y0 < y1 ? y0 : y1, (x0 < x1 ? x1 : x0) + 1, (y0 < y1 ? y1 : y0) + 1);
    SelectObject(g_mem, ob); SelectObject(g_mem, op);    /* never leave our objects selected before deleting them */
    DeleteObject(pen);
}

static void flood_at(int x, int y)
{
    size_t n = (size_t)g_w * g_h, painted;
    uint8_t *seen = sap_alloc(n);
    uint32_t *stack = sap_alloc(n * 4);
    COLORREF c = g_palette[g_color];
    if (seen && stack) {
        GdiFlush();
        memset(seen, 0, n);
        painted = sop_flood(g_bits, g_w, g_h, x, y,
                            (uint32_t)(GetRValue(c) << 16 | GetGValue(c) << 8 | GetBValue(c)), 24, seen, stack);
        say(L"채웠습니다. Ctrl+Z로 되돌립니다.", 0);
        printf("SAPPHIRE EDIT op=fill pixels=%u\n", (unsigned)painted);
    } else
        say(L"메모리가 부족합니다.", 0);
    sap_free(seen);
    sap_free(stack);
}

static void command(int id)
{
    WCHAR path[PATH_CAP];
    if (id >= B_THUMB) { g_grid = 0; browse(id - B_THUMB, 1); return; }
    switch (id) {
    case B_OPEN:
        if (ak_pick_file(g_wnd, L"그림 열기", AK_IMAGE_EXTS, 0, NULL, path, PATH_CAP)) { g_grid = 0; open_image(path, 0); }
        break;
    case B_SAVE: save_edit(); break;
    case B_SAVEAS: save_as(); break;
    case B_UNDO: history_step(0); set_title(); break;
    case B_REDO: history_step(1); set_title(); break;
    case B_PREV: browse(g_index - 1, -1); break;
    case B_NEXT: browse(g_index + 1, 1); break;
    case B_ZOOMOUT: zoom_by(0); break;
    case B_ZOOMIN: zoom_by(1); break;
    case B_FIT: g_zoom = g_zoom ? 0 : 1000; g_sx = g_sy = 0; say(g_zoom ? L"실제 크기" : L"창에 맞춤", 0);
        printf("SAPPHIRE ZOOM permille=%d\n", g_zoom); break;
    case B_GRID: set_grid(!g_grid); break;
    case B_SLIDE: set_slide(1); break;
    case B_FULL: set_full(!g_full); break;
    case B_INFO: set_panel(P_INFO); break;
    case B_EDIT: set_panel(P_EDIT); break;
    case B_ROTL: rotate(0); break;
    case B_ROTR: rotate(1); break;
    case B_FLIPH: case B_FLIPV: case B_GRAY: case B_INVERT: case B_SEPIA: case B_BLUR: case B_SHARPEN:
        if (g_bits) filter(id); else say(L"먼저 그림을 여세요.", 0);
        break;
    case B_APPLY: apply_crop(); break;
    case B_RESET: adjust_cancel(); set_title(); break;
    case B_SIZE25: resize_percent(25); break;
    case B_SIZE50: resize_percent(50); break;
    case B_SIZE75: resize_percent(75); break;
    case B_SIZE200: resize_percent(200); break;
    case B_CONVERT: work_start(W_CONVERT); break;
    case B_GIFMAKE: work_start(W_GIF); break;
    case B_THINNER: if (g_penw > 1) --g_penw; break;
    case B_THICKER: if (g_penw < 64) ++g_penw; break;
    default:
        if (id >= B_TOOL && id < B_TOOL + T_COUNT) { g_tool = id - B_TOOL; g_crop = 0; adjust_commit(); }
        else if (id >= B_COLOR && id < B_COLOR + 8) g_color = id - B_COLOR;
    }
    repaint();
}

static void key(WPARAM wp)
{
    int ctrl = GetKeyState(VK_CONTROL) < 0, shift = GetKeyState(VK_SHIFT) < 0;
    view v;
    if (g_input_mode) {
        if (wp == VK_ESCAPE) { g_input_mode = 0; say(L"경로 입력을 취소했습니다.", 0); }
        else if (wp == VK_RETURN) { g_input_mode = 0; open_image(g_input, 0); }
        repaint();
        return;
    }
    if (ctrl) {
        if (wp == 'L') { g_input_mode = 1; g_input[0] = 0; set_full(0); }
        else if (wp == 'O') command(B_OPEN);
        else if (wp == 'S') command(shift ? B_SAVEAS : B_SAVE);
        else if (wp == 'Z') command(B_UNDO);
        else if (wp == 'Y') command(B_REDO);
        else if (wp == 'D') { if (g_dirty && g_path[0]) { adjust_commit(); WCHAR p[PATH_CAP]; ak_copy(p, PATH_CAP, g_path); open_image(p, 1); } }
        else if (wp == 'R') command(shift ? B_ROTL : B_ROTR);
        else if (wp == 'I') command(B_INFO);
        else if (wp == 'E') command(B_EDIT);
        else if (wp == 'B') command(B_CONVERT);
        else if (wp == 'G') command(B_GIFMAKE);
        else if (wp == '0') { g_zoom = 0; g_sx = g_sy = 0; printf("SAPPHIRE ZOOM permille=0\n"); }
        else if (wp == '1') { g_zoom = 1000; printf("SAPPHIRE ZOOM permille=1000\n"); }
        repaint();
        return;
    }
    if (wp == VK_ESCAPE) {
        if (g_work) { work_stop(); say(L"작업을 멈췄습니다.", 0); }
        else if (g_slide) set_slide(0);
        else if (g_full) set_full(0);
        else if (g_grid) set_grid(0);
        else if (g_crop) g_crop = 0;
        else if (g_panel) set_panel(g_panel);
        repaint();
        return;
    }
    if (wp == VK_F5) { set_slide(!g_slide); return; }
    if (wp == VK_F11) { if (g_slide) set_slide(0); else set_full(!g_full); return; }
    if (g_grid) {
        RECT c;
        int cols;
        GetClientRect(g_wnd, &c);
        view_of(&c, &v);
        cols = grid_columns(v.w);
        if (wp == VK_LEFT) --g_grid_sel;
        else if (wp == VK_RIGHT) ++g_grid_sel;
        else if (wp == VK_UP) g_grid_sel -= cols;
        else if (wp == VK_DOWN) g_grid_sel += cols;
        else if (wp == VK_HOME) g_grid_sel = 0;
        else if (wp == VK_END) g_grid_sel = g_nlist - 1;
        else if (wp == VK_RETURN) { g_grid = 0; browse(g_grid_sel, 1); return; }
        else if (wp == 'T') { set_grid(0); return; }
        if (g_grid_sel < 0) g_grid_sel = 0;
        if (g_grid_sel >= g_nlist) g_grid_sel = g_nlist - 1;
        grid_show_selection();
        repaint();
        return;
    }
    if (wp == 'T') { command(B_GRID); return; }
    if (!g_bits) { say(L"Ctrl+O로 그림을 여세요.", 0); return; }
    current_view(&v);
    if (wp == VK_PRIOR) command(B_PREV);
    else if (wp == VK_NEXT) command(B_NEXT);
    else if (wp == VK_HOME) browse(0, 1);
    else if (wp == VK_END) browse(g_nlist - 1, -1);
    else if (wp == VK_LEFT) { if (v.dw > v.w) g_sx -= 48; else command(B_PREV); }
    else if (wp == VK_RIGHT) { if (v.dw > v.w) g_sx += 48; else command(B_NEXT); }
    else if (wp == VK_UP) g_sy -= 48;
    else if (wp == VK_DOWN) g_sy += 48;
    else if (wp == VK_SPACE) command(B_NEXT);
    else if (wp == VK_OEM_PLUS || wp == VK_ADD) zoom_by(1);
    else if (wp == VK_OEM_MINUS || wp == VK_SUBTRACT) zoom_by(0);
    else if (wp == VK_RETURN) { if (g_crop) apply_crop(); }
    else if (wp == 'P') command(B_TOOL + T_PEN);
    else if (wp == 'L') command(B_TOOL + T_LINE);
    else if (wp == 'R') command(B_TOOL + T_RECT);
    else if (wp == 'E') command(B_TOOL + T_ELLIPSE);
    else if (wp == 'F') command(B_TOOL + T_FILL);
    else if (wp == 'C') { if (g_panel != P_EDIT) set_panel(P_EDIT); command(B_TOOL + T_CROP); say(L"자를 영역을 끈 뒤 Enter", 0); }
    else if (wp >= '1' && wp <= '8') g_color = (int)(wp - '1');
    else if (wp == VK_OEM_4) command(B_THINNER);
    else if (wp == VK_OEM_6) command(B_THICKER);
    else if (wp == 'I') command(B_INVERT);
    else if (wp == 'G') command(B_GRAY);
    else if (wp == 'H') command(B_FLIPH);
    else if (wp == 'V') command(B_FLIPV);
    else if (wp == 'S') command(B_SEPIA);
    else if (wp == 'B') command(B_BLUR);
    else if (wp == 'N') command(B_SHARPEN);
    repaint();
}

static void slider_drag(int id, int mx)
{
    int i;
    for (i = 0; i < g_bs.n; ++i)
        if (g_bs.b[i].id == id) {
            int left = g_bs.b[i].r.left + 8, w = g_bs.b[i].r.right - g_bs.b[i].r.left - 16;
            if (w > 0) adjust_set(id - B_BRIGHT, (mx - left) * 200 / w - 100);
            return;
        }
}

/* Is the point on the picture, not on the toolbar, a panel or the status bar? */
static int on_canvas(int x, int y)
{
    view v;
    current_view(&v);
    return x >= v.left && x < v.left + v.w && y >= v.top && y < v.top + v.h;
}

static LRESULT CALLBACK proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    int x = (short)LOWORD(lp), y = (short)HIWORD(lp), ix, iy, id;
    static int slide_drag;
    switch (msg) {
    case WM_PAINT: paint(hwnd); return 0;
    case WM_ERASEBKGND: return 1;
    case WM_SIZE: repaint(); return 0;
    case WM_TIMER:
        if (wp == TIMER_ANIM && g_anim) {
            g_frame = (g_frame + 1) % g_nframes;
            show_frame();
            SetTimer(hwnd, TIMER_ANIM, (UINT)(g_delays[g_frame] > 20 ? g_delays[g_frame] : 100), NULL);
        } else if (wp == TIMER_SLIDE && g_slide)
            browse(g_index + 1, 1);
        else if (wp == TIMER_WORK && g_work)
            work_tick();
        return 0;
    case WM_KEYDOWN: key(wp); return 0;
    case WM_CHAR:
        if (g_input_mode) {
            size_t n = (size_t)ak_len(g_input);
            if (wp == 8) { if (n) g_input[n - 1] = 0; }
            else if (wp >= 32 && wp != 127 && n + 1 < PATH_CAP) { g_input[n] = (WCHAR)wp; g_input[n + 1] = 0; }
            repaint();
        }
        return 0;
    case WM_MOUSEWHEEL:
        if (g_grid) {
            g_grid_top -= (short)HIWORD(wp) / 120;
            if (g_grid_top < 0) g_grid_top = 0;
            repaint();
        } else
            zoom_by((short)HIWORD(wp) > 0);
        return 0;
    case WM_MOUSELEAVE: ak_mouse(&g_bs, hwnd, msg, lp); return 0;
    case WM_LBUTTONDBLCLK:
        if (!g_grid && g_bits && on_canvas(x, y) && g_panel != P_EDIT) { if (g_slide) set_slide(0); else set_full(!g_full); return 0; }
        /* fall through */
    case WM_LBUTTONDOWN:
        id = ak_hit(&g_bs, x, y);
        if (id >= B_BRIGHT && id <= B_SAT && g_bits) { slide_drag = id; SetCapture(hwnd); slider_drag(id, x); return 0; }
        if (!on_canvas(x, y) || g_grid) { ak_mouse(&g_bs, hwnd, WM_LBUTTONDOWN, lp); return 0; }
        if (!g_bits || g_input_mode) return 0;
        to_image(x, y, &ix, &iy);
        if (g_panel != P_EDIT) {                              /* viewing: drag to pan */
            g_drag = 2; g_px = x; g_py = y;
            SetCapture(hwnd);
            return 0;
        }
        if (g_tool == T_CROP) {
            g_x0 = g_x1 = ix; g_y0 = g_y1 = iy;
            g_crop = 1; g_drag = 1;
            SetCapture(hwnd);
        } else if (g_tool == T_FILL) {
            adjust_commit();
            if (ix >= 0 && iy >= 0 && ix < g_w && iy < g_h && edit_begin()) { flood_at(ix, iy); set_title(); }
        } else if (edit_begin()) {
            adjust_commit();
            g_drag = 1; g_x0 = g_x1 = ix; g_y0 = g_y1 = iy;
            SetCapture(hwnd);
            if (g_tool == T_PEN) draw_shape(T_PEN, ix, iy, ix, iy);
            set_title();
        }
        repaint();
        return 0;
    case WM_MOUSEMOVE:
        if (slide_drag) slider_drag(slide_drag, x);
        else if (g_drag == 2) { g_sx -= x - g_px; g_sy -= y - g_py; g_px = x; g_py = y; repaint(); }
        else if (g_drag) {
            to_image(x, y, &ix, &iy);
            if (g_tool == T_CROP) { g_x1 = ix; g_y1 = iy; }
            else if (g_tool == T_PEN) { draw_shape(T_PEN, g_x1, g_y1, ix, iy); g_x1 = ix; g_y1 = iy; }
            repaint();
        } else
            ak_mouse(&g_bs, hwnd, msg, lp);
        return 0;
    case WM_LBUTTONUP:
        if (slide_drag) { slide_drag = 0; ReleaseCapture(); return 0; }
        if (g_drag) {
            int was = g_drag;
            g_drag = 0;
            ReleaseCapture();
            if (was == 1) {
                to_image(x, y, &ix, &iy);
                if (g_tool == T_CROP) { g_x1 = ix; g_y1 = iy; say(L"Enter 또는 '자르기 적용'", 0); }
                else {
                    if (g_tool != T_PEN) draw_shape(g_tool, g_x0, g_y0, ix, iy);
                    say(L"그렸습니다. Ctrl+Z로 되돌립니다.", 0);
                    printf("SAPPHIRE EDIT op=draw tool=%d\n", g_tool);
                }
            }
            repaint();
            return 0;
        }
        id = ak_mouse(&g_bs, hwnd, msg, lp);
        if (id) command(id);
        return 0;
    case WM_CLOSE:
        if (g_dirty) {
            int r = MessageBoxW(hwnd, L"편집한 내용을 저장할까요?", L"Sapphire", MB_YESNOCANCEL | MB_ICONQUESTION);
            if (r == IDCANCEL) return 0;
            if (r == IDYES) { save_edit(); if (g_dirty) return 0; }
        }
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        work_stop();
        stop_animation();
        end_adjust();
        drop_snapshots(g_undo, &g_nundo);
        drop_snapshots(g_redo, &g_nredo);
        clear_thumbs();
        release_surface();
        ak_canvas_free(&g_cv);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static int first_arg(WCHAR *dst)
{
    const WCHAR *p = GetCommandLineW();
    int q = 0, n = 0;
    dst[0] = 0;
    if (!p) return 0;
    while (*p == ' ' || *p == '\t') ++p;
    for (; *p && (q || (*p != ' ' && *p != '\t')); ++p) if (*p == '"') q = !q;
    if (q) return -1;
    while (*p == ' ' || *p == '\t') ++p;
    if (!*p) return 0;
    q = *p == '"';
    if (q) ++p;
    while (*p && (q ? *p != '"' : (*p != ' ' && *p != '\t'))) {
        if (*p == '"' || n + 1 >= PATH_CAP) { dst[0] = 0; return -1; }
        dst[n++] = *p++;
    }
    if (q && *p++ != '"') { dst[0] = 0; return -1; }
    if (q && *p && *p != ' ' && *p != '\t') { dst[0] = 0; return -1; }
    dst[n] = 0;
    return n ? 1 : 0;
}

int main(void)
{
    WNDCLASSEXW wc;
    MSG m;
    int r, code = 0, sw, sh;
    WCHAR arg[PATH_CAP];
    if (first_arg(arg) < 0) { printf("SAPPHIRE REFUSED op=argument reason=malformed-or-too-long\n"); return 2; }
    clear_thumbs();
    g_inst = GetModuleHandleW(0);
    memset(&wc, 0, sizeof wc);
    wc.cbSize = sizeof wc; wc.style = CS_HREDRAW | CS_VREDRAW | CS_DBLCLKS; wc.lpfnWndProc = proc; wc.hInstance = g_inst;
    wc.lpszClassName = L"SapphireWindow"; wc.hCursor = LoadCursorW(0, (LPCWSTR)IDC_ARROW);
    if (!RegisterClassExW(&wc)) { printf("SAPPHIRE ERROR op=register error=%lu\n", (unsigned long)GetLastError()); return 1; }
    sw = GetSystemMetrics(SM_CXSCREEN);
    sh = GetSystemMetrics(SM_CYSCREEN);
    g_wnd = CreateWindowExW(0, wc.lpszClassName, L"Sapphire", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 24, 16,
                            sw > 900 ? 860 : sw - 32, sh > 760 ? 700 : sh - 56, 0, 0, g_inst, 0);
    if (!g_wnd) { printf("SAPPHIRE ERROR op=window error=%lu\n", (unsigned long)GetLastError()); return 1; }
    SetFocus(g_wnd);
    if (arg[0]) open_image(arg, 0);
    UpdateWindow(g_wnd);
    printf("SAPPHIRE READY\n");
    while ((r = GetMessageW(&m, 0, 0, 0)) > 0) { TranslateMessage(&m); DispatchMessageW(&m); }
    if (r < 0) code = 1;
    UnregisterClassW(wc.lpszClassName, g_inst);
    return code;
}
