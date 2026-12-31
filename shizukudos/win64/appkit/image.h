/* SPDX-License-Identifier: GPL-2.0-only
 * Loading and saving pictures for the bundled programs, through the runtime's codec DLLs: PNG (libpng), WebP (libwebp),
 * SVG (PlutoSVG), JPEG/BMP/GIF/TGA/PSD (stb_image) and QOI. Pixels are 0xAARRGGBB, top-down, premultiplied by nothing
 * (straight alpha), allocated with HeapAlloc. */
#ifndef SHZ_APPKIT_IMAGE_H
#define SHZ_APPKIT_IMAGE_H
#include <windows.h>
#include <png.h>
#include <webp/decode.h>
#include <stb_image.h>
#include <qoi.h>
#include <plutosvg.h>
#include <stdint.h>

#define AK_IMAGE_MAX_DIM 8192
#define AK_IMAGE_MAX_FILE (64u * 1024u * 1024u)
#define AK_IMAGE_EXTS L";.png;.jpg;.jpeg;.bmp;.gif;.tga;.psd;.webp;.qoi;.svg;"

typedef struct ak_image {
    uint32_t *px;
    int w, h;
} ak_image;

static inline void ak_image_free(ak_image *img)
{
    if (img->px) HeapFree(GetProcessHeap(), 0, img->px);
    img->px = NULL;
    img->w = img->h = 0;
}

static inline int ak_image_new(ak_image *img, int w, int h, uint32_t fill)
{
    int i;
    if (w < 1 || h < 1 || w > AK_IMAGE_MAX_DIM || h > AK_IMAGE_MAX_DIM) return 0;
    img->px = HeapAlloc(GetProcessHeap(), 0, (size_t)w * (size_t)h * 4);
    if (!img->px) return 0;
    img->w = w;
    img->h = h;
    for (i = 0; i < w * h; ++i) img->px[i] = fill;
    return 1;
}

static inline void ak_from_rgba(ak_image *img, const unsigned char *src)
{
    int i, n = img->w * img->h;
    for (i = 0; i < n; ++i, src += 4)
        img->px[i] = (uint32_t)src[3] << 24 | (uint32_t)src[0] << 16 | (uint32_t)src[1] << 8 | src[2];
}

static inline unsigned char *ak_read_whole(const WCHAR *path, DWORD *size)
{
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    LARGE_INTEGER n;
    unsigned char *data = NULL;
    DWORD got = 0;
    *size = 0;
    if (f == INVALID_HANDLE_VALUE) return NULL;
    if (GetFileSizeEx(f, &n) && n.QuadPart > 0 && n.QuadPart <= AK_IMAGE_MAX_FILE &&
        (data = HeapAlloc(GetProcessHeap(), 0, (size_t)n.QuadPart + 1)) != NULL) {
        if (ReadFile(f, data, (DWORD)n.QuadPart, &got, NULL) && got == (DWORD)n.QuadPart) {
            data[got] = 0;
            *size = got;
        } else {
            HeapFree(GetProcessHeap(), 0, data);
            data = NULL;
        }
    }
    CloseHandle(f);
    return data;
}

static inline int ak_write_whole(const WCHAR *path, const void *data, size_t n)
{
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD wrote = 0;
    int ok;
    if (f == INVALID_HANDLE_VALUE || n > 0x7FFFFFFF) return 0;
    ok = WriteFile(f, data, (DWORD)n, &wrote, NULL) && wrote == (DWORD)n;
    ok = CloseHandle(f) && ok;
    return ok;
}

/* The format is decided by the file's bytes, not its name. */
static inline int ak_image_decode(ak_image *img, const unsigned char *data, DWORD n)
{
    int w = 0, h = 0, comp = 0, ok = 0;
    ak_image out = {0, 0, 0};
    if (n >= 8 && data[0] == 0x89 && data[1] == 'P' && data[2] == 'N' && data[3] == 'G') {
        png_image p;
        ZeroMemory(&p, sizeof p);
        p.version = PNG_IMAGE_VERSION;
        if (png_image_begin_read_from_memory(&p, data, n)) {
            p.format = PNG_FORMAT_BGRA;                 /* 0xAARRGGBB in memory order */
            if (p.width <= AK_IMAGE_MAX_DIM && p.height <= AK_IMAGE_MAX_DIM &&
                ak_image_new(&out, (int)p.width, (int)p.height, 0))
                ok = png_image_finish_read(&p, NULL, out.px, 0, NULL) != 0;
        }
        png_image_free(&p);
    } else if (n >= 12 && !memcmp(data, "RIFF", 4) && !memcmp(data + 8, "WEBP", 4)) {
        if (WebPGetInfo(data, n, &w, &h) && ak_image_new(&out, w, h, 0))
            ok = WebPDecodeBGRAInto(data, n, (uint8_t *)out.px, (size_t)w * h * 4, w * 4) != NULL;
    } else if (n >= 14 && !memcmp(data, "qoif", 4)) {
        qoi_desc d;
        unsigned char *rgba;
        unsigned dim_w = (unsigned)data[4] << 24 | data[5] << 16 | data[6] << 8 | data[7];
        unsigned dim_h = (unsigned)data[8] << 24 | data[9] << 16 | data[10] << 8 | data[11];
        if (dim_w && dim_h && dim_w <= AK_IMAGE_MAX_DIM && dim_h <= AK_IMAGE_MAX_DIM &&
            (rgba = qoi_decode(data, (int)n, &d, 4)) != NULL) {
            if (ak_image_new(&out, (int)d.width, (int)d.height, 0)) { ak_from_rgba(&out, rgba); ok = 1; }
            stbi_image_free(rgba);                      /* both DLLs allocate from ucrtbase */
        }
    } else {
        DWORD i = 0;
        while (i < n && i < 4096 && data[i] != '<') ++i;
        if (i < n && i < 4096 && (data[0] == '<' || data[0] == 0xEF || data[0] == ' ' || data[0] == '\r' || data[0] == '\n')) {
            plutosvg_document_t *doc = plutosvg_document_load_from_data((const char *)data, (int)n, -1, -1, NULL, NULL);
            if (doc) {
                float dw = plutosvg_document_get_width(doc), dh = plutosvg_document_get_height(doc);
                int rw = dw >= 1 && dw <= 4096 ? (int)dw : 512, rh = dh >= 1 && dh <= 4096 ? (int)dh : 512;
                plutovg_surface_t *s = plutosvg_document_render_to_surface(doc, NULL, rw, rh, NULL, NULL, NULL);
                if (s && ak_image_new(&out, plutovg_surface_get_width(s), plutovg_surface_get_height(s), 0)) {
                    const unsigned char *src = plutovg_surface_get_data(s);
                    int y, x, stride = plutovg_surface_get_stride(s);
                    for (y = 0; y < out.h; ++y) {
                        const uint32_t *row = (const uint32_t *)(src + (size_t)y * stride);
                        for (x = 0; x < out.w; ++x) {   /* undo premultiplication */
                            uint32_t c = row[x], a = c >> 24;
                            if (a && a < 255) {
                                uint32_t r = ((c >> 16) & 255) * 255 / a, g = ((c >> 8) & 255) * 255 / a, b = (c & 255) * 255 / a;
                                c = a << 24 | (r > 255 ? 255 : r) << 16 | (g > 255 ? 255 : g) << 8 | (b > 255 ? 255 : b);
                            }
                            out.px[y * out.w + x] = c;
                        }
                    }
                    ok = 1;
                }
                if (s) plutovg_surface_destroy(s);
                plutosvg_document_destroy(doc);
            }
        }
        if (!ok && n <= 0x7FFFFFFF && stbi_info_from_memory(data, (int)n, &w, &h, &comp) &&
            w > 0 && h > 0 && w <= AK_IMAGE_MAX_DIM && h <= AK_IMAGE_MAX_DIM) {
            unsigned char *rgba = stbi_load_from_memory(data, (int)n, &w, &h, &comp, 4);
            if (rgba && ak_image_new(&out, w, h, 0)) { ak_from_rgba(&out, rgba); ok = 1; }
            if (rgba) stbi_image_free(rgba);
        }
    }
    if (!ok) { ak_image_free(&out); return 0; }
    ak_image_free(img);
    *img = out;
    return 1;
}

static inline int ak_image_load(ak_image *img, const WCHAR *path)
{
    DWORD n = 0;
    unsigned char *data = ak_read_whole(path, &n);
    int ok = data && ak_image_decode(img, data, n);
    if (data) HeapFree(GetProcessHeap(), 0, data);
    return ok;
}

static inline int ak_image_save_png(const ak_image *img, const WCHAR *path)
{
    png_image p;
    png_alloc_size_t n = 0;
    void *buf;
    int ok = 0;
    ZeroMemory(&p, sizeof p);
    p.version = PNG_IMAGE_VERSION;
    p.width = (png_uint_32)img->w;
    p.height = (png_uint_32)img->h;
    p.format = PNG_FORMAT_BGRA;
    if (!png_image_write_to_memory(&p, NULL, &n, 0, img->px, 0, NULL) || !n) return 0;
    buf = HeapAlloc(GetProcessHeap(), 0, n);
    if (!buf) return 0;
    if (png_image_write_to_memory(&p, buf, &n, 0, img->px, 0, NULL)) ok = ak_write_whole(path, buf, n);
    HeapFree(GetProcessHeap(), 0, buf);
    return ok;
}

/* Draws img scaled into the rectangle, alpha-composited over a light checkerboard. */
static inline void ak_image_blit(uint32_t *dst, int dst_w, int dst_h, const ak_image *img, int x, int y, int w, int h)
{
    int i, j;
    if (w <= 0 || h <= 0) return;
    /* only the part that lands inside dst: a zoomed picture can be far larger than the window */
    for (j = y < 0 ? -y : 0; j < h && y + j < dst_h; ++j) {
        int dy = y + j, sy = (int)((long long)j * img->h / h);
        for (i = x < 0 ? -x : 0; i < w && x + i < dst_w; ++i) {
            int dx = x + i, sx = (int)((long long)i * img->w / w);
            uint32_t c, a, bg;
            c = img->px[(size_t)sy * img->w + sx];
            a = c >> 24;
            if (a < 255) {
                bg = (((i >> 3) ^ (j >> 3)) & 1) ? 0xE6E8EC : 0xFFFFFF;
                c = 0xFF000000u |
                    ((((c >> 16) & 255) * a + ((bg >> 16) & 255) * (255 - a)) / 255) << 16 |
                    ((((c >> 8) & 255) * a + ((bg >> 8) & 255) * (255 - a)) / 255) << 8 |
                    (((c & 255) * a + (bg & 255) * (255 - a)) / 255);
            }
            dst[(size_t)dy * dst_w + dx] = c;
        }
    }
}
#endif
