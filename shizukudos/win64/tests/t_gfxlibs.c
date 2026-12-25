/* SPDX-License-Identifier: GPL-2.0-only
 * Round trips through every graphics and data library the runtime ships as a DLL (win64/gfxlibs). Each check does real
 * work with known input and compares the result; a load failure of any DLL fails the whole program. */
#define WIN32_LEAN_AND_MEAN
#define CJSON_IMPORT_SYMBOLS
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>
#include <png.h>
#include <jpeglib.h>
#include <webp/decode.h>
#include <webp/encode.h>
#include <ft2build.h>
#include FT_FREETYPE_H
#include <stb_image.h>
#include <stb_image_write.h>
#include <stb_truetype.h>
#include <nanosvg.h>
#include <nanosvgrast.h>
#include <qoi.h>
#include <plutovg.h>
#include <plutosvg.h>
#include <lcms2.h>
#include <openjpeg.h>
#include <tesselator.h>
#include <portablegl.h>
#include <utf8proc.h>
#include <expat.h>
#include <cJSON.h>
#include <zip.h>
#include <unzip.h>
#include "shzcrt.h"

static int failures, checks;
static void check(const char *name, int ok)
{
    ++checks;
    if (!ok) ++failures;
    printf("GFXLIB %-12s %s\n", name, ok ? "ok" : "FAIL");
}

#define W 16
#define H 8
static unsigned char pattern[W * H * 4];
static void make_pattern(void)
{
    for (int y = 0; y < H; ++y)
        for (int x = 0; x < W; ++x) {
            unsigned char *p = pattern + (y * W + x) * 4;
            p[0] = (unsigned char)(x * 16); p[1] = (unsigned char)(y * 32); p[2] = 77; p[3] = 255;
        }
}

static void test_zlib(void)
{
    static unsigned char in[65536], packed[70000], out[65536];
    uLongf n = sizeof packed, m = sizeof out;
    for (size_t i = 0; i < sizeof in; ++i) in[i] = (unsigned char)(i % 251);
    int ok = compress2(packed, &n, in, sizeof in, 9) == Z_OK && n < sizeof in / 4 &&
             uncompress(out, &m, packed, n) == Z_OK && m == sizeof in && !memcmp(in, out, m) &&
             crc32(0, (const unsigned char *)"123456789", 9) == 0xCBF43926u;
    check("zlib", ok);
}

static void test_libpng(void)
{
    static unsigned char file[4096], back[sizeof pattern];
    png_image img;
    png_alloc_size_t n = sizeof file;
    memset(&img, 0, sizeof img);
    img.version = PNG_IMAGE_VERSION;
    img.width = W; img.height = H; img.format = PNG_FORMAT_RGBA;
    int ok = png_image_write_to_memory(&img, file, &n, 0, pattern, 0, NULL);
    memset(&img, 0, sizeof img);
    img.version = PNG_IMAGE_VERSION;
    ok = ok && png_image_begin_read_from_memory(&img, file, n) && img.width == W && img.height == H;
    img.format = PNG_FORMAT_RGBA;
    ok = ok && png_image_finish_read(&img, NULL, back, 0, NULL) && !memcmp(back, pattern, sizeof pattern);
    png_image_free(&img);
    check("libpng", ok);
}

static void test_libjpeg(void)
{
    struct jpeg_compress_struct c;
    struct jpeg_decompress_struct d;
    struct jpeg_error_mgr err;
    unsigned char *jpg = NULL, rows[H][W * 3], line[W * 3];
    unsigned long len = 0;
    int ok = 1;
    for (int y = 0; y < H; ++y)
        for (int x = 0; x < W; ++x) { rows[y][x * 3] = 200; rows[y][x * 3 + 1] = 100; rows[y][x * 3 + 2] = 50; }
    c.err = jpeg_std_error(&err);
    jpeg_create_compress(&c);
    jpeg_mem_dest(&c, &jpg, &len);
    c.image_width = W; c.image_height = H; c.input_components = 3; c.in_color_space = JCS_RGB;
    jpeg_set_defaults(&c);
    jpeg_set_quality(&c, 95, TRUE);
    jpeg_start_compress(&c, TRUE);
    for (int y = 0; y < H; ++y) { JSAMPROW r = rows[y]; jpeg_write_scanlines(&c, &r, 1); }
    jpeg_finish_compress(&c);
    jpeg_destroy_compress(&c);
    d.err = jpeg_std_error(&err);
    jpeg_create_decompress(&d);
    jpeg_mem_src(&d, jpg, len);
    ok = jpeg_read_header(&d, TRUE) == JPEG_HEADER_OK;
    jpeg_start_decompress(&d);
    ok = ok && d.output_width == W && d.output_height == H && d.output_components == 3;
    while (ok && d.output_scanline < d.output_height) {
        JSAMPROW r = line;
        jpeg_read_scanlines(&d, &r, 1);
        ok = abs(line[0] - 200) < 6 && abs(line[1] - 100) < 6 && abs(line[2] - 50) < 6;
    }
    jpeg_finish_decompress(&d);
    jpeg_destroy_decompress(&d);
    check("libjpeg", ok);
}

static void test_libwebp(void)
{
    uint8_t *packed = NULL, *back;
    int w = 0, h = 0;
    size_t n = WebPEncodeLosslessRGBA(pattern, W, H, W * 4, &packed);
    back = n ? WebPDecodeRGBA(packed, n, &w, &h) : NULL;
    check("libwebp", back && w == W && h == H && !memcmp(back, pattern, sizeof pattern));
    WebPFree(packed);
    WebPFree(back);
}

static unsigned char *read_file(const char *path, DWORD *size)
{
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    unsigned char *data = NULL;
    DWORD got = 0;
    *size = 0;
    if (f == INVALID_HANDLE_VALUE) return NULL;
    DWORD n = GetFileSize(f, NULL);
    if (n != INVALID_FILE_SIZE && (data = HeapAlloc(GetProcessHeap(), 0, n)) && ReadFile(f, data, n, &got, NULL) && got == n)
        *size = n;
    CloseHandle(f);
    return data;
}

static void test_fonts(void)
{
    DWORD n = 0;
    unsigned char *font = read_file("C:\\SHZ\\FONTS\\NotoSans.ttf", &n);
    FT_Library lib = NULL;
    FT_Face face = NULL;
    int ok = n && !FT_Init_FreeType(&lib) && !FT_New_Memory_Face(lib, font, (FT_Long)n, 0, &face) &&
             !FT_Set_Pixel_Sizes(face, 0, 32) && !FT_Load_Char(face, 'A', FT_LOAD_RENDER) &&
             face->glyph->bitmap.width > 8 && face->glyph->bitmap.rows > 16;
    check("freetype", ok);
    if (face) FT_Done_Face(face);
    if (lib) FT_Done_FreeType(lib);
    stbtt_fontinfo info;
    int advance = 0, bearing = 0;
    ok = n && stbtt_InitFont(&info, font, stbtt_GetFontOffsetForIndex(font, 0));
    if (ok) stbtt_GetCodepointHMetrics(&info, 'A', &advance, &bearing);
    check("stb_truetype", ok && advance > 0);
}

typedef struct { unsigned char data[2048]; int size; } membuf;
static void membuf_write(void *ctx, void *data, int size)
{
    membuf *m = ctx;
    if (size > 0 && m->size + size <= (int)sizeof m->data) { memcpy(m->data + m->size, data, (size_t)size); m->size += size; }
}

static void test_stb(void)
{
    static membuf m;
    int w = 0, h = 0, comp = 0;
    unsigned char *back = NULL;
    if (stbi_write_bmp_to_func(membuf_write, &m, W, H, 4, pattern))
        back = stbi_load_from_memory(m.data, m.size, &w, &h, &comp, 4);
    check("stb_image", back && w == W && h == H && back[(3 * W + 5) * 4] == pattern[(3 * W + 5) * 4] &&
                       back[(3 * W + 5) * 4 + 1] == pattern[(3 * W + 5) * 4 + 1]);
    stbi_image_free(back);
}

static void test_qoi(void)
{
    qoi_desc desc = {W, H, 4, QOI_SRGB}, got;
    int n = 0;
    void *packed = qoi_encode(pattern, &desc, &n);
    void *back = packed ? qoi_decode(packed, n, &got, 4) : NULL;
    check("qoi", back && got.width == W && got.height == H && !memcmp(back, pattern, sizeof pattern));
    free(packed);
    free(back);
}

static const char SVG[] = "<svg xmlns='http://www.w3.org/2000/svg' width='32' height='32'>"
                          "<rect x='0' y='0' width='32' height='32' fill='#ff0000'/></svg>";

static void test_vector(void)
{
    static char text[sizeof SVG];
    static unsigned char pixels[32 * 32 * 4];
    memcpy(text, SVG, sizeof SVG);                     /* nsvgParse edits its input */
    NSVGimage *img = nsvgParse(text, "px", 96.0f);
    NSVGrasterizer *ras = nsvgCreateRasterizer();
    int ok = img && ras && img->width == 32.0f;
    if (ok) nsvgRasterize(ras, img, 0, 0, 1.0f, pixels, 32, 32, 32 * 4);
    check("nanosvg", ok && pixels[(16 * 32 + 16) * 4] == 255 && pixels[(16 * 32 + 16) * 4 + 1] == 0);
    if (ras) nsvgDeleteRasterizer(ras);
    if (img) nsvgDelete(img);

    plutovg_surface_t *s = plutovg_surface_create(32, 32);
    plutovg_canvas_t *cv = plutovg_canvas_create(s);
    plutovg_canvas_set_rgb(cv, 0, 0, 1);
    plutovg_canvas_circle(cv, 16, 16, 12);
    plutovg_canvas_fill(cv);
    const uint32_t *argb = (const uint32_t *)plutovg_surface_get_data(s);
    check("plutovg", argb[16 * 32 + 16] == 0xFF0000FFu && argb[0] == 0);
    plutovg_canvas_destroy(cv);
    plutovg_surface_destroy(s);

    plutosvg_document_t *doc = plutosvg_document_load_from_data(SVG, (int)sizeof SVG - 1, 32, 32, NULL, NULL);
    plutovg_surface_t *out = doc ? plutosvg_document_render_to_surface(doc, NULL, -1, -1, NULL, NULL, NULL) : NULL;
    check("plutosvg", out && ((const uint32_t *)plutovg_surface_get_data(out))[16 * 32 + 16] == 0xFFFF0000u);
    if (out) plutovg_surface_destroy(out);
    if (doc) plutosvg_document_destroy(doc);
}

static void test_lcms2(void)
{
    cmsHPROFILE rgb = cmsCreate_sRGBProfile(), lab = cmsCreateLab4Profile(NULL);
    cmsHTRANSFORM t = rgb && lab ? cmsCreateTransform(rgb, TYPE_RGB_8, lab, TYPE_Lab_DBL, INTENT_PERCEPTUAL, 0) : NULL;
    const unsigned char white[3] = {255, 255, 255};
    cmsCIELab out = {0, 0, 0};
    if (t) cmsDoTransform(t, white, &out, 1);
    check("lcms2", out.L > 99.0 && out.L < 101.0 && out.a > -1.0 && out.a < 1.0);
    if (t) cmsDeleteTransform(t);
    if (rgb) cmsCloseProfile(rgb);
    if (lab) cmsCloseProfile(lab);
}

static void test_openjpeg(void)                          /* codec objects only; no image round trip here */
{
    opj_codec_t *enc = opj_create_compress(OPJ_CODEC_J2K), *dec = opj_create_decompress(OPJ_CODEC_JP2);
    check("openjp2", enc && dec && !strncmp(opj_version(), "2.5", 3));
    if (enc) opj_destroy_codec(enc);
    if (dec) opj_destroy_codec(dec);
}

static void test_tess2(void)
{
    static const TESSreal square[8] = {0, 0, 1, 0, 1, 1, 0, 1};
    TESStesselator *t = tessNewTess(NULL);
    int ok = 0;
    if (t) {
        tessAddContour(t, 2, square, sizeof(TESSreal) * 2, 4);
        ok = tessTesselate(t, TESS_WINDING_ODD, TESS_POLYGONS, 3, 2, NULL) && tessGetElementCount(t) == 2;
        tessDeleteTess(t);
    }
    check("tess2", ok);
}

static void test_portablegl(void)
{
    static glContext ctx;
    pix_t *back = NULL;
    int ok = init_glContext(&ctx, &back, 8, 8) && back;
    if (ok) {
        glClearColor(1, 1, 1, 1);
        glClear(GL_COLOR_BUFFER_BIT);
        ok = back[0] == (pix_t)0xFFFFFFFFu && back[63] == (pix_t)0xFFFFFFFFu && glGetError() == GL_NO_ERROR;
        free_glContext(&ctx);
    }
    check("portablegl", ok);
}

static void test_text(void)
{
    static const utf8proc_uint8_t decomposed[] = "\xE1\x84\x92\xE1\x85\xA1\xE1\x86\xAB";   /* U+1112 U+1161 U+11AB */
    utf8proc_uint8_t *nfc = utf8proc_NFC(decomposed);
    check("utf8proc", nfc && !strcmp((const char *)nfc, "\xED\x95\x9C"));                      /* U+D55C */
    free(nfc);
    cJSON *j = cJSON_Parse("{\"name\":\"shizuku\",\"list\":[1,2,3]}");
    const cJSON *name = cJSON_GetObjectItem(j, "name");
    check("cjson", name && !strcmp(name->valuestring, "shizuku") && cJSON_GetArraySize(cJSON_GetObjectItem(j, "list")) == 3);
    cJSON_Delete(j);
}

static void count_element(void *ctx, const XML_Char *name, const XML_Char **atts)
{
    (void)name; (void)atts;
    ++*(int *)ctx;
}

static void test_expat(void)
{
    static const char xml[] = "<a><b k='1'/><b k='2'>text</b></a>";
    int elements = 0;
    XML_Parser p = XML_ParserCreate("UTF-8");
    int ok = 0;
    if (p) {
        XML_SetUserData(p, &elements);
        XML_SetStartElementHandler(p, count_element);
        ok = XML_Parse(p, xml, (int)sizeof xml - 1, 1) == XML_STATUS_OK && elements == 3;
        XML_ParserFree(p);
    }
    check("expat", ok);
}

static void test_minizip(void)
{
    char path[MAX_PATH], out[64];
    DWORD n = GetTempPathA((DWORD)sizeof path - 16, path);
    static const char body[] = "ShizukuOS archive round trip";
    int ok = 0, got = 0;
    if (!n || n >= sizeof path - 16) { check("minizip", 0); return; }
    memcpy(path + n, "gfxlib.zip", sizeof "gfxlib.zip");
    zipFile z = zipOpen(path, APPEND_STATUS_CREATE);
    if (z) {
        ok = zipOpenNewFileInZip(z, "a.txt", NULL, NULL, 0, NULL, 0, NULL, Z_DEFLATED, 6) == ZIP_OK &&
             zipWriteInFileInZip(z, body, (unsigned)sizeof body) == ZIP_OK && zipCloseFileInZip(z) == ZIP_OK;
        ok = zipClose(z, NULL) == ZIP_OK && ok;
    }
    unzFile u = ok ? unzOpen(path) : NULL;
    if (u) {
        if (unzLocateFile(u, "a.txt", 1) == UNZ_OK && unzOpenCurrentFile(u) == UNZ_OK) {
            got = unzReadCurrentFile(u, out, (unsigned)sizeof out);
            unzCloseCurrentFile(u);
        }
        unzClose(u);
    }
    DeleteFileA(path);
    check("minizip", got == (int)sizeof body && !memcmp(out, body, sizeof body));
}

int main(void)
{
    make_pattern();
    test_zlib();
    test_libpng();
    test_libjpeg();
    test_libwebp();
    test_fonts();
    test_stb();
    test_qoi();
    test_vector();
    test_lcms2();
    test_openjpeg();
    test_tess2();
    test_portablegl();
    test_text();
    test_expat();
    test_minizip();
    printf("GFXLIB result checks=%d failures=%d\n", checks, failures);
    return failures ? 1 : 0;
}
