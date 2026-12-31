/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS 그림판: pencil, brush, eraser, line, rectangle, ellipse, flood fill, colour picker, undo, clipboard copy and
 * paste (Ctrl+C, Ctrl+V), rectangular selection (move, cut, copy, delete, crop), text, arrow, star, spray can, mirror
 * drawing, rotate, flip, zoom with scrolling, and open/save
 * (PNG output; PNG/JPEG/BMP/GIF/TGA/WebP/QOI/SVG input through the runtime's codec DLLs). */
#include "appkit.h"
#include "image.h"
#include "../sapphire/sapphire_ops.h"
#include <math.h>

#define UNDO_MAX 16
#define TOOLBAR_H 100

enum { T_PENCIL = 10, T_BRUSH, T_ERASER, T_LINE, T_RECT, T_ELLIPSE, T_FILL, T_PICK, T_ARROW, T_STAR, T_SPRAY,
       T_TEXT, T_SELECT, T_LAST = T_SELECT };
enum { C_NEW = 1, C_OPEN, C_SAVE, C_UNDO, C_REDO, C_FILLED, C_SMALLER, C_LARGER, C_COPY = 30, C_PASTE, C_CUT, C_DELETE,
       C_CROP, C_ALL, C_ROTATE, C_FLIP, C_MIRROR, C_ZOOMIN, C_ZOOMOUT, C_COLOR = 100 };
#define TEXT_CAP 120

static const uint32_t palette[20] = {
    0x000000, 0x7F7F7F, 0x880015, 0xED1C24, 0xFF7F27, 0xFFF200, 0x22B14C, 0x00A2E8, 0x3F48CC, 0xA349A4,
    0xFFFFFF, 0xC3C3C3, 0xB97A57, 0xFFAEC9, 0xFFC90E, 0xEFE4B0, 0xB5E61D, 0x99D9EA, 0x7092BE, 0xC8BFE7};

static ak_canvas cv;
static ak_buttons bs;
static ak_image img, preview, undo_stack[UNDO_MAX], redo_stack[UNDO_MAX];
static int undo_n, redo_n, tool = T_BRUSH, size_px = 6, filled, dragging, dirty;
static uint32_t color = 0x000000;
static int start_x, start_y, last_x, last_y;
static int view_x, view_y, view_w, view_h;                 /* where the picture sits in the window */
static WCHAR file_path[MAX_PATH], status_text[160];
static int zoom, scroll_x, scroll_y, mirror, spraying;     /* zoom: 0 = fit the window, else percent */
static int sel_on, sel_x, sel_y, sel_w, sel_h, sel_moving, move_dx, move_dy;
static ak_image lifted, base;                              /* the selection being moved, and the picture without it */
static int typing, text_x, text_y;
static WCHAR text[TEXT_CAP];

static int copy_image(ak_image *dst, const ak_image *src)
{
    ak_image t = {0, 0, 0};
    if (!ak_image_new(&t, src->w, src->h, 0)) return 0;
    CopyMemory(t.px, src->px, (size_t)src->w * src->h * 4);
    ak_image_free(dst);
    *dst = t;
    return 1;
}

static void drop_stack(ak_image *stack, int *n)
{
    while (*n) ak_image_free(&stack[--*n]);
}

static void push(ak_image *stack, int *n, const ak_image *src)
{
    int i;
    if (*n == UNDO_MAX) {
        ak_image_free(&stack[0]);
        for (i = 1; i < UNDO_MAX; ++i) stack[i - 1] = stack[i];
        --*n;
    }
    stack[*n].px = NULL;
    if (copy_image(&stack[*n], src)) ++*n;
}

static void remember(void)
{
    push(undo_stack, &undo_n, &img);
    drop_stack(redo_stack, &redo_n);
}

static void history_step(ak_image *from, int *from_n, ak_image *to, int *to_n)
{
    if (!*from_n) return;
    push(to, to_n, &img);
    ak_image_free(&img);
    img = from[--*from_n];
    from[*from_n].px = NULL;
    dirty = 1;
}

/* Draw one primitive with PlutoVG directly into an image buffer. */
static void draw_shape(ak_image *target, int kind, float x0, float y0, float x1, float y1)
{
    plutovg_surface_t *s = plutovg_surface_create_for_data((unsigned char *)target->px, target->w, target->h, target->w * 4);
    plutovg_canvas_t *c;
    uint32_t rgb = tool == T_ERASER ? 0xFFFFFF : color;
    int k;
    float width = (float)(kind == T_PENCIL ? 1 : size_px), l, t, w, h;
    if (!s) return;
    c = plutovg_canvas_create(s);
    if (c) {
        plutovg_canvas_set_rgb(c, ((rgb >> 16) & 255) / 255.0f, ((rgb >> 8) & 255) / 255.0f, (rgb & 255) / 255.0f);
        plutovg_canvas_set_line_width(c, width);
        plutovg_canvas_set_line_cap(c, PLUTOVG_LINE_CAP_ROUND);
        plutovg_canvas_set_line_join(c, PLUTOVG_LINE_JOIN_ROUND);
        l = x0 < x1 ? x0 : x1; t = y0 < y1 ? y0 : y1;
        w = x0 < x1 ? x1 - x0 : x0 - x1; h = y0 < y1 ? y1 - y0 : y0 - y1;
        if (kind == T_RECT) plutovg_canvas_rect(c, l, t, w, h);
        else if (kind == T_ELLIPSE) plutovg_canvas_ellipse(c, l + w / 2, t + h / 2, w / 2, h / 2);
        else if (kind == T_STAR) {                          /* five points inside the dragged box */
            static const float pts[10][2] = {{0.500f, 0.000f}, {0.618f, 0.363f}, {1.000f, 0.382f}, {0.694f, 0.615f},
                {0.809f, 1.000f}, {0.500f, 0.766f}, {0.191f, 1.000f}, {0.306f, 0.615f}, {0.000f, 0.382f}, {0.382f, 0.363f}};
            plutovg_canvas_move_to(c, l + pts[0][0] * w, t + pts[0][1] * h);
            for (k = 1; k < 10; ++k) plutovg_canvas_line_to(c, l + pts[k][0] * w, t + pts[k][1] * h);
            plutovg_canvas_close_path(c);
        } else if (kind == T_ARROW) {
            float dx = x1 - x0, dy = y1 - y0, len = sqrtf(dx * dx + dy * dy), head = 8.0f + width * 2.2f;
            if (len >= 1.0f) {
                float ux = dx / len, uy = dy / len;
                if (head > len) head = len;
                plutovg_canvas_move_to(c, x0, y0);
                plutovg_canvas_line_to(c, x1, y1);
                plutovg_canvas_move_to(c, x1 - (ux * 0.87f - uy * 0.5f) * head, y1 - (uy * 0.87f + ux * 0.5f) * head);
                plutovg_canvas_line_to(c, x1, y1);
                plutovg_canvas_line_to(c, x1 - (ux * 0.87f + uy * 0.5f) * head, y1 - (uy * 0.87f - ux * 0.5f) * head);
            }
        } else {
            plutovg_canvas_move_to(c, x0 + 0.5f, y0 + 0.5f);
            plutovg_canvas_line_to(c, x1 + 0.5f, y1 + (x0 == x1 && y0 == y1 ? 0.51f : 0.5f));
        }
        if (filled && (kind == T_RECT || kind == T_ELLIPSE || kind == T_STAR)) plutovg_canvas_fill(c);
        else plutovg_canvas_stroke(c);
        plutovg_canvas_destroy(c);
    }
    plutovg_surface_destroy(s);
}

/* draw_shape, and its mirror image across the vertical middle when mirror drawing is on. */
static void stroke(ak_image *target, int kind, int x0, int y0, int x1, int y1)
{
    draw_shape(target, kind, (float)x0, (float)y0, (float)x1, (float)y1);
    if (mirror) draw_shape(target, kind, (float)(target->w - 1 - x0), (float)y0, (float)(target->w - 1 - x1), (float)y1);
}

static unsigned rnd(void)
{
    static unsigned s = 0x2545F491u;
    s ^= s << 13; s ^= s >> 17; s ^= s << 5;
    return s;
}

/* One burst of the spray can: scattered dots in a circle that grows with the line width. */
static void spray(ak_image *target, int x, int y)
{
    int r = size_px * 2 + 4, i, n = r * r / 12 + 6;
    for (i = 0; i < n; ++i) {
        int dx = (int)(rnd() % (unsigned)(2 * r + 1)) - r, dy = (int)(rnd() % (unsigned)(2 * r + 1)) - r, px = x + dx;
        int py = y + dy;
        if (dx * dx + dy * dy > r * r) continue;
        if (px >= 0 && py >= 0 && px < target->w && py < target->h) target->px[(size_t)py * target->w + px] = 0xFF000000u | color;
        if (mirror) {
            px = target->w - 1 - px;
            if (px >= 0 && py >= 0 && px < target->w && py < target->h) target->px[(size_t)py * target->w + px] = 0xFF000000u | color;
        }
    }
}

/* ---- text: GDI renders black on white, the darkness is used as the coverage of the chosen colour ---- */
static void draw_text(ak_image *target, int x, int y)
{
    BITMAPINFO bi;
    uint32_t *bits = NULL;
    HBITMAP bm;
    HDC dc;
    HFONT font;
    HGDIOBJ old_bm, old_font;
    RECT rc;
    SIZE sz = {0, 0};
    int w, h, i, j, fh = 12 + size_px * 3, n = lstrlenW(text);
    if (!n) return;
    dc = CreateCompatibleDC(NULL);
    if (!dc) return;
    font = CreateFontW(-fh, 0, 0, 0, FW_NORMAL, 0, 0, 0, HANGEUL_CHARSET, 0, 0, ANTIALIASED_QUALITY, 0, L"맑은 고딕");
    old_font = SelectObject(dc, font);
    GetTextExtentPoint32W(dc, text, n, &sz);
    w = sz.cx + 4; h = sz.cy + 2;
    if (w > 4096) w = 4096;
    ZeroMemory(&bi, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bm = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    if (bm) {
        old_bm = SelectObject(dc, bm);
        rc.left = rc.top = 0; rc.right = w; rc.bottom = h;
        FillRect(dc, &rc, (HBRUSH)GetStockObject(WHITE_BRUSH));
        SetTextColor(dc, RGB(0, 0, 0));
        SetBkMode(dc, TRANSPARENT);
        TextOutW(dc, 2, 1, text, n);
        GdiFlush();
        for (j = 0; j < h; ++j)
            for (i = 0; i < w; ++i) {
                unsigned a = 255 - ((bits[(size_t)j * w + i] >> 8) & 255), k;
                uint32_t *d, out = 0xFF000000u;
                if (!a || x + i < 0 || y + j < 0 || x + i >= target->w || y + j >= target->h) continue;
                d = &target->px[(size_t)(y + j) * target->w + x + i];
                for (k = 0; k < 24; k += 8)
                    out |= ((((*d >> k) & 255) * (255 - a) + ((color >> k) & 255) * a + 127) / 255) << k;
                *d = out;
            }
        SelectObject(dc, old_bm);
        DeleteObject(bm);
    }
    SelectObject(dc, old_font);
    DeleteObject(font);
    DeleteDC(dc);
}

static void text_preview(void)
{
    if (copy_image(&preview, &img)) draw_text(&preview, text_x, text_y);
}

static void set_status(const WCHAR *s);
static void text_commit(void)
{
    if (!typing) return;
    typing = 0;
    if (text[0]) {
        remember();
        draw_text(&img, text_x, text_y);
        dirty = 1;
        set_status(L"글자를 넣었습니다");
    }
    text[0] = 0;
    ak_image_free(&preview);
}

/* ---- selection ---- */
static int extract(ak_image *out, int x, int y, int w, int h)
{
    ak_image t = {0, 0, 0};
    if (!ak_image_new(&t, w, h, 0)) return 0;
    sop_crop(img.px, img.w, x, y, w, h, t.px);
    ak_image_free(out);
    *out = t;
    return 1;
}

static void put(ak_image *target, const ak_image *src, int x, int y)
{
    int i, j;
    for (j = 0; j < src->h; ++j)
        for (i = 0; i < src->w; ++i)
            if (x + i >= 0 && y + j >= 0 && x + i < target->w && y + j < target->h)
                target->px[(size_t)(y + j) * target->w + x + i] = src->px[(size_t)j * src->w + i];
}

static void clear_selection(void)
{
    int i, j;
    if (!sel_on) return;
    remember();
    for (j = sel_y; j < sel_y + sel_h; ++j)
        for (i = sel_x; i < sel_x + sel_w; ++i) img.px[(size_t)j * img.w + i] = 0xFFFFFFFF;
    dirty = 1;
}

static void replace_image(ak_image *next, const WCHAR *what)
{
    ak_image_free(&img);
    img = *next;
    next->px = NULL;
    sel_on = 0;
    scroll_x = scroll_y = 0;
    dirty = 1;
    set_status(what);
}

static void crop_selection(void)
{
    ak_image t = {0, 0, 0};
    if (!sel_on) { set_status(L"먼저 선택 도구로 영역을 고르세요"); return; }
    if (!extract(&t, sel_x, sel_y, sel_w, sel_h)) return;
    remember();
    replace_image(&t, L"잘랐습니다");
}

static void rotate_picture(void)
{
    ak_image t = {0, 0, 0};
    if (!ak_image_new(&t, img.h, img.w, 0)) return;
    remember();
    sop_rotate90(img.px, img.w, img.h, t.px, 1);
    replace_image(&t, L"오른쪽으로 돌렸습니다");
}

static void zoom_step(int up)
{
    static const int levels[] = {0, 100, 200, 400, 800};
    int i;
    for (i = 0; i < 4 && levels[i] != zoom; ++i) {}
    i += up ? 1 : -1;
    zoom = levels[i < 0 ? 0 : i > 4 ? 4 : i];
    scroll_x = scroll_y = 0;
}

/* Scanline flood fill of the area that has exactly the clicked colour. */
static void flood(int x, int y, uint32_t to)
{
    uint32_t from = img.px[y * img.w + x];
    int *stack, n = 0, cap = img.w * img.h / 2 + 16;
    if (from == to) return;
    stack = HeapAlloc(GetProcessHeap(), 0, (size_t)cap * sizeof *stack);
    if (!stack) return;
    stack[n++] = y * img.w + x;
    while (n) {
        int i = stack[--n], cy = i / img.w, cx = i % img.w, left = cx, right = cx, dy;
        uint32_t *row = img.px + (size_t)cy * img.w;
        if (row[cx] != from) continue;
        while (left > 0 && row[left - 1] == from) --left;
        while (right + 1 < img.w && row[right + 1] == from) ++right;
        for (i = left; i <= right; ++i) row[i] = to;
        for (dy = -1; dy <= 1; dy += 2) {
            int ny = cy + dy, inside = 0;
            if (ny < 0 || ny >= img.h) continue;
            for (i = left; i <= right; ++i) {
                int match = img.px[(size_t)ny * img.w + i] == from;
                if (match && !inside && n < cap) stack[n++] = ny * img.w + i;
                inside = match;
            }
        }
    }
    HeapFree(GetProcessHeap(), 0, stack);
}

static void set_title(HWND w)
{
    WCHAR t[MAX_PATH + 32];
    ak_copy(t, MAX_PATH + 32, file_path[0] ? file_path : L"제목 없음");
    ak_cat(t, MAX_PATH + 32, dirty ? L" * - 그림판" : L" - 그림판");
    SetWindowTextW(w, t);
}

static void set_status(const WCHAR *s) { ak_copy(status_text, 160, s); }

static int save(HWND w)
{
    text_commit();
    WCHAR path[MAX_PATH];
    int n;
    if (!ak_pick_file(w, L"그림 저장", L";.png;", 1, L"그림.png", path, MAX_PATH)) return 0;
    n = ak_len(path);
    if (n < 4 || !ak_ext_match(path, L";.png;")) ak_cat(path, MAX_PATH, L".png");
    if (!ak_image_save_png(&img, path)) {
        MessageBoxW(w, L"파일을 저장하지 못했습니다.", L"그림판", MB_OK | MB_ICONERROR);
        return 0;
    }
    ak_copy(file_path, MAX_PATH, path);
    dirty = 0;
    set_status(L"저장했습니다");
    return 1;
}

/* TRUE when it is fine to throw the current picture away. */
static int may_discard(HWND w)
{
    int r;
    if (!dirty) return 1;
    r = MessageBoxW(w, L"변경 내용을 저장할까요?", L"그림판", MB_YESNOCANCEL | MB_ICONQUESTION);
    if (r == IDYES) return save(w);
    return r == IDNO;
}

static void new_picture(int w, int h)
{
    ak_image_free(&img);
    ak_image_new(&img, w, h, 0xFFFFFFFF);
    sel_on = typing = zoom = scroll_x = scroll_y = 0;
    text[0] = 0;
    drop_stack(undo_stack, &undo_n);
    drop_stack(redo_stack, &redo_n);
    file_path[0] = 0;
    dirty = 0;
}

static void open_path(HWND w, const WCHAR *path)
{
    ak_image t = {0, 0, 0};
    int i;
    if (!ak_image_load(&t, path)) {
        MessageBoxW(w, L"이 파일은 그림으로 열 수 없습니다.", L"그림판", MB_OK | MB_ICONERROR);
        return;
    }
    for (i = 0; i < t.w * t.h; ++i) {                      /* the drawing surface is opaque: flatten on white */
        uint32_t c = t.px[i], a = c >> 24;
        if (a < 255)
            t.px[i] = 0xFF000000u | ((((c >> 16) & 255) * a + 255 * (255 - a)) / 255) << 16 |
                      ((((c >> 8) & 255) * a + 255 * (255 - a)) / 255) << 8 | (((c & 255) * a + 255 * (255 - a)) / 255);
    }
    ak_image_free(&img);
    img = t;
    sel_on = typing = zoom = scroll_x = scroll_y = 0;
    text[0] = 0;
    drop_stack(undo_stack, &undo_n);
    drop_stack(redo_stack, &redo_n);
    ak_copy(file_path, MAX_PATH, path);
    dirty = 0;
    set_status(L"열었습니다");
}

static void top_down_header(BITMAPINFO *bi, int w, int h)
{
    ZeroMemory(bi, sizeof *bi);
    bi->bmiHeader.biSize = sizeof bi->bmiHeader;
    bi->bmiHeader.biWidth = w;
    bi->bmiHeader.biHeight = -h;
    bi->bmiHeader.biPlanes = 1;
    bi->bmiHeader.biBitCount = 32;
}

/* The selection, or else the whole picture, goes to the clipboard as a bitmap. */
static void copy_picture(HWND w)
{
    ak_image part = {0, 0, 0};
    const ak_image *src = &img;
    BITMAPINFO bi;
    void *bits = NULL;
    HBITMAP bm;
    int ok = 0;
    if (sel_on && extract(&part, sel_x, sel_y, sel_w, sel_h)) src = &part;
    top_down_header(&bi, src->w, src->h);
    bm = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (bm) {
        CopyMemory(bits, src->px, (size_t)src->w * src->h * 4);
        if (OpenClipboard(w)) {
            EmptyClipboard();
            ok = SetClipboardData(CF_BITMAP, bm) != NULL;
            CloseClipboard();
        }
        if (!ok) DeleteObject(bm);                        /* otherwise the clipboard owns it */
    }
    ak_image_free(&part);
    set_status(ok ? L"복사했습니다" : L"복사하지 못했습니다");
}

/* The clipboard's picture goes to the top-left corner; the canvas grows to hold it. */
static void paste_picture(HWND w)
{
    BITMAP bm_info;
    BITMAPINFO bi;
    ak_image in = {0, 0, 0}, out = {0, 0, 0};
    HBITMAP bm;
    HDC dc;
    int y, x, W, H, ok = 0;
    if (!OpenClipboard(w)) return;
    bm = (HBITMAP)GetClipboardData(CF_BITMAP);
    if (bm && GetObjectW(bm, sizeof bm_info, &bm_info) && ak_image_new(&in, bm_info.bmWidth, bm_info.bmHeight, 0)) {
        top_down_header(&bi, in.w, in.h);
        dc = GetDC(w);
        ok = GetDIBits(dc, bm, 0, (UINT)in.h, in.px, &bi, DIB_RGB_COLORS) == in.h;
        ReleaseDC(w, dc);
    }
    CloseClipboard();
    W = in.w > img.w ? in.w : img.w;
    H = in.h > img.h ? in.h : img.h;
    if (ok && ak_image_new(&out, W, H, 0xFFFFFFFF)) {
        remember();
        for (y = 0; y < img.h; ++y) CopyMemory(out.px + (size_t)y * W, img.px + (size_t)y * img.w, (size_t)img.w * 4);
        for (y = 0; y < in.h; ++y)
            for (x = 0; x < in.w; ++x) out.px[(size_t)y * W + x] = 0xFF000000u | in.px[(size_t)y * in.w + x];
        ak_image_free(&img);
        img = out;
        dirty = 1;
        tool = T_SELECT;                                  /* the pasted piece stays selected, ready to drag */
        sel_on = 1;
        sel_x = sel_y = 0;
        sel_w = in.w;
        sel_h = in.h;
        set_status(L"붙여 넣었습니다");
    } else set_status(L"붙여 넣을 그림이 없습니다");
    ak_image_free(&in);
}

static void swatch(int cx, int cy, int r, int i)
{
    ak_circle(&cv, (float)cx, (float)cy, (float)r, ak_dark ? 0x60606A : 0xC6CAD4);
    ak_circle(&cv, (float)cx, (float)cy, r - 1.0f, palette[i]);
    if (palette[i] == color) {
        ak_color(&cv, AK_ACCENT, 1.0f);
        plutovg_canvas_set_line_width(cv.vg, 2.0f);
        plutovg_canvas_new_path(cv.vg);
        plutovg_canvas_circle(cv.vg, (float)cx, (float)cy, r + 2.5f);
        plutovg_canvas_stroke(cv.vg);
    }
    ak_hotspot(&bs, cx - r, cy - r, r * 2, r * 2, C_COLOR + i);
}

static void paint(void)
{
    static const struct { int id, sym; } tools[] = {
        {T_PENCIL, AK_SYM_PENCIL}, {T_BRUSH, AK_SYM_BRUSH}, {T_ERASER, AK_SYM_ERASER}, {T_LINE, AK_SYM_LINE},
        {T_RECT, AK_SYM_RECT}, {T_ELLIPSE, AK_SYM_ELLIPSE}, {T_FILL, AK_SYM_FILL}, {T_PICK, AK_SYM_DROPPER}};
    static const struct { int id; const WCHAR *label; } more[] = {
        {T_ARROW, L"화살표"}, {T_STAR, L"별"}, {T_SPRAY, L"스프레이"}, {T_TEXT, L"글자"}, {T_SELECT, L"선택"}};
    static const struct { int id; const WCHAR *label; } actions[] = {
        {C_CROP, L"자르기"}, {C_ROTATE, L"회전"}, {C_FLIP, L"뒤집기"}, {C_MIRROR, L"대칭"}, {C_ZOOMOUT, L"−"},
        {C_ZOOMIN, L"＋"}};
    static const struct { int id, sym; } files[] = {
        {C_NEW, AK_SYM_PLUS}, {C_OPEN, AK_SYM_OPEN}, {C_SAVE, AK_SYM_SAVE}, {C_UNDO, AK_SYM_UNDO}, {C_REDO, AK_SYM_REDO}};
    WCHAR info[200] = L"";
    int i, x, aw, ah;
    const ak_image *shown = preview.px && (dragging || typing) ? &preview : &img;
    ak_clear(&cv, ak_dark ? 0x141417u : 0xE3E5EBu);
    ak_buttons_reset(&bs);
    aw = cv.w - 40;
    ah = cv.h - TOOLBAR_H - 40;
    view_w = img.w;
    view_h = img.h;
    if (!zoom) {
        if (view_w > aw) { view_h = (int)((long long)view_h * aw / view_w); view_w = aw; }
        if (view_h > ah) { view_w = (int)((long long)view_w * ah / view_h); view_h = ah; }
        scroll_x = scroll_y = 0;
    } else {
        view_w = img.w * zoom / 100;
        view_h = img.h * zoom / 100;
        if (scroll_x > view_w - aw) scroll_x = view_w - aw;
        if (scroll_y > view_h - ah) scroll_y = view_h - ah;
        if (scroll_x < 0) scroll_x = 0;
        if (scroll_y < 0) scroll_y = 0;
    }
    if (view_w < 1) view_w = 1;
    if (view_h < 1) view_h = 1;
    view_x = 20 - scroll_x;
    view_y = TOOLBAR_H + 20 - scroll_y;
    ak_shadow(&cv, view_x, view_y, view_w, view_h, 2, 14, 5, ak_dark ? 150 : 60);
    ak_image_blit(cv.px, cv.w, cv.h, shown, view_x, view_y, view_w, view_h);
    if (sel_on) {                                           /* outline: black and white dashes */
        int sx = view_x + (int)((long long)sel_x * view_w / img.w), sy = view_y + (int)((long long)sel_y * view_h / img.h);
        int sw = (int)((long long)sel_w * view_w / img.w), sh = (int)((long long)sel_h * view_h / img.h);
        for (i = 0; i < sw; i += 6) {
            ak_rect(&cv, sx + i, sy, 3, 1, 0, 0x000000u); ak_rect(&cv, sx + i + 3, sy, 3, 1, 0, 0xFFFFFFu);
            ak_rect(&cv, sx + i, sy + sh - 1, 3, 1, 0, 0x000000u); ak_rect(&cv, sx + i + 3, sy + sh - 1, 3, 1, 0, 0xFFFFFFu);
        }
        for (i = 0; i < sh; i += 6) {
            ak_rect(&cv, sx, sy + i, 1, 3, 0, 0x000000u); ak_rect(&cv, sx, sy + i + 3, 1, 3, 0, 0xFFFFFFu);
            ak_rect(&cv, sx + sw - 1, sy + i, 1, 3, 0, 0x000000u); ak_rect(&cv, sx + sw - 1, sy + i + 3, 1, 3, 0, 0xFFFFFFu);
        }
    }
    ak_toolbar(&cv, TOOLBAR_H);
    for (i = 0, x = 12; i < 5; ++i, x += 36) {
        if (i == 3) x += 12;
        ak_tool(&cv, &bs, x, 10, 34, 34, files[i].id, files[i].sym, NULL, AK_FLAT);
    }
    x += 16;
    ak_rect(&cv, x - 4, 9, 8 * 38 + 8, 36, 11, ak_dark ? 0x3A3A40u : 0xE4E6EDu);
    for (i = 0; i < 8; ++i, x += 38)
        ak_tool(&cv, &bs, x, 11, 36, 32, tools[i].id, tools[i].sym, NULL, tool == tools[i].id ? AK_SELECTED : AK_FLAT);
    for (i = 0, x += 8; i < 5; ++i, x += 62)
        ak_button_add(&cv, &bs, x, 11, 58, 32, more[i].id, more[i].label, tool == more[i].id ? AK_PRIMARY : AK_NORMAL, 13);
    /* second row: colour, palette, width, fill style */
    ak_shadow(&cv, 14, 56, 34, 34, 17, 5, 2, 50);
    ak_circle(&cv, 31, 73, 17, 0xFFFFFF);
    ak_circle(&cv, 31, 73, 14, color);
    for (i = 0; i < 20; ++i) swatch(68 + (i % 10) * 22, 62 + (i / 10) * 23, 8, i);
    ak_tool(&cv, &bs, 292, 57, 32, 32, C_SMALLER, AK_SYM_ZOOM_OUT, NULL, AK_NORMAL);
    ak_cat_u(info, 200, (unsigned)size_px, 1);
    ak_cat(info, 200, L" px");
    ak_text(&cv, 326, 57, 52, 32, info, 13, AK_SEMIBOLD, AK_TEXT, DT_CENTER);
    ak_tool(&cv, &bs, 380, 57, 32, 32, C_LARGER, AK_SYM_ZOOM_IN, NULL, AK_NORMAL);
    ak_button_add(&cv, &bs, 424, 57, 100, 32, C_FILLED, filled ? L"도형 채움" : L"도형 윤곽", AK_NORMAL, 13);
    for (i = 0, x = 532; i < 6; ++i) {
        int bw = i < 4 ? 58 : 34;
        ak_button_add(&cv, &bs, x, 57, bw, 32, actions[i].id, actions[i].label,
                      actions[i].id == C_MIRROR && mirror ? AK_PRIMARY : AK_NORMAL, 13);
        x += bw + 4;
    }
    info[0] = 0;
    ak_cat_u(info, 200, (unsigned)img.w, 1);
    ak_cat(info, 200, L" × ");
    ak_cat_u(info, 200, (unsigned)img.h, 1);
    if (zoom) { ak_cat(info, 200, L"   "); ak_cat_u(info, 200, (unsigned)zoom, 1); ak_cat(info, 200, L"%"); }
    if (status_text[0]) { ak_cat(info, 200, L"   "); ak_cat(info, 200, status_text); }
    ak_rect(&cv, 0, cv.h - 20, cv.w, 20, 0, ak_dark ? 0x141417u : 0xE3E5EBu);
    ak_text(&cv, 20, cv.h - 20, cv.w - 40, 18, info, 12, 0, AK_MUTED, DT_LEFT | DT_END_ELLIPSIS);
}

static void to_image(LPARAM lp, int *x, int *y)
{
    *x = (int)((long long)((short)LOWORD(lp) - view_x) * img.w / view_w);
    *y = (int)((long long)((short)HIWORD(lp) - view_y) * img.h / view_h);
}

static void command(HWND w, int id)
{
    WCHAR path[MAX_PATH];
    if (id != C_SAVE && !(id >= C_COLOR && id < C_COLOR + 20) && id != C_SMALLER && id != C_LARGER) text_commit();
    if (id >= C_COLOR && id < C_COLOR + 20) color = palette[id - C_COLOR];
    else if (id >= T_PENCIL && id <= T_LAST) { text_commit(); tool = id; if (id != T_SELECT) sel_on = 0; }
    else if (id == C_NEW) { if (may_discard(w)) new_picture(800, 500); }
    else if (id == C_OPEN) {
        if (may_discard(w) && ak_pick_file(w, L"그림 열기", AK_IMAGE_EXTS, 0, NULL, path, MAX_PATH)) open_path(w, path);
    } else if (id == C_SAVE) save(w);
    else if (id == C_UNDO) { sel_on = 0; history_step(undo_stack, &undo_n, redo_stack, &redo_n); }
    else if (id == C_REDO) { sel_on = 0; history_step(redo_stack, &redo_n, undo_stack, &undo_n); }
    else if (id == C_COPY) copy_picture(w);
    else if (id == C_PASTE) paste_picture(w);
    else if (id == C_FILLED) filled = !filled;
    else if (id == C_CUT) { if (sel_on) { copy_picture(w); clear_selection(); set_status(L"잘라냈습니다"); } }
    else if (id == C_DELETE) clear_selection();
    else if (id == C_CROP) crop_selection();
    else if (id == C_ALL) { tool = T_SELECT; sel_on = 1; sel_x = sel_y = 0; sel_w = img.w; sel_h = img.h; }
    else if (id == C_ROTATE) rotate_picture();
    else if (id == C_FLIP) { remember(); sop_flip(img.px, img.w, img.h, 0); sel_on = 0; dirty = 1; set_status(L"좌우로 뒤집었습니다"); }
    else if (id == C_MIRROR) { mirror = !mirror; set_status(mirror ? L"대칭 그리기: 켬" : L"대칭 그리기: 끔"); }
    else if (id == C_ZOOMIN) zoom_step(1);
    else if (id == C_ZOOMOUT) zoom_step(0);
    else if (id == C_SMALLER) size_px -= size_px > 12 ? 4 : size_px > 1 ? 1 : 0;
    else if (id == C_LARGER) size_px += size_px >= 64 ? 0 : size_px >= 12 ? 4 : 1;
    if (typing) text_preview();
    set_title(w);
    InvalidateRect(w, NULL, FALSE);
}

static void mouse_down(HWND w, LPARAM lp)
{
    int x, y;
    if (!img.px) return;
    text_commit();
    to_image(lp, &x, &y);
    if (x < 0 || y < 0 || x >= img.w || y >= img.h) {
        sel_on = 0;
        InvalidateRect(w, NULL, FALSE);
        return;
    }
    status_text[0] = 0;
    if (tool == T_PICK) { color = img.px[y * img.w + x] & 0xFFFFFF; tool = T_BRUSH; InvalidateRect(w, NULL, FALSE); return; }
    if (tool == T_TEXT) {
        typing = 1;
        text_x = x; text_y = y;
        text[0] = 0;
        set_status(L"글자를 입력하고 Enter를 누르세요 (Esc 취소)");
        InvalidateRect(w, NULL, FALSE);
        return;
    }
    if (tool == T_SELECT) {
        if (sel_on && x >= sel_x && y >= sel_y && x < sel_x + sel_w && y < sel_y + sel_h) {
            if (!extract(&lifted, sel_x, sel_y, sel_w, sel_h)) return;
            clear_selection();                              /* remembers first, so one undo puts it back */
            if (!copy_image(&base, &img)) return;
            sel_moving = 1;
            move_dx = x - sel_x; move_dy = y - sel_y;
            copy_image(&preview, &img);
            put(&preview, &lifted, sel_x, sel_y);
        } else {
            sel_on = 1;
            sel_x = start_x = x; sel_y = start_y = y;
            sel_w = sel_h = 1;
        }
        dragging = 1;
        SetCapture(w);
        InvalidateRect(w, NULL, FALSE);
        return;
    }
    remember();
    dirty = 1;
    if (tool == T_FILL) flood(x, y, 0xFF000000u | color);
    else {
        dragging = 1;
        start_x = last_x = x;
        start_y = last_y = y;
        SetCapture(w);
        if (tool == T_PENCIL || tool == T_BRUSH || tool == T_ERASER) stroke(&img, tool, x, y, x, y);
        if (tool == T_SPRAY) { spray(&img, x, y); SetTimer(w, 2, 40, NULL); spraying = 1; }
        copy_image(&preview, &img);
    }
    set_title(w);
    InvalidateRect(w, NULL, FALSE);
}

static void mouse_drag(HWND w, LPARAM lp)
{
    int x, y;
    to_image(lp, &x, &y);
    if (tool == T_SELECT) {
        if (sel_moving) {
            sel_x = x - move_dx; sel_y = y - move_dy;
            copy_image(&preview, &base);
            put(&preview, &lifted, sel_x, sel_y);
        } else {
            x = x < 0 ? 0 : x >= img.w ? img.w - 1 : x;
            y = y < 0 ? 0 : y >= img.h ? img.h - 1 : y;
            sel_x = x < start_x ? x : start_x; sel_y = y < start_y ? y : start_y;
            sel_w = (x < start_x ? start_x - x : x - start_x) + 1;
            sel_h = (y < start_y ? start_y - y : y - start_y) + 1;
        }
    } else if (tool == T_PENCIL || tool == T_BRUSH || tool == T_ERASER || tool == T_SPRAY) {
        if (tool == T_SPRAY) spray(&img, x, y);
        else stroke(&img, tool, last_x, last_y, x, y);
        copy_image(&preview, &img);
    } else {
        copy_image(&preview, &img);
        stroke(&preview, tool, start_x, start_y, x, y);
    }
    last_x = x;
    last_y = y;
    InvalidateRect(w, NULL, FALSE);
}

static void mouse_up(HWND w, LPARAM lp)
{
    int x, y;
    to_image(lp, &x, &y);
    if (tool == T_LINE || tool == T_RECT || tool == T_ELLIPSE || tool == T_ARROW || tool == T_STAR)
        stroke(&img, tool, start_x, start_y, x, y);
    if (tool == T_SELECT) {
        if (sel_moving) {
            put(&img, &lifted, sel_x, sel_y);
            sel_moving = 0;
            ak_image_free(&lifted);
            ak_image_free(&base);
            set_status(L"옮겼습니다");
        }
        /* keep the selection inside the picture; a single click selects nothing */
        if (sel_x < 0) { sel_w += sel_x; sel_x = 0; }
        if (sel_y < 0) { sel_h += sel_y; sel_y = 0; }
        if (sel_x + sel_w > img.w) sel_w = img.w - sel_x;
        if (sel_y + sel_h > img.h) sel_h = img.h - sel_y;
        if (sel_w < 2 || sel_h < 2) sel_on = 0;
    }
    if (spraying) { KillTimer(w, 2); spraying = 0; }
    dragging = 0;
    ak_image_free(&preview);
    ReleaseCapture();
    set_title(w);
    InvalidateRect(w, NULL, FALSE);
}

static void typed(HWND w, WCHAR c)
{
    int n = lstrlenW(text);
    if (c == 8) { if (n) text[n - 1] = 0; }
    else if (c == 13) { text_commit(); set_title(w); }
    else if (c == 27) { typing = 0; text[0] = 0; ak_image_free(&preview); set_status(L"글자 입력을 취소했습니다"); }
    else if (c >= 32 && n < TEXT_CAP - 1) { text[n] = c; text[n + 1] = 0; }
    if (typing) text_preview();
    InvalidateRect(w, NULL, FALSE);
}

static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    int id;
    switch (m) {
    case WM_ERASEBKGND: return 1;
    case WM_SIZE: InvalidateRect(w, NULL, FALSE); return 0;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        RECT rc;
        HDC dc = BeginPaint(w, &ps);
        GetClientRect(w, &rc);
        if (ak_canvas_size(&cv, rc.right, rc.bottom)) { paint(); ak_present(&cv, dc); }
        EndPaint(w, &ps);
        return 0;
    }
    case WM_LBUTTONDOWN: case WM_LBUTTONDBLCLK:
        if ((short)HIWORD(lp) >= TOOLBAR_H) { mouse_down(w, lp); return 0; }
        ak_mouse(&bs, w, WM_LBUTTONDOWN, lp);
        return 0;
    case WM_MOUSELEAVE:
        ak_mouse(&bs, w, m, lp);
        return 0;
    case WM_MOUSEMOVE:
        if (dragging) mouse_drag(w, lp);
        else ak_mouse(&bs, w, m, lp);
        return 0;
    case WM_LBUTTONUP:
        if (dragging) mouse_up(w, lp);
        else if ((id = ak_mouse(&bs, w, m, lp)) != 0) command(w, id);
        return 0;
    case WM_KEYDOWN:
        id = 0;
        if (GetKeyState(VK_CONTROL) < 0) {
            id = wp == 'Z' ? C_UNDO : wp == 'Y' ? C_REDO : wp == 'S' ? C_SAVE : wp == 'O' ? C_OPEN : wp == 'N' ? C_NEW
                 : wp == 'C' ? C_COPY : wp == 'V' ? C_PASTE : wp == 'X' ? C_CUT : wp == 'A' ? C_ALL : wp == 'R' ? C_ROTATE
                 : wp == VK_OEM_PLUS ? C_ZOOMIN : wp == VK_OEM_MINUS ? C_ZOOMOUT : 0;
        } else if (!typing) {
            if (wp == VK_DELETE) id = C_DELETE;
            else if (wp == VK_ESCAPE) { sel_on = 0; InvalidateRect(w, NULL, FALSE); }
            else if (wp == VK_RETURN && sel_on) id = C_CROP;
        }
        if (id) command(w, id);
        return 0;
    case WM_CHAR:
        if (typing && GetKeyState(VK_CONTROL) >= 0) typed(w, (WCHAR)wp);
        return 0;
    case WM_TIMER:
        if (wp == 2 && spraying) { spray(&img, last_x, last_y); copy_image(&preview, &img); InvalidateRect(w, NULL, FALSE); }
        return 0;
    case WM_MOUSEWHEEL: {
        int step = -(short)HIWORD(wp) / 2;
        if (GetKeyState(VK_CONTROL) < 0) zoom_step(step < 0);
        else if (GetKeyState(VK_SHIFT) < 0) scroll_x += step;
        else scroll_y += step;
        InvalidateRect(w, NULL, FALSE);
        return 0;
    }
    case WM_CLOSE:
        if (may_discard(w)) DestroyWindow(w);
        return 0;
    case WM_DESTROY:
        ak_canvas_free(&cv);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

int main(void)
{
    WCHAR path[MAX_PATH];
    HWND w;
    new_picture(800, 500);
    if (!img.px) return 1;
    w = ak_window(L"ShzPaint", L"그림판", proc, 960, 680, WS_OVERLAPPEDWINDOW);
    if (!w) return 1;
    if (ak_argument(path, MAX_PATH)) open_path(w, path);
    set_title(w);
    InvalidateRect(w, NULL, FALSE);
    return ak_run();
}
