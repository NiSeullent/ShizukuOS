/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS 그림판: pencil, brush, eraser, line, rectangle, ellipse, flood fill, colour picker, undo, clipboard copy and
 * paste (Ctrl+C, Ctrl+V), and open/save
 * (PNG output; PNG/JPEG/BMP/GIF/TGA/WebP/QOI/SVG input through the runtime's codec DLLs). */
#include "appkit.h"
#include "image.h"

#define UNDO_MAX 16
#define TOOLBAR_H 100

enum { T_PENCIL = 10, T_BRUSH, T_ERASER, T_LINE, T_RECT, T_ELLIPSE, T_FILL, T_PICK };
enum { C_NEW = 1, C_OPEN, C_SAVE, C_UNDO, C_REDO, C_FILLED, C_SMALLER, C_LARGER, C_COPY = 20, C_PASTE, C_COLOR = 100 };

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
        else {
            plutovg_canvas_move_to(c, x0 + 0.5f, y0 + 0.5f);
            plutovg_canvas_line_to(c, x1 + 0.5f, y1 + (x0 == x1 && y0 == y1 ? 0.51f : 0.5f));
        }
        if (filled && (kind == T_RECT || kind == T_ELLIPSE)) plutovg_canvas_fill(c);
        else plutovg_canvas_stroke(c);
        plutovg_canvas_destroy(c);
    }
    plutovg_surface_destroy(s);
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

/* The whole picture goes to the clipboard as a bitmap. */
static void copy_picture(HWND w)
{
    BITMAPINFO bi;
    void *bits = NULL;
    HBITMAP bm;
    int ok = 0;
    top_down_header(&bi, img.w, img.h);
    bm = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (bm) {
        CopyMemory(bits, img.px, (size_t)img.w * img.h * 4);
        if (OpenClipboard(w)) {
            EmptyClipboard();
            ok = SetClipboardData(CF_BITMAP, bm) != NULL;
            CloseClipboard();
        }
        if (!ok) DeleteObject(bm);                        /* otherwise the clipboard owns it */
    }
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
    static const struct { int id, sym; } files[] = {
        {C_NEW, AK_SYM_PLUS}, {C_OPEN, AK_SYM_OPEN}, {C_SAVE, AK_SYM_SAVE}, {C_UNDO, AK_SYM_UNDO}, {C_REDO, AK_SYM_REDO}};
    WCHAR info[200] = L"";
    int i, x, aw, ah;
    const ak_image *shown = dragging && preview.px ? &preview : &img;
    ak_clear(&cv, ak_dark ? 0x141417u : 0xE3E5EBu);
    ak_buttons_reset(&bs);
    ak_toolbar(&cv, TOOLBAR_H);
    for (i = 0, x = 12; i < 5; ++i, x += 36) {
        if (i == 3) x += 12;
        ak_tool(&cv, &bs, x, 10, 34, 34, files[i].id, files[i].sym, NULL, AK_FLAT);
    }
    x += 16;
    ak_rect(&cv, x - 4, 9, 8 * 38 + 8, 36, 11, ak_dark ? 0x3A3A40u : 0xE4E6EDu);
    for (i = 0; i < 8; ++i, x += 38)
        ak_tool(&cv, &bs, x, 11, 36, 32, tools[i].id, tools[i].sym, NULL, tool == tools[i].id ? AK_SELECTED : AK_FLAT);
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
    info[0] = 0;
    ak_cat_u(info, 200, (unsigned)img.w, 1);
    ak_cat(info, 200, L" × ");
    ak_cat_u(info, 200, (unsigned)img.h, 1);
    if (status_text[0]) { ak_cat(info, 200, L"   "); ak_cat(info, 200, status_text); }
    ak_text(&cv, 536, 57, cv.w - 550, 32, info, 12, 0, AK_MUTED, DT_RIGHT | DT_END_ELLIPSIS);

    aw = cv.w - 40;
    ah = cv.h - TOOLBAR_H - 40;
    view_w = img.w;
    view_h = img.h;
    if (view_w > aw) { view_h = (int)((long long)view_h * aw / view_w); view_w = aw; }
    if (view_h > ah) { view_w = (int)((long long)view_w * ah / view_h); view_h = ah; }
    if (view_w < 1) view_w = 1;
    if (view_h < 1) view_h = 1;
    view_x = 20;
    view_y = TOOLBAR_H + 20;
    ak_shadow(&cv, view_x, view_y, view_w, view_h, 2, 14, 5, ak_dark ? 150 : 60);
    ak_image_blit(cv.px, cv.w, cv.h, shown, view_x, view_y, view_w, view_h);
}

static void to_image(LPARAM lp, int *x, int *y)
{
    *x = (int)((long long)((short)LOWORD(lp) - view_x) * img.w / view_w);
    *y = (int)((long long)((short)HIWORD(lp) - view_y) * img.h / view_h);
}

static void command(HWND w, int id)
{
    WCHAR path[MAX_PATH];
    if (id >= C_COLOR && id < C_COLOR + 20) color = palette[id - C_COLOR];
    else if (id >= T_PENCIL && id <= T_PICK) tool = id;
    else if (id == C_NEW) { if (may_discard(w)) new_picture(800, 500); }
    else if (id == C_OPEN) {
        if (may_discard(w) && ak_pick_file(w, L"그림 열기", AK_IMAGE_EXTS, 0, NULL, path, MAX_PATH)) open_path(w, path);
    } else if (id == C_SAVE) save(w);
    else if (id == C_UNDO) history_step(undo_stack, &undo_n, redo_stack, &redo_n);
    else if (id == C_REDO) history_step(redo_stack, &redo_n, undo_stack, &undo_n);
    else if (id == C_COPY) copy_picture(w);
    else if (id == C_PASTE) paste_picture(w);
    else if (id == C_FILLED) filled = !filled;
    else if (id == C_SMALLER) size_px -= size_px > 12 ? 4 : size_px > 1 ? 1 : 0;
    else if (id == C_LARGER) size_px += size_px >= 64 ? 0 : size_px >= 12 ? 4 : 1;
    set_title(w);
    InvalidateRect(w, NULL, FALSE);
}

static void mouse_down(HWND w, LPARAM lp)
{
    int x, y;
    if ((short)HIWORD(lp) < view_y || !img.px) return;
    to_image(lp, &x, &y);
    if (x < 0 || y < 0 || x >= img.w || y >= img.h) return;
    status_text[0] = 0;
    if (tool == T_PICK) { color = img.px[y * img.w + x] & 0xFFFFFF; tool = T_BRUSH; InvalidateRect(w, NULL, FALSE); return; }
    remember();
    dirty = 1;
    if (tool == T_FILL) flood(x, y, 0xFF000000u | color);
    else {
        dragging = 1;
        start_x = last_x = x;
        start_y = last_y = y;
        SetCapture(w);
        if (tool == T_PENCIL || tool == T_BRUSH || tool == T_ERASER)
            draw_shape(&img, tool, (float)x, (float)y, (float)x, (float)y);
        copy_image(&preview, &img);
    }
    set_title(w);
    InvalidateRect(w, NULL, FALSE);
}

static void mouse_drag(HWND w, LPARAM lp)
{
    int x, y;
    to_image(lp, &x, &y);
    if (tool == T_PENCIL || tool == T_BRUSH || tool == T_ERASER) {
        draw_shape(&img, tool, (float)last_x, (float)last_y, (float)x, (float)y);
        copy_image(&preview, &img);
    } else {
        copy_image(&preview, &img);
        draw_shape(&preview, tool, (float)start_x, (float)start_y, (float)x, (float)y);
    }
    last_x = x;
    last_y = y;
    InvalidateRect(w, NULL, FALSE);
}

static void mouse_up(HWND w, LPARAM lp)
{
    int x, y;
    to_image(lp, &x, &y);
    if (tool == T_LINE || tool == T_RECT || tool == T_ELLIPSE)
        draw_shape(&img, tool, (float)start_x, (float)start_y, (float)x, (float)y);
    dragging = 0;
    ak_image_free(&preview);
    ReleaseCapture();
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
        if (GetKeyState(VK_CONTROL) < 0) {
            id = wp == 'Z' ? C_UNDO : wp == 'Y' ? C_REDO : wp == 'S' ? C_SAVE : wp == 'O' ? C_OPEN : wp == 'N' ? C_NEW
                 : wp == 'C' ? C_COPY : wp == 'V' ? C_PASTE : 0;
            if (id) command(w, id);
        }
        return 0;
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
