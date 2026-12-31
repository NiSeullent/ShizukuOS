/* SPDX-License-Identifier: GPL-2.0-only
 * Media Center drawing: blurred backdrop, tab row, hero shelf, library grid, now-playing and picture screens, and the
 * frosted guide panel. Every frame is composed on the CPU; backdrops and cover art are cached. */
#include <windows.h>
#include "ui.h"

#define WHITE 0xFFFFFFu
#define MUTED 0xB6BBCCu
#define FAINT 0x838BA3u
#define ACCENT (ak_theme.dark.accent)     /* the theme's accent; the Media Center stays dark */

static const WCHAR *const tab_name[TAB_COUNT] = {L"홈", L"음악", L"사진", L"동영상", L"게임", L"앱"};

/* ---------------------------------------------------------------- caches */

#define ART_CACHE 48
static struct art { int item, w, h, cover; DWORD stamp; mc_surface s; } art_cache[ART_CACHE];
static DWORD art_clock;

static mc_surface back_now, back_old;
static int back_item = -2, back_cover;
static DWORD back_fade;
static int fading;

void mc_ui_drop_caches(void)
{
    int i;
    for (i = 0; i < ART_CACHE; ++i) {
        mc_surface_free(&art_cache[i].s);
        art_cache[i].w = 0;
    }
    mc_surface_free(&back_now);
    mc_surface_free(&back_old);
    back_item = -2;
}

static const mc_surface *art_for(int item, int w, int h, int title_px)
{
    int i, victim = 0, cover = mc_lib.item[item].cover_state;
    for (i = 0; i < ART_CACHE; ++i) {
        struct art *a = &art_cache[i];
        if (a->w == w && a->h == h && a->item == item && a->cover == cover) {
            a->stamp = ++art_clock;
            return &a->s;
        }
        if (!a->w || a->stamp < art_cache[victim].stamp) victim = i;
    }
    {
        struct art *a = &art_cache[victim];
        if (!mc_surface_size(&a->s, w, h)) return NULL;
        mc_art_render(&mc_lib.item[item], &a->s, title_px);
        a->item = item; a->w = w; a->h = h; a->cover = cover; a->stamp = ++art_clock;
        return &a->s;
    }
}

/* ---------------------------------------------------------------- helpers */

static void hit(int x, int y, int w, int h, int action, int arg)
{
    mc_hit *t;
    if (U.hits >= (int)(sizeof U.hit / sizeof U.hit[0])) return;
    t = &U.hit[U.hits++];
    SetRect(&t->r, x, y, x + w, y + h);
    t->action = action;
    t->arg = arg;
}

static int text_width(ak_canvas *cv, const WCHAR *s, int px, int bold)
{
    SIZE z = {0, 0};
    HGDIOBJ old = SelectObject(cv->dc, ak_font(px < 12 ? 12 : px, bold));
    GetTextExtentPoint32W(cv->dc, s, ak_len(s), &z);
    SelectObject(cv->dc, old);
    return z.cx;
}

static void text(ak_canvas *cv, int x, int y, int w, int h, const WCHAR *s, int px, int bold, uint32_t rgb, UINT flags)
{
    ak_text(cv, x, y, w, h, s, px < 12 ? 12 : px, bold, rgb, flags | DT_END_ELLIPSIS);
}

static mc_surface target(ak_canvas *cv)
{
    mc_surface s = {cv->px, cv->w, cv->h};
    GdiFlush();                                   /* GDI text must land before pixels are touched again */
    return s;
}

static void cat_time(WCHAR *out, int cap, unsigned ms)
{
    ak_cat_u(out, cap, ms / 60000u, 1);
    ak_cat(out, cap, L":");
    ak_cat_u(out, cap, ms / 1000u % 60u, 2);
}

static void clock_text(WCHAR *out, int cap)
{
    SYSTEMTIME t;
    GetLocalTime(&t);
    out[0] = 0;
    ak_cat_u(out, cap, t.wHour, 2);
    ak_cat(out, cap, L":");
    ak_cat_u(out, cap, t.wMinute, 2);
}

/* ---------------------------------------------------------------- backdrop */

static void draw_backdrop(ak_canvas *cv, int item)
{
    mc_surface d = target(cv);
    int cover = item >= 0 ? mc_lib.item[item].cover_state : 0;
    size_t i, n = (size_t)cv->w * cv->h;
    DWORD now = GetTickCount(), t;
    fading = 0;
    if (item != back_item || cover != back_cover || back_now.w != cv->w || back_now.h != cv->h) {
        int had = back_item != -2 && back_now.w == cv->w && back_now.h == cv->h;
        if (had) {
            mc_surface swap = back_old;
            back_old = back_now;
            back_now = swap;
            back_fade = now;
        }
        if (!mc_surface_size(&back_now, cv->w, cv->h)) return;
        mc_art_backdrop(item >= 0 ? &mc_lib.item[item] : NULL, &back_now);
        back_item = item;
        back_cover = cover;
        if (had) back_fade = GetTickCount();
        now = GetTickCount();
    }
    t = now - back_fade;
    if (back_old.px && back_old.w == cv->w && back_old.h == cv->h && t < ANIM_MS) {
        unsigned k = t * 256 / ANIM_MS;
        for (i = 0; i < n; ++i) {
            uint32_t a = back_old.px[i], b = back_now.px[i];
            uint32_t rb = ((a & 0xFF00FF) * (256 - k) + (b & 0xFF00FF) * k) >> 8;
            uint32_t g = ((a & 0x00FF00) * (256 - k) + (b & 0x00FF00) * k) >> 8;
            d.px[i] = 0xFF000000u | (rb & 0xFF00FF) | (g & 0x00FF00);
        }
        fading = 1;
    } else
        CopyMemory(d.px, back_now.px, n * 4);
}

/* ---------------------------------------------------------------- top bar and hints */

static int key_chip(ak_canvas *cv, int x, int y, const WCHAR *key)
{
    int w = text_width(cv, key, S(12), 1) + S(14);
    mc_surface d = target(cv);
    if (w < S(24)) w = S(24);
    mc_fill_round(&d, x, y, w, S(22), S(5), WHITE, 40);
    text(cv, x, y, w, S(22), key, S(12), 1, 0xE6E9F2, DT_CENTER);
    return w;
}

static void draw_top(ak_canvas *cv)
{
    int i, x = S(53), y = S(30), chip;
    WCHAR when[16];
    mc_surface d;
    chip = key_chip(cv, x, y + S(4), U.pad ? L"LB" : L"Q");
    x += chip + S(16) > S(40) ? chip + S(16) : S(40);
    for (i = 0; i < TAB_COUNT; ++i) {
        int w = text_width(cv, tab_name[i], S(19), 1);
        text(cv, x, y, w + S(4), S(30), tab_name[i], S(19), 1, i == U.tab ? WHITE : MUTED, DT_LEFT);
        if (i == U.tab) {
            d = target(cv);
            mc_fill_round(&d, x, y + S(35), w, S(3), S(2), ACCENT, 255);
        }
        hit(x - S(10), y - S(8), w + S(20), S(48), ACT_TAB, i);
        x += w + S(28);
    }
    key_chip(cv, x - S(4), y + S(4), U.pad ? L"RB" : L"E");

    clock_text(when, 16);
    x = U.w - S(53) - S(64);
    text(cv, x, y, S(64), S(30), when, S(21), 1, WHITE, DT_RIGHT);
    if (U.unread) {
        WCHAR count[24] = L"알림 ";
        int w;
        ak_cat_u(count, 24, (unsigned)U.unread, 1);
        w = text_width(cv, count, S(13), 1) + S(22);
        x -= w + S(18);
        d = target(cv);
        mc_fill_round(&d, x, y + S(3), w, S(24), S(12), 0x2F86F0, 255);
        text(cv, x, y + S(3), w, S(24), count, S(13), 1, WHITE, DT_CENTER);
        hit(x, y, w, S(30), ACT_GUIDE, GR_NOTICES);
    }
}

typedef struct hint { const WCHAR *key, *label; int action; } hint;

static void draw_hints(ak_canvas *cv, const hint *h, int n)
{
    int i, x = U.w - S(53), y = U.h - S(48);
    for (i = n - 1; i >= 0; --i) {
        int lw = text_width(cv, h[i].label, S(13), 0);
        int kw = text_width(cv, h[i].key, S(12), 1) + S(14);
        if (kw < S(24)) kw = S(24);
        x -= lw;
        text(cv, x, y, lw + S(4), S(22), h[i].label, S(13), 0, 0xE6E9F2, DT_LEFT);
        x -= kw + S(8);
        key_chip(cv, x, y, h[i].key);
        if (h[i].action) hit(x, y - S(8), kw + lw + S(12), S(38), h[i].action, GR_VOLUME);
        x -= S(24);
    }
}

/* the small "now playing" capsule on the library screens */
static void draw_capsule(ak_canvas *cv)
{
    WCHAR line[200] = L"";
    unsigned pos, len;
    int state = mc_player_state(), x = S(53), y = U.h - S(58), w = S(360), h = S(40);
    mc_surface d;
    if (state == MC_PLAY_STOPPED || U.player_item < 0) return;
    mc_player_times(&pos, &len);
    d = target(cv);
    mc_frost(&d, x, y, w, h, S(20), 0x0B1020, 150);
    ak_copy(line, 200, state == MC_PLAY_PAUSED ? L"일시정지  " : L"재생 중  ");
    ak_cat(line, 200, mc_lib.item[U.player_item].title);
    text(cv, x + S(18), y, w - S(110), h, line, S(13), 1, WHITE, DT_LEFT);
    line[0] = 0;
    cat_time(line, 200, pos);
    text(cv, x + w - S(90), y, S(72), h, line, S(13), 0, MUTED, DT_RIGHT);
    hit(x, y, w, h, ACT_NOWPLAYING, 0);
}

static void draw_toast(ak_canvas *cv)
{
    int w, x, y;
    mc_surface d;
    if (!U.toast[0] || (LONG)(GetTickCount() - U.toast_until) >= 0) return;
    w = text_width(cv, U.toast, S(14), 0) + S(40);
    if (w > U.w - S(80)) w = U.w - S(80);
    x = (U.w - w) / 2;
    y = U.h - S(104);
    d = target(cv);
    mc_frost(&d, x, y, w, S(40), S(20), 0x101828, 170);
    text(cv, x + S(20), y, w - S(40), S(40), U.toast, S(14), 0, WHITE, DT_CENTER);
}

/* ---------------------------------------------------------------- empty state */

static void draw_empty(ak_canvas *cv)
{
    static const WCHAR *const head[TAB_COUNT] = {L"아직 보여 줄 항목이 없습니다", L"음악 파일이 없습니다", L"사진이 없습니다",
                                                 L"동영상 파일이 없습니다", L"설치된 게임이 없습니다", L"설치된 앱이 없습니다"};
    static const WCHAR *const help[TAB_COUNT] = {
        L"음악이나 사진을 넣고 F5를 누르면 여기에 나타납니다.",
        L"MP3, FLAC, M4A, Ogg, WAV 파일을 Music 폴더나 다른 드라이브에 넣고 F5를 누르세요.",
        L"PNG, JPEG, WebP 같은 사진을 Pictures 폴더에 넣고 F5를 누르세요.",
        L"MP4, MKV, AVI, WebM 같은 동영상을 Videos 폴더나 다른 드라이브에 넣고 F5를 누르세요.", L"", L""};
    int y = S(270) + (U.h > S(720) ? (U.h - S(720)) / 2 : 0);
    text(cv, S(53), y, U.w - S(106), S(56), head[U.tab], S(38), 1, WHITE, DT_LEFT);
    text(cv, S(53), y + S(68), U.w - S(106), S(26), help[U.tab], S(16), 0, MUTED, DT_LEFT);
}

/* ---------------------------------------------------------------- item descriptions */

static const WCHAR *kind_name(int kind)
{
    static const WCHAR *const n[MC_KINDS] = {L"음악", L"사진", L"동영상", L"게임", L"앱"};
    return n[kind];
}

static void describe(const mc_item *it, WCHAR *out, int cap)
{
    const shzg_game *g = mc_game_of(it);
    out[0] = 0;
    ak_cat(out, cap, kind_name(it->kind));
    if (g && g->r.seconds) {
        WCHAR played[32];
        shzg_play_time(g->r.seconds, played, 32, L"시간", L"분", L"1분 미만");
        ak_cat(out, cap, L" · 플레이 ");
        ak_cat(out, cap, played);
    }
    if (it->size) {
        ak_cat(out, cap, L" · ");
        ak_cat_size(out, cap, it->size);
    }
    if (it->used) {
        FILETIME ft;
        uint64_t now, days;
        GetSystemTimeAsFileTime(&ft);
        now = (uint64_t)ft.dwHighDateTime << 32 | ft.dwLowDateTime;
        days = now > it->used ? (now - it->used) / 864000000000ull : 0;
        ak_cat(out, cap, L" · ");
        if (!days) ak_cat(out, cap, L"오늘 열었음");
        else { ak_cat_u(out, cap, days, 1); ak_cat(out, cap, L"일 전에 열었음"); }
    }
}

/* ---------------------------------------------------------------- home shelf */

/* the card rectangle for index i when `focus` has the focus */
static void shelf_slot(int i, int focus, int *x, int *w)
{
    int nw = S(164), fw = S(348), gap = S(18), left = S(48);
    int first = 0, at;
    /* keep the focused card near the left edge */
    if (focus > 0) first = focus - 1;
    if (focus == 1) first = 0;
    at = left;
    if (i >= first) {
        int k;
        for (k = first; k < i; ++k) at += (k == focus ? fw : nw) + gap;
    } else
        at = left - (first - i) * (nw + gap);
    *x = at;
    *w = i == focus ? fw : nw;
}

static float ease(void)
{
    DWORD t = GetTickCount() - U.anim_start;
    float k;
    if (t >= ANIM_MS) return 1.0f;
    k = 1.0f - (float)t / (float)ANIM_MS;
    return 1.0f - k * k * k;
}

static void star(ak_canvas *cv, int x, int y)
{
    text(cv, x, y, S(22), S(22), L"★", S(17), 0, 0xFFD24A, DT_CENTER);
}

/* the spare height of a screen taller than the 16:9 design, half of it above the content */
static int drop(void) { return U.h > S(720) ? (U.h - S(720)) / 2 : 0; }

static void draw_shelf(ak_canvas *cv)
{
    int sel = U.sel[TAB_HOME], i, down = drop(), y = S(338) + down, h = S(262), pass;
    float k = ease();
    const mc_item *it = &mc_lib.item[U.view[sel]];
    WCHAR line[200];
    text(cv, S(53), S(194) + down, U.w - S(106), S(62), it->title, S(46), 1, WHITE, DT_LEFT);
    describe(it, line, 200);
    text(cv, S(53), S(260) + down, U.w - S(106), S(24), line, S(15), 0, MUTED, DT_LEFT);
    text(cv, S(53), S(288) + down, U.w - S(106), S(20),
         it->favourite ? L"즐겨찾기" : it->used ? L"최근 항목" : L"이 PC에 있음", S(12), 1, FAINT, DT_LEFT);

    for (pass = 0; pass < 2; ++pass)                 /* the focused card last, over its neighbours' glow */
        for (i = 0; i < U.count; ++i) {
            int x0, w0, x1, w1, x, w, cy, ch;
            const mc_surface *art;
            mc_surface d;
            if ((i == sel) != (pass == 1)) continue;
            shelf_slot(i, U.anim_from, &x0, &w0);
            shelf_slot(i, sel, &x1, &w1);
            x = x0 + (int)((float)(x1 - x0) * k);
            w = w0 + (int)((float)(w1 - w0) * k);
            if (x >= U.w || x + w <= 0) continue;
            cy = i == sel ? y - S(2) : y + S(8);
            ch = i == sel ? h + S(2) : h - S(20);
            art = art_for(U.view[i], S(348), S(262), S(19));
            if (!art) continue;
            d = target(cv);
            if (i == sel) mc_glow(&d, x, cy, w, ch, S(12), S(16), 0x5AA8FF, 170);
            mc_blit_round(&d, art, x, cy, w, ch, S(12), i == sel ? 255 : 225);
            if (i == sel) mc_stroke_round(&d, x - S(3), cy - S(3), w + S(6), ch + S(6), S(15), S(3), WHITE, 245);
            else mc_stroke_round(&d, x, cy, w, ch, S(12), 1, WHITE, 36);
            if (mc_lib.item[U.view[i]].favourite) star(cv, x + w - S(30), cy + S(8));
            hit(x, cy, w, ch, ACT_CARD, i);
        }
    /* position in the shelf */
    line[0] = 0;
    ak_cat_u(line, 200, (unsigned)sel + 1, 1);
    ak_cat(line, 200, L" / ");
    ak_cat_u(line, 200, (unsigned)U.count, 1);
    text(cv, S(53), y + h + S(18), S(120), S(20), line, S(12), 0, FAINT, DT_LEFT);
}

/* ---------------------------------------------------------------- grid */

static int grid_card_w(void) { return S(152); }

int mc_columns(void)
{
    int n = (U.w - S(106) + S(18)) / (grid_card_w() + S(18));
    return n < 1 ? 1 : n;
}

static void draw_grid(ak_canvas *cv)
{
    int cols = mc_columns(), sel = U.sel[U.tab], i, cw = grid_card_w(), ch = S(208), gx = S(18), gy = S(20);
    int top = S(160), rows = (U.h - top - S(70)) / (ch + gy), pass;
    int left = (U.w - (cols * cw + (cols - 1) * gx)) / 2, tw;
    const mc_item *it = &mc_lib.item[U.view[sel]];
    float k = ease();
    WCHAR line[240] = L"", more[160];
    if (rows < 1) rows = 1;
    if (sel / cols < U.top_row) U.top_row = sel / cols;
    if (sel / cols >= U.top_row + rows) U.top_row = sel / cols - rows + 1;

    tw = text_width(cv, it->title, S(26), 1);
    if (tw > U.w / 2) tw = U.w / 2;
    text(cv, S(53), S(98), tw + S(6), S(36), it->title, S(26), 1, WHITE, DT_LEFT);
    describe(it, more, 160);
    ak_cat(line, 240, more);
    ak_cat(line, 240, L"   ");
    ak_cat_u(line, 240, (unsigned)sel + 1, 1);
    ak_cat(line, 240, L" / ");
    ak_cat_u(line, 240, (unsigned)U.count, 1);
    text(cv, S(53) + tw + S(18), S(104), U.w - tw - S(124), S(28), line, S(14), 0, MUTED, DT_LEFT);

    for (pass = 0; pass < 2; ++pass)
        for (i = U.top_row * cols; i < U.count && i < (U.top_row + rows + 1) * cols; ++i) {
            int col = i % cols, row = i / cols - U.top_row;
            int x = left + col * (cw + gx), y = top + row * (ch + gy), w = cw, h = ch, grow = 0;
            const mc_surface *art;
            mc_surface d;
            if ((i == sel) != (pass == 1)) continue;
            if (i == sel) grow = (int)((float)S(8) * k);
            else if (i == U.anim_from) grow = (int)((float)S(8) * (1.0f - k));
            x -= grow; y -= grow * 4 / 3; w += 2 * grow; h += grow * 8 / 3;
            art = art_for(U.view[i], S(168), S(230), S(15));
            if (!art) continue;
            d = target(cv);
            if (i == sel) mc_glow(&d, x, y, w, h, S(10), S(14), 0x5AA8FF, 170);
            mc_blit_round(&d, art, x, y, w, h, S(10), row >= rows ? 90 : i == sel ? 255 : 228);
            if (i == sel) mc_stroke_round(&d, x - S(3), y - S(3), w + S(6), h + S(6), S(13), S(3), WHITE, 245);
            else mc_stroke_round(&d, x, y, w, h, S(10), 1, WHITE, 32);
            if (mc_lib.item[U.view[i]].favourite && row < rows) star(cv, x + w - S(28), y + S(6));
            if (row < rows) hit(x, y, w, h, ACT_CARD, i);
        }
}

/* ---------------------------------------------------------------- games */

static int button(ak_canvas *cv, int x, int y, const WCHAR *label, int primary, int action)
{
    int w = text_width(cv, label, S(15), 1) + S(primary ? 64 : 34), h = S(42);
    mc_surface d = target(cv);
    mc_fill_round(&d, x, y, w, h, S(21), primary ? 0xFFFFFF : WHITE, primary ? 255 : 34);
    if (!primary) mc_stroke_round(&d, x, y, w, h, S(21), 1, WHITE, 60);
    text(cv, x, y, w, h, label, S(15), 1, primary ? 0x10141F : WHITE, DT_CENTER);
    hit(x, y, w, h, action, 0);
    return w;
}

static void add_card(ak_canvas *cv, int x, int y, int w, int h, int selected, const WCHAR *label)
{
    mc_surface d = target(cv);
    int cx = x + w / 2, cy = y + h / 2 - (label ? S(14) : 0), arm = S(22), thick = S(6);
    if (selected) mc_glow(&d, x, y, w, h, S(12), S(14), 0x5AA8FF, 170);
    mc_fill_round(&d, x, y, w, h, S(12), WHITE, selected ? 46 : 22);
    if (selected) mc_stroke_round(&d, x - S(3), y - S(3), w + S(6), h + S(6), S(15), S(3), WHITE, 245);
    else mc_stroke_round(&d, x, y, w, h, S(12), 1, WHITE, 70);
    mc_fill_round(&d, cx - arm, cy - thick / 2, 2 * arm, thick, thick / 2, WHITE, 230);
    mc_fill_round(&d, cx - thick / 2, cy - arm, thick, 2 * arm, thick / 2, WHITE, 230);
    if (label) text(cv, x, cy + S(36), w, S(22), label, S(15), 1, WHITE, DT_CENTER);
}

static void draw_game_hero(ak_canvas *cv, int x, int y, int w, int h)
{
    int tx = x + w + S(40), tw = U.w - tx - S(53), bx, sel = U.sel[TAB_GAME];
    const mc_item *it;
    const shzg_game *g;
    const mc_surface *art;
    mc_surface d;
    WCHAR line[SHZG_PATH + 64], played[32];
    if (sel >= U.count) {
        add_card(cv, x, y, w, h, 0, NULL);
        text(cv, tx, y + S(30), tw, S(50), L"게임 추가", S(38), 1, WHITE, DT_LEFT);
        text(cv, tx, y + S(92), tw, S(22), U.filter == GF_ALL || U.count ? L"게임 프로그램(.exe)을 직접 고릅니다."
             : U.filter == GF_RECENT ? L"아직 플레이한 게임이 없습니다." : L"즐겨찾기한 게임이 없습니다.", S(15), 0, MUTED, DT_LEFT);
        text(cv, tx, y + S(118), tw, S(22), L"Games 폴더에 넣은 게임은 저절로 나타납니다.", S(14), 0, FAINT, DT_LEFT);
        return;
    }
    it = &mc_lib.item[U.view[sel]];
    g = mc_game_of(it);
    if (!g) return;
    art = art_for(U.view[sel], S(348), S(262), 0);
    if (art) {
        d = target(cv);
        mc_glow(&d, x, y, w, h, S(16), S(20), 0x000000, 190);
        mc_blit_round(&d, art, x, y, w, h, S(16), 255);
        mc_stroke_round(&d, x, y, w, h, S(16), 1, WHITE, 60);
    }
    text(cv, tx, y, tw, S(52), it->title, S(40), 1, WHITE, DT_LEFT);
    line[0] = 0;
    if (g->r.seconds) {
        shzg_play_time(g->r.seconds, played, 32, L"시간", L"분", L"1분 미만");
        ak_cat(line, 260, L"플레이 ");
        ak_cat(line, 260, played);
        if (g->r.launches) {
            ak_cat(line, 260, L" · ");
            ak_cat_u(line, 260, g->r.launches, 1);
            ak_cat(line, 260, L"번 실행");
        }
    } else
        ak_copy(line, 260, L"아직 플레이한 적 없음");
    text(cv, tx, y + S(62), tw, S(22), line, S(16), 0, MUTED, DT_LEFT);
    if (mc_game_running() && shzg_same(mc_game_current()->r.path, g->r.path) && shzg_same(mc_game_current()->r.args, g->r.args))
        text(cv, tx, y + S(88), tw, S(20), L"실행 중 · Enter를 누르면 게임으로 돌아갑니다", S(13), 1, ACCENT, DT_LEFT);
    else {
        ak_copy(line, 300, g->builtin ? L"ShizukuOS 기본 게임" : g->r.path);
        text(cv, tx, y + S(88), tw, S(20), line, S(13), 0, FAINT, DT_PATH_ELLIPSIS);
    }
    text(cv, tx, y + S(112), tw, S(20), g->r.windowed ? L"창으로 실행" : L"전체 화면으로 실행 · 게임 중 Win+G 메뉴", S(13), 0,
         FAINT, DT_LEFT);

    bx = tx;
    bx += button(cv, bx, y + S(158), mc_game_running() ? L"▶  계속하기" : L"▶  플레이", 1, ACT_OPEN) + S(12);
    bx += button(cv, bx, y + S(158), it->favourite ? L"★ 즐겨찾기 해제" : L"☆ 즐겨찾기", 0, ACT_FAV) + S(12);
    bx += button(cv, bx, y + S(158), g->r.windowed ? L"전체 화면" : L"창 모드", 0, ACT_WINDOWED) + S(12);
    bx = tx;
    bx += button(cv, bx, y + S(212), L"표지 바꾸기", 0, ACT_COVER) + S(12);
    if (!g->builtin)
        button(cv, bx, y + S(212), U.remove_armed == U.view[sel] ? L"한 번 더 눌러 빼기" : L"목록에서 빼기", 0, ACT_REMOVE);
}

static void draw_games(ak_canvas *cv)
{
    static const WCHAR *const filters[GF_COUNT] = {L"전체  1", L"최근  2", L"즐겨찾기  3"};
    int i, x = S(53), down = drop(), hy = S(140) + down, hw = S(348), hh = S(262);
    int cw = S(150), ch = S(178), gap = S(18), sy = hy + hh + S(34), slots = U.count + 1, sel = U.sel[TAB_GAME];
    int visible = (U.w - S(106) + gap) / (cw + gap), pass;
    float k = ease();
    mc_surface d;
    for (i = 0; i < GF_COUNT; ++i) {
        int w = text_width(cv, filters[i], S(13), 1) + S(28);
        d = target(cv);
        mc_fill_round(&d, x, S(88), w, S(30), S(15), i == U.filter ? ACCENT : WHITE, i == U.filter ? 255 : 26);
        text(cv, x, S(88), w, S(30), filters[i], S(13), 1, WHITE, DT_CENTER);
        hit(x, S(88), w, S(30), ACT_FILTER, i);
        x += w + S(10);
    }
    draw_game_hero(cv, S(53), hy, hw, hh);

    if (visible < 1) visible = 1;
    if (sel < U.top_row) U.top_row = sel;
    if (sel >= U.top_row + visible) U.top_row = sel - visible + 1;
    if (U.top_row > slots - visible) U.top_row = slots > visible ? slots - visible : 0;
    for (pass = 0; pass < 2; ++pass)
        for (i = U.top_row; i < slots && i <= U.top_row + visible; ++i) {
            int cx = S(53) + (i - U.top_row) * (cw + gap), y = sy, w = cw, h = ch, grow = 0;
            const mc_surface *art;
            if ((i == sel) != (pass == 1)) continue;
            if (i == sel) grow = (int)((float)S(6) * k);
            cx -= grow; y -= grow; w += 2 * grow; h += 2 * grow;
            if (i == U.count) {
                add_card(cv, cx, y, w, h, i == sel, L"게임 추가");
                hit(cx, y, w, h, ACT_CARD, i);
                continue;
            }
            art = art_for(U.view[i], S(150), S(178), S(14));
            if (!art) continue;
            d = target(cv);
            if (i == sel) mc_glow(&d, cx, y, w, h, S(12), S(14), 0x5AA8FF, 170);
            mc_blit_round(&d, art, cx, y, w, h, S(12), i == sel ? 255 : 225);
            if (i == sel) mc_stroke_round(&d, cx - S(3), y - S(3), w + S(6), h + S(6), S(15), S(3), WHITE, 245);
            else mc_stroke_round(&d, cx, y, w, h, S(12), 1, WHITE, 36);
            if (mc_lib.item[U.view[i]].favourite) star(cv, cx + w - S(28), y + S(6));
            hit(cx, y, w, h, ACT_CARD, i);
        }
}

/* ---------------------------------------------------------------- now playing */

static void transport(ak_canvas *cv, int cx, int cy, int r, int action, int paused)
{
    mc_surface d = target(cv);
    float x = (float)cx, y = (float)cy, u = (float)r / 30.0f;
    mc_fill_round(&d, cx - r, cy - r, 2 * r, 2 * r, r, WHITE, action == ACT_PLAY ? 255 : 36);
    ak_color(cv, action == ACT_PLAY ? 0x10141F : WHITE, 1.0f);
    if (action == ACT_PLAY && !paused) {
        plutovg_canvas_round_rect(cv->vg, x - 9 * u, y - 11 * u, 6 * u, 22 * u, 2 * u, 2 * u);
        plutovg_canvas_round_rect(cv->vg, x + 3 * u, y - 11 * u, 6 * u, 22 * u, 2 * u, 2 * u);
    } else {
        float dir = action == ACT_PREV ? -1.0f : 1.0f;
        plutovg_canvas_move_to(cv->vg, x - dir * 7 * u, y - 12 * u);
        plutovg_canvas_line_to(cv->vg, x + dir * 12 * u, y);
        plutovg_canvas_line_to(cv->vg, x - dir * 7 * u, y + 12 * u);
        plutovg_canvas_close_path(cv->vg);
        if (action != ACT_PLAY) plutovg_canvas_rect(cv->vg, x + dir * 11 * u - 2 * u, y - 12 * u, 4 * u, 24 * u);
    }
    plutovg_canvas_fill(cv->vg);
    hit(cx - r, cy - r, 2 * r, 2 * r, action, 0);
}

/* a film fills the screen; the controls appear on a key, a mouse move or while paused */
static void draw_video(ak_canvas *cv)
{
    const uint32_t *px;
    int w, h, x, y, row, state = mc_player_state(), bar_w = U.w - S(240), by = U.h - S(70);
    unsigned pos = 0, len = 0;
    mc_surface d;
    WCHAR line[600];
    for (y = 0; y < cv->h; ++y)
        for (x = 0; x < cv->w; ++x) cv->px[(size_t)y * cv->w + x] = 0xFF000000u;
    mc_player_video_size(U.w, U.h);
    if (mc_player_frame(&px, &w, &h)) {
        int ox = (cv->w - w) / 2, oy = (cv->h - h) / 2, x0 = ox < 0 ? -ox : 0, cols = w - x0;
        if (ox + x0 + cols > cv->w) cols = cv->w - ox - x0;
        GdiFlush();
        for (row = 0; row < h && cols > 0; ++row)
            if (oy + row >= 0 && oy + row < cv->h)
                CopyMemory(cv->px + (size_t)(oy + row) * cv->w + ox + x0, px + (size_t)row * w + x0, (size_t)cols * 4);
        mc_player_frame_done();
    }
    mc_player_subtitle(line, 600);
    if (line[0]) {
        int size = S(36), lines = 1, i, height, dx, dy, top;
        for (i = 0; line[i]; ++i) if (line[i] == L'\n') ++lines;
        height = (lines + 1) * size * 4 / 3;
        top = U.h - height - S(30);
        if (state == MC_PLAY_PAUSED || (LONG)(U.osd_until - GetTickCount()) > 0) top -= S(70);
        for (dy = -1; dy <= 1; ++dy)
            for (dx = -1; dx <= 1; ++dx)
                if (dx || dy) ak_text(cv, S(60) + dx * 2, top + dy * 2, U.w - S(120), height, line, size, AK_SEMIBOLD, 0x000000u,
                                      DT_CENTER | DT_WORDBREAK);
        ak_text(cv, S(60), top, U.w - S(120), height, line, size, AK_SEMIBOLD, 0xFFFFFFu, DT_CENTER | DT_WORDBREAK);
    }
    if (state != MC_PLAY_PAUSED && (LONG)(U.osd_until - GetTickCount()) <= 0) return;
    mc_player_times(&pos, &len);
    d = target(cv);
    mc_fill_round(&d, S(40), U.h - S(128), U.w - S(80), S(104), S(20), 0x0B1020, 200);
    text(cv, S(64), U.h - S(122), U.w - S(128), S(34), mc_lib.item[U.player_item].title, S(20), 1, WHITE, DT_LEFT);
    mc_fill_round(&d, S(120), by, bar_w, S(6), S(3), WHITE, 60);
    mc_fill_round(&d, S(120), by, len ? (int)((uint64_t)bar_w * pos / len) : 0, S(6), S(3), WHITE, 255);
    hit(S(120), by - S(12), bar_w, S(30), ACT_SEEK_BAR, 0);
    line[0] = 0;
    cat_time(line, 64, pos);
    text(cv, S(56), by - S(8), S(60), S(20), line, S(13), 0, WHITE, DT_LEFT);
    line[0] = 0;
    cat_time(line, 64, len);
    text(cv, S(128) + bar_w, by - S(8), S(70), S(20), line, S(13), 0, WHITE, DT_LEFT);
    text(cv, S(64), by + S(14), U.w - S(128), S(22),
         state == MC_PLAY_PAUSED ? L"일시정지 · Space 재생 · ← → 10초 · S 자막 · A 음성 · Esc 목록"
                                 : L"Space 일시정지 · ← → 10초 · S 자막 · A 음성 · Esc 목록", S(13), 0, MUTED, DT_LEFT);
}

static void draw_player(ak_canvas *cv)
{
    static const hint keys[] = {{L"Space", L"재생/일시정지", 0}, {L"← →", L"10초 이동", 0}, {L"PgUp PgDn", L"이전/다음 곡", 0},
                                {L"G", L"메뉴", ACT_GUIDE}, {L"Esc", L"목록", ACT_BACK}};
    static const hint pad[] = {{L"A", L"재생/일시정지", 0}, {L"← →", L"10초 이동", 0}, {L"LB RB", L"이전/다음 곡", 0},
                               {L"LT RT", L"음량", 0}, {L"Start", L"메뉴", ACT_GUIDE}, {L"B", L"목록", ACT_BACK}};
    unsigned pos = 0, len = 0;
    int state = mc_player_state(), side = S(330), x = S(96), y = (U.h - side) / 2 - S(10);
    int tx = x + side + S(60), tw = U.w - tx - S(96), by = y + S(190), filled;
    const mc_surface *art;
    mc_surface d;
    WCHAR line[64];
    if (U.player_item < 0) return;
    if (mc_player_is_video()) { draw_video(cv); return; }
    draw_backdrop(cv, U.player_item);
    art = art_for(U.player_item, side, side, 0);
    if (art) {
        d = target(cv);
        mc_glow(&d, x, y, side, side, S(22), S(22), 0x000000, 200);
        mc_blit_round(&d, art, x, y, side, side, S(22), 255);
        mc_stroke_round(&d, x, y, side, side, S(22), 1, WHITE, 60);
    }
    text(cv, tx, y + S(30), tw, S(20), state == MC_PLAY_PAUSED ? L"일시정지" : state == MC_PLAY_PLAYING ? L"지금 재생 중" : L"정지됨",
         S(13), 1, ACCENT, DT_LEFT);
    text(cv, tx, y + S(56), tw, S(50), mc_lib.item[U.player_item].title, S(36), 1, WHITE, DT_LEFT);
    if (mc_player_byline()[0]) text(cv, tx, y + S(112), tw, S(22), mc_player_byline(), S(16), 0, MUTED, DT_LEFT);
    else text(cv, tx, y + S(112), tw, S(22), mc_lib.item[U.player_item].path, S(13), 0, FAINT, DT_LEFT);

    mc_player_times(&pos, &len);
    d = target(cv);
    mc_fill_round(&d, tx, by, tw, S(6), S(3), WHITE, 50);
    filled = len ? (int)((uint64_t)tw * pos / len) : 0;
    mc_fill_round(&d, tx, by, filled, S(6), S(3), WHITE, 255);
    mc_fill_round(&d, tx + filled - S(7), by - S(4), S(14), S(14), S(7), WHITE, 255);
    hit(tx, by - S(12), tw, S(30), ACT_SEEK_BAR, 0);
    line[0] = 0;
    cat_time(line, 64, pos);
    text(cv, tx, by + S(14), S(80), S(20), line, S(13), 0, MUTED, DT_LEFT);
    line[0] = 0;
    cat_time(line, 64, len);
    text(cv, tx + tw - S(80), by + S(14), S(80), S(20), line, S(13), 0, MUTED, DT_RIGHT);

    transport(cv, tx + tw / 2 - S(92), by + S(86), S(26), ACT_PREV, 0);
    transport(cv, tx + tw / 2, by + S(86), S(36), ACT_PLAY, state != MC_PLAY_PLAYING);
    transport(cv, tx + tw / 2 + S(92), by + S(86), S(26), ACT_NEXT, 0);
    if (U.pad) draw_hints(cv, pad, 6);
    else draw_hints(cv, keys, 5);
}

/* ---------------------------------------------------------------- picture viewer */

static ak_image photo_full;
static int photo_loaded = -1, photo_ok;

static void draw_photo(ak_canvas *cv)
{
    static const hint keys[] = {{L"← →", L"이전/다음", 0}, {L"Space", L"슬라이드 쇼", 0}, {L"F", L"즐겨찾기", ACT_FAV},
                                {L"Esc", L"목록", ACT_BACK}};
    static const hint pad[] = {{L"← →", L"이전/다음", 0}, {L"A", L"슬라이드 쇼", 0}, {L"Y", L"즐겨찾기", ACT_FAV},
                               {L"B", L"목록", ACT_BACK}};
    const mc_item *it;
    mc_surface d;
    WCHAR line[200] = L"";
    if (U.photo_item < 0) return;
    it = &mc_lib.item[U.photo_item];
    if (photo_loaded != U.photo_item) {
        photo_ok = ak_image_load(&photo_full, it->path);
        photo_loaded = U.photo_item;
    }
    draw_backdrop(cv, U.photo_item);
    if (photo_ok) {
        int bw = U.w - S(120), bh = U.h - S(150), w = photo_full.w, h = photo_full.h;
        if (w > bw) { h = (int)((int64_t)h * bw / w); w = bw; }
        if (h > bh) { w = (int)((int64_t)w * bh / h); h = bh; }
        d = target(cv);
        mc_glow(&d, (U.w - w) / 2, S(46) + (bh - h) / 2, w, h, S(10), S(18), 0x000000, 190);
        mc_scale_image(&photo_full, &d, (U.w - w) / 2, S(46) + (bh - h) / 2, w, h);
    } else
        text(cv, 0, U.h / 2 - S(20), U.w, S(40), L"이 사진은 열 수 없습니다", S(22), 1, WHITE, DT_CENTER);
    ak_copy(line, 200, it->title);
    if (photo_ok) {
        ak_cat(line, 200, L"   ");
        ak_cat_u(line, 200, (unsigned)photo_full.w, 1);
        ak_cat(line, 200, L" × ");
        ak_cat_u(line, 200, (unsigned)photo_full.h, 1);
    }
    if (it->favourite) ak_cat(line, 200, L"   ★");
    if (U.slideshow) ak_cat(line, 200, L"   슬라이드 쇼");
    text(cv, S(53), U.h - S(50), U.w / 2 - S(60), S(26), line, S(15), 1, WHITE, DT_LEFT);
    draw_hints(cv, U.pad ? pad : keys, 4);
}

/* ---------------------------------------------------------------- guide */

static void guide_row(ak_canvas *cv, int row, int x, int y, int w, int h, const WCHAR *title, const WCHAR *sub)
{
    mc_surface d = target(cv);
    if (U.guide_row == row) {
        mc_fill_round(&d, x, y, w, h, S(12), WHITE, 34);
        mc_stroke_round(&d, x, y, w, h, S(12), S(2), ACCENT, 255);
    }
    text(cv, x + S(18), y + (sub ? S(8) : 0), w - S(36), sub ? S(22) : h, title, S(16), 1,
         row == GR_SHUTDOWN && U.guide_confirm ? 0xFF8A80 : WHITE, DT_LEFT);
    if (sub) text(cv, x + S(18), y + S(31), w - S(36), S(18), sub, S(12), 0, MUTED, DT_LEFT);
    hit(x, y, w, h, ACT_GUIDE_ROW, row);
}

static void draw_guide(ak_canvas *cv)
{
    static const WCHAR *const week[7] = {L"일요일", L"월요일", L"화요일", L"수요일", L"목요일", L"금요일", L"토요일"};
    static const hint keys[] = {{L"Enter", L"선택", 0}, {L"Esc", L"닫기", ACT_BACK}};
    static const hint pad[] = {{L"A", L"선택", 0}, {L"B", L"닫기", ACT_BACK}};
    int pw = S(420), x = U.w - pw, y = S(30), i, muted = 0, volume;
    int rx = x + S(24), rw = pw - S(48);
    SYSTEMTIME t;
    MEMORYSTATUSEX mem;
    mc_surface d = target(cv);
    WCHAR line[200], sub[200];
    const WCHAR *device = mc_audio_device();

    mc_fill_round(&d, 0, 0, x, U.h, 0, 0x000000, 120);
    U.hits = 0;                                        /* the screen behind is not clickable */
    hit(0, 0, x, U.h, ACT_BACK, 0);
    mc_frost(&d, x + S(8), S(8), pw - S(16), U.h - S(16), S(SHZ_RADIUS_PANEL), SHZ_DARK_GLASS_PANEL, SHZ_DARK_GLASS_PANEL_ALPHA);
    hit(x, 0, pw, U.h, ACT_PANEL, 0);

    clock_text(line, 200);
    text(cv, rx, y, rw, S(52), line, S(46), 0, WHITE, DT_LEFT);
    GetLocalTime(&t);
    line[0] = 0;
    ak_cat_u(line, 200, t.wMonth, 1); ak_cat(line, 200, L"월 ");
    ak_cat_u(line, 200, t.wDay, 1); ak_cat(line, 200, L"일 ");
    ak_cat(line, 200, week[t.wDayOfWeek % 7]);
    text(cv, rx, y + S(54), rw, S(20), line, S(14), 0, MUTED, DT_LEFT);

    y += S(86);
    mem.dwLength = sizeof mem;
    ZeroMemory((char *)&mem + sizeof mem.dwLength, sizeof mem - sizeof mem.dwLength);
    GlobalMemoryStatusEx(&mem);
    d = target(cv);
    for (i = 0; i < 2; ++i) mc_fill_round(&d, rx + i * (rw / 2 + S(4)), y, rw / 2 - S(4), S(48), S(10), WHITE, 24);
    line[0] = 0;
    ak_cat_size(line, 200, mem.ullTotalPhys - mem.ullAvailPhys);
    ak_copy(sub, 200, L"메모리 / ");
    ak_cat_size(sub, 200, mem.ullTotalPhys);
    text(cv, rx, y + S(5), rw / 2 - S(4), S(22), line, S(15), 1, WHITE, DT_CENTER);
    text(cv, rx, y + S(27), rw / 2 - S(4), S(16), sub, S(11), 0, MUTED, DT_CENTER);
    line[0] = 0;
    ak_cat_u(line, 200, (unsigned)U.w, 1); ak_cat(line, 200, L" × "); ak_cat_u(line, 200, (unsigned)U.h, 1);
    text(cv, rx + rw / 2 + S(4), y + S(5), rw / 2 - S(4), S(22), line, S(15), 1, WHITE, DT_CENTER);
    text(cv, rx + rw / 2 + S(4), y + S(27), rw / 2 - S(4), S(16), L"화면", S(11), 0, MUTED, DT_CENTER);

    y += S(62);
    line[0] = 0;
    if (U.notices) ak_cat(line, 200, U.notice[0]);
    else ak_cat(line, 200, L"새 알림이 없습니다");
    guide_row(cv, GR_NOTICES, rx, y, rw, S(56), L"알림", line);
    y += S(62);

    volume = mc_volume_get(&muted);
    if (volume < 0)
        guide_row(cv, GR_VOLUME, rx, y, rw, S(56), L"음량", L"오디오 장치가 없습니다");
    else {
        int bw, bx;
        guide_row(cv, GR_VOLUME, rx, y, rw, S(56), muted ? L"음량 (음소거)" : L"음량", NULL);
        bx = rx + S(132);
        bw = rw - S(132) - S(66);
        d = target(cv);
        mc_fill_round(&d, bx, y + S(25), bw, S(6), S(3), WHITE, 50);
        mc_fill_round(&d, bx, y + S(25), bw * volume / 100, S(6), S(3), muted ? FAINT : ACCENT, 255);
        line[0] = 0;
        ak_cat_u(line, 200, (unsigned)volume, 1);
        ak_cat(line, 200, L"%");
        text(cv, rx + rw - S(60), y, S(44), S(56), line, S(13), 0, MUTED, DT_RIGHT);
        hit(bx - S(6), y + S(10), bw + S(12), S(36), ACT_VOLUME_BAR, 0);
    }
    y += S(62);
    guide_row(cv, GR_OUTPUT, rx, y, rw, S(56), L"출력 장치", device ? device : L"없음");
    y += S(62);
    if (mc_player_state() != MC_PLAY_STOPPED && U.player_item >= 0) {
        ak_copy(sub, 200, mc_player_state() == MC_PLAY_PAUSED ? L"일시정지 · " : L"재생 중 · ");
        ak_cat(sub, 200, mc_lib.item[U.player_item].title);
    } else
        ak_copy(sub, 200, L"재생 중인 음악이 없습니다");
    guide_row(cv, GR_PLAYING, rx, y, rw, S(56), L"지금 재생", sub);
    y += S(70);
    d = target(cv);
    mc_fill_round(&d, rx, y - S(6), rw, 1, 0, WHITE, 40);
    guide_row(cv, GR_DESKTOP, rx, y, rw, S(44), L"데스크톱으로 돌아가기", NULL);
    y += S(48);
    guide_row(cv, GR_RESTART, rx, y, rw, S(44),
              !(U.guide_confirm && U.guide_row == GR_RESTART) ? L"다시 시작"
              : U.pad ? L"다시 시작: A를 한 번 더" : L"다시 시작: Enter를 한 번 더", NULL);
    y += S(48);
    guide_row(cv, GR_SHUTDOWN, rx, y, rw, S(44),
              !(U.guide_confirm && U.guide_row == GR_SHUTDOWN) ? L"컴퓨터 끄기"
              : U.pad ? L"컴퓨터 끄기: A를 한 번 더" : L"컴퓨터 끄기: Enter를 한 번 더", NULL);
    draw_hints(cv, U.pad ? pad : keys, 2);
}

/* ---------------------------------------------------------------- frame */

int mc_painting_needs_frames(void)
{
    return fading || GetTickCount() - U.anim_start < ANIM_MS;
}

void mc_paint(ak_canvas *cv)
{
    static const hint home[] = {{L"Enter", L"열기", ACT_OPEN}, {L"F", L"즐겨찾기", ACT_FAV}, {L"G", L"메뉴", ACT_GUIDE},
                                {L"Esc", L"나가기", ACT_BACK}};
    static const hint lib[] = {{L"Enter", L"열기", ACT_OPEN}, {L"F", L"즐겨찾기", ACT_FAV}, {L"F5", L"새로 고침", 0},
                               {L"G", L"메뉴", ACT_GUIDE}, {L"Esc", L"홈", ACT_BACK}};
    static const hint games[] = {{L"Enter", L"플레이", ACT_OPEN}, {L"F", L"즐겨찾기", ACT_FAV}, {L"V", L"창 모드", ACT_WINDOWED},
                                 {L"A", L"게임 추가", 0}, {L"G", L"메뉴", ACT_GUIDE}, {L"Esc", L"홈", ACT_BACK}};
    static const hint pad_home[] = {{L"A", L"열기", ACT_OPEN}, {L"Y", L"즐겨찾기", ACT_FAV}, {L"Start", L"메뉴", ACT_GUIDE},
                                    {L"B", L"나가기", ACT_BACK}};
    static const hint pad_lib[] = {{L"A", L"열기", ACT_OPEN}, {L"Y", L"즐겨찾기", ACT_FAV}, {L"Start", L"메뉴", ACT_GUIDE},
                                   {L"B", L"홈", ACT_BACK}};
    static const hint pad_games[] = {{L"A", L"플레이", ACT_OPEN}, {L"Y", L"즐겨찾기", ACT_FAV}, {L"X", L"필터", 0},
                                     {L"Start", L"메뉴", ACT_GUIDE}, {L"B", L"홈", ACT_BACK}};
    U.hits = 0;
    if (U.overlay == OV_PHOTO) { draw_photo(cv); draw_toast(cv); return; }
    if (U.overlay == OV_PLAYER) { draw_player(cv); draw_toast(cv); return; }
    draw_backdrop(cv, mc_current());
    draw_top(cv);
    if (U.tab == TAB_GAME) draw_games(cv);
    else if (!U.count) draw_empty(cv);
    else if (U.tab == TAB_HOME) draw_shelf(cv);
    else draw_grid(cv);
    if (U.tab == TAB_HOME) draw_hints(cv, U.pad ? pad_home : home, 4);
    else if (U.tab == TAB_GAME) draw_hints(cv, U.pad ? pad_games : games, U.pad ? 5 : 6);
    else if (U.pad) draw_hints(cv, pad_lib, 4);
    else draw_hints(cv, lib, 5);
    draw_capsule(cv);
    draw_toast(cv);
    if (U.overlay == OV_GUIDE) draw_guide(cv);
}
