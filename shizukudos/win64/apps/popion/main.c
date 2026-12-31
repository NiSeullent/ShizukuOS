/* SPDX-License-Identifier: GPL-2.0-only
 * Popion: six original games, the machine's game library, records and achievements in one window.
 * Command line: POPION.EXE [--play prism|star|orbit|jelly|neon|beat]. */
#include <windows.h>
#include "gfx.h"
#include "views.h"
#include "audio.h"
#include "save_core.h"
#include "synth_core.h"
#include "shzgames.h"

#define SELF_PATH L"C:\\SHZ\\SYS64\\POPION.EXE"
#define SIDE 176.0f

enum { SCR_HUB, SCR_DETAIL, SCR_READY, SCR_PLAY, SCR_PAUSE, SCR_RESULT };
enum { TAB_HOME, TAB_LIBRARY, TAB_RECORDS, TAB_AWARDS, TAB_SETTINGS, TABS };

enum {
    ID_TAB = 1, ID_CARD = 100, ID_RUN = 200, ID_FAV = 300, ID_DEL = 400,
    ID_EASY = 10, ID_NORMAL = 11, ID_HARD = 12, ID_START = 13, ID_BACK = 14,
    ID_RESUME = 20, ID_RESTART = 21, ID_QUIT = 22, ID_PAUSE = 23,
    ID_MUSIC_LESS = 40, ID_MUSIC_MORE = 41, ID_SFX_LESS = 42, ID_SFX_MORE = 43, ID_SHAKE = 44, ID_FULL = 45,
    ID_RESET = 46, ID_RESET_YES = 47,
    ID_ADD = 50, ID_PREV = 51, ID_NEXT = 52
};

typedef struct game_info { const WCHAR *title, *tagline, *help; uint32_t tone; } game_info;
static const game_info info[PG_GAMES] = {
    {L"프리즘 브레이커", L"유리 프리즘을 부수는 공과 패들",
     L"마우스나 방향키로 패들을 움직이고, 클릭이나 스페이스로 공을 쏩니다. 떨어지는 캡슐은 패들로 받으세요.", 0x7C3AED},
    {L"별무리 수비대", L"밀려오는 별무리를 막는 슈팅",
     L"방향키나 마우스로 움직입니다. 사격은 자동이고, 스페이스나 오른쪽 클릭은 폭탄입니다. 다섯 번째마다 거대한 적이 옵니다.", 0x1D4ED8},
    {L"궤도 도약", L"버튼 하나로 행성에서 행성으로",
     L"클릭이나 스페이스를 누르면 궤도를 벗어나 날아갑니다. 다음 행성의 중력에 잡히세요. 아래에서 어둠이 차오릅니다.", 0x0891B2},
    {L"젤리 연쇄", L"젤리를 바꿔 세 개 이상 잇는 퍼즐",
     L"이웃한 젤리를 끌거나 차례로 눌러 바꿉니다. 키보드는 방향키로 옮기고 스페이스로 고릅니다. 이동 횟수 안에 목표를 넘기세요.", 0xDB2777},
    {L"네온 러너", L"밤의 도시를 달리는 끝없는 질주",
     L"스페이스, 위, 화면 위쪽 누르기로 점프하고 공중에서 한 번 더 뜁니다. 아래쪽을 누르면 미끄러집니다.", 0x0D9488},
    {L"비트 레인", L"직접 합성한 음악에 맞추는 리듬 게임",
     L"음표가 선에 닿을 때 D F J K 또는 방향키, 혹은 그 줄을 누릅니다. 난이도마다 곡이 다릅니다.", 0xEA580C},
};

static const struct { const WCHAR *name, *how; } goal_text[SV_GOALS] = {
    {L"첫 관문", L"프리즘: 스테이지 1 통과"}, {L"유리 장인", L"프리즘: 5,000점"}, {L"끊기지 않는 빛", L"프리즘: 20콤보"},
    {L"거인 사냥", L"별무리: 첫 보스 격파"}, {L"별의 방패", L"별무리: 10,000점"}, {L"정밀 사격", L"별무리: 40연속 격추"},
    {L"중력 항해사", L"궤도: 25번 연속 도약"}, {L"먼 우주", L"궤도: 800점"},
    {L"연쇄 반응", L"젤리: 4연쇄"}, {L"젤리 요리사", L"젤리: 스테이지 3"},
    {L"밤의 주자", L"네온: 1,000점"}, {L"동전 수집가", L"네온: 코인 50개 연속"},
    {L"첫 무대", L"비트: 곡 끝까지 연주"}, {L"백 콤보", L"비트: 100콤보"}, {L"칼박", L"비트: 정확도 95% 완주"},
    {L"다 해 봄", L"여섯 게임 모두 플레이"}, {L"단골", L"50판 플레이"}, {L"한 시간", L"합계 60분 플레이"},
};

static HWND wnd;
static sv_data sv;
static shzg_library lib;
static int screen = SCR_HUB, tab = TAB_HOME, game = -1, page, fullscreen, launched_direct, confirm_reset;
static pg_input in;
static pg_events events;
static float seconds, toast_t, mouse_x, mouse_y;
static WCHAR toast_text[96];
static int result_rank = -1, result_goals[6], result_goal_count, result_score;
static double play_seconds;
static DWORD dirty = 1;
static HANDLE child;
static int child_index = -1;
static ULONGLONG child_since;
static WINDOWPLACEMENT placement;

/* ---------------------------------------------------------------- buttons */

typedef struct button { float x, y, w, h; int id; } button;
#define BUTTONS 96
static button btn[BUTTONS];
static int buttons, hot, focus, down;

static void add_button(float x, float y, float w, float h, int id)
{
    if (buttons < BUTTONS) {
        button *b = &btn[buttons++];
        b->x = x; b->y = y; b->w = w; b->h = h; b->id = id;
    }
}

static int hit(float x, float y)
{
    int i;
    for (i = buttons - 1; i >= 0; --i)
        if (x >= btn[i].x && x < btn[i].x + btn[i].w && y >= btn[i].y && y < btn[i].y + btn[i].h) return btn[i].id;
    return 0;
}

/* Arrow keys and a gamepad move the focus to the nearest button that way. */
static void move_focus(int dx, int dy)
{
    int i, at = -1, best = -1;
    float best_cost = 1e9f;
    for (i = 0; i < buttons; ++i)
        if (btn[i].id == focus) { at = i; break; }
    if (at < 0) {
        if (buttons) focus = btn[0].id;
        return;
    }
    for (i = 0; i < buttons; ++i) {
        float ex = btn[i].x + btn[i].w / 2 - (btn[at].x + btn[at].w / 2);
        float ey = btn[i].y + btn[i].h / 2 - (btn[at].y + btn[at].h / 2);
        float along = ex * dx + ey * dy, across = pg_abs(ex * dy) + pg_abs(ey * dx);
        if (i == at || along <= 1) continue;
        if (along + across * 3 < best_cost) { best_cost = along + across * 3; best = i; }
    }
    if (best >= 0) focus = btn[best].id;
}

/* A rounded button with a label; style 0 quiet, 1 main, 2 chosen. */
static void draw_button(float x, float y, float w, float h, int id, const WCHAR *label, int style, int size)
{
    uint32_t face = style == 1 ? 0x6D5DF6 : style == 2 ? 0x3B3670 : 0x232A45;
    int lit = hot == id || focus == id;
    add_button(x, y, w, h, id);
    if (lit) face = style == 1 ? 0x8477FF : 0x343D63;
    gx_rect(x, y, w, h, h / 2 > 14 ? 14 : h / 2, face, 1);
    if (focus == id) gx_frame(x - 3, y - 3, w + 6, h + 6, 16, 2.5f, 0xFDE047, 1);
    gx_text(x, y, w, h, label, size, GX_SEMIBOLD, 0xFFFFFF, GX_CENTER);
}

/* ---------------------------------------------------------------- text */

static void put(WCHAR *d, int cap, const WCHAR *s)
{
    int n = 0;
    while (d[n]) ++n;
    while (*s && n + 1 < cap) d[n++] = *s++;
    d[n] = 0;
}

static void put_u(WCHAR *d, int cap, uint64_t v)
{
    WCHAR t[24];
    int n = 0, i = 0;
    WCHAR r[24];
    do { t[n++] = (WCHAR)(L'0' + v % 10); v /= 10; } while (v && n < 23);
    while (n) r[i++] = t[--n];
    r[i] = 0;
    put(d, cap, r);
}

static void put_time(WCHAR *d, int cap, uint64_t s)
{
    if (s >= 3600) { put_u(d, cap, s / 3600); put(d, cap, L"시간 "); }
    if (s >= 60) { put_u(d, cap, s / 60 % 60); put(d, cap, L"분"); }
    else { put_u(d, cap, s); put(d, cap, L"초"); }
}

static void toast(const WCHAR *a, const WCHAR *b)
{
    toast_text[0] = 0;
    put(toast_text, 96, a);
    if (b) put(toast_text, 96, b);
    toast_t = 3.0f;
    dirty = 1;
}

/* ---------------------------------------------------------------- the profile */

static void save_path(WCHAR *out, const WCHAR *name)
{
    DWORD n = GetEnvironmentVariableW(L"USERPROFILE", out, MAX_PATH);
    if (!n || n + 32 >= MAX_PATH) { out[0] = L'C'; out[1] = L':'; out[2] = 0; }
    put(out, MAX_PATH, L"\\");
    put(out, MAX_PATH, name);
}

static void profile_load(void)
{
    static char text[SV_TEXT_MAX];
    WCHAR path[MAX_PATH];
    HANDLE f;
    DWORD got = 0;
    sv_default(&sv);
    save_path(path, L"Popion.sav");
    f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return;
    if (ReadFile(f, text, sizeof text, &got, NULL)) sv_parse(text, (int)got, &sv);
    CloseHandle(f);
}

/* temp file then rename, so a crash leaves the old profile */
static void profile_save(void)
{
    static char text[SV_TEXT_MAX];
    WCHAR path[MAX_PATH], temp[MAX_PATH];
    HANDLE f;
    DWORD put_bytes = 0;
    int n = sv_format(&sv, text, sizeof text), ok;
    save_path(path, L"Popion.sav");
    save_path(temp, L"Popion.sav.new");
    f = CreateFileW(temp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return;
    ok = WriteFile(f, text, (DWORD)n, &put_bytes, NULL) && put_bytes == (DWORD)n;
    if (ok) ok = FlushFileBuffers(f) != 0;
    CloseHandle(f);
    if (!ok || !MoveFileExW(temp, path, MOVEFILE_REPLACE_EXISTING)) DeleteFileW(temp);
}

static uint64_t now_filetime(void)
{
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    return (uint64_t)ft.dwHighDateTime << 32 | ft.dwLowDateTime;
}

static void award(void)
{
    int got;
    while (game >= 0 && (got = sv_award(&sv, game, vw_status(), vw_accuracy(), now_filetime())) >= 0) {
        toast(L"업적 달성: ", goal_text[got].name);
        au_fx(SY_FX_LEVEL, 0);
        if (result_goal_count < 6) result_goals[result_goal_count++] = got;
    }
}

/* ---------------------------------------------------------------- flow */

static void release_keys(void)
{
    ZeroMemory(&in, sizeof in);
    down = 0;
}

static void go(int to)
{
    screen = to;
    buttons = 0;
    focus = 0;
    hot = 0;
    confirm_reset = 0;
    release_keys();
    dirty = 1;
}

static void music_for_menu(void)
{
    if (au_song_id() != SY_SONG_MENU) au_song(SY_SONG_MENU, 1, 0);
    au_pause(0);
}

/* Books the run that is ending: once. */
static void finish_run(void)
{
    WCHAR args[32] = L"--play ";
    const pg_status *st;
    uint32_t secs;
    int i, n = 7;
    if (game < 0 || (screen != SCR_PLAY && screen != SCR_PAUSE)) return;
    st = vw_status();
    secs = (uint32_t)(play_seconds + 0.5);
    result_score = st->score;
    result_rank = sv_add_score(&sv, game, st->score, st->level, sv.difficulty, now_filetime());
    sv.game[game].seconds += secs;
    award();
    profile_save();
    for (i = 0; sv_ids[game][i]; ++i) args[n++] = (WCHAR)sv_ids[game][i];
    args[n] = 0;
    shzg_record_play(SELF_PATH, args, secs);
    play_seconds = 0;
}

static void open_detail(int g)
{
    game = g;
    go(SCR_DETAIL);
    focus = ID_START;
    music_for_menu();
}

static void ready(void)
{
    result_goal_count = 0;
    result_rank = -1;
    play_seconds = 0;
    toast_t = 0;
    vw_start(game, (uint32_t)GetTickCount() ^ (uint32_t)now_filetime(), sv.difficulty);
    au_song(-1, 0, 0);
    au_pause(0);
    go(SCR_READY);
}

static void begin(void)
{
    ++sv.game[game].plays;
    au_song(vw_song(game, sv.difficulty), game != PG_BEAT, game == PG_BEAT ? 1800 : 0);
    go(SCR_PLAY);
}

static void pause_game(void)
{
    if (screen != SCR_PLAY) return;
    au_pause(1);
    go(SCR_PAUSE);
    focus = ID_RESUME;
}

static void resume_game(void)
{
    au_pause(0);
    go(SCR_PLAY);
}

static void leave_game(void)
{
    finish_run();
    game = -1;
    tab = TAB_HOME;
    go(SCR_HUB);
    music_for_menu();
    if (launched_direct) DestroyWindow(wnd);
}

/* ---------------------------------------------------------------- the library */

static void library_refresh(void)
{
    shzg_load(&lib);
    if (page * 7 >= lib.count) page = 0;
}

static int own_game(const shzg_game *g)
{
    int i;
    if (g->r.args[0] != L'-' || !shzg_same(g->r.path, SELF_PATH)) return -1;
    for (i = 0; i < PG_GAMES; ++i) {
        const WCHAR *a = g->r.args + 7;
        int k = 0;
        while (sv_ids[i][k] && a[k] == (WCHAR)sv_ids[i][k]) ++k;
        if (!sv_ids[i][k] && !a[k]) return i;
    }
    return -1;
}

static const WCHAR *lib_title(const shzg_game *g)
{
    int own = own_game(g);
    return own >= 0 ? info[own].title : g->r.title;
}

static void run_entry(int index)
{
    int own;
    if (index < 0 || index >= lib.count) return;
    own = own_game(&lib.game[index]);
    if (own >= 0) { open_detail(own); return; }
    if (child) { toast(L"다른 게임이 실행 중입니다", 0); return; }
    au_song(-1, 0, 0);
    child = shzg_launch(&lib.game[index]);
    if (!child) { toast(L"실행하지 못했습니다: ", lib_title(&lib.game[index])); music_for_menu(); return; }
    child_index = index;
    child_since = GetTickCount64();
    toast(L"실행 중: ", lib_title(&lib.game[index]));
}

static void child_poll(void)
{
    if (!child || WaitForSingleObject(child, 0) == WAIT_TIMEOUT) return;
    CloseHandle(child);
    child = NULL;
    if (child_index >= 0 && child_index < lib.count)
        shzg_played(&lib.game[child_index], (uint32_t)((GetTickCount64() - child_since) / 1000));
    child_index = -1;
    library_refresh();
    music_for_menu();
    SetForegroundWindow(wnd);
    dirty = 1;
}

/* ---------------------------------------------------------------- screens */

static void draw_sidebar(void)
{
    static const WCHAR *const name[TABS] = {L"홈", L"라이브러리", L"기록", L"업적", L"설정"};
    int i;
    gx_rect(0, 0, SIDE, PG_H, 0, 0x0F1429, 1);
    gx_glow(48, 44, 40, 0x8B5CF6, 0.7f);
    gx_circle(48, 44, 17, 0x8B5CF6, 1);
    gx_circle(55, 37, 7, 0xFDE047, 1);
    gx_text(72, 26, 100, 36, L"Popion", 24, GX_BOLD, 0xFFFFFF, GX_LEFT);
    for (i = 0; i < TABS; ++i)
        draw_button(16, 100.0f + i * 52, SIDE - 32, 42, ID_TAB + i, name[i], tab == i ? 1 : 0, 16);
    gx_text(16, PG_H - 46, SIDE - 32, 30, au_has_device() ? L"F11 전체 화면" : L"소리 장치 없음", 12, GX_MEDIUM, 0x64748B, GX_CENTER);
}

static void draw_home(void)
{
    WCHAR t[96];
    uint64_t total = 0;
    int i;
    for (i = 0; i < PG_GAMES; ++i) total += sv.game[i].seconds;
    gx_text(200, 26, 500, 36, L"무슨 게임을 할까요?", 26, GX_BOLD, 0xFFFFFF, GX_LEFT);
    t[0] = 0;
    put(t, 96, L"지금까지 ");
    put_time(t, 96, total);
    gx_text(660, 34, 276, 24, t, 14, GX_MEDIUM, 0x94A3B8, GX_RIGHT);
    for (i = 0; i < PG_GAMES; ++i) {
        float x = 200.0f + (i % 3) * 248, y = 80.0f + (i / 3) * 226;
        int lit = hot == ID_CARD + i || focus == ID_CARD + i;
        add_button(x, y, 236, 212, ID_CARD + i);
        gx_rect(x, y, 236, 212, 16, lit ? 0x2C3458 : 0x1A2040, 1);
        vw_cover(i, x + 8, y + 8, 220, 138, lit ? seconds : 0);
        gx_text(x + 14, y + 150, 210, 28, info[i].title, 17, GX_BOLD, 0xFFFFFF, GX_LEFT);
        t[0] = 0;
        if (sv_best(&sv, i)) { put(t, 96, L"최고 "); put_u(t, 96, (uint64_t)sv_best(&sv, i)); }
        else put(t, 96, info[i].tagline);
        gx_text(x + 14, y + 178, 210, 24, t, 13, GX_MEDIUM, 0x94A3B8, GX_LEFT);
        if (focus == ID_CARD + i) gx_frame(x - 3, y - 3, 242, 218, 18, 2.5f, 0xFDE047, 1);
    }
}

static void draw_library(void)
{
    WCHAR t[96];
    int i, first = page * 7, pages = (lib.count + 6) / 7;
    gx_text(200, 20, 300, 36, L"게임 라이브러리", 24, GX_BOLD, 0xFFFFFF, GX_LEFT);
    draw_button(804, 22, 132, 34, ID_ADD, L"+ 게임 추가", 1, 14);
    for (i = 0; i < 7 && first + i < lib.count; ++i) {
        const shzg_game *g = &lib.game[first + i];
        int own = own_game(g);
        float y = 68.0f + i * 58;
        gx_rect(200, y, 736, 52, 12, 0x1A2040, 1);
        if (own >= 0) vw_cover(own, 210, y + 6, 64, 40, 0);
        else {
            gx_gradient(210, y + 6, 64, 40, 8, g->tone, 0x111827);
            if (g->icon_id) gx_icon(g->icon_id, 226, y + 10, 32);
            else {
                WCHAR one[2] = {g->r.title[0], 0};
                gx_text(210, y + 6, 64, 40, one, 20, GX_BOLD, 0xFFFFFF, GX_CENTER);
            }
        }
        gx_text(290, y + 4, 300, 24, lib_title(g), 16, GX_SEMIBOLD, 0xFFFFFF, GX_LEFT);
        t[0] = 0;
        if (g->r.seconds) { put_time(t, 96, g->r.seconds); put(t, 96, L" 플레이"); }
        else put(t, 96, g->builtin ? L"기본 게임" : L"추가한 게임");
        gx_text(290, y + 28, 300, 20, t, 12, GX_MEDIUM, 0x94A3B8, GX_LEFT);
        draw_button(724, y + 10, 40, 32, ID_FAV + i, g->r.favourite ? L"★" : L"☆", g->r.favourite ? 2 : 0, 16);
        if (!g->builtin) draw_button(668, y + 10, 48, 32, ID_DEL + i, L"제거", 0, 12);
        draw_button(776, y + 10, 148, 32, ID_RUN + i, child && child_index == first + i ? L"실행 중" : L"플레이", 1, 14);
    }
    if (pages > 1) {
        t[0] = 0;
        put_u(t, 96, (uint64_t)page + 1);
        put(t, 96, L" / ");
        put_u(t, 96, (uint64_t)pages);
        draw_button(496, 488, 44, 32, ID_PREV, L"<", 0, 14);
        gx_text(546, 488, 80, 32, t, 14, GX_MEDIUM, 0xCBD5E1, GX_CENTER);
        draw_button(632, 488, 44, 32, ID_NEXT, L">", 0, 14);
    }
}

static void draw_records(void)
{
    static const WCHAR *const level_name[PG_DIFFICULTIES] = {L"쉬움", L"보통", L"어려움"};
    WCHAR t[96];
    int i, k;
    gx_text(200, 20, 400, 36, L"최고 기록", 24, GX_BOLD, 0xFFFFFF, GX_LEFT);
    for (i = 0; i < PG_GAMES; ++i) {
        float x = 200.0f + (i % 3) * 248, y = 68.0f + (i / 3) * 232;
        const sv_game *g = &sv.game[i];
        gx_rect(x, y, 236, 222, 14, 0x1A2040, 1);
        gx_rect(x + 14, y + 14, 6, 22, 3, info[i].tone, 1);
        gx_text(x + 28, y + 10, 200, 30, info[i].title, 16, GX_BOLD, 0xFFFFFF, GX_LEFT);
        t[0] = 0;
        put_u(t, 96, g->plays);
        put(t, 96, L"판 · ");
        put_time(t, 96, g->seconds);
        gx_text(x + 14, y + 40, 210, 22, t, 12, GX_MEDIUM, 0x94A3B8, GX_LEFT);
        for (k = 0; k < g->count; ++k) {
            float yy = y + 68 + k * 29;
            t[0] = 0;
            put_u(t, 96, (uint64_t)k + 1);
            gx_text(x + 14, yy, 20, 24, t, 13, GX_BOLD, k ? 0x64748B : 0xFDE047, GX_LEFT);
            t[0] = 0;
            put_u(t, 96, (uint64_t)g->top[k].score);
            gx_text(x + 36, yy, 110, 24, t, 15, GX_SEMIBOLD, 0xFFFFFF, GX_LEFT);
            gx_text(x + 146, yy, 76, 24, level_name[g->top[k].difficulty], 12, GX_MEDIUM, 0x94A3B8, GX_RIGHT);
        }
        if (!g->count) gx_text(x + 14, y + 100, 208, 40, L"아직 기록이 없습니다", 13, GX_MEDIUM, 0x64748B, GX_CENTER);
    }
}

static void draw_awards(void)
{
    WCHAR t[64];
    int i, have = 0;
    for (i = 0; i < SV_GOALS; ++i) have += sv.earned[i] != 0;
    gx_text(200, 20, 300, 36, L"업적", 24, GX_BOLD, 0xFFFFFF, GX_LEFT);
    t[0] = 0;
    put_u(t, 64, (uint64_t)have);
    put(t, 64, L" / ");
    put_u(t, 64, SV_GOALS);
    gx_text(736, 26, 200, 28, t, 16, GX_SEMIBOLD, 0xFDE047, GX_RIGHT);
    for (i = 0; i < SV_GOALS; ++i) {
        float x = 200.0f + (i % 3) * 248, y = 66.0f + (i / 3) * 76;
        int done = sv.earned[i] != 0;
        gx_rect(x, y, 236, 68, 12, done ? 0x2E2A5C : 0x161B35, 1);
        gx_circle(x + 30, y + 34, 16, done ? 0xFDE047 : 0x334155, 1);
        if (done) {
            gx_line(x + 23, y + 34, x + 28, y + 40, 3.5f, 0x422006, 1);
            gx_line(x + 28, y + 40, x + 38, y + 28, 3.5f, 0x422006, 1);
        }
        gx_text(x + 56, y + 10, 172, 26, goal_text[i].name, 15, GX_BOLD, done ? 0xFFFFFF : 0x94A3B8, GX_LEFT);
        gx_text(x + 56, y + 38, 172, 22, goal_text[i].how, 12, GX_MEDIUM, done ? 0xC7D2FE : 0x64748B, GX_LEFT);
    }
}

static void setting_row(float y, const WCHAR *name, int value, int less, int more)
{
    WCHAR t[16] = L"";
    gx_rect(200, y, 736, 56, 12, 0x1A2040, 1);
    gx_text(220, y, 240, 56, name, 16, GX_SEMIBOLD, 0xFFFFFF, GX_LEFT);
    draw_button(660, y + 11, 44, 34, less, L"-", 0, 18);
    gx_rect(500, y + 25, 144, 6, 3, 0x334155, 1);
    gx_rect(500, y + 25, 1.44f * value, 6, 3, 0x8B5CF6, 1);
    put_u(t, 16, (uint64_t)value);
    gx_text(712, y, 156, 56, t, 16, GX_BOLD, 0xFFFFFF, GX_CENTER);
    draw_button(876, y + 11, 44, 34, more, L"+", 0, 18);
}

static void toggle_row(float y, const WCHAR *name, int on, int id)
{
    gx_rect(200, y, 736, 56, 12, 0x1A2040, 1);
    gx_text(220, y, 400, 56, name, 16, GX_SEMIBOLD, 0xFFFFFF, GX_LEFT);
    draw_button(820, y + 11, 100, 34, id, on ? L"켜짐" : L"꺼짐", on ? 1 : 0, 14);
}

static void draw_settings(void)
{
    gx_text(200, 20, 300, 36, L"설정", 24, GX_BOLD, 0xFFFFFF, GX_LEFT);
    setting_row(72, L"음악 크기", sv.music, ID_MUSIC_LESS, ID_MUSIC_MORE);
    setting_row(136, L"효과음 크기", sv.sfx, ID_SFX_LESS, ID_SFX_MORE);
    toggle_row(200, L"화면 흔들림", sv.shake, ID_SHAKE);
    toggle_row(264, L"전체 화면", fullscreen, ID_FULL);
    gx_rect(200, 340, 736, 88, 12, 0x1A2040, 1);
    gx_text(220, 348, 460, 30, L"기록과 업적 지우기", 16, GX_SEMIBOLD, 0xFFFFFF, GX_LEFT);
    gx_text(220, 380, 520, 40, confirm_reset ? L"정말 지울까요? 되돌릴 수 없습니다." : L"점수, 플레이 시간, 업적이 처음 상태가 됩니다.",
            13, GX_MEDIUM, confirm_reset ? 0xFCA5A5 : 0x94A3B8, GX_LEFT);
    draw_button(780, 366, 140, 36, confirm_reset ? ID_RESET_YES : ID_RESET, confirm_reset ? L"네, 지웁니다" : L"지우기", 0, 14);
}

static void draw_detail(void)
{
    static const WCHAR *const level_name[PG_DIFFICULTIES] = {L"쉬움", L"보통", L"어려움"};
    WCHAR t[64] = L"";
    int i;
    gx_gradient(0, 0, PG_W, PG_H, 0, 0x151A36, 0x0B0F1E);
    vw_cover(game, 56, 96, 420, 280, seconds);
    gx_text(516, 92, 400, 46, info[game].title, 34, GX_BOLD, 0xFFFFFF, GX_LEFT);
    gx_text(516, 142, 400, 26, info[game].tagline, 16, GX_MEDIUM, 0xA5B4FC, GX_LEFT);
    gx_text(516, 184, 390, 96, info[game].help, 15, GX_REGULAR, 0xCBD5E1, GX_LEFT | GX_WRAP);
    if (sv_best(&sv, game)) { put(t, 64, L"최고 기록 "); put_u(t, 64, (uint64_t)sv_best(&sv, game)); }
    else put(t, 64, L"첫 도전");
    gx_text(516, 292, 400, 28, t, 16, GX_SEMIBOLD, 0xFDE047, GX_LEFT);
    for (i = 0; i < PG_DIFFICULTIES; ++i)
        draw_button(516.0f + i * 128, 336, 118, 40, ID_EASY + i, level_name[i], sv.difficulty == i ? 2 : 0, 15);
    gx_frame(516.0f + sv.difficulty * 128, 336, 118, 40, 14, 2, 0x8B5CF6, 1);
    draw_button(516, 396, 374, 52, ID_START, L"시작", 1, 19);
    draw_button(56, 34, 100, 34, ID_BACK, L"< 뒤로", 0, 14);
}

static void veil(const WCHAR *title, uint32_t color)
{
    gx_rect(0, 0, PG_W, PG_H, 0, 0x05060F, 0.72f);
    gx_text(0, 96, PG_W, 60, title, 40, GX_BOLD, color, GX_CENTER);
}

static void draw_result(void)
{
    const pg_status *st = vw_status();
    WCHAR t[96] = L"";
    int i;
    float y;
    veil(st->won ? L"연주 완료!" : L"게임 끝", st->won ? 0x67E8F9 : 0xFCA5A5);
    put_u(t, 96, (uint64_t)result_score);
    gx_text(0, 164, PG_W, 70, t, 56, GX_BOLD, 0xFFFFFF, GX_CENTER);
    t[0] = 0;
    if (result_rank == 0) put(t, 96, L"새 최고 기록!");
    else if (result_rank > 0) { put_u(t, 96, (uint64_t)result_rank + 1); put(t, 96, L"위 기록"); }
    gx_text(0, 238, PG_W, 28, t, 18, GX_SEMIBOLD, 0xFDE047, GX_CENTER);
    if (game == PG_BEAT) {
        t[0] = 0;
        put(t, 96, L"정확도 ");
        put_u(t, 96, (uint64_t)vw_accuracy());
        put(t, 96, L"%  ·  최대 콤보 ");
        put_u(t, 96, (uint64_t)st->best_combo);
        gx_text(0, 268, PG_W, 26, t, 15, GX_MEDIUM, 0xC7D2FE, GX_CENTER);
    }
    y = 300;
    for (i = 0; i < result_goal_count && i < 3; ++i, y += 24) {
        t[0] = 0;
        put(t, 96, L"업적 달성 · ");
        put(t, 96, goal_text[result_goals[i]].name);
        gx_text(0, y, PG_W, 24, t, 14, GX_SEMIBOLD, 0x86EFAC, GX_CENTER);
    }
    draw_button(300, 392, 170, 46, ID_RESTART, L"다시 하기", 1, 17);
    draw_button(490, 392, 170, 46, ID_QUIT, launched_direct ? L"닫기" : L"게임 목록", 0, 17);
}

static void paint(HDC dc, int w, int h)
{
    if (!gx_begin(w, h)) return;
    buttons = 0;
    if (screen == SCR_HUB) {
        gx_clear(0x0B0F1E);
        if (tab == TAB_HOME) draw_home();
        else if (tab == TAB_LIBRARY) draw_library();
        else if (tab == TAB_RECORDS) draw_records();
        else if (tab == TAB_AWARDS) draw_awards();
        else draw_settings();
        draw_sidebar();
    } else if (screen == SCR_DETAIL) {
        draw_detail();
    } else {
        vw_draw(seconds, sv.shake && screen == SCR_PLAY);
        if (screen == SCR_PLAY) {
            float x = 682;
            add_button(x, 7, 40, 30, ID_PAUSE);
            gx_rect(x, 7, 40, 30, 10, 0xFFFFFF, hot == ID_PAUSE ? 0.28f : 0.12f);
            gx_rect(x + 14, 14, 4, 16, 2, 0xFFFFFF, 0.9f);
            gx_rect(x + 22, 14, 4, 16, 2, 0xFFFFFF, 0.9f);
        } else if (screen == SCR_READY) {
            veil(info[game].title, 0xFFFFFF);
            gx_text(100, 176, PG_W - 200, 80, info[game].help, 17, GX_MEDIUM, 0xCBD5E1, GX_CENTER | GX_WRAP);
            draw_button(380, 300, 200, 52, ID_START, L"준비됐어요", 1, 18);
            draw_button(430, 368, 100, 36, ID_QUIT, L"뒤로", 0, 14);
        } else if (screen == SCR_PAUSE) {
            veil(L"잠시 멈춤", 0xFFFFFF);
            draw_button(380, 200, 200, 48, ID_RESUME, L"계속하기", 1, 17);
            draw_button(380, 260, 200, 48, ID_RESTART, L"다시 시작", 0, 17);
            draw_button(380, 320, 200, 48, ID_QUIT, L"그만하기", 0, 17);
        } else
            draw_result();
    }
    if (toast_t > 0) {
        gx_rect(PG_W / 2 - 190, 50, 380, 38, 19, 0x312E81, 0.95f);
        gx_text(PG_W / 2 - 180, 50, 360, 38, toast_text, 15, GX_SEMIBOLD, 0xFDE047, GX_CENTER);
    }
    gx_end(dc);
}

/* ---------------------------------------------------------------- actions */

static void set_fullscreen(int on)
{
    if (on == fullscreen) return;
    fullscreen = on;
    if (on) {
        placement.length = sizeof placement;
        GetWindowPlacement(wnd, &placement);
        SetWindowLongPtrW(wnd, GWL_STYLE, WS_POPUP | WS_VISIBLE);
        SetWindowPos(wnd, HWND_TOP, 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN), SWP_FRAMECHANGED);
    } else {
        /* hidden while the frame comes back: resizing it in place leaves the full-screen picture in its borders */
        ShowWindow(wnd, SW_HIDE);
        SetWindowLongPtrW(wnd, GWL_STYLE, WS_OVERLAPPEDWINDOW);
        SetWindowPlacement(wnd, &placement);
        SetWindowPos(wnd, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED);
        ShowWindow(wnd, SW_SHOW);
    }
    dirty = 1;
}

static void volumes(void)
{
    au_volume(sv.music, sv.sfx);
    profile_save();
}

static int step10(int v, int d)
{
    v += d;
    return v < 0 ? 0 : v > 100 ? 100 : v;
}

static void act(int id)
{
    if (!id) return;
    dirty = 1;
    if (id != ID_PAUSE && id != ID_START) au_fx(SY_FX_CLICK, 0);
    if (id >= ID_TAB && id < ID_TAB + TABS) {
        tab = id - ID_TAB;
        confirm_reset = 0;
        if (tab == TAB_LIBRARY) library_refresh();
    } else if (id >= ID_CARD && id < ID_CARD + PG_GAMES) open_detail(id - ID_CARD);
    else if (id >= ID_RUN && id < ID_RUN + 7) run_entry(page * 7 + id - ID_RUN);
    else if (id >= ID_FAV && id < ID_FAV + 7) {
        int i = page * 7 + id - ID_FAV;
        if (i < lib.count) { lib.game[i].r.favourite = !lib.game[i].r.favourite; shzg_save(&lib.game[i]); }
    } else if (id >= ID_DEL && id < ID_DEL + 7) {
        int i = page * 7 + id - ID_DEL;
        if (i < lib.count && !lib.game[i].builtin && !child) {
            shzg_remove(&lib.game[i]);
            library_refresh();
        }
    } else
        switch (id) {
        case ID_EASY: case ID_NORMAL: case ID_HARD: sv.difficulty = id - ID_EASY; profile_save(); break;
        case ID_START:
            if (screen == SCR_DETAIL) ready();
            else if (screen == SCR_READY) begin();
            break;
        case ID_BACK: go(SCR_HUB); break;
        case ID_PAUSE: pause_game(); break;
        case ID_RESUME: resume_game(); break;
        case ID_RESTART: finish_run(); ready(); break;
        case ID_QUIT:
            if (screen == SCR_PAUSE || screen == SCR_PLAY) leave_game();
            else if (launched_direct) DestroyWindow(wnd);
            else { game = -1; go(SCR_HUB); music_for_menu(); }
            break;
        case ID_MUSIC_LESS: sv.music = step10(sv.music, -10); volumes(); break;
        case ID_MUSIC_MORE: sv.music = step10(sv.music, 10); volumes(); break;
        case ID_SFX_LESS: sv.sfx = step10(sv.sfx, -10); volumes(); break;
        case ID_SFX_MORE: sv.sfx = step10(sv.sfx, 10); volumes(); break;
        case ID_SHAKE: sv.shake = !sv.shake; profile_save(); break;
        case ID_FULL: set_fullscreen(!fullscreen); sv.fullscreen = fullscreen; profile_save(); break;
        case ID_RESET: confirm_reset = 1; break;
        case ID_RESET_YES: {
            sv_data fresh;
            sv_default(&fresh);
            fresh.music = sv.music;
            fresh.sfx = sv.sfx;
            fresh.shake = sv.shake;
            fresh.difficulty = sv.difficulty;
            fresh.fullscreen = sv.fullscreen;
            sv = fresh;
            profile_save();
            confirm_reset = 0;
            toast(L"기록을 지웠습니다", 0);
            break;
        }
        case ID_ADD: {
            WCHAR path[MAX_PATH] = L"";
            if (gx_pick_program(wnd, path, MAX_PATH)) {
                if (shzg_add(path)) { library_refresh(); toast(L"게임을 추가했습니다", 0); }
                else toast(L"추가하지 못했습니다", 0);
            }
            break;
        }
        case ID_PREV: if (page > 0) --page; break;
        case ID_NEXT: if ((page + 1) * 7 < lib.count) ++page; break;
        default: break;
        }
}

/* ---------------------------------------------------------------- the step */

static void sounds(void)
{
    int i;
    const pg_status *st = vw_status();
    for (i = 0; i < events.n; ++i) {
        const pg_event *e = &events.e[i];
        switch (e->type) {
        case PG_EV_BOUNCE: au_fx(SY_FX_BOUNCE, 0); break;
        case PG_EV_BREAK: au_fx(SY_FX_BREAK, game == PG_JELLY ? e->value * 3 : st->combo); break;
        case PG_EV_POWERUP: au_fx(SY_FX_POWER, 0); break;
        case PG_EV_SHOOT: au_fx(SY_FX_SHOOT, 0); break;
        case PG_EV_EXPLODE: au_fx(SY_FX_BOOM, 0); break;
        case PG_EV_HURT: au_fx(SY_FX_HURT, 0); break;
        case PG_EV_JUMP: au_fx(SY_FX_JUMP, 0); break;
        case PG_EV_CAPTURE: au_fx(SY_FX_CAPTURE, st->combo % 13); break;
        case PG_EV_COIN: au_fx(SY_FX_COIN, 0); break;
        case PG_EV_SWAP: au_fx(SY_FX_SWAP, 0); break;
        case PG_EV_REFUSED: au_fx(SY_FX_NO, 0); break;
        case PG_EV_LEVEL:
        case PG_EV_WIN: au_fx(SY_FX_LEVEL, 0); break;
        case PG_EV_OVER: au_fx(SY_FX_OVER, 0); break;
        case PG_EV_PERFECT: au_fx(SY_FX_HIT, 0); break;
        case PG_EV_MISS: au_fx(SY_FX_MISS, 0); break;
        case PG_EV_BOSS: au_fx(SY_FX_HURT, 0); break;
        default: break;
        }
    }
}

static void step(void)
{
    if (toast_t > 0) { toast_t -= PG_DT; dirty = 1; }
    if (screen != SCR_PLAY) return;
    in.song_ms = game == PG_BEAT ? au_song_ms() : 0;
    in.px = mouse_x;
    in.py = mouse_y;
    vw_step(&in, PG_DT, &events);
    pg_input_consume(&in);
    play_seconds += PG_DT;
    sounds();
    award();
    dirty = 1;
    if (vw_status()->over) {
        finish_run();
        au_song(-1, 0, 0);
        go(SCR_RESULT);
        focus = ID_RESTART;
    }
}

/* ---------------------------------------------------------------- input */

static void key_down(WPARAM k, int repeat)
{
    int lane = k == 'D' || k == VK_LEFT ? 0 : k == 'F' || k == VK_DOWN ? 1 : k == 'J' || k == VK_UP ? 2 : k == 'K' || k == VK_RIGHT ? 3 : -1;
    if (k == VK_F11 && !repeat) { set_fullscreen(!fullscreen); return; }
    if (screen == SCR_PLAY) {
        if ((k == VK_ESCAPE || k == 'P') && !repeat) { pause_game(); return; }
        if (k == VK_LEFT || k == 'A') { in.left = 1; in.p_left |= !repeat; }
        if (k == VK_RIGHT || k == 'D') { in.right = 1; in.p_right |= !repeat; }
        if (k == VK_UP || k == 'W') { in.up = 1; in.p_up |= !repeat; }
        if (k == VK_DOWN || k == 'S') { in.down = 1; in.p_down |= !repeat; }
        if (k == VK_SPACE || k == VK_RETURN) { in.action = 1; in.p_action |= !repeat; }
        if (k == 'X' || k == VK_SHIFT) { in.alt = 1; in.p_alt |= !repeat; }
        if (lane >= 0) { in.lane_held[lane] = 1; if (!repeat) in.lane_pressed[lane] = 1; }
        return;
    }
    dirty = 1;
    if (k == VK_LEFT) move_focus(-1, 0);
    else if (k == VK_RIGHT) move_focus(1, 0);
    else if (k == VK_UP) move_focus(0, -1);
    else if (k == VK_DOWN) move_focus(0, 1);
    else if (k == VK_TAB && buttons) {
        int i, at = -1;
        for (i = 0; i < buttons; ++i)
            if (btn[i].id == focus) { at = i; break; }
        focus = btn[(at + (GetKeyState(VK_SHIFT) < 0 ? buttons - 1 : 1)) % buttons].id;
    } else if ((k == VK_RETURN || k == VK_SPACE) && !repeat) {
        if (screen == SCR_READY && !focus) begin();
        else act(focus);
    } else if ((k == VK_ESCAPE || k == VK_BACK) && !repeat) {
        if (screen == SCR_DETAIL) act(ID_BACK);
        else if (screen == SCR_PAUSE) resume_game();
        else if (screen == SCR_READY || screen == SCR_RESULT) act(ID_QUIT);
        else if (fullscreen) set_fullscreen(0);
    } else if (k == 'P' && screen == SCR_PAUSE && !repeat)
        resume_game();
}

static void key_up(WPARAM k)
{
    int lane = k == 'D' || k == VK_LEFT ? 0 : k == 'F' || k == VK_DOWN ? 1 : k == 'J' || k == VK_UP ? 2 : k == 'K' || k == VK_RIGHT ? 3 : -1;
    if (k == VK_LEFT || k == 'A') in.left = 0;
    if (k == VK_RIGHT || k == 'D') in.right = 0;
    if (k == VK_UP || k == 'W') in.up = 0;
    if (k == VK_DOWN || k == 'S') in.down = 0;
    if (k == VK_SPACE || k == VK_RETURN) in.action = 0;
    if (k == 'X' || k == VK_SHIFT) in.alt = 0;
    if (lane >= 0) in.lane_held[lane] = 0;
}

/* A gamepad, when the system has XInput: the pad presses the same keys the keyboard does. */
typedef struct pad_state { DWORD packet; WORD buttons; BYTE lt, rt; SHORT lx, ly, rx, ry; } pad_state;
typedef DWORD (WINAPI *pad_get_fn)(DWORD, pad_state *);
static pad_get_fn pad_get;
static unsigned pad_was;

static void pad_init(void)
{
    static const WCHAR *const names[2] = {L"xinput1_4.dll", L"xinput9_1_0.dll"};
    int i;
    for (i = 0; i < 2 && !pad_get; ++i) {
        HMODULE m = LoadLibraryW(names[i]);
        if (m) pad_get = (pad_get_fn)(void *)GetProcAddress(m, "XInputGetState");
    }
}

static void poll_pad(void)
{
    /* d-pad up down left right, A, B, X, Y, start */
    static const struct { unsigned bit; WPARAM play, menu; } map[] = {
        {0x0001, VK_UP, VK_UP}, {0x0002, VK_DOWN, VK_DOWN}, {0x0004, VK_LEFT, VK_LEFT}, {0x0008, VK_RIGHT, VK_RIGHT},
        {0x1000, VK_SPACE, VK_RETURN}, {0x2000, 'X', VK_ESCAPE}, {0x4000, 'X', 0}, {0x8000, 'X', 0},
        {0x0010, 'P', VK_ESCAPE},
    };
    pad_state s;
    unsigned now = 0, i;
    if (!pad_get || GetForegroundWindow() != wnd) return;
    ZeroMemory(&s, sizeof s);
    if (pad_get(0, &s) != 0) { pad_was = 0; return; }
    now = s.buttons;
    if (s.ly > 16000) now |= 0x0001;
    if (s.ly < -16000) now |= 0x0002;
    if (s.lx < -16000) now |= 0x0004;
    if (s.lx > 16000) now |= 0x0008;
    for (i = 0; i < sizeof map / sizeof map[0]; ++i) {
        WPARAM key = screen == SCR_PLAY ? map[i].play : map[i].menu;
        if ((now & map[i].bit) && !(pad_was & map[i].bit) && key) key_down(key, 0);
        else if (!(now & map[i].bit) && (pad_was & map[i].bit)) key_up(map[i].play);
    }
    pad_was = now;
}

static void pointer(LPARAM lp)
{
    gx_to_logical((short)LOWORD(lp), (short)HIWORD(lp), &mouse_x, &mouse_y);
}

static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    switch (m) {
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        RECT rc;
        HDC dc = BeginPaint(w, &ps);
        GetClientRect(w, &rc);
        if (rc.right > 0 && rc.bottom > 0) paint(dc, rc.right, rc.bottom);
        EndPaint(w, &ps);
        return 0;
    }
    case WM_SIZE:
        if (wp == SIZE_MINIMIZED) pause_game();
        dirty = 1;
        return 0;
    case WM_GETMINMAXINFO: {
        MINMAXINFO *mm = (MINMAXINFO *)lp;
        mm->ptMinTrackSize.x = 640;
        mm->ptMinTrackSize.y = 400;
        return 0;
    }
    case WM_MOUSEMOVE: {
        int over;
        pointer(lp);
        in.pointer_moved = 1;
        over = hit(mouse_x, mouse_y);
        if (screen != SCR_PLAY && over != hot) { hot = over; focus = over ? over : focus; dirty = 1; }
        else if (screen == SCR_PLAY) hot = over;
        return 0;
    }
    case WM_LBUTTONDOWN:
        pointer(lp);
        SetCapture(w);
        down = hit(mouse_x, mouse_y);
        if (screen == SCR_PLAY && !down) {
            in.pointer_down = 1;
            in.pointer_pressed = 1;
        }
        return 0;
    case WM_LBUTTONUP: {
        int was = down, over;
        pointer(lp);
        ReleaseCapture();
        down = 0;
        over = hit(mouse_x, mouse_y);
        if (screen == SCR_PLAY && in.pointer_down) {
            in.pointer_down = 0;
            in.pointer_released = 1;
        }
        if (was && was == over) act(was);
        return 0;
    }
    case WM_RBUTTONDOWN:
        if (screen == SCR_PLAY) { in.alt = 1; in.p_alt = 1; }
        return 0;
    case WM_RBUTTONUP: in.alt = 0; return 0;
    case WM_MOUSEWHEEL:
        if (screen == SCR_HUB && tab == TAB_LIBRARY) act(GET_WHEEL_DELTA_WPARAM(wp) > 0 ? ID_PREV : ID_NEXT);
        return 0;
    case WM_KEYDOWN: key_down(wp, (lp & (1 << 30)) != 0); return 0;
    case WM_KEYUP: key_up(wp); return 0;
    case WM_KILLFOCUS:
        pause_game();
        release_keys();
        return 0;
    case WM_DESTROY:
        finish_run();
        screen = SCR_HUB;
        profile_save();
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

/* ---------------------------------------------------------------- start */

/* "--play <id>": the game to open, or -1 */
static int argument_game(void)
{
    const WCHAR *s = GetCommandLineW();
    int i, k;
    for (; s && *s; ++s) {
        if (s[0] != L'-' || s[1] != L'-' || s[2] != L'p' || s[3] != L'l' || s[4] != L'a' || s[5] != L'y' || s[6] != L' ')
            continue;
        s += 7;
        while (*s == L' ') ++s;
        for (i = 0; i < PG_GAMES; ++i) {
            for (k = 0; sv_ids[i][k] && s[k] == (WCHAR)sv_ids[i][k]; ++k) {}
            if (!sv_ids[i][k] && (!s[k] || s[k] == L' ' || s[k] == L'"')) return i;
        }
        break;
    }
    return -1;
}

static HWND make_window(void)
{
    WNDCLASSEXW wc;
    RECT r = {0, 0, 960, 540};
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN), ww, wh, x, y;
    ZeroMemory(&wc, sizeof wc);
    wc.cbSize = sizeof wc;
    wc.lpfnWndProc = proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"ShzPopion";
    wc.hCursor = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
    if (!RegisterClassExW(&wc)) return NULL;
    AdjustWindowRect(&r, WS_OVERLAPPEDWINDOW, FALSE);
    ww = r.right - r.left;
    wh = r.bottom - r.top;
    if (ww > sw) ww = sw;
    if (wh > sh - 48) wh = sh - 48;
    x = (sw - ww) / 2;
    y = (sh - 48 - wh) / 2;
    return CreateWindowExW(0, wc.lpszClassName, L"Popion", WS_OVERLAPPEDWINDOW, x < 0 ? 0 : x, y < 0 ? 0 : y, ww, wh,
                           NULL, NULL, wc.hInstance, NULL);
}

int main(void)
{
    LARGE_INTEGER freq, last, now;
    double behind = 0;
    DWORD last_paint = 0;
    WCHAR env[4];
    MSG msg;
    int direct;

    profile_load();
    pad_init();
    au_start();
    au_volume(sv.music, sv.sfx);
    wnd = make_window();
    if (!wnd) { au_stop(); return 1; }
    ShowWindow(wnd, SW_SHOW);
    SetFocus(wnd);
    if (sv.fullscreen || (GetEnvironmentVariableW(SHZG_FULLSCREEN_ENV, env, 4) == 1 && env[0] == L'1'))
        set_fullscreen(1);
    direct = argument_game();
    if (direct >= 0) {
        launched_direct = 1;
        game = direct;
        ready();
        focus = ID_START;
    } else
        music_for_menu();

    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&last);
    for (;;) {
        int steps = 0;
        DWORD tick;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) goto out;
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        QueryPerformanceCounter(&now);
        behind += (double)(now.QuadPart - last.QuadPart) / (double)freq.QuadPart;
        last = now;
        if (behind > 0.12) behind = 0.12;                 /* a slow machine slows the game rather than skipping */
        while (behind >= PG_DT && steps < 6) {
            poll_pad();
            step();
            seconds += PG_DT;
            behind -= PG_DT;
            ++steps;
        }
        child_poll();
        tick = GetTickCount();
        /* menus redraw on change; cover art moves a few times a second */
        if (screen != SCR_PLAY && screen != SCR_READY && tick - last_paint >= 100 &&
            (screen == SCR_DETAIL || (screen == SCR_HUB && tab == TAB_HOME && (hot || focus))))
            dirty = 1;
        if (dirty && !IsIconic(wnd)) {
            dirty = 0;
            last_paint = tick;
            InvalidateRect(wnd, NULL, FALSE);
            UpdateWindow(wnd);
        }
        MsgWaitForMultipleObjects(0, NULL, FALSE, screen == SCR_PLAY ? 4 : 15, QS_ALLINPUT);
    }
out:
    if (child) CloseHandle(child);
    au_stop();
    gx_free();
    return (int)msg.wParam;
}
