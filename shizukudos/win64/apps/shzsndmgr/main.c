/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS 사운드 매니저 (SHZSNDMGR.EXE): volumes per program and output device, "Shizuku Sound" processing with presets
 * and a graphic equaliser, headphone correction files, and the MIDI synthesizer (try instruments on a keyboard, play
 * .mid files). SHZSNDMGR.EXE [file.mid | /effects | /correction | /synth] */
#include "appkit.h"
#include <mmsystem.h>
#include <shzsound.h>

#define W 960
#define H 640
#define SIDE 176
#define LEFT (SIDE + 20)
#define APPS_SHOWN 6

enum {
    PAGE_VOLUME = 1, PAGE_EFFECTS, PAGE_CORRECTION, PAGE_SYNTH,
    ID_MUTE = 20, ID_ENABLE, ID_UPMIX, ID_MONO, ID_SPATIAL0, ID_SPATIAL1, ID_SPATIAL2, ID_IMPORT, ID_CLEAR, ID_DRUMS,
    ID_OPEN, ID_PLAY, ID_STOP, ID_OCT_DOWN, ID_OCT_UP, ID_MIC_MUTE,
    ID_PRESET = 40, ID_OUTPUT = 60, ID_APPMUTE = 70, ID_FAMILY = 100, ID_INSTRUMENT = 120,
    /* sliders */
    SL_MASTER = 200, SL_BASS, SL_HARM, SL_TREBLE, SL_DIALOG, SL_LEVEL, SL_NIGHT, SL_AMOUNT, SL_BALANCE, SL_PREAMP,
    SL_SYNTH, SL_SEEK, SL_MIC, SL_EQ = 220, SL_APP = 240
};

static const WCHAR *const families[16] = {
    L"피아노", L"크로매틱 타악기", L"오르간", L"기타", L"베이스", L"현악기", L"앙상블", L"금관",
    L"리드", L"파이프", L"신스 리드", L"신스 패드", L"신스 효과", L"민속 악기", L"타악기", L"효과음" };

static const char *const instruments[128] = {
    "Acoustic Grand", "Bright Piano", "Electric Grand", "Honky-tonk", "Electric Piano 1", "Electric Piano 2", "Harpsichord", "Clavinet",
    "Celesta", "Glockenspiel", "Music Box", "Vibraphone", "Marimba", "Xylophone", "Tubular Bells", "Dulcimer",
    "Drawbar Organ", "Percussive Organ", "Rock Organ", "Church Organ", "Reed Organ", "Accordion", "Harmonica", "Tango Accordion",
    "Nylon Guitar", "Steel Guitar", "Jazz Guitar", "Clean Guitar", "Muted Guitar", "Overdrive", "Distortion", "Harmonics",
    "Acoustic Bass", "Finger Bass", "Picked Bass", "Fretless Bass", "Slap Bass 1", "Slap Bass 2", "Synth Bass 1", "Synth Bass 2",
    "Violin", "Viola", "Cello", "Contrabass", "Tremolo Strings", "Pizzicato", "Harp", "Timpani",
    "Strings 1", "Strings 2", "Synth Strings 1", "Synth Strings 2", "Choir Aahs", "Voice Oohs", "Synth Voice", "Orchestra Hit",
    "Trumpet", "Trombone", "Tuba", "Muted Trumpet", "French Horn", "Brass Section", "Synth Brass 1", "Synth Brass 2",
    "Soprano Sax", "Alto Sax", "Tenor Sax", "Baritone Sax", "Oboe", "English Horn", "Bassoon", "Clarinet",
    "Piccolo", "Flute", "Recorder", "Pan Flute", "Blown Bottle", "Shakuhachi", "Whistle", "Ocarina",
    "Square Lead", "Saw Lead", "Calliope", "Chiff", "Charang", "Voice Lead", "Fifths Lead", "Bass + Lead",
    "New Age Pad", "Warm Pad", "Polysynth", "Choir Pad", "Bowed Pad", "Metallic Pad", "Halo Pad", "Sweep Pad",
    "Rain", "Soundtrack", "Crystal", "Atmosphere", "Brightness", "Goblins", "Echoes", "Sci-fi",
    "Sitar", "Banjo", "Shamisen", "Koto", "Kalimba", "Bagpipe", "Fiddle", "Shanai",
    "Tinkle Bell", "Agogo", "Steel Drums", "Woodblock", "Taiko", "Melodic Tom", "Synth Drum", "Reverse Cymbal",
    "Fret Noise", "Breath Noise", "Seashore", "Bird Tweet", "Telephone", "Helicopter", "Applause", "Gunshot" };

typedef struct { int id, x, y, w, h, vertical; } slider;

static ak_canvas cv;
static ak_buttons bs;
static HWND wnd;
static int page = PAGE_VOLUME, present;
static slider sliders[48];
static int nsliders, dragging;
static DWORD last_apply;

/* model */
static uint32_t master, meter_l, meter_r;
static BOOL muted;
static uint32_t mic_level;
static BOOL mic_present, mic_muted, mic_in_use;
static shzsound_app apps[APPS_SHOWN];
static uint32_t napps;
static shzsound_output outputs[5];
static uint32_t noutputs;
static shza_fx_params fx;
static int correction_result = -2;          /* last import: bands, -1 failed, -2 none */

/* synthesizer */
static HMIDIOUT midi;
static int family, instrument, drums, synth_volume = 100, octave = 4;
static unsigned char held[128];             /* notes sounding from keys or the mouse */
static int mouse_note = -1;
static WCHAR song[MAX_PATH];
static int song_open;
static DWORD song_length, song_position;
static int song_playing;

static void text_u(WCHAR *out, int cap, const char *s)
{
    int i = 0;
    for (; s[i] && i + 1 < cap; ++i) out[i] = (WCHAR)s[i];
    out[i] = 0;
}

static void number(WCHAR *out, int cap, int v, const WCHAR *unit)
{
    out[0] = 0;
    if (v < 0) { ak_cat(out, cap, L"-"); v = -v; }
    ak_cat_u(out, cap, (unsigned)v, 1);
    ak_cat(out, cap, unit);
}

static int rounded(float v) { return (int)(v < 0 ? v - 0.5f : v + 0.5f); }

/* ---------------------------------------------------------------- model */
static void refresh(void)
{
    present = ShzSoundPresent();
    if (!present) return;
    ShzSoundGetMaster(&master, &muted);
    mic_present = ShzSoundGetMic(&mic_level, &mic_muted, &mic_in_use);
    napps = ShzSoundApps(apps, APPS_SHOWN);
    noutputs = ShzSoundOutputs(outputs, 5);
    if (dragging < SL_BASS || dragging >= SL_APP) { fx.size = sizeof fx; ShzSoundGetEffects(&fx); }
}

static void apply_effects(int now)
{
    const DWORD t = GetTickCount();
    if (!now && t - last_apply < 80) return;
    last_apply = t;
    ShzSoundSetEffects(&fx);
}

/* ---------------------------------------------------------------- synthesizer */
static void synth_open(void)
{
    if (midi || midiOutOpen(&midi, MIDI_MAPPER, 0, 0, CALLBACK_NULL) != MMSYSERR_NOERROR) return;
    midiOutShortMsg(midi, 0xc0 | instrument << 8);
    midiOutShortMsg(midi, 0xb0 | 7 << 8 | synth_volume << 16);
    midiOutShortMsg(midi, 0xb9 | 7 << 8 | synth_volume << 16);
}

static void note(int n, int on)
{
    const int channel = drums ? 9 : 0;
    if (n < 0 || n > 127 || !midi || held[n] == (unsigned char)on) return;
    held[n] = (unsigned char)on;
    midiOutShortMsg(midi, (on ? 0x90 : 0x80) | channel | n << 8 | (on ? 96u : 0u) << 16);
}

static void all_notes_off(void)
{
    int i;
    for (i = 0; i < 128; ++i) if (held[i]) note(i, 0);
    mouse_note = -1;
}

static void synth_close(void)
{
    if (!midi) return;
    all_notes_off();
    midiOutReset(midi);
    midiOutClose(midi);
    midi = 0;
}

static DWORD mci(const WCHAR *cmd) { return mciSendStringW(cmd, 0, 0, 0); }

static DWORD mci_number(const WCHAR *cmd)
{
    WCHAR out[32];
    DWORD v = 0;
    int i;
    if (mciSendStringW(cmd, out, 32, 0)) return 0;
    for (i = 0; out[i] >= '0' && out[i] <= '9'; ++i) v = v * 10 + (out[i] - '0');
    return v;
}

static void song_close(void)
{
    if (song_open) mci(L"close shzsm");
    song_open = song_playing = 0;
    song_length = song_position = 0;
}

static void song_start(const WCHAR *path)
{
    WCHAR cmd[MAX_PATH + 48];
    song_close();
    ak_copy(song, MAX_PATH, path);
    cmd[0] = 0;
    ak_cat(cmd, MAX_PATH + 48, L"open \"");
    ak_cat(cmd, MAX_PATH + 48, path);
    ak_cat(cmd, MAX_PATH + 48, L"\" type sequencer alias shzsm");
    if (mci(cmd)) { song_open = 0; MessageBoxW(wnd, L"MIDI 파일을 열지 못했습니다.", L"사운드 매니저", MB_ICONWARNING); return; }
    song_open = 1;
    song_length = mci_number(L"status shzsm length");
    song_playing = !mci(L"play shzsm");
}

static void song_poll(void)
{
    WCHAR mode[32];
    if (!song_open) return;
    song_position = mci_number(L"status shzsm position");
    if (mciSendStringW(L"status shzsm mode", mode, 32, 0)) return;
    song_playing = !lstrcmpW(mode, L"playing");
}

static void song_seek(DWORD ms)
{
    WCHAR cmd[64];
    const int was = song_playing;
    cmd[0] = 0;
    ak_cat(cmd, 64, L"seek shzsm to ");
    ak_cat_u(cmd, 64, ms, 1);
    mci(cmd);
    if (was) mci(L"play shzsm");
    song_position = ms;
}

/* ---------------------------------------------------------------- drawing */
static void label(int x, int y, int w, const WCHAR *s, int px, uint32_t rgb) { ak_text(&cv, x, y, w, px + 8, s, px, AK_REGULAR, rgb, DT_LEFT | DT_END_ELLIPSIS); }

static void draw_slider(int id, int x, int y, int w, int h, float v, int vertical)
{
    slider *s;
    if (v < 0) v = 0;
    if (v > 1) v = 1;
    if (nsliders < (int)(sizeof sliders / sizeof sliders[0])) {
        s = &sliders[nsliders++];
        s->id = id; s->x = x; s->y = y; s->w = w; s->h = h; s->vertical = vertical;
    }
    if (vertical) {
        const int cx = x + w / 2, ky = y + 8 + (int)((1 - v) * (h - 16));
        ak_rect(&cv, cx - 2, y + 8, 4, h - 16, 2, AK_LINE);
        ak_rect(&cv, cx - 2, ky, 4, y + h - 8 - ky, 2, AK_ACCENT);
        ak_shadow(&cv, cx - 9, ky - 7, 18, 14, 7, 4, 1, 60);
        ak_rect(&cv, cx - 9, ky - 7, 18, 14, 7, 0xFFFFFFu);
    } else {
        const int cy = y + h / 2, kx = x + 8 + (int)(v * (w - 16));
        ak_rect(&cv, x + 8, cy - 2, w - 16, 4, 2, AK_LINE);
        ak_rect(&cv, x + 8, cy - 2, kx - x - 8, 4, 2, AK_ACCENT);
        ak_shadow(&cv, kx - 8, cy - 8, 16, 16, 8, 4, 1, 60);
        ak_circle(&cv, (float)kx, (float)cy, 8.0f, 0xFFFFFFu);
    }
}

/* a labelled horizontal slider with its value on the right */
static void row_slider(int id, int x, int y, int w, const WCHAR *name, float v, int shown, const WCHAR *unit)
{
    WCHAR t[24];
    label(x, y + 3, 100, name, 13, AK_TEXT);
    draw_slider(id, x + 100, y, w - 160, 24, v, 0);
    number(t, 24, shown, unit);
    ak_text(&cv, x + w - 56, y + 2, 56, 20, t, 12, AK_REGULAR, AK_MUTED, DT_RIGHT);
}

static void toggle(int id, int x, int y, int w, const WCHAR *name, int on)
{
    ak_button_add(&cv, &bs, x, y, w, 30, id, name, on ? AK_PRIMARY : AK_NORMAL, 13);
}

static void meter(int x, int y, int w, uint32_t v)
{
    ak_rect(&cv, x, y, w, 6, 3, AK_LINE);
    if (v) ak_rect(&cv, x, y, (int)(w * (v > 100 ? 100 : v) / 100), 6, 3, v > 90 ? AK_WARN : AK_OK);
}

static void title(const WCHAR *s) { ak_text(&cv, LEFT, 16, 400, 32, s, 22, AK_BOLD, AK_TEXT, DT_LEFT); }

static void paint_volume(void)
{
    WCHAR t[64];
    uint32_t i;
    int y;
    title(L"음량");
    ak_card(&cv, LEFT, 60, W - LEFT - 20, 160, 12);
    label(LEFT + 16, 74, 100, L"출력 장치", 13, AK_MUTED);
    for (i = 0; i < noutputs && i < 3; ++i)
        toggle(ID_OUTPUT + i, LEFT + 110 + (int)i * 210, 70, 200, outputs[i].name, (int)outputs[i].selected);
    row_slider(SL_MASTER, LEFT + 16, 114, W - LEFT - 140, L"전체 음량", master / 100.0f, (int)master, L"%");
    ak_button_add(&cv, &bs, W - 108, 111, 72, 30, ID_MUTE, muted ? L"음소거됨" : L"음소거", muted ? AK_DESTRUCTIVE : AK_NORMAL, 13);
    label(LEFT + 16, 150, 100, L"출력 레벨", 13, AK_MUTED);
    meter(LEFT + 116, 154, W - LEFT - 170, meter_l);
    meter(LEFT + 116, 168, W - LEFT - 170, meter_r);

    if (mic_present) {
        row_slider(SL_MIC, LEFT + 16, 186, W - LEFT - 140, mic_in_use ? L"마이크 (녹음 중)" : L"마이크",
                   mic_level / 200.0f, (int)mic_level, L"%");
        ak_button_add(&cv, &bs, W - 108, 183, 72, 30, ID_MIC_MUTE, mic_muted ? L"꺼짐" : L"끄기",
                      mic_muted ? AK_DESTRUCTIVE : AK_NORMAL, 13);
    } else
        label(LEFT + 16, 188, 500, L"마이크가 없습니다.", 13, AK_MUTED);

    ak_card(&cv, LEFT, 234, W - LEFT - 20, H - 254, 12);
    label(LEFT + 16, 246, 300, L"프로그램별 음량", 14, AK_TEXT);
    if (!napps) label(LEFT + 16, 280, 500, L"지금 소리를 내는 프로그램이 없습니다.", 13, AK_MUTED);
    for (i = 0, y = 274; i < napps; ++i, y += 54) {
        int n;
        ak_copy(t, 40, apps[i].name);
        n = ak_len(t);
        if (n > 4 && !lstrcmpiW(t + n - 4, L".exe")) t[n - 4] = 0;
        label(LEFT + 16, y + 6, 150, t, 13, AK_TEXT);
        draw_slider(SL_APP + i, LEFT + 170, y + 4, W - LEFT - 330, 24, apps[i].volume / 100.0f, 0);
        number(t, 16, (int)apps[i].volume, L"%");
        ak_text(&cv, W - 156, y + 6, 46, 20, t, 12, AK_REGULAR, AK_MUTED, DT_RIGHT);
        ak_button_add(&cv, &bs, W - 100, y + 2, 64, 28, ID_APPMUTE + i, apps[i].muted ? L"켜기" : L"끄기",
                      apps[i].muted ? AK_DESTRUCTIVE : AK_NORMAL, 12);
        meter(LEFT + 178, y + 34, W - LEFT - 346, apps[i].peak);
    }
}

static const WCHAR *const eq_names[SHZA_EQ_BANDS] = { L"31", L"62", L"125", L"250", L"500", L"1k", L"2k", L"4k", L"8k", L"16k" };

static void paint_effects(void)
{
    const uint32_t n = ShzSoundPresetCount();
    uint32_t i;
    WCHAR t[16];
    const int column = (W - LEFT - 56) / 2;
    title(L"음향 효과");
    ak_button_add(&cv, &bs, W - 220, 18, 200, 30, ID_ENABLE, fx.enabled ? L"Shizuku Sound 켜짐" : L"꺼짐 (원음)",
                  fx.enabled ? AK_PRIMARY : AK_NORMAL, 13);
    for (i = 0; i < n && i < 8; ++i)
        ak_button_add(&cv, &bs, LEFT + (int)i * 93, 58, 87, 28, ID_PRESET + i, ShzSoundPresetName(i), AK_NORMAL, 12);

    ak_card(&cv, LEFT, 98, W - LEFT - 20, 204, 12);
    label(LEFT + 16, 108, 200, L"그래픽 이퀄라이저", 14, AK_TEXT);
    for (i = 0; i < SHZA_EQ_BANDS; ++i) {
        const int x = LEFT + 30 + (int)i * 72;
        const float db = fx.eq_on ? fx.eq_db[i] : 0;
        number(t, 16, rounded(db), L"");
        ak_text(&cv, x, 130, 36, 16, t, 11, AK_REGULAR, AK_MUTED, DT_CENTER);
        draw_slider(SL_EQ + i, x, 146, 36, 132, (db + 12) / 24, 1);
        ak_text(&cv, x, 278, 36, 16, eq_names[i], 11, AK_REGULAR, AK_MUTED, DT_CENTER);
    }

    ak_card(&cv, LEFT, 314, column + 8, H - 334, 12);
    row_slider(SL_BASS, LEFT + 12, 328, column - 16, L"저음", fx.bass_db / 12, rounded(fx.bass_db), L" dB");
    row_slider(SL_HARM, LEFT + 12, 368, column - 16, L"저음 배음", fx.bass_harmonics, rounded(fx.bass_harmonics * 100), L"%");
    row_slider(SL_TREBLE, LEFT + 12, 408, column - 16, L"고음", fx.treble_db / 12, rounded(fx.treble_db), L" dB");
    row_slider(SL_DIALOG, LEFT + 12, 448, column - 16, L"대사 강조", fx.dialogue, rounded(fx.dialogue * 100), L"%");
    row_slider(SL_LEVEL, LEFT + 12, 488, column - 16, L"음량 평준화", fx.leveler, rounded(fx.leveler * 100), L"%");
    row_slider(SL_NIGHT, LEFT + 12, 528, column - 16, L"야간 모드", fx.night, rounded(fx.night * 100), L"%");

    {
        const int x = LEFT + column + 20;
        static const int ids[3] = { ID_SPATIAL0, ID_SPATIAL1, ID_SPATIAL2 };
        static const WCHAR *const names[3] = { L"끔", L"헤드폰", L"스피커" };
        ak_card(&cv, x, 314, W - 20 - x, H - 334, 12);
        label(x + 14, 326, 200, L"가상 서라운드 (Shizuku Spatial)", 13, AK_TEXT);
        ak_segmented(&cv, &bs, x + 14, 350, 300, 32, 3, ids, names, ID_SPATIAL0 + (int)fx.spatial_mode);
        row_slider(SL_AMOUNT, x + 14, 394, column - 24, L"공간감", fx.spatial_amount, rounded(fx.spatial_amount * 100), L"%");
        toggle(ID_UPMIX, x + 14, 430, 200, L"스테레오를 서라운드로", (int)fx.upmix);
        row_slider(SL_BALANCE, x + 14, 480, column - 24, L"좌우 균형", (fx.balance + 1) / 2, rounded(fx.balance * 100), L"");
        toggle(ID_MONO, x + 14, 520, 200, L"모노로 듣기", (int)fx.mono);
    }
}

static const WCHAR *const band_types[] = { L"?", L"피크", L"로우 셸프", L"하이 셸프", L"로우 패스", L"하이 패스", L"노치" };

static void paint_correction(void)
{
    uint32_t i;
    WCHAR t[96];
    title(L"헤드폰 보정");
    label(LEFT, 58, W - LEFT - 20, L"AutoEq나 Equalizer APO 형식의 보정 파일(.txt)을 불러오면 헤드폰의 음색 편차를 바로잡습니다.", 13, AK_MUTED);
    ak_button_add(&cv, &bs, LEFT, 86, 180, 32, ID_IMPORT, L"보정 파일 불러오기", AK_PRIMARY, 13);
    ak_button_add(&cv, &bs, LEFT + 190, 86, 100, 32, ID_CLEAR, L"지우기", AK_NORMAL, 13);
    if (correction_result == -1) label(LEFT + 304, 92, 360, L"이 파일에는 읽을 수 있는 필터가 없습니다.", 13, AK_DANGER);
    row_slider(SL_PREAMP, LEFT, 132, 520, L"프리앰프", (fx.preamp_db + 24) / 36, rounded(fx.preamp_db), L" dB");
    ak_card(&cv, LEFT, 170, W - LEFT - 20, H - 190, 12);
    if (!fx.peq_count) { label(LEFT + 16, 186, 400, L"적용된 보정 필터가 없습니다.", 13, AK_MUTED); return; }
    for (i = 0; i < fx.peq_count && i < SHZA_PEQ_BANDS; ++i) {
        const shza_band *b = &fx.peq[i];
        const int y = 184 + (int)i * 27;
        label(LEFT + 16, y, 120, band_types[b->type <= SHZA_PEQ_NOTCH ? b->type : 0], 13, AK_TEXT);
        number(t, 96, rounded(b->hz), L" Hz");
        label(LEFT + 150, y, 120, t, 13, AK_TEXT);
        number(t, 96, rounded(b->gain_db), L" dB");
        label(LEFT + 290, y, 80, t, 13, AK_TEXT);
        t[0] = 0;
        ak_cat(t, 96, L"Q ");
        ak_cat_u(t, 96, (unsigned)(b->q * 100 + 0.5f) / 100, 1);
        ak_cat(t, 96, L".");
        ak_cat_u(t, 96, (unsigned)(b->q * 100 + 0.5f) % 100, 2);
        label(LEFT + 390, y, 100, t, 13, AK_MUTED);
    }
}

/* ---------------------------------------------------------------- the keyboard: two octaves and one key */
#define KEYS_X LEFT
#define KEYS_Y 470
#define KEYS_H 150
#define WHITE_W 49
static const int white_step[7] = { 0, 2, 4, 5, 7, 9, 11 };

static int base_note(void) { return drums ? 35 : octave * 12; }

static int white_note(int i) { return base_note() + i / 7 * 12 + white_step[i % 7]; }

static int black_after(int i) { const int k = i % 7; return k == 0 || k == 1 || k == 3 || k == 4 || k == 5; }

static int note_at(int x, int y)
{
    int i;
    if (y < KEYS_Y || y >= KEYS_Y + KEYS_H || x < KEYS_X) return -1;
    if (y < KEYS_Y + KEYS_H * 3 / 5)
        for (i = 0; i < 14; ++i) {
            const int bx = KEYS_X + (i + 1) * WHITE_W - 15;
            if (black_after(i) && x >= bx && x < bx + 30) return white_note(i) + 1;
        }
    i = (x - KEYS_X) / WHITE_W;
    return i < 15 ? white_note(i) : -1;
}

static void paint_keys(void)
{
    int i;
    for (i = 0; i < 15; ++i) {
        const int n = white_note(i), x = KEYS_X + i * WHITE_W;
        ak_rect(&cv, x, KEYS_Y, WHITE_W - 2, KEYS_H, 5, n < 128 && held[n] ? AK_ACCENT : 0xFAFAFCu);
        ak_frame(&cv, x, KEYS_Y, WHITE_W - 2, KEYS_H, 5, 0xB8BCC8u);
    }
    for (i = 0; i < 14; ++i) {
        const int n = white_note(i) + 1, x = KEYS_X + (i + 1) * WHITE_W - 15;
        if (black_after(i)) ak_rect(&cv, x, KEYS_Y, 28, KEYS_H * 3 / 5, 4, n < 128 && held[n] ? AK_ACCENT : 0x24252Au);
    }
}

static void paint_synth(void)
{
    static WCHAR names[8][20];
    WCHAR t[MAX_PATH], u[24];
    int i;
    title(L"MIDI 신디사이저");
    for (i = 0; i < 16; ++i)
        ak_button_add(&cv, &bs, LEFT + (i % 2) * 112, 56 + (i / 2) * 30, 108, 26, ID_FAMILY + i, families[i],
                      !drums && family == i ? AK_SELECTED : AK_FLAT, 12);
    for (i = 0; i < 8; ++i) {
        text_u(names[i], 20, instruments[family * 8 + i]);
        ak_button_add(&cv, &bs, LEFT + 236, 56 + i * 30, 180, 26, ID_INSTRUMENT + i, names[i],
                      !drums && instrument == family * 8 + i ? AK_SELECTED : AK_FLAT, 12);
    }
    ak_card(&cv, LEFT + 430, 56, W - LEFT - 450, 240, 12);
    label(LEFT + 446, 68, 200, L"MIDI 파일 재생", 14, AK_TEXT);
    ak_button_add(&cv, &bs, LEFT + 446, 98, 110, 30, ID_OPEN, L"파일 열기", AK_PRIMARY, 13);
    ak_button_add(&cv, &bs, LEFT + 564, 98, 90, 30, ID_PLAY, song_playing ? L"일시 정지" : L"재생", AK_NORMAL, 13);
    ak_button_add(&cv, &bs, LEFT + 662, 98, 64, 30, ID_STOP, L"정지", AK_NORMAL, 13);
    if (song_open) {
        const WCHAR *name = song;
        for (i = 0; song[i]; ++i) if (song[i] == '\\' || song[i] == '/') name = song + i + 1;
        label(LEFT + 446, 144, W - LEFT - 480, name, 13, AK_TEXT);
        draw_slider(SL_SEEK, LEFT + 440, 170, W - LEFT - 470, 24, song_length ? (float)song_position / song_length : 0, 0);
        t[0] = 0;
        ak_cat_u(t, 64, song_position / 60000, 1); ak_cat(t, 64, L":"); ak_cat_u(t, 64, song_position / 1000 % 60, 2);
        ak_cat(t, 64, L" / ");
        ak_cat_u(t, 64, song_length / 60000, 1); ak_cat(t, 64, L":"); ak_cat_u(t, 64, song_length / 1000 % 60, 2);
        label(LEFT + 446, 198, 200, t, 12, AK_MUTED);
    } else
        label(LEFT + 446, 148, W - LEFT - 480, L".mid, .midi, .rmi 파일을 열 수 있습니다.", 12, AK_MUTED);
    toggle(ID_DRUMS, LEFT + 446, 244, 110, L"드럼", drums);
    row_slider(SL_SYNTH, LEFT, 330, 420, L"악기 음량", synth_volume / 127.0f, synth_volume * 100 / 127, L"%");
    ak_button_add(&cv, &bs, LEFT + 446, 328, 44, 28, ID_OCT_DOWN, L"−", AK_NORMAL, 15);
    number(u, 24, octave - 1, L"");
    t[0] = 0;
    ak_cat(t, 64, L"옥타브 ");
    ak_cat(t, 64, u);
    ak_text(&cv, LEFT + 496, 330, 90, 22, t, 13, AK_REGULAR, AK_TEXT, DT_CENTER);
    ak_button_add(&cv, &bs, LEFT + 592, 328, 44, 28, ID_OCT_UP, L"+", AK_NORMAL, 15);
    label(LEFT, 440, W - LEFT - 20, L"건반을 누르거나 키보드 A S D F … (검은 건반 W E T Y U), 옥타브는 Z X", 12, AK_MUTED);
    paint_keys();
}

static void paint(void)
{
    static const WCHAR *const nav[4] = { L"음량", L"음향 효과", L"헤드폰 보정", L"신디사이저" };
    static const int sym[4] = { AK_SYM_VOLUME, AK_SYM_CONTRAST, AK_SYM_CHECK, AK_SYM_NOTE };
    int i;
    ak_buttons_reset(&bs);
    nsliders = 0;
    ak_clear(&cv, AK_BG);
    ak_rect(&cv, 0, 0, SIDE, H, 0, AK_SIDEBAR);
    for (i = 0; i < 4; ++i) ak_nav(&cv, &bs, 10, 16 + i * 40, SIDE - 20, 34, PAGE_VOLUME + i, sym[i], nav[i], page == PAGE_VOLUME + i);
    if (!present) {
        title(nav[page - 1]);
        label(LEFT, 70, W - LEFT - 20, L"사용할 수 있는 오디오 장치가 없습니다.", 14, AK_MUTED);
        return;
    }
    if (page == PAGE_VOLUME) paint_volume();
    else if (page == PAGE_EFFECTS) paint_effects();
    else if (page == PAGE_CORRECTION) paint_correction();
    else paint_synth();
}

/* ---------------------------------------------------------------- input */
static void drag(int id, int x, int y, int done)
{
    const slider *s = 0;
    float v, db;
    int i;
    for (i = 0; i < nsliders; ++i) if (sliders[i].id == id) s = &sliders[i];
    if (!s) return;
    v = s->vertical ? 1.0f - (float)(y - s->y - 8) / (s->h - 16) : (float)(x - s->x - 8) / (s->w - 16);
    if (v < 0) v = 0;
    if (v > 1) v = 1;
    if (id == SL_MASTER) { master = (uint32_t)(v * 100 + 0.5f); ShzSoundSetMaster(master, muted); }
    else if (id == SL_MIC) { mic_level = (uint32_t)(v * 200 + 0.5f); ShzSoundSetMic(mic_level, mic_muted); }
    else if (id >= SL_APP && id < SL_APP + APPS_SHOWN) {
        const int a = id - SL_APP;
        apps[a].volume = (uint32_t)(v * 100 + 0.5f);
        ShzSoundSetApp(apps[a].pid, apps[a].volume, (BOOL)apps[a].muted);
    } else if (id == SL_SYNTH) {
        synth_volume = (int)(v * 127 + 0.5f);
        if (midi) { midiOutShortMsg(midi, 0xb0 | 7 << 8 | synth_volume << 16); midiOutShortMsg(midi, 0xb9 | 7 << 8 | synth_volume << 16); }
    } else if (id == SL_SEEK) {
        if (done) song_seek((DWORD)(v * song_length));
        else song_position = (DWORD)(v * song_length);
    } else {
        if (id >= SL_EQ && id < SL_EQ + (int)SHZA_EQ_BANDS) {
            db = (float)rounded(v * 24 - 12);
            if (!fx.eq_on) { for (i = 0; i < (int)SHZA_EQ_BANDS; ++i) fx.eq_db[i] = 0; fx.eq_on = 1; }
            fx.eq_db[id - SL_EQ] = db;
        } else if (id == SL_BASS) fx.bass_db = (float)rounded(v * 12);
        else if (id == SL_HARM) fx.bass_harmonics = v;
        else if (id == SL_TREBLE) fx.treble_db = (float)rounded(v * 12);
        else if (id == SL_DIALOG) fx.dialogue = v;
        else if (id == SL_LEVEL) fx.leveler = v;
        else if (id == SL_NIGHT) fx.night = v;
        else if (id == SL_AMOUNT) fx.spatial_amount = v;
        else if (id == SL_BALANCE) fx.balance = v > 0.46f && v < 0.54f ? 0 : v * 2 - 1;
        else if (id == SL_PREAMP) fx.preamp_db = (float)rounded(v * 36 - 24);
        apply_effects(done);
    }
}

static void set_page(int p)
{
    if (p == page) return;
    if (page == PAGE_SYNTH) synth_close();
    page = p;
    if (page == PAGE_SYNTH && present) synth_open();
    refresh();
}

static void click(int id)
{
    if (id >= PAGE_VOLUME && id <= PAGE_SYNTH) set_page(id);
    else if (id == ID_MUTE) { muted = !muted; ShzSoundSetMaster(master, muted); }
    else if (id == ID_MIC_MUTE) { if (ShzSoundSetMic(mic_level, !mic_muted)) mic_muted = !mic_muted; }
    else if (id >= ID_OUTPUT && id < ID_OUTPUT + (int)noutputs) { ShzSoundSelectOutput(outputs[id - ID_OUTPUT].id); refresh(); }
    else if (id >= ID_APPMUTE && id < ID_APPMUTE + (int)napps) {
        shzsound_app *a = &apps[id - ID_APPMUTE];
        a->muted = !a->muted;
        ShzSoundSetApp(a->pid, a->volume, (BOOL)a->muted);
    } else if (id >= ID_PRESET && id < ID_PRESET + 8) { ShzSoundApplyPreset((uint32_t)(id - ID_PRESET)); refresh(); }
    else if (id == ID_ENABLE) { fx.enabled = !fx.enabled; apply_effects(1); }
    else if (id >= ID_SPATIAL0 && id <= ID_SPATIAL2) { fx.spatial_mode = (uint32_t)(id - ID_SPATIAL0); apply_effects(1); }
    else if (id == ID_UPMIX) { fx.upmix = !fx.upmix; apply_effects(1); }
    else if (id == ID_MONO) { fx.mono = !fx.mono; apply_effects(1); }
    else if (id == ID_IMPORT) {
        WCHAR path[MAX_PATH];
        if (ak_pick_file(wnd, L"보정 파일 열기", L".txt", 0, NULL, path, MAX_PATH)) {
            correction_result = ShzSoundImportCorrection(path);
            refresh();
        }
    } else if (id == ID_CLEAR) { ShzSoundClearCorrection(); correction_result = -2; refresh(); }
    else if (id >= ID_FAMILY && id < ID_FAMILY + 16) {
        family = id - ID_FAMILY;
        drums = 0;
        all_notes_off();
        instrument = family * 8;
        if (midi) midiOutShortMsg(midi, 0xc0 | instrument << 8);
    } else if (id >= ID_INSTRUMENT && id < ID_INSTRUMENT + 8) {
        drums = 0;
        all_notes_off();
        instrument = family * 8 + id - ID_INSTRUMENT;
        if (midi) midiOutShortMsg(midi, 0xc0 | instrument << 8);
    } else if (id == ID_DRUMS) { all_notes_off(); drums = !drums; }
    else if (id == ID_OCT_DOWN && octave > 1) { all_notes_off(); --octave; }
    else if (id == ID_OCT_UP && octave < 8) { all_notes_off(); ++octave; }
    else if (id == ID_OPEN) {
        WCHAR path[MAX_PATH];
        if (ak_pick_file(wnd, L"MIDI 파일 열기", L".mid;.midi;.rmi", 0, NULL, path, MAX_PATH)) song_start(path);
    } else if (id == ID_PLAY && song_open) {
        if (song_playing) { mci(L"pause shzsm"); song_playing = 0; }
        else {
            WCHAR mode[32];
            if (!mciSendStringW(L"status shzsm mode", mode, 32, 0) && !lstrcmpW(mode, L"paused")) mci(L"resume shzsm");
            else {
                if (song_position >= song_length) mci(L"seek shzsm to start");
                mci(L"play shzsm");
            }
            song_playing = 1;
        }
    } else if (id == ID_STOP && song_open) { mci(L"stop shzsm"); mci(L"seek shzsm to start"); song_playing = 0; song_position = 0; }
}

static int key_note(WPARAM vk)
{
    static const char keys[] = "AWSEDFTGYHUJKOLP";
    int i;
    for (i = 0; keys[i]; ++i) if (vk == (WPARAM)(unsigned char)keys[i]) return base_note() + (drums ? 1 : 0) + i;
    return -1;
}

static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    const int x = (short)LOWORD(lp), y = (short)HIWORD(lp);
    int i, id;
    switch (m) {
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(w, &ps);
        if (ak_canvas_size(&cv, W, H)) { paint(); ak_present(&cv, dc); }
        EndPaint(w, &ps);
        return 0;
    }
    case WM_TIMER: {
        static int ticks;
        uint32_t l = 0, r = 0;
        int changed = 0;
        if (!present || (++ticks & 7) == 0) {
            if (!dragging) { refresh(); changed = 1; }
        }
        if (present && page == PAGE_VOLUME) {
            ShzSoundMeter(&l, &r);
            if (l != meter_l || r != meter_r) { meter_l = l; meter_r = r; changed = 1; }
            if (!dragging && (ticks & 1)) { napps = ShzSoundApps(apps, APPS_SHOWN); changed = 1; }
        }
        if (page == PAGE_SYNTH && song_open && dragging != SL_SEEK && song_playing) { song_poll(); changed = 1; }
        if (changed) InvalidateRect(w, NULL, FALSE);
        return 0;
    }
    case WM_LBUTTONDOWN:
    case WM_LBUTTONDBLCLK:
        for (i = 0; i < nsliders; ++i)
            if (x >= sliders[i].x && x < sliders[i].x + sliders[i].w && y >= sliders[i].y && y < sliders[i].y + sliders[i].h) {
                dragging = sliders[i].id;
                SetCapture(w);
                drag(dragging, x, y, 0);
                InvalidateRect(w, NULL, FALSE);
                return 0;
            }
        if (page == PAGE_SYNTH && (id = note_at(x, y)) >= 0) {
            mouse_note = id;
            SetCapture(w);
            note(id, 1);
            InvalidateRect(w, NULL, FALSE);
            return 0;
        }
        ak_mouse(&bs, w, WM_LBUTTONDOWN, lp);
        return 0;
    case WM_MOUSEMOVE:
        if (dragging) { drag(dragging, x, y, 0); InvalidateRect(w, NULL, FALSE); return 0; }
        if (mouse_note >= 0) {                                  /* glide across the keys */
            id = note_at(x, y);
            if (id >= 0 && id != mouse_note) { note(mouse_note, 0); note(id, 1); mouse_note = id; InvalidateRect(w, NULL, FALSE); }
            return 0;
        }
        ak_mouse(&bs, w, m, lp);
        return 0;
    case WM_MOUSELEAVE: ak_mouse(&bs, w, m, lp); return 0;
    case WM_LBUTTONUP:
        if (dragging) {
            const int d = dragging;
            drag(d, x, y, 1);
            dragging = 0;
            ReleaseCapture();
            refresh();
            InvalidateRect(w, NULL, FALSE);
            return 0;
        }
        if (mouse_note >= 0) { note(mouse_note, 0); mouse_note = -1; ReleaseCapture(); InvalidateRect(w, NULL, FALSE); return 0; }
        id = ak_mouse(&bs, w, m, lp);
        if (id) { click(id); InvalidateRect(w, NULL, FALSE); }
        return 0;
    case WM_KEYDOWN:
        if (page == PAGE_SYNTH && GetKeyState(VK_CONTROL) >= 0) {
            if (wp == 'Z') click(ID_OCT_DOWN);
            else if (wp == 'X') click(ID_OCT_UP);
            else if ((id = key_note(wp)) >= 0) { if (!(lp & 0x40000000)) note(id, 1); }
            else break;
            InvalidateRect(w, NULL, FALSE);
            return 0;
        }
        id = ak_key(&bs, w, wp);
        if (id) { click(id); InvalidateRect(w, NULL, FALSE); }
        return 0;
    case WM_KEYUP:
        if (page == PAGE_SYNTH && (id = key_note(wp)) >= 0) { note(id, 0); InvalidateRect(w, NULL, FALSE); return 0; }
        break;
    case WM_KILLFOCUS: all_notes_off(); InvalidateRect(w, NULL, FALSE); break;
    case WM_DESTROY:
        song_close();
        synth_close();
        PostQuitMessage(0);
        return 0;
    default: break;
    }
    return DefWindowProcW(w, m, wp, lp);
}

int main(void)
{
    static WCHAR arg[MAX_PATH];

    fx.size = sizeof fx;
    wnd = ak_window(L"ShzSoundManager", L"사운드 매니저", proc, W, H, WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX);
    if (!wnd) return 1;
    refresh();
    if (ak_argument(arg, MAX_PATH) && arg[0]) {
        if (!lstrcmpiW(arg, L"/effects")) set_page(PAGE_EFFECTS);
        else if (!lstrcmpiW(arg, L"/correction")) set_page(PAGE_CORRECTION);
        else if (!lstrcmpiW(arg, L"/synth")) set_page(PAGE_SYNTH);
        else { set_page(PAGE_SYNTH); song_start(arg); }
    }
    SetTimer(wnd, 1, 100, NULL);
    InvalidateRect(wnd, NULL, FALSE);
    return ak_run();
}
