/* SPDX-License-Identifier: GPL-2.0-only
 * See shzsynth.h. The synthesis is TinySoundFont by Bernhard Schelling (MIT licence, pinned in upstream/manifest.json). */
#include <windows.h>
#include <stdint.h>
#include <string.h>
#include <xmmintrin.h>
#include "shzsynth.h"

#define DLLAPI __declspec(dllexport)     /* win64/build.py collects the exports from this marker */

double __cdecl pow(double, double);
double __cdecl exp(double);
double __cdecl log(double);
double __cdecl log10(double);
double __cdecl tan(double);

static float root(float x) { return _mm_cvtss_f32(_mm_sqrt_ss(_mm_set_ss(x))); }
static void *take(size_t n) { return HeapAlloc(GetProcessHeap(), 0, n ? n : 1); }
static void give(void *p) { if (p) HeapFree(GetProcessHeap(), 0, p); }
static void *resize(void *p, size_t n) { return p ? HeapReAlloc(GetProcessHeap(), 0, p, n ? n : 1) : take(n); }

#define TSF_MALLOC take
#define TSF_FREE give
#define TSF_REALLOC resize
#define TSF_MEMCPY memcpy
#define TSF_MEMSET memset
#define TSF_POW pow
#define TSF_POWF(x, y) ((float)pow((double)(x), (double)(y)))
#define TSF_EXPF(x) ((float)exp((double)(x)))
#define TSF_LOG log
#define TSF_TAN tan
#define TSF_LOG10 log10
#define TSF_SQRT(x) root((float)(x))
#define TSF_SQRTF(x) root(x)
#define TSF_NO_STDIO
#define TSF_IMPLEMENTATION
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wsign-compare"
#pragma GCC diagnostic ignored "-Wunused-value"
#pragma GCC diagnostic ignored "-Wmisleading-indentation"
#pragma GCC diagnostic ignored "-Wimplicit-fallthrough"
#include "tsf.h"
#pragma GCC diagnostic pop

#define FONT_MAX (64u * 1024u * 1024u)
#define VOICES 192

struct shzsynth {
    tsf *f;
    float volume;               /* master volume set by sysex */
};

static SRWLOCK g_lock = SRWLOCK_INIT;
static tsf *g_font;             /* the loaded SoundFont, shared by every synthesizer (tsf_copy) */
static WCHAR g_font_path[MAX_PATH];

/* lock held */
static tsf *load(const wchar_t *path)
{
    HANDLE file;
    LARGE_INTEGER size;
    void *data;
    DWORD got = 0;
    tsf *font = 0;
    if (g_font && !lstrcmpiW(path, g_font_path)) return g_font;
    if (g_font) return 0;                        /* one SoundFont per process for now */
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (file == INVALID_HANDLE_VALUE) return 0;
    if (GetFileSizeEx(file, &size) && size.QuadPart > 0 && size.QuadPart <= FONT_MAX && (data = take((size_t)size.QuadPart)) != 0) {
        if (ReadFile(file, data, (DWORD)size.QuadPart, &got, 0) && got == (DWORD)size.QuadPart)
            font = tsf_load_memory(data, (int)got);
        give(data);
    }
    CloseHandle(file);
    if (font) {
        g_font = font;
        lstrcpynW(g_font_path, path, MAX_PATH);
    }
    return font;
}

static void defaults(shzsynth *s)
{
    int ch;
    tsf_reset(s->f);
    s->volume = 1.0f;
    for (ch = 0; ch < 16; ++ch) {
        tsf_channel_set_bank_preset(s->f, ch, ch == 9 ? 128 : 0, 0);
        tsf_channel_set_presetnumber(s->f, ch, 0, ch == 9);
        tsf_channel_midi_control(s->f, ch, 7, 100);             /* volume */
        tsf_channel_midi_control(s->f, ch, 11, 127);            /* expression */
        tsf_channel_midi_control(s->f, ch, 10, 64);             /* pan */
        tsf_channel_set_pitchrange(s->f, ch, 2.0f);
        tsf_channel_set_pitchwheel(s->f, ch, 8192);
    }
}

DLLAPI shzsynth *WINAPI ShzSynthOpen(const wchar_t *soundfont, uint32_t rate)
{
    shzsynth *s;
    tsf *font;
    if (rate < 8000 || rate > 192000) return 0;
    s = take(sizeof *s);
    if (!s) return 0;
    AcquireSRWLockExclusive(&g_lock);
    font = load(soundfont ? soundfont : SHZSYNTH_DEFAULT_FONT);
    s->f = font ? tsf_copy(font) : 0;
    ReleaseSRWLockExclusive(&g_lock);
    if (!s->f) { give(s); return 0; }
    tsf_set_output(s->f, TSF_STEREO_INTERLEAVED, (int)rate, -6.0f);         /* room for many voices at once */
    if (!tsf_set_max_voices(s->f, VOICES)) { ShzSynthClose(s); return 0; }  /* no allocation while playing */
    defaults(s);
    return s;
}

DLLAPI void WINAPI ShzSynthClose(shzsynth *s)
{
    if (!s) return;
    AcquireSRWLockExclusive(&g_lock);            /* the copies count references on the shared samples */
    tsf_close(s->f);
    ReleaseSRWLockExclusive(&g_lock);
    give(s);
}

DLLAPI void WINAPI ShzSynthMessage(shzsynth *s, uint32_t msg)
{
    const int status = msg & 0xf0, ch = msg & 0x0f, a = (msg >> 8) & 0x7f, b = (msg >> 16) & 0x7f;
    switch (status) {
    case 0x80: tsf_channel_note_off(s->f, ch, a); break;
    case 0x90:
        if (b) tsf_channel_note_on(s->f, ch, a, (float)b / 127.0f);
        else tsf_channel_note_off(s->f, ch, a);
        break;
    case 0xb0: tsf_channel_midi_control(s->f, ch, a, b); break;
    case 0xc0: tsf_channel_set_presetnumber(s->f, ch, a, ch == 9); break;
    case 0xe0: tsf_channel_set_pitchwheel(s->f, ch, a | b << 7); break;
    default: break;                              /* aftertouch: SoundFont instruments here do not use it */
    }
}

DLLAPI void WINAPI ShzSynthSysex(shzsynth *s, const uint8_t *d, uint32_t n)
{
    static const uint8_t gs_reset[] = { 0xf0, 0x41, 0x10, 0x42, 0x12, 0x40, 0x00, 0x7f, 0x00, 0x41, 0xf7 };
    if (n >= 6 && d[0] == 0xf0 && d[1] == 0x7e && d[3] == 0x09 && (d[4] == 0x01 || d[4] == 0x03)) defaults(s);     /* GM, GM2 on */
    else if (n == sizeof gs_reset && !memcmp(d, gs_reset, sizeof gs_reset)) defaults(s);
    else if (n >= 8 && d[0] == 0xf0 && d[1] == 0x7f && d[3] == 0x04 && d[4] == 0x01)                              /* master volume */
        s->volume = (float)((d[5] & 0x7f) | (d[6] & 0x7f) << 7) / 16383.0f;
}

DLLAPI void WINAPI ShzSynthReset(shzsynth *s) { defaults(s); }

DLLAPI void WINAPI ShzSynthNotesOff(shzsynth *s)
{
    int ch;
    for (ch = 0; ch < 16; ++ch) {
        tsf_channel_set_sustain(s->f, ch, 0);
        tsf_channel_note_off_all(s->f, ch);
    }
}

DLLAPI void WINAPI ShzSynthRender(shzsynth *s, float *stereo, uint32_t frames)
{
    uint32_t i;
    tsf_render_float(s->f, stereo, (int)frames, 0);
    if (s->volume != 1.0f)
        for (i = 0; i < frames * 2u; ++i) stereo[i] *= s->volume;
}

DLLAPI uint32_t WINAPI ShzSynthVoices(shzsynth *s) { return (uint32_t)tsf_active_voice_count(s->f); }

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID res)
{
    (void)h; (void)reason; (void)res;
    return TRUE;
}
