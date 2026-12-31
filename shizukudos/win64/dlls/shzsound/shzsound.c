/* SPDX-License-Identifier: GPL-2.0-only
 * See include/shzsound.h: a thin layer over the audio service client and the Core output gain. */
#include <windows.h>
#include <string.h>
#include "shzsound.h"
#include "../../audio/shza_client.h"
#include "../../audio/shza_presets.h"
#include "../../../abi/shz_audio.h"

#define DLLAPI __declspec(dllexport)     /* win64/build.py collects the exports from this marker */

long NTAPI NtShzSound(ULONG op, PVOID in, ULONG in_len, PVOID out, ULONG out_len, PULONG ret_len);

static uint32_t to_percent(uint32_t v, uint32_t unity) { return (uint32_t)(((uint64_t)v * 100u + unity / 2) / unity); }

DLLAPI BOOL WINAPI ShzSoundPresent(void) { return shza_present(); }

DLLAPI BOOL WINAPI ShzSoundGetMaster(uint32_t *percent, BOOL *muted)
{
    shz_snd_output o;
    ULONG ret = 0;
    memset(&o, 0, sizeof o);
    o.size = sizeof o;
    if (NtShzSound(SHZ_SND_OP_OUTPUT_GET, 0, 0, &o, sizeof o, &ret) < 0) return FALSE;
    if (percent) *percent = to_percent(o.volume_left > o.volume_right ? o.volume_left : o.volume_right, 0xffff);
    if (muted) *muted = o.muted != 0;
    return TRUE;
}

DLLAPI BOOL WINAPI ShzSoundSetMaster(uint32_t percent, BOOL muted)
{
    shz_snd_output o, back;
    ULONG ret = 0;
    if (percent > 100) percent = 100;
    memset(&o, 0, sizeof o);
    o.size = sizeof o;
    o.volume_left = o.volume_right = (percent * 0xffffu + 50u) / 100u;
    o.muted = muted != 0;
    memset(&back, 0, sizeof back);
    back.size = sizeof back;
    return NtShzSound(SHZ_SND_OP_OUTPUT_SET, &o, sizeof o, &back, sizeof back, &ret) >= 0;
}

DLLAPI BOOL WINAPI ShzSoundGetMic(uint32_t *percent, BOOL *muted, BOOL *in_use)
{
    shz_snd_capture_caps caps;
    ULONG ret = 0;
    memset(&caps, 0, sizeof caps);
    caps.size = sizeof caps;
    if (NtShzSound(SHZ_SND_OP_CAPTURE_QUERY, 0, 0, &caps, sizeof caps, &ret) < 0 || ret < sizeof caps || !caps.present)
        return FALSE;
    if (percent) *percent = to_percent(caps.gain, SHZ_SND_CAPTURE_UNITY);
    if (muted) *muted = caps.muted != 0;
    if (in_use) *in_use = caps.active != 0;
    return TRUE;
}

DLLAPI BOOL WINAPI ShzSoundSetMic(uint32_t percent, BOOL muted)
{
    shz_snd_capture_gain g;
    ULONG ret = 0;
    if (percent > 800) percent = 800;
    memset(&g, 0, sizeof g);
    g.size = sizeof g;
    g.gain = (uint32_t)(((uint64_t)percent * SHZ_SND_CAPTURE_UNITY + 50u) / 100u);
    g.muted = muted != 0;
    return NtShzSound(SHZ_SND_OP_CAPTURE_GAIN_SET, &g, sizeof g, 0, 0, &ret) >= 0;
}

DLLAPI uint32_t WINAPI ShzSoundApps(shzsound_app *out, uint32_t max)
{
    shza_session s[SHZA_MAX_SESSIONS];
    uint32_t n = shza_sessions(s, SHZA_MAX_SESSIONS), i, k;
    if (n > max) n = max;
    for (i = 0; i < n; ++i) {
        out[i].pid = s[i].pid;
        out[i].volume = to_percent(s[i].volume, SHZA_UNITY);
        out[i].muted = s[i].mute;
        out[i].peak = to_percent(s[i].peak, SHZA_UNITY);
        for (k = 0; k + 1 < SHZA_NAME_CHARS && s[i].name[k]; ++k) out[i].name[k] = (WCHAR)s[i].name[k];
        out[i].name[k] = 0;
    }
    return n;
}

DLLAPI BOOL WINAPI ShzSoundSetApp(uint32_t pid, uint32_t percent, BOOL muted)
{
    if (!pid || percent > 100) return FALSE;
    return shza_session_set(pid, (uint32_t)(((uint64_t)percent * SHZA_UNITY + 50u) / 100u), muted != 0);
}

DLLAPI void WINAPI ShzSoundMeter(uint32_t *left, uint32_t *right)
{
    shza_meter(left, right);
    *left = to_percent(*left, SHZA_UNITY);
    *right = to_percent(*right, SHZA_UNITY);
}

DLLAPI uint32_t WINAPI ShzSoundOutputs(shzsound_output *out, uint32_t max)
{
    uint32_t ids[SHZA_MAX_OUTPUTS + 1], n, i, k, selected = shza_selected_output();
    uint16_t names[SHZA_MAX_OUTPUTS + 1][SHZA_NAME_CHARS];
    n = shza_outputs(ids, names, SHZA_MAX_OUTPUTS + 1);
    if (n > max) n = max;
    for (i = 0; i < n; ++i) {
        out[i].id = ids[i];
        out[i].selected = ids[i] == selected;
        for (k = 0; k + 1 < SHZA_NAME_CHARS && names[i][k]; ++k) out[i].name[k] = (WCHAR)names[i][k];
        out[i].name[k] = 0;
        if (!ids[i]) lstrcpynW(out[i].name, L"\uC2A4\uD53C\uCEE4", SHZA_NAME_CHARS);    /* the built-in output */
    }
    return n;
}

DLLAPI BOOL WINAPI ShzSoundSelectOutput(uint32_t id) { return shza_select_output(id); }

DLLAPI BOOL WINAPI ShzSoundGetEffects(shza_fx_params *p)
{
    if (!p || p->size != sizeof *p) return FALSE;
    shza_fx_get(p);
    return TRUE;
}

DLLAPI BOOL WINAPI ShzSoundSetEffects(const shza_fx_params *p) { return p && shza_fx_set_params(p); }

DLLAPI uint32_t WINAPI ShzSoundPresetCount(void) { return SHZA_PRESETS; }
DLLAPI const WCHAR *WINAPI ShzSoundPresetName(uint32_t index) { return (const WCHAR *)shza_preset_name(index); }

DLLAPI BOOL WINAPI ShzSoundApplyPreset(uint32_t index)
{
    shza_fx_params p;
    shza_fx_get(&p);
    return shza_preset_apply(index, &p) && shza_fx_set_params(&p);
}

DLLAPI int WINAPI ShzSoundImportCorrection(const WCHAR *path)
{
    shza_fx_params p;
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    LARGE_INTEGER size;
    char *text = 0;
    DWORD got = 0;
    int n = -1;
    if (f == INVALID_HANDLE_VALUE) return -1;
    if (GetFileSizeEx(f, &size) && size.QuadPart > 0 && size.QuadPart <= SHZA_CORRECTION_MAX &&
        (text = HeapAlloc(GetProcessHeap(), 0, (size_t)size.QuadPart)) != 0 &&
        ReadFile(f, text, (DWORD)size.QuadPart, &got, 0)) {
        shza_fx_get(&p);
        n = shza_correction_parse(text, got, &p);
        if (n >= 0 && !shza_fx_set_params(&p)) n = -1;
    }
    if (text) HeapFree(GetProcessHeap(), 0, text);
    CloseHandle(f);
    return n;
}

DLLAPI BOOL WINAPI ShzSoundClearCorrection(void)
{
    shza_fx_params p;
    shza_fx_get(&p);
    p.peq_count = 0;
    p.preamp_db = 0;
    return shza_fx_set_params(&p);
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID res)
{
    (void)h; (void)reason; (void)res;
    return TRUE;
}
