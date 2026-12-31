/* SPDX-License-Identifier: GPL-2.0-only
 * Guest check of shzsound.dll, the sound settings API of the Sound Manager and Settings: master volume, outputs, presets,
 * effect settings and headphone correction files. Without a sound device it only checks that it says so. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shzsound.h>
#include "u_check.h"

static const char correction[] =
    "Preamp: -6.0 dB\r\n"
    "Filter 1: ON PK Fc 100 Hz Gain 3.5 dB Q 1.41\r\n"
    "Filter 2: ON HSC Fc 8000 Hz Gain -2.0 dB Q 0.70\r\n";

int main(void)
{
    static const WCHAR path[] = L"C:\\SHZ\\t_u_sound.txt";
    shzsound_output out[4];
    shza_fx_params fx, saved;
    uint32_t percent = 0, i;
    BOOL muted = TRUE;
    HANDLE f;
    DWORD n;

    if (!ShzSoundPresent()) {
        U_CHECK("without a device there are no outputs", ShzSoundOutputs(out, 4) == 0);
        {
        printf("t_u_sound: %d checks, %d failed\n", u_checks, u_failures);
        return u_failures;
    }
    }
    U_CHECK("set the master volume and mute", ShzSoundSetMaster(40, TRUE));
    U_CHECK("master volume reads back", ShzSoundGetMaster(&percent, &muted) && percent == 40 && muted);
    U_CHECK("restore the master volume", ShzSoundSetMaster(100, FALSE));

    U_CHECK("the built-in output is listed", ShzSoundOutputs(out, 4) >= 1 && out[0].id == 0 && out[0].name[0]);

    fx.size = 0;
    U_CHECK("a wrong size is refused", !ShzSoundGetEffects(&fx));
    saved.size = sizeof saved;
    U_CHECK("read the effect settings", ShzSoundGetEffects(&saved));

    U_CHECK("eight presets", ShzSoundPresetCount() == 8);
    for (i = 0; i < ShzSoundPresetCount(); ++i)
        if (!ShzSoundPresetName(i) || !ShzSoundPresetName(i)[0]) break;
    U_CHECK("every preset has a name", i == ShzSoundPresetCount() && !ShzSoundPresetName(i));
    U_CHECK("apply the bass preset", ShzSoundApplyPreset(6));
    fx.size = sizeof fx;
    U_CHECK("the preset took effect", ShzSoundGetEffects(&fx) && fx.enabled && (fx.bass_db > 0 || (fx.eq_on && fx.eq_db[0] > 0)));
    U_CHECK("an unknown preset is refused", !ShzSoundApplyPreset(99));

    f = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
    U_CHECK("write a correction file", f != INVALID_HANDLE_VALUE && WriteFile(f, correction, sizeof correction - 1, &n, 0));
    CloseHandle(f);
    U_CHECK("two filters are taken from it", ShzSoundImportCorrection(path) == 2);
    fx.size = sizeof fx;
    U_CHECK("the service holds the filters and the preamp", ShzSoundGetEffects(&fx) && fx.peq_count == 2 && fx.peq[0].hz > 99 && fx.peq[0].hz < 101 &&
          fx.preamp_db < -5.9f && fx.preamp_db > -6.1f);
    U_CHECK("a missing file is refused", ShzSoundImportCorrection(L"C:\\SHZ\\no such file.txt") == -1);
    U_CHECK("clear the correction", ShzSoundClearCorrection());
    fx.size = sizeof fx;
    U_CHECK("no filters remain", ShzSoundGetEffects(&fx) && fx.peq_count == 0);
    DeleteFileW(path);
    U_CHECK("restore the effect settings", ShzSoundSetEffects(&saved));
    printf("t_u_sound: %d checks, %d failed\n", u_checks, u_failures);
    return u_failures;
}
