/* SPDX-License-Identifier: GPL-2.0-only
 * winmm.dll joy*: the multimedia joystick API over the game controller slots (shzpad.h). Joystick ids 0..3 are the slots;
 * like Windows, joyGetNumDevs counts the sixteen ids the interface has, plugged in or not. A controller looks as Windows
 * shows an Xbox pad: X/Y left stick, Z both triggers, R/U the right stick (down/right positive), a POV hat, ten buttons.
 * Capture (joySetCapture) is not provided: it needs a message source for controller movement. */
#include "nt.h"
#define _WINMM_
#include <mmsystem.h>
#include "shzpad.h"

#define JOY_IDS 16u

/* JOYERR_NOERROR, or why `id` cannot be read; *pad is filled on success */
static MMRESULT joy_read(UINT_PTR id, shz_pad_t *pad)
{
    if (id >= JOY_IDS) return JOYERR_PARMS;
    return id < SHZ_PADS && shz_pad_read((unsigned)id, pad) ? JOYERR_NOERROR : JOYERR_UNPLUGGED;
}

DLLAPI UINT WINAPI joyGetNumDevs(void) { return JOY_IDS; }

DLLAPI MMRESULT WINAPI joyGetPos(UINT id, LPJOYINFO info)
{
    shz_pad_t p;
    MMRESULT r;
    if (!info) return MMSYSERR_INVALPARAM;
    if ((r = joy_read(id, &p)) != JOYERR_NOERROR) return r;
    info->wXpos = shz_pad_x(&p);
    info->wYpos = shz_pad_y(&p);
    info->wZpos = shz_pad_z(&p);
    info->wButtons = shz_pad_buttons(&p) & (JOY_BUTTON1 | JOY_BUTTON2 | JOY_BUTTON3 | JOY_BUTTON4);
    return JOYERR_NOERROR;
}

DLLAPI MMRESULT WINAPI joyGetPosEx(UINT id, LPJOYINFOEX info)
{
    shz_pad_t p;
    MMRESULT r;
    DWORD flags, buttons;
    if (!info) return MMSYSERR_INVALPARAM;
    if (info->dwSize != sizeof *info) return JOYERR_PARMS;
    if ((r = joy_read(id, &p)) != JOYERR_NOERROR) return r;
    flags = info->dwFlags;
    buttons = shz_pad_buttons(&p);
    if (flags & JOY_RETURNX) info->dwXpos = shz_pad_x(&p);
    if (flags & JOY_RETURNY) info->dwYpos = shz_pad_y(&p);
    if (flags & JOY_RETURNZ) info->dwZpos = shz_pad_z(&p);
    if (flags & JOY_RETURNR) info->dwRpos = shz_pad_ry(&p);
    if (flags & JOY_RETURNU) info->dwUpos = shz_pad_rx(&p);
    if (flags & JOY_RETURNV) info->dwVpos = 0;
    if (flags & JOY_RETURNBUTTONS) {
        info->dwButtons = buttons;
        info->dwButtonNumber = buttons ? (DWORD)__builtin_ctz(buttons) + 1 : 0;      /* the lowest one held */
    }
    if (flags & (JOY_RETURNPOV | JOY_RETURNPOVCTS)) {
        const uint32_t pov = shz_pad_pov(&p);
        info->dwPOV = pov == SHZ_PAD_POV_CENTERED ? JOY_POVCENTERED : pov;
    }
    return JOYERR_NOERROR;
}

/* the fields JOYCAPSA and JOYCAPSW share, between szPname and szRegKey */
#define FILL_CAPS(c) do { \
    (c).wXmax = (c).wYmax = (c).wZmax = (c).wRmax = (c).wUmax = 0xFFFF; \
    (c).wNumButtons = SHZ_PAD_BUTTONS; \
    (c).wPeriodMin = 10; (c).wPeriodMax = 1000; \
    (c).wCaps = JOYCAPS_HASZ | JOYCAPS_HASR | JOYCAPS_HASU | JOYCAPS_HASPOV | JOYCAPS_POV4DIR; \
    (c).wMaxAxes = 6; (c).wNumAxes = 5; (c).wMaxButtons = 32; \
} while (0)

static MMRESULT joy_caps(UINT_PTR id, JOYCAPSW *caps)
{
    static const WCHAR name[] = L"Game Controller";
    shz_pad_t p;
    unsigned i;
    if (id >= JOY_IDS) return MMSYSERR_NODRIVER;
    if (joy_read(id, &p) != JOYERR_NOERROR) return JOYERR_PARMS;
    memset(caps, 0, sizeof *caps);
    caps->wMid = p.vendor;
    caps->wPid = p.product;
    for (i = 0; i < sizeof name / sizeof name[0]; ++i) caps->szPname[i] = name[i];
    FILL_CAPS(*caps);
    return JOYERR_NOERROR;
}

DLLAPI MMRESULT WINAPI joyGetDevCapsW(UINT_PTR id, LPJOYCAPSW caps, UINT cb)
{
    JOYCAPSW full;
    MMRESULT r;
    if (!caps || !cb) return MMSYSERR_INVALPARAM;
    if ((r = joy_caps(id, &full)) != JOYERR_NOERROR) return r;
    memcpy(caps, &full, cb < sizeof full ? cb : sizeof full);
    return JOYERR_NOERROR;
}

DLLAPI MMRESULT WINAPI joyGetDevCapsA(UINT_PTR id, LPJOYCAPSA caps, UINT cb)
{
    JOYCAPSW w;
    JOYCAPSA a;
    MMRESULT r;
    unsigned i;
    if (!caps || !cb) return MMSYSERR_INVALPARAM;
    if ((r = joy_caps(id, &w)) != JOYERR_NOERROR) return r;
    memset(&a, 0, sizeof a);
    a.wMid = w.wMid;
    a.wPid = w.wPid;
    for (i = 0; i + 1 < MAXPNAMELEN && w.szPname[i]; ++i) a.szPname[i] = (CHAR)w.szPname[i];
    FILL_CAPS(a);
    memcpy(caps, &a, cb < sizeof a ? cb : sizeof a);
    return JOYERR_NOERROR;
}

DLLAPI MMRESULT WINAPI joySetCapture(HWND window, UINT id, UINT period, BOOL changed)
{
    shz_pad_t p;
    MMRESULT r;
    (void)period; (void)changed;
    if (!window) return JOYERR_PARMS;
    if ((r = joy_read(id, &p)) != JOYERR_NOERROR) return r;
    return JOYERR_NOCANDO;
}

DLLAPI MMRESULT WINAPI joyReleaseCapture(UINT id) { return id < JOY_IDS ? JOYERR_NOERROR : JOYERR_PARMS; }
