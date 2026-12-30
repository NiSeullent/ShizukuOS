/* SPDX-License-Identifier: GPL-2.0-only
 * The body of the three XInput DLLs (xinput1_4, xinput1_3, xinput9_1_0) over the kernel's controller slots (shzpad.h).
 * User index = slot. Each DLL exports its own subset; the state below (enable switch, motor speeds, keystroke history)
 * is per DLL and per process.
 *
 * The kernel gives a process that may not read input the connected controllers at rest, and refuses its motor requests;
 * XInput has no "not allowed" result, so XInputSetState reports success then and the motors stay as they were. */
#ifndef SHZ_XINPUT_CORE_H
#define SHZ_XINPUT_CORE_H
#include "nt.h"
#include <xinput.h>
#include "shzpad.h"

#define XI_GUIDE 0x0400u                    /* the guide button: only XInputGetStateEx reports it */
#define XI_ALL_BUTTONS 0xF3FFu
#define XI_REPEAT_DELAY_MS 400u
#define XI_REPEAT_MS 100u
#define XI_NOT_CONNECTED_STATUS ((int32_t)0xC000009D)

static SRWLOCK xi_lock = SRWLOCK_INIT;
static int xi_disabled;
static XINPUT_VIBRATION xi_wanted[SHZ_PADS];
static struct { uint32_t held, repeat; ULONGLONG due; } xi_keys[SHZ_PADS];

static DWORD xi_get_state(DWORD user, XINPUT_STATE *state, int with_guide)
{
    shz_pad_t p;
    if (user >= XUSER_MAX_COUNT || !state) return ERROR_BAD_ARGUMENTS;
    if (!shz_pad_read(user, &p)) return ERROR_DEVICE_NOT_CONNECTED;
    memset(state, 0, sizeof *state);
    state->dwPacketNumber = p.packet;
    if (xi_disabled) return ERROR_SUCCESS;          /* XInputEnable(FALSE): neutral data */
    state->Gamepad.wButtons = (WORD)(p.buttons & (XI_ALL_BUTTONS | (with_guide ? XI_GUIDE : 0u)));
    state->Gamepad.bLeftTrigger = p.left_trigger;
    state->Gamepad.bRightTrigger = p.right_trigger;
    state->Gamepad.sThumbLX = p.lx;
    state->Gamepad.sThumbLY = p.ly;
    state->Gamepad.sThumbRX = p.rx;
    state->Gamepad.sThumbRY = p.ry;
    return ERROR_SUCCESS;
}

static DWORD xi_set_state(DWORD user, const XINPUT_VIBRATION *v)
{
    shz_pad_t p;
    int32_t st = 0;
    if (user >= XUSER_MAX_COUNT || !v) return ERROR_BAD_ARGUMENTS;
    if (!shz_pad_read(user, &p)) return ERROR_DEVICE_NOT_CONNECTED;
    AcquireSRWLockExclusive(&xi_lock);
    xi_wanted[user] = *v;
    if (!xi_disabled) st = shz_pad_motors(user, v->wLeftMotorSpeed, v->wRightMotorSpeed);
    ReleaseSRWLockExclusive(&xi_lock);
    return st == XI_NOT_CONNECTED_STATUS ? ERROR_DEVICE_NOT_CONNECTED : ERROR_SUCCESS;
}

static void xi_enable(BOOL enable)
{
    unsigned i;
    AcquireSRWLockExclusive(&xi_lock);
    if (xi_disabled != !enable) {
        xi_disabled = !enable;
        for (i = 0; i < SHZ_PADS; ++i)
            if (xi_wanted[i].wLeftMotorSpeed || xi_wanted[i].wRightMotorSpeed)
                shz_pad_motors(i, enable ? xi_wanted[i].wLeftMotorSpeed : 0, enable ? xi_wanted[i].wRightMotorSpeed : 0);
    }
    ReleaseSRWLockExclusive(&xi_lock);
}

static DWORD xi_capabilities(DWORD user, DWORD flags, XINPUT_CAPABILITIES *caps)
{
    shz_pad_t p;
    if (user >= XUSER_MAX_COUNT || !caps || (flags & ~(DWORD)XINPUT_FLAG_GAMEPAD)) return ERROR_BAD_ARGUMENTS;
    if (!shz_pad_read(user, &p)) return ERROR_DEVICE_NOT_CONNECTED;
    memset(caps, 0, sizeof *caps);
    caps->Type = XINPUT_DEVTYPE_GAMEPAD;
    caps->SubType = XINPUT_DEVSUBTYPE_GAMEPAD;
    caps->Flags = p.rumble ? XINPUT_CAPS_FFB_SUPPORTED : 0;
    caps->Gamepad.wButtons = XI_ALL_BUTTONS;
    caps->Gamepad.bLeftTrigger = caps->Gamepad.bRightTrigger = 0xFF;
    caps->Gamepad.sThumbLX = caps->Gamepad.sThumbLY = caps->Gamepad.sThumbRX = caps->Gamepad.sThumbRY = (SHORT)0xFFC0;
    if (p.rumble) caps->Vibration.wLeftMotorSpeed = caps->Vibration.wRightMotorSpeed = 0xFFFF;
    return ERROR_SUCCESS;
}

/* The kernel slot does not say how a controller is attached or charged. The Xbox protocols are the wired USB ones;
 * anything else is reported as a battery type nobody knows. */
static DWORD xi_battery(DWORD user, BYTE kind, XINPUT_BATTERY_INFORMATION *info)
{
    shz_pad_t p;
    if (user >= XUSER_MAX_COUNT || !info || kind > BATTERY_DEVTYPE_HEADSET) return ERROR_BAD_ARGUMENTS;
    info->BatteryType = BATTERY_TYPE_DISCONNECTED;
    info->BatteryLevel = BATTERY_LEVEL_EMPTY;
    if (!shz_pad_read(user, &p)) return ERROR_DEVICE_NOT_CONNECTED;
    if (kind == BATTERY_DEVTYPE_HEADSET) return ERROR_SUCCESS;          /* no headset audio function */
    if (p.type == SHZ_PAD_XBOX360 || p.type == SHZ_PAD_XBOXONE) {
        info->BatteryType = BATTERY_TYPE_WIRED;
        info->BatteryLevel = BATTERY_LEVEL_FULL;
    } else
        info->BatteryType = BATTERY_TYPE_UNKNOWN;
    return ERROR_SUCCESS;
}

static DWORD xi_audio_guids(DWORD user, GUID *render, GUID *capture)
{
    shz_pad_t p;
    if (user >= XUSER_MAX_COUNT || !render || !capture) return ERROR_BAD_ARGUMENTS;
    if (!shz_pad_read(user, &p)) return ERROR_DEVICE_NOT_CONNECTED;
    memset(render, 0, sizeof *render);
    memset(capture, 0, sizeof *capture);
    return ERROR_SUCCESS;
}

/* ---------------------------------------------------------------- XInputGetKeystroke */

/* 0..15: buttons and triggers; 16..23: left stick directions; 24..31: right stick directions */
static const WORD xi_vk[32] = {
    VK_PAD_A, VK_PAD_B, VK_PAD_X, VK_PAD_Y, VK_PAD_RSHOULDER, VK_PAD_LSHOULDER, VK_PAD_LTRIGGER, VK_PAD_RTRIGGER,
    VK_PAD_DPAD_UP, VK_PAD_DPAD_DOWN, VK_PAD_DPAD_LEFT, VK_PAD_DPAD_RIGHT, VK_PAD_START, VK_PAD_BACK,
    VK_PAD_LTHUMB_PRESS, VK_PAD_RTHUMB_PRESS,
    VK_PAD_LTHUMB_UP, VK_PAD_LTHUMB_DOWN, VK_PAD_LTHUMB_RIGHT, VK_PAD_LTHUMB_LEFT,
    VK_PAD_LTHUMB_UPLEFT, VK_PAD_LTHUMB_UPRIGHT, VK_PAD_LTHUMB_DOWNRIGHT, VK_PAD_LTHUMB_DOWNLEFT,
    VK_PAD_RTHUMB_UP, VK_PAD_RTHUMB_DOWN, VK_PAD_RTHUMB_RIGHT, VK_PAD_RTHUMB_LEFT,
    VK_PAD_RTHUMB_UPLEFT, VK_PAD_RTHUMB_UPRIGHT, VK_PAD_RTHUMB_DOWNRIGHT, VK_PAD_RTHUMB_DOWNLEFT};

/* index of the stick direction in the order above, -1 inside the dead zone */
static int xi_direction(int x, int y, int dead)
{
    const int h = x > dead ? 1 : x < -dead ? -1 : 0, v = y > dead ? 1 : y < -dead ? -1 : 0;
    if (!h && !v) return -1;
    if (!h) return v > 0 ? 0 : 1;
    if (!v) return h > 0 ? 2 : 3;
    if (v > 0) return h < 0 ? 4 : 5;
    return h > 0 ? 6 : 7;
}

static uint32_t xi_key_mask(const shz_pad_t *p)
{
    static const WORD button[16] = {0x1000, 0x2000, 0x4000, 0x8000, 0x0200, 0x0100, 0, 0,
                                    0x0001, 0x0002, 0x0004, 0x0008, 0x0010, 0x0020, 0x0040, 0x0080};
    uint32_t mask = 0;
    int i, d;
    for (i = 0; i < 16; ++i)
        if (p->buttons & button[i]) mask |= 1u << i;
    if (p->left_trigger > XINPUT_GAMEPAD_TRIGGER_THRESHOLD) mask |= 1u << 6;
    if (p->right_trigger > XINPUT_GAMEPAD_TRIGGER_THRESHOLD) mask |= 1u << 7;
    d = xi_direction(p->lx, p->ly, XINPUT_GAMEPAD_LEFT_THUMB_DEADZONE);
    if (d >= 0) mask |= 1u << (16 + d);
    d = xi_direction(p->rx, p->ry, XINPUT_GAMEPAD_RIGHT_THUMB_DEADZONE);
    if (d >= 0) mask |= 1u << (24 + d);
    return mask;
}

/* The next event of one controller: releases first, then presses, then the repeat of the last key pressed. */
static int xi_next_key(unsigned user, uint32_t now_down, XINPUT_KEYSTROKE *k)
{
    const ULONGLONG now = GetTickCount64();
    uint32_t up = xi_keys[user].held & ~now_down, down = now_down & ~xi_keys[user].held, bit;
    WORD flags;
    if (up) {
        bit = up & (0u - up);
        xi_keys[user].held &= ~bit;
        flags = XINPUT_KEYSTROKE_KEYUP;
        if (xi_keys[user].repeat == bit) xi_keys[user].repeat = 0;
    } else if (down) {
        bit = down & (0u - down);
        xi_keys[user].held |= bit;
        xi_keys[user].repeat = bit;
        xi_keys[user].due = now + XI_REPEAT_DELAY_MS;
        flags = XINPUT_KEYSTROKE_KEYDOWN;
    } else if (xi_keys[user].repeat && now >= xi_keys[user].due) {
        bit = xi_keys[user].repeat;
        xi_keys[user].due = now + XI_REPEAT_MS;
        flags = XINPUT_KEYSTROKE_KEYDOWN | XINPUT_KEYSTROKE_REPEAT;
    } else
        return 0;
    memset(k, 0, sizeof *k);
    k->VirtualKey = xi_vk[__builtin_ctz(bit)];
    k->Flags = flags;
    k->UserIndex = (BYTE)user;
    return 1;
}

static DWORD xi_keystroke(DWORD user, DWORD reserved, XINPUT_KEYSTROKE *k)
{
    unsigned first = user == XUSER_INDEX_ANY ? 0 : (unsigned)user, last = user == XUSER_INDEX_ANY ? SHZ_PADS - 1 : (unsigned)user, i;
    DWORD result = ERROR_DEVICE_NOT_CONNECTED;
    if ((user >= XUSER_MAX_COUNT && user != XUSER_INDEX_ANY) || reserved || !k) return ERROR_BAD_ARGUMENTS;
    AcquireSRWLockExclusive(&xi_lock);
    for (i = first; i <= last; ++i) {
        shz_pad_t p;
        if (!shz_pad_read(i, &p)) { xi_keys[i].held = xi_keys[i].repeat = 0; continue; }
        if (xi_next_key(i, xi_disabled ? 0 : xi_key_mask(&p), k)) { result = ERROR_SUCCESS; break; }
        result = ERROR_EMPTY;
    }
    ReleaseSRWLockExclusive(&xi_lock);
    return result;
}
#endif
