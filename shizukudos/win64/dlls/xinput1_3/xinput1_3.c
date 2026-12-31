/* SPDX-License-Identifier: GPL-2.0-only
 * xinput1_3.dll - game controllers (see ../xinput1_4/xinput_core.h). Ordinal 100 (XInputGetStateEx) also reports the
 * guide button. */
#include "../xinput1_4/xinput_core.h"

DLLAPI DWORD WINAPI XInputGetState(DWORD user, XINPUT_STATE *state) { return xi_get_state(user, state, 0); }
DLLAPI DWORD WINAPI XInputGetStateEx(DWORD user, XINPUT_STATE *state) { return xi_get_state(user, state, 1); }
DLLAPI DWORD WINAPI XInputSetState(DWORD user, XINPUT_VIBRATION *v) { return xi_set_state(user, v); }
DLLAPI DWORD WINAPI XInputGetCapabilities(DWORD user, DWORD flags, XINPUT_CAPABILITIES *caps) { return xi_capabilities(user, flags, caps); }
DLLAPI void WINAPI XInputEnable(BOOL enable) { xi_enable(enable); }
DLLAPI DWORD WINAPI XInputGetDSoundAudioDeviceGuids(DWORD user, GUID *render, GUID *capture) { return xi_audio_guids(user, render, capture); }
DLLAPI DWORD WINAPI XInputGetBatteryInformation(DWORD user, BYTE kind, XINPUT_BATTERY_INFORMATION *info) { return xi_battery(user, kind, info); }
DLLAPI DWORD WINAPI XInputGetKeystroke(DWORD user, DWORD reserved, PXINPUT_KEYSTROKE k) { return xi_keystroke(user, reserved, k); }
