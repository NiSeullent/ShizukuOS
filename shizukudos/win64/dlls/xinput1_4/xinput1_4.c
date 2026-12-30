/* SPDX-License-Identifier: GPL-2.0-only
 * xinput1_4.dll - game controllers (see xinput_core.h). Ordinal 100 (XInputGetStateEx) also reports the guide button. */
#include "xinput_core.h"

DLLAPI DWORD WINAPI XInputGetState(DWORD user, XINPUT_STATE *state) { return xi_get_state(user, state, 0); }
DLLAPI DWORD WINAPI XInputGetStateEx(DWORD user, XINPUT_STATE *state) { return xi_get_state(user, state, 1); }
DLLAPI DWORD WINAPI XInputSetState(DWORD user, XINPUT_VIBRATION *v) { return xi_set_state(user, v); }
DLLAPI DWORD WINAPI XInputGetCapabilities(DWORD user, DWORD flags, XINPUT_CAPABILITIES *caps) { return xi_capabilities(user, flags, caps); }
DLLAPI void WINAPI XInputEnable(BOOL enable) { xi_enable(enable); }
DLLAPI DWORD WINAPI XInputGetBatteryInformation(DWORD user, BYTE kind, XINPUT_BATTERY_INFORMATION *info) { return xi_battery(user, kind, info); }
DLLAPI DWORD WINAPI XInputGetKeystroke(DWORD user, DWORD reserved, PXINPUT_KEYSTROKE k) { return xi_keystroke(user, reserved, k); }

/* No controller here has an audio function: both endpoint names are empty. */
DLLAPI DWORD WINAPI XInputGetAudioDeviceIds(DWORD user, LPWSTR render, UINT *render_len, LPWSTR capture, UINT *capture_len)
{
    shz_pad_t p;
    if (user >= XUSER_MAX_COUNT) return ERROR_BAD_ARGUMENTS;
    if (!shz_pad_read(user, &p)) return ERROR_DEVICE_NOT_CONNECTED;
    if (render && render_len && *render_len) render[0] = 0;
    if (capture && capture_len && *capture_len) capture[0] = 0;
    if (render_len) *render_len = 0;
    if (capture_len) *capture_len = 0;
    return ERROR_SUCCESS;
}
