/* SPDX-License-Identifier: GPL-2.0-only
 * xinput9_1_0.dll - the reduced, in-box XInput of older programs (see ../xinput1_4/xinput_core.h). */
#include "../xinput1_4/xinput_core.h"

DLLAPI DWORD WINAPI XInputGetState(DWORD user, XINPUT_STATE *state) { return xi_get_state(user, state, 0); }
DLLAPI DWORD WINAPI XInputSetState(DWORD user, XINPUT_VIBRATION *v) { return xi_set_state(user, v); }
DLLAPI DWORD WINAPI XInputGetCapabilities(DWORD user, DWORD flags, XINPUT_CAPABILITIES *caps) { return xi_capabilities(user, flags, caps); }
DLLAPI DWORD WINAPI XInputGetDSoundAudioDeviceGuids(DWORD user, GUID *render, GUID *capture) { return xi_audio_guids(user, render, capture); }
