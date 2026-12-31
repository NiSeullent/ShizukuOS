/* SPDX-License-Identifier: GPL-2.0-only -- USB speakers and headsets (usb_sound.c). */
#ifndef K64_USB_SOUND_H
#define K64_USB_SOUND_H
#include "audio.h"
#include "../../drivers/xhci_usb/usb_function.h"

extern const struct xhcih_class k64_usbsound_class;

/* The backend the PCM service uses: a plugged USB output while one is there, else `pci`. The choice only changes
 * while no stream is open. */
const audio_backend *k64_usbsound_select(const audio_backend *pci);
#endif
