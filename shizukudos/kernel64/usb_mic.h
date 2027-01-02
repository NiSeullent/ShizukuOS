/* SPDX-License-Identifier: GPL-2.0-only -- USB headset and webcam microphones (usb_mic.c). */
#ifndef K64_USB_MIC_H
#define K64_USB_MIC_H
#include "audio.h"
#include "../../drivers/xhci_usb/usb_function.h"

/* The AudioStreaming class of usb_sound.c owns both directions and hands recording interfaces here (USB thread). */
int k64_usbmic_attach(struct xhcih_function *, const struct xhcih_usb_id *, const struct xhcih_usb_interface *,
                      const uint8_t *config, uint32_t length);
void k64_usbmic_data(struct xhcih_function *, const uint8_t *data, uint32_t length);
void k64_usbmic_detach(struct xhcih_function *);
void k64_usbmic_poll(struct xhcih_function *);

/* The backend the recording service uses: a plugged USB microphone while one is there, else `pci` (may be NULL). The
 * choice only changes while no recording is running. */
const audio_capture_backend *k64_usbmic_select(const audio_capture_backend *pci);
#endif
