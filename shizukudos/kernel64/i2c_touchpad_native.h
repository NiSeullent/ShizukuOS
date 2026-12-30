/* SPDX-License-Identifier: GPL-2.0-only
 * Kernel64 binding of the HID-over-I2C touchpad session (drivers/shz_laptop/touchpad_i2c.h) to the Intel LPSS I2C PCI
 * functions. Standalone profile only. */
#ifndef K64_I2C_TOUCHPAD_NATIVE_H
#define K64_I2C_TOUCHPAD_NATIVE_H
#include <stdint.h>

/* Relative motion, buttons bit0 L / 1 R / 2 M, wheel in detents; called from the touchpad thread. */
typedef void (*k64_i2c_publish_fn)(int32_t dx, int32_t dy, uint8_t buttons, int32_t wheel);
/* Finds the controllers (PCI configuration access only, on the caller's thread) and, if there is one, starts the thread
 * that probes and polls. Returns at once on machines without such a controller. */
void k64_i2c_touchpad_start(k64_i2c_publish_fn publish);
/* Truthful one-line state; a static string. */
const char *k64_i2c_touchpad_status(void);
#endif
