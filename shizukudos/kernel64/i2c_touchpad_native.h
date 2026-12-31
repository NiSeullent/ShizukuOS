/* SPDX-License-Identifier: GPL-2.0-only
 * Kernel64 binding of the HID-over-I2C touchpad session (drivers/shz_laptop/touchpad_i2c.h) to the Intel LPSS I2C PCI
 * functions. Standalone profile only. */
#ifndef K64_I2C_TOUCHPAD_NATIVE_H
#define K64_I2C_TOUCHPAD_NATIVE_H
#include <stdint.h>

/* Relative motion, buttons bit0 L / 1 R / 2 M, wheel in detents; called from the touchpad thread. */
typedef void (*k64_i2c_publish_fn)(int32_t dx, int32_t dy, uint8_t buttons, int32_t wheel);
/* The finger on an I2C touch screen: 0..65535 across the screen. */
typedef void (*k64_i2c_touch_fn)(uint16_t id, uint16_t x, uint16_t y, uint8_t state);    /* shz_i2ctp_sink.touch */
/* Reads the HID-over-I2C devices out of the firmware's AML. Called once at boot while the tables are mapped. */
void k64_i2c_acpi_collect(int (*read)(void *, uint64_t, void *, uint32_t), void *ctx, uint64_t rsdp);
/* Finds the controllers (PCI configuration access only, on the caller's thread) and, if there is one, starts the thread
 * that probes and polls. Returns at once on machines without such a controller. */
void k64_i2c_touchpad_start(k64_i2c_publish_fn publish, k64_i2c_touch_fn touch);
/* Truthful one-line state; a static string. */
const char *k64_i2c_touchpad_status(void);
#endif
