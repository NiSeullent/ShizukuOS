/* SPDX-License-Identifier: GPL-2.0-only
 * HID-over-I2C touchpad session over an LPSS I2C controller, without ACPI: the
 * device is found by probing, polled without its GPIO interrupt, and used in the
 * mouse mode every touchpad starts in. Descriptor, report and motion handling
 * are the existing hidi2c.c, hid.c and pointer_adapter.c.
 *
 * What probing cannot find: a device at another address or HID descriptor
 * register than the few tried, one that ACPI has to power on or release from
 * reset first, or one behind a controller that is not an LPSS PCI function. */
#ifndef SHZ_TOUCHPAD_I2C_H
#define SHZ_TOUCHPAD_I2C_H
#include "laptop.h"
#include "lpss_i2c.h"
#include "touch.h"

#define SHZ_I2CTP_LOST 2u
#define SHZ_I2CTP_TIMEOUT_US 500000u
/* Consecutive failed polls before the device is declared gone. */
#define SHZ_I2CTP_ERROR_LIMIT 250u
/* A bus that replays the last report when nothing is pending would move the
 * pointer forever: identical moving reports past this run are not applied. */
#define SHZ_I2CTP_REPLAY_LIMIT 250u

struct shz_i2ctp_sink {
    void *context;
    /* Relative motion, buttons bit0 L / 1 R / 2 M, wheel in detents. */
    void (*event)(void *,int32_t dx,int32_t dy,uint8_t buttons,int32_t wheel);
    /* Touch screen: one call per finger that landed, moved or lifted, 0..65535 across the screen. state 0: lifted,
     * 1: on the glass, SHZ_I2CTP_LOST: the session is closing under it. 0 here: touch screens are refused. */
    void (*touch)(void *,uint16_t id,uint16_t x,uint16_t y,uint8_t state);
};
struct shz_i2ctp {
    struct shz_lpss_i2c *bus;
    struct shz_i2ctp_sink sink;
    struct shz_hidi2c hid;
    struct shz_pointer_adapter adapter;
    uint64_t generation;
    uint32_t errors,replay,events,refused;
    int32_t wheel;
    uint16_t address,descriptor_register;
    uint16_t last_bytes;
    uint8_t buttons,open;
    uint8_t screen;             /* the open device is a touch screen */
    struct shztouch_state finger;
    uint8_t report[SHZ_HID_REPORT_MAX],last[SHZ_HID_REPORT_MAX];
};
/* Zero the object once. Probes the bus and, on success, leaves the session open.
 * SHZ_DRIVER_OK; SHZ_NOT_FOUND: nothing valid answered; SHZ_UNSUPPORTED: a
 * HID-I2C device answered but is no usable pointer; SHZ_TIMEOUT: the bus is
 * stuck. Only reads and the 2-byte descriptor register selection are sent to a
 * device until it has returned a valid 30-byte HID descriptor. */
int shz_i2ctp_probe(struct shz_i2ctp *,struct shz_lpss_i2c *,const struct shz_i2ctp_sink *);
/* The same for a device that firmware declares to be HID-over-I2C at `address` (acpi_i2c.h): only that address is
 * used, with the HID descriptor registers in use, and a touch screen is taken as well as a mouse. */
int shz_i2ctp_open_declared(struct shz_i2ctp *,struct shz_lpss_i2c *,const struct shz_i2ctp_sink *,uint16_t address);
/* SHZ_DRIVER_OK: a report was consumed. SHZ_NO_EVENT: nothing. Anything else:
 * the device is lost; call shz_i2ctp_close. */
int shz_i2ctp_poll(struct shz_i2ctp *);
/* Releases held buttons. The object may be probed again. */
void shz_i2ctp_close(struct shz_i2ctp *);
#endif
