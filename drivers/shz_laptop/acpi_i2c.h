/* SPDX-License-Identifier: GPL-2.0-only
 * HID-over-I2C devices as the firmware declares them, read from the DSDT and SSDTs without an AML interpreter.
 *
 * A Device whose _HID or _CID is PNP0C50 (or ACPI0C50) and that holds an I2cSerialBus resource with a fixed address is
 * reported with that address and the _ADR of the controller the resource names. Addresses that firmware code fills in
 * at run time (left 0 in the template) are counted, not guessed. */
#ifndef SHZ_ACPI_I2C_H
#define SHZ_ACPI_I2C_H
#include <stddef.h>
#include <stdint.h>

#define SHZ_ACPI_I2C_DEVICES 16u
#define SHZ_ACPI_I2C_CONTROLLERS 64u
#define SHZ_ACPI_I2C_SCOPES 2048u

struct shz_acpi_i2c_device {
    char name[5];                   /* the device's ACPI name */
    char controller[5];             /* last segment of the resource's controller path */
    uint32_t adr;                   /* the controller's _ADR (PCI device << 16 | function); valid when has_adr */
    uint16_t address;               /* 7-bit I2C address */
    uint8_t has_adr;
};
struct shz_acpi_i2c_table {
    struct shz_acpi_i2c_device device[SHZ_ACPI_I2C_DEVICES];
    uint32_t count, computed;       /* computed: declared, but the address is not in the template */
    struct { char name[4]; uint32_t adr; } controller[SHZ_ACPI_I2C_CONTROLLERS];
    uint32_t controllers;
    /* scratch for one table */
    struct { uint32_t start, end; char name[4]; uint8_t hid; } scope[SHZ_ACPI_I2C_SCOPES];
    uint32_t scopes;
};
/* Zero `t` once, add every table's AML (the bytes after the 36-byte header), then resolve. */
void shz_acpi_i2c_add(struct shz_acpi_i2c_table *t, const uint8_t *aml, size_t bytes);
void shz_acpi_i2c_resolve(struct shz_acpi_i2c_table *t);
#endif
