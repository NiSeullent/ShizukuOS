/* SPDX-License-Identifier: GPL-2.0-only
 * The few ACPI values needed to turn the machine off or restart it: the PM1 control ports, the \_S5 sleep type from the
 * DSDT and the FADT reset register. Pure parser (firmware memory is read through a callback), host-tested.
 */
#ifndef K64_ACPI_POWER_H
#define K64_ACPI_POWER_H
#include <stdint.h>

typedef struct {
    uint32_t pm1a_cnt, pm1b_cnt;        /* I/O ports; pm1b 0 = none */
    uint32_t smi_cmd;                   /* 0 = ACPI mode cannot (and need not) be enabled */
    uint8_t acpi_enable;
    uint8_t slp_typa, slp_typb;
    uint8_t has_s5;
    uint32_t reset_port;                /* FADT RESET_REG in I/O space; 0 = none */
    uint8_t reset_value;
} k64_acpi_power_t;

typedef int (*k64_acpi_read_fn)(void *ctx, uint64_t pa, void *dst, uint32_t len);  /* 0 = ok */

/* 0 when a FADT was read; has_s5 and reset_port tell which actions it describes. */
int k64_acpi_power_parse(k64_acpi_read_fn read, void *ctx, uint64_t rsdp, k64_acpi_power_t *out);
/* Calls visit() for the DSDT and every SSDT: physical address and length, header included. */
void k64_acpi_each_aml(k64_acpi_read_fn read, void *ctx, uint64_t rsdp,
                       void (*visit)(void *, uint64_t, uint32_t), void *visit_ctx);
/* Looks for `Name(\_S5_, Package(){a, b, ...})` in AML bytes. 0 and *a, *b when found. */
int k64_acpi_find_s5(const uint8_t *aml, uint32_t len, uint8_t *a, uint8_t *b);
#endif
