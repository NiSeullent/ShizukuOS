/* SPDX-License-Identifier: GPL-2.0-only
 * Host test of acpi_power.c: synthetic RSDP/XSDT/RSDT/FADT/DSDT tables, malformed variants and random corruption.
 * The read callback refuses anything outside the fake memory, so ASan sees any unchecked offset.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../acpi_power.h"

#define BASE 0x100000u
#define SIZE 0x4000u

static uint8_t *mem;
static int checks, failures;
#define CHECK(x) do { ++checks; if (!(x)) { ++failures; printf("FAIL line %d: %s\n", __LINE__, #x); } } while (0)

static int rd(void *ctx, uint64_t pa, void *dst, uint32_t len)
{
    (void)ctx;
    if (pa < BASE || pa - BASE > SIZE || len > SIZE - (pa - BASE)) return -1;
    memcpy(dst, mem + (pa - BASE), len);
    return 0;
}
static void p32(uint32_t at, uint32_t v) { memcpy(mem + at, &v, 4); }
static void p64(uint32_t at, uint64_t v) { memcpy(mem + at, &v, 8); }
static void head(uint32_t at, const char *sig, uint32_t len) { memcpy(mem + at, sig, 4); p32(at + 4, len); }

#define RSDP 0x0u
#define XSDT 0x100u
#define FADT 0x200u
#define DSDT 0x400u
#define DSDT_LEN 0x1000u

static void checksum(void)
{
    unsigned i;
    uint8_t s = 0;
    mem[RSDP + 8] = 0;
    for (i = 0; i < 20; ++i) s = (uint8_t)(s + mem[RSDP + i]);
    mem[RSDP + 8] = (uint8_t)(0 - s);
}

static void s5(uint32_t at, int root_prefix)
{
    static const uint8_t pkg[] = {0x12, 0x06, 0x04, 0x0a, 0x05, 0x0a, 0x06, 0x00, 0x00};
    mem[at++] = 0x08;
    if (root_prefix) mem[at++] = '\\';
    memcpy(mem + at, "_S5_", 4);
    memcpy(mem + at + 4, pkg, sizeof pkg);
}

static void build(int rev, uint32_t s5_at)
{
    memset(mem, 0, SIZE);
    memcpy(mem + RSDP, "RSD PTR ", 8);
    mem[RSDP + 15] = (uint8_t)rev;
    p32(RSDP + 16, BASE + XSDT);
    if (rev >= 2) { p32(RSDP + 20, 36); p64(RSDP + 24, BASE + XSDT); }
    checksum();
    head(XSDT, rev >= 2 ? "XSDT" : "RSDT", 36 + (rev >= 2 ? 8 : 4));
    if (rev >= 2) p64(XSDT + 36, BASE + FADT); else p32(XSDT + 36, BASE + FADT);
    head(FADT, "FACP", 244);
    p32(FADT + 40, BASE + DSDT);
    p32(FADT + 48, 0xb2); mem[FADT + 52] = 0xf1;
    p32(FADT + 64, 0x604);
    p32(FADT + 112, 1u << 10);
    mem[FADT + 116] = 1; p64(FADT + 120, 0xcf9); mem[FADT + 128] = 0x0f;
    head(DSDT, "DSDT", DSDT_LEN);
    if (s5_at) s5(DSDT + s5_at, s5_at & 1);
}

int main(void)
{
    k64_acpi_power_t a;
    uint32_t at, i, round;
    mem = malloc(SIZE);
    if (!mem) return 2;

    for (i = 0; i < 2; ++i) {
        build(i ? 2 : 0, 0x40);
        CHECK(!k64_acpi_power_parse(rd, 0, BASE + RSDP, &a));
        CHECK(a.pm1a_cnt == 0x604 && !a.pm1b_cnt && a.smi_cmd == 0xb2 && a.acpi_enable == 0xf1);
        CHECK(a.has_s5 && a.slp_typa == 5 && a.slp_typb == 6);
        CHECK(a.reset_port == 0xcf9 && a.reset_value == 0x0f);
    }
    /* every position, so that each chunk boundary is crossed, with and without the root prefix */
    for (at = 36; at + 16 < DSDT_LEN; ++at) {
        build(2, at);
        if (k64_acpi_power_parse(rd, 0, BASE + RSDP, &a) || !a.has_s5 || a.slp_typa != 5) { CHECK(0); printf("at %u\n", at); break; }
    }
    build(2, 0);
    CHECK(!k64_acpi_power_parse(rd, 0, BASE + RSDP, &a) && !a.has_s5 && a.reset_port == 0xcf9);
    build(2, 0x40); mem[DSDT + 0x40] = 0x70;                                    /* "_S5_" that is not a NameOp */
    CHECK(!k64_acpi_power_parse(rd, 0, BASE + RSDP, &a) && !a.has_s5);
    build(2, 0x40); mem[RSDP + 8]++;
    CHECK(k64_acpi_power_parse(rd, 0, BASE + RSDP, &a) && !a.pm1a_cnt);
    build(2, 0x40); p32(XSDT + 4, 8);
    CHECK(k64_acpi_power_parse(rd, 0, BASE + RSDP, &a));
    build(2, 0x40); p32(XSDT + 4, 0xffffffffu);
    CHECK(k64_acpi_power_parse(rd, 0, BASE + RSDP, &a));
    build(2, 0x40); p32(FADT + 4, 60);
    CHECK(k64_acpi_power_parse(rd, 0, BASE + RSDP, &a));
    build(2, 0x40); p32(FADT + 112, 1u << 20);                                   /* hardware-reduced */
    CHECK(!k64_acpi_power_parse(rd, 0, BASE + RSDP, &a) && !a.pm1a_cnt && !a.has_s5 && !a.reset_port);
    build(2, 0x40); p32(FADT + 64, 0x12345);
    CHECK(!k64_acpi_power_parse(rd, 0, BASE + RSDP, &a) && !a.pm1a_cnt && !a.has_s5);
    build(2, 0x40); p32(FADT + 64, 0); mem[FADT + 172] = 1; p64(FADT + 176, 0x404);
    CHECK(!k64_acpi_power_parse(rd, 0, BASE + RSDP, &a) && a.pm1a_cnt == 0x404 && a.has_s5);
    CHECK(k64_acpi_power_parse(rd, 0, 0, &a));

    srand(1);
    for (round = 0; round < 20000; ++round) {
        build(round & 1 ? 2 : 0, 36 + (uint32_t)rand() % 600);
        for (i = 0; i < 1u + (uint32_t)rand() % 8; ++i) {
            static const uint32_t region[] = {RSDP, XSDT, FADT, DSDT};
            mem[region[rand() % 4] + (uint32_t)rand() % 256] = (uint8_t)rand();
        }
        if (round & 2) checksum();
        k64_acpi_power_parse(rd, 0, BASE + RSDP, &a);
        if (a.slp_typa > 7 || a.slp_typb > 7 || a.pm1a_cnt > 0xfffe || a.reset_port > 0xffff) { CHECK(0); break; }
    }
    free(mem);
    printf("ACPI_POWER checks=%d failures=%d\n", checks, failures);
    return failures != 0;
}
