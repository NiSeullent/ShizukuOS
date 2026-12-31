/* SPDX-License-Identifier: GPL-2.0-only
 * See acpi_power.h. Every byte comes from firmware tables: lengths and offsets are checked before use.
 */
#include "acpi_power.h"

#define TABLE_MAX (4u << 20)

static uint32_t le32(const uint8_t *p) { return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t le64(const uint8_t *p) { return le32(p) | (uint64_t)le32(p + 4) << 32; }
static int same(const uint8_t *p, const char *s, unsigned n)
{
    while (n--) if (*p++ != (uint8_t)*s++) return 0;
    return 1;
}

/* AML integer as firmware writes it in a package: ZeroOp, OneOp or BytePrefix. */
static int aml_byte(const uint8_t *p, uint32_t len, uint32_t *at, uint8_t *v)
{
    if (*at >= len) return -1;
    if (p[*at] == 0x00 || p[*at] == 0x01) { *v = p[(*at)++]; return 0; }
    if (p[*at] != 0x0a || len - *at < 2) return -1;
    *v = p[*at + 1];
    *at += 2;
    return 0;
}

int k64_acpi_find_s5(const uint8_t *p, uint32_t len, uint8_t *a, uint8_t *b)
{
    uint32_t i;
    for (i = 1; len >= 7 && i <= len - 7; ++i) {
        uint32_t at = i + 4;
        uint8_t x, y;
        if (!same(p + i, "_S5_", 4)) continue;
        if (!(p[i - 1] == 0x08 || (i >= 2 && p[i - 1] == '\\' && p[i - 2] == 0x08))) continue;   /* NameOp */
        if (p[at++] != 0x12) continue;                                                           /* PackageOp */
        at += 1u + (p[at] >> 6);                                                                 /* PkgLength */
        if (at >= len || !p[at++]) continue;                                                     /* NumElements */
        if (aml_byte(p, len, &at, &x)) continue;
        if (aml_byte(p, len, &at, &y)) y = 0;
        *a = x & 7u;
        *b = y & 7u;
        return 0;
    }
    return -1;
}

/* Reads a table header; returns its length, or 0 when the signature or the length is wrong. */
static uint32_t table(k64_acpi_read_fn read, void *ctx, uint64_t pa, const char *sig)
{
    uint8_t h[36];
    uint32_t n;
    if (!pa || read(ctx, pa, h, sizeof h) || !same(h, sig, 4)) return 0;
    n = le32(h + 4);
    return n < sizeof h || n > TABLE_MAX ? 0 : n;
}

static int find_s5(k64_acpi_read_fn read, void *ctx, uint64_t dsdt, k64_acpi_power_t *out)
{
    uint8_t chunk[512];
    const uint32_t n = table(read, ctx, dsdt, "DSDT"), overlap = 32;
    uint32_t off;
    if (!n) return -1;
    for (off = 36; off < n; off += sizeof chunk - overlap) {
        const uint32_t take = n - off < sizeof chunk ? n - off : (uint32_t)sizeof chunk;
        if (read(ctx, dsdt + off, chunk, take)) return -1;
        if (!k64_acpi_find_s5(chunk, take, &out->slp_typa, &out->slp_typb)) return 0;
        if (take < sizeof chunk) break;
    }
    return -1;
}

/* Generic Address Structure in system I/O space; 0 when absent or elsewhere. */
static uint32_t gas_port(const uint8_t *g)
{
    const uint64_t a = le64(g + 4);
    return g[0] == 1 && a && a <= 0xffffu ? (uint32_t)a : 0;
}

int k64_acpi_power_parse(k64_acpi_read_fn read, void *ctx, uint64_t rsdp, k64_acpi_power_t *out)
{
    uint8_t r[36], f[244], e[8], sum = 0;
    uint64_t root, fadt = 0, dsdt;
    uint32_t n, width, count, i, got, flags;
    const k64_acpi_power_t none = {0};
    *out = none;
    if (!rsdp || read(ctx, rsdp, r, 20) || !same(r, "RSD PTR ", 8)) return -1;
    for (i = 0; i < 20; ++i) sum = (uint8_t)(sum + r[i]);
    if (sum) return -1;
    root = le32(r + 16);
    width = 4;
    if (r[15] >= 2 && !read(ctx, rsdp, r, sizeof r) && le64(r + 24)) {
        root = le64(r + 24);
        width = 8;
    }
    n = table(read, ctx, root, width == 8 ? "XSDT" : "RSDT");
    if (!n) return -1;
    count = (n - 36) / width;
    for (i = 0; i < count && i < 512 && !fadt; ++i) {
        uint64_t pa;
        if (read(ctx, root + 36 + (uint64_t)i * width, e, width)) return -1;
        pa = width == 8 ? le64(e) : le32(e);
        if (table(read, ctx, pa, "FACP")) fadt = pa;
    }
    if (!fadt) return -1;
    n = table(read, ctx, fadt, "FACP");
    got = n < sizeof f ? n : (uint32_t)sizeof f;
    for (i = 0; i < sizeof f; ++i) f[i] = 0;
    if (got < 90 || read(ctx, fadt, f, got)) return -1;
    flags = got >= 116 ? le32(f + 112) : 0;
    if (flags & (1u << 20)) return 0;                       /* hardware-reduced ACPI: no PM1 registers */
    out->smi_cmd = le32(f + 48) <= 0xffffu ? le32(f + 48) : 0;
    out->acpi_enable = f[52];
    out->pm1a_cnt = le32(f + 64);
    out->pm1b_cnt = le32(f + 68);
    if (!out->pm1a_cnt && got >= 184) out->pm1a_cnt = gas_port(f + 172);
    if (!out->pm1b_cnt && got >= 196) out->pm1b_cnt = gas_port(f + 184);
    if (out->pm1a_cnt > 0xfffeu) out->pm1a_cnt = 0;
    if (out->pm1b_cnt > 0xfffeu) out->pm1b_cnt = 0;
    if ((flags & (1u << 10)) && got >= 129) {
        out->reset_port = gas_port(f + 116);
        out->reset_value = f[128];
    }
    dsdt = got >= 148 ? le64(f + 140) : 0;
    if (!dsdt) dsdt = le32(f + 40);
    out->has_s5 = out->pm1a_cnt && !find_s5(read, ctx, dsdt, out);
    return 0;
}

void k64_acpi_each_aml(k64_acpi_read_fn read, void *ctx, uint64_t rsdp,
                       void (*visit)(void *, uint64_t, uint32_t), void *visit_ctx)
{
    uint8_t r[36], e[8], f[148], sum = 0;
    uint64_t root, dsdt;
    uint32_t n, width, count, i, got;
    if (!rsdp || read(ctx, rsdp, r, 20) || !same(r, "RSD PTR ", 8)) return;
    for (i = 0; i < 20; ++i) sum = (uint8_t)(sum + r[i]);
    if (sum) return;
    root = le32(r + 16);
    width = 4;
    if (r[15] >= 2 && !read(ctx, rsdp, r, sizeof r) && le64(r + 24)) {
        root = le64(r + 24);
        width = 8;
    }
    n = table(read, ctx, root, width == 8 ? "XSDT" : "RSDT");
    if (!n) return;
    count = (n - 36) / width;
    for (i = 0; i < count && i < 512; ++i) {
        uint64_t pa;
        uint32_t length;
        if (read(ctx, root + 36 + (uint64_t)i * width, e, width)) return;
        pa = width == 8 ? le64(e) : le32(e);
        if ((length = table(read, ctx, pa, "SSDT")) != 0) visit(visit_ctx, pa, length);
        length = table(read, ctx, pa, "FACP");
        if (length < 44) continue;
        got = length < sizeof f ? length : (uint32_t)sizeof f;
        if (read(ctx, pa, f, got)) continue;
        dsdt = got >= 148 ? le64(f + 140) : 0;
        if (!dsdt) dsdt = le32(f + 40);
        if ((length = table(read, ctx, dsdt, "DSDT")) != 0) visit(visit_ctx, dsdt, length);
    }
}
