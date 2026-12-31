/* SPDX-License-Identifier: GPL-2.0-only
 * The EXIF block of a JPEG (APP1 "Exif"): camera, date, exposure, orientation and position. The bytes come from a file
 * someone else made, so every offset and count is checked against the block before it is read, only the three
 * directories named by the format are visited (IFD0, Exif, GPS) and no pointer is followed twice. No Win32. */
#ifndef SAPPHIRE_EXIF_H
#define SAPPHIRE_EXIF_H
#include <stddef.h>
#include <stdint.h>

typedef struct sap_exif {
    int found;
    int orientation;                      /* 1..8; 1 when the tag is absent */
    char make[32], model[48], taken[20];  /* printable ASCII only; "" when absent */
    uint32_t exp_num, exp_den, f_num, f_den, focal_num, focal_den, iso;
    int has_gps;
    int32_t lat_e6, lon_e6;               /* degrees * 1,000,000, south and west negative */
} sap_exif;

typedef struct sx_tiff { const uint8_t *p; uint32_t n; int le; } sx_tiff;

static inline uint32_t sx_u16(const sx_tiff *t, uint32_t at)
{
    return t->le ? (uint32_t)t->p[at] | (uint32_t)t->p[at + 1] << 8 : (uint32_t)t->p[at] << 8 | t->p[at + 1];
}
static inline uint32_t sx_u32(const sx_tiff *t, uint32_t at)
{
    return t->le ? sx_u16(t, at) | sx_u16(t, at + 2) << 16 : sx_u16(t, at) << 16 | sx_u16(t, at + 2);
}

/* The value bytes of a 12-byte directory entry: inline when they fit in four bytes, else at the stored offset. */
static inline int sx_value(const sx_tiff *t, uint32_t entry, uint32_t *at, uint32_t *type, uint32_t *count)
{
    static const uint8_t size[13] = {0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8};
    uint64_t bytes;
    *type = sx_u16(t, entry + 2);
    *count = sx_u32(t, entry + 4);
    if (*type < 1 || *type > 12 || !*count) return 0;
    bytes = (uint64_t)*count * size[*type];
    if (bytes <= 4) { *at = entry + 8; return 1; }
    *at = sx_u32(t, entry + 8);
    return bytes <= t->n && *at <= t->n - (uint32_t)bytes;
}

static inline void sx_ascii(const sx_tiff *t, uint32_t at, uint32_t count, char *out, unsigned cap)
{
    unsigned i = 0;
    uint32_t k;
    for (k = 0; k < count && i + 1 < cap && t->p[at + k]; ++k)
        if (t->p[at + k] >= 32 && t->p[at + k] < 127) out[i++] = (char)t->p[at + k];
    while (i && out[i - 1] == ' ') --i;
    out[i] = 0;
}

static inline int sx_degrees(const sx_tiff *t, uint32_t at, int32_t *e6)
{
    uint64_t total = 0;
    static const uint32_t unit[3] = {1000000, 60, 3600};
    int i;
    for (i = 0; i < 3; ++i) {
        uint32_t num = sx_u32(t, at + 8 * (uint32_t)i), den = sx_u32(t, at + 8 * (uint32_t)i + 4);
        uint64_t v;
        if (!den) return 0;
        v = (uint64_t)num * 1000000u / den;
        if (v > 360000000u) return 0;
        total += i ? v / unit[i] : v;
    }
    if (total > 180000000u) return 0;
    *e6 = (int32_t)total;
    return 1;
}

/* kind: 0 IFD0, 1 Exif, 2 GPS. Returns the offsets of the sub-directories found in IFD0. */
static inline void sx_ifd(const sx_tiff *t, uint32_t dir, int kind, sap_exif *e, uint32_t *exif_at, uint32_t *gps_at)
{
    uint32_t n, i, south = 0, west = 0, lat_at = 0, lon_at = 0;
    if (dir > t->n || t->n - dir < 2) return;
    n = sx_u16(t, dir);
    if (n > 256) n = 256;
    for (i = 0; i < n; ++i) {
        uint32_t entry = dir + 2 + 12 * i, tag, at, type, count;
        if (entry > t->n || t->n - entry < 12) return;
        if (!sx_value(t, entry, &at, &type, &count)) continue;
        tag = sx_u16(t, entry);
        if (kind == 0) {
            if (tag == 0x010F && type == 2) sx_ascii(t, at, count, e->make, sizeof e->make);
            else if (tag == 0x0110 && type == 2) sx_ascii(t, at, count, e->model, sizeof e->model);
            else if (tag == 0x0132 && type == 2 && !e->taken[0]) sx_ascii(t, at, count, e->taken, sizeof e->taken);
            else if (tag == 0x0112 && type == 3) {
                uint32_t o = sx_u16(t, at);
                if (o >= 1 && o <= 8) e->orientation = (int)o;
            } else if (tag == 0x8769 && type == 4) *exif_at = sx_u32(t, at);
            else if (tag == 0x8825 && type == 4) *gps_at = sx_u32(t, at);
        } else if (kind == 1) {
            if (tag == 0x9003 && type == 2) sx_ascii(t, at, count, e->taken, sizeof e->taken);
            else if (tag == 0x829A && type == 5) { e->exp_num = sx_u32(t, at); e->exp_den = sx_u32(t, at + 4); }
            else if (tag == 0x829D && type == 5) { e->f_num = sx_u32(t, at); e->f_den = sx_u32(t, at + 4); }
            else if (tag == 0x920A && type == 5) { e->focal_num = sx_u32(t, at); e->focal_den = sx_u32(t, at + 4); }
            else if (tag == 0x8827 && (type == 3 || type == 4)) e->iso = type == 3 ? sx_u16(t, at) : sx_u32(t, at);
        } else {
            if (tag == 1 && type == 2) south = t->p[at] == 'S';
            else if (tag == 3 && type == 2) west = t->p[at] == 'W';
            else if (tag == 2 && type == 5 && count >= 3) lat_at = at;
            else if (tag == 4 && type == 5 && count >= 3) lon_at = at;
        }
    }
    if (kind == 2 && lat_at && lon_at && sx_degrees(t, lat_at, &e->lat_e6) && sx_degrees(t, lon_at, &e->lon_e6)) {
        e->has_gps = 1;
        if (south) e->lat_e6 = -e->lat_e6;
        if (west) e->lon_e6 = -e->lon_e6;
    }
}

/* Returns 1 when data is a JPEG carrying a readable EXIF block. */
static inline int sap_exif_parse(const uint8_t *data, size_t len, sap_exif *e)
{
    size_t at = 2;
    unsigned i;
    uint8_t *z = (uint8_t *)e;
    for (i = 0; i < sizeof *e; ++i) z[i] = 0;
    e->orientation = 1;
    if (len < 4 || data[0] != 0xFF || data[1] != 0xD8) return 0;
    while (at + 4 <= len && data[at] == 0xFF) {
        uint32_t marker = data[at + 1], seg;
        if (marker == 0xFF) { ++at; continue; }               /* fill byte */
        if (marker == 0xDA || marker == 0xD9) break;          /* image data: no more headers */
        seg = (uint32_t)data[at + 2] << 8 | data[at + 3];
        if (seg < 2 || seg > len - at - 2) break;
        if (marker == 0xE1 && seg >= 16 && data[at + 4] == 'E' && data[at + 5] == 'x' && data[at + 6] == 'i' &&
            data[at + 7] == 'f' && !data[at + 8] && !data[at + 9]) {
            sx_tiff t;
            uint32_t ifd0, exif_at = 0, gps_at = 0, none = 0;
            t.p = data + at + 10;
            t.n = seg - 8;
            t.le = t.p[0] == 'I';
            if ((t.p[0] != 'I' && t.p[0] != 'M') || t.p[1] != t.p[0] || sx_u16(&t, 2) != 42) return 0;
            ifd0 = sx_u32(&t, 4);
            sx_ifd(&t, ifd0, 0, e, &exif_at, &gps_at);
            if (exif_at && exif_at != ifd0) sx_ifd(&t, exif_at, 1, e, &none, &none);
            if (gps_at && gps_at != ifd0 && gps_at != exif_at) sx_ifd(&t, gps_at, 2, e, &none, &none);
            e->found = 1;
            return 1;
        }
        at += 2 + seg;
    }
    return 0;
}

#endif
