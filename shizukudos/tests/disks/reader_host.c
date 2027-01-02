/* SPDX-License-Identifier: GPL-2.0-only
 * Host harness for the disk tool's readers: `reader_host IMAGE list` prints every file of an exFAT or NTFS image with
 * its size and FNV-1a digest; `reader_host IMAGE check` prints the FAT32 check report. */
#include <stdio.h>
#include "../../win64/apps/shzdisks/exfat.h"
#include "../../win64/apps/shzdisks/ntfs.h"
#include "../../win64/apps/shzdisks/fatck.h"

static int file_read(void *ctx, uint64_t off, void *buf, uint32_t len)
{
    FILE *f = ctx;
    return fseeko(f, (off_t)off, SEEK_SET) || fread(buf, 1, len, f) != len ? -1 : 0;
}

static exfat_vol ex;
static ntfs_vol nt;
static int is_ntfs, errors;

static void utf8(const uint16_t *s, uint32_t n, char *out)
{
    uint32_t i;
    for (i = 0; i < n; ++i) {
        uint32_t c = s[i];
        if (c >= 0xd800 && c < 0xdc00 && i + 1 < n && s[i + 1] >= 0xdc00 && s[i + 1] < 0xe000)
            c = 0x10000 + ((c - 0xd800) << 10) + (s[++i] - 0xdc00);
        if (c < 0x80) *out++ = (char)c;
        else if (c < 0x800) { *out++ = (char)(0xc0 | c >> 6); *out++ = (char)(0x80 | (c & 63)); }
        else if (c < 0x10000) { *out++ = (char)(0xe0 | c >> 12); *out++ = (char)(0x80 | ((c >> 6) & 63)); *out++ = (char)(0x80 | (c & 63)); }
        else { *out++ = (char)(0xf0 | c >> 18); *out++ = (char)(0x80 | ((c >> 12) & 63)); *out++ = (char)(0x80 | ((c >> 6) & 63)); *out++ = (char)(0x80 | (c & 63)); }
    }
    *out = 0;
}

struct level { char path[4096]; int depth; };

static int show(void *ctx, const fsx_entry *e);

static void walk(const fsx_entry *dir, const char *path, int depth)
{
    struct level l;
    uint32_t skipped = 0;
    int r;
    snprintf(l.path, sizeof l.path, "%s", path);
    l.depth = depth;
    r = is_ntfs ? ntfs_list(&nt, dir, show, &l, &skipped) : exfat_list(&ex, dir, show, &l, &skipped);
    if (r) { fprintf(stderr, "list %s: %d\n", path, r); ++errors; }
    if (skipped) { fprintf(stderr, "list %s: %u skipped\n", path, skipped); ++errors; }
}

static int show(void *ctx, const fsx_entry *e)
{
    struct level *l = ctx;
    char name[1024], path[5200];
    utf8(e->name, e->name_len, name);
    snprintf(path, sizeof path, "%s/%s", l->path, name);
    if (e->flags & FSX_DIR) {
        printf("D\t%s\n", path + 1);
        if (l->depth < 32) walk(e, path, l->depth + 1);
    } else {
        static uint8_t buf[131072 + 77];
        uint64_t off = 0, h = 1469598103934665603ull;
        for (;;) {
            uint32_t got = 0, i;
            const int r = is_ntfs ? ntfs_read(&nt, e, off, buf, sizeof buf, &got) : exfat_read(&ex, e, off, buf, sizeof buf, &got);
            if (r) { fprintf(stderr, "read %s: %d\n", path, r); ++errors; return 0; }
            if (!got) break;
            for (i = 0; i < got; ++i) h = (h ^ buf[i]) * 1099511628211ull;
            off += got;
        }
        printf("F\t%s\t%llu\t%016llx\n", path + 1, (unsigned long long)off, (unsigned long long)h);
    }
    return 0;
}

int main(int argc, char **argv)
{
    FILE *f;
    dv_src src;
    uint8_t boot[512];
    int r;
    if (argc != 3 || !(f = fopen(argv[1], "rb"))) return 2;
    fseeko(f, 0, SEEK_END);
    src.ctx = f;
    src.read = file_read;
    src.size = (uint64_t)ftello(f);
    if (!strcmp(argv[2], "check")) {
        fatck_report rep;
        uint32_t i;
        r = fatck_run(&src, &rep, 0, 0);
        printf("rc=%d files=%u dirs=%u cross=%u links=%u size=%u entries=%u lost=%u fat=%u dirty=%d freecount=%d incomplete=%d free=%u",
               r, rep.files, rep.dirs, rep.cross_linked, rep.bad_links, rep.size_mismatch, rep.bad_entries,
               rep.lost_clusters, rep.fat_mismatch, rep.dirty, rep.free_count_wrong, rep.incomplete, rep.free_clusters);
        for (i = 0; i < rep.named; ++i) printf(" %s", rep.names[i]);
        printf("\n");
        return r ? 1 : 0;
    }
    if (dv_get(&src, 0, boot, sizeof boot)) return 2;
    is_ntfs = ntfs_is(boot);
    r = is_ntfs ? ntfs_open(&nt, &src) : exfat_open(&ex, &src);
    if (r) { fprintf(stderr, "open: %d\n", r); return 1; }
    walk(0, "", 0);
    if (is_ntfs) ntfs_close(&nt);
    fclose(f);
    return errors ? 1 : 0;
}
