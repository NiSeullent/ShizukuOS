/* SPDX-License-Identifier: GPL-2.0-only
 * Lists an image given on the command line, then fuzzes mutations of it. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include "../iso9660.h"

typedef struct image { uint8_t *d; uint64_t n; int entries, print; } image;

static int rd(void *ctx, uint64_t off, void *buf, uint32_t len)
{
    image *im = ctx;
    if (off > im->n || len > im->n - off) return 0;
    memcpy(buf, im->d + off, len);
    return 1;
}

static int ent(void *ctx, const iso_entry *e)
{
    image *im = ctx;
    int i;
    assert(e->offset + e->size <= im->n);
    for (i = 0; e->path[i]; ++i) assert(i < ISO_NAME - 1);
    if (im->print) {
        for (i = 0; e->path[i]; ++i) putchar(e->path[i] < 128 ? e->path[i] : '?');
        printf(" %u\n", (unsigned)e->size);
    }
    return ++im->entries < 2000;
}

static int list(image *im, int *skipped)
{
    iso_walk *w = calloc(1, sizeof *w);
    int r;
    w->read = rd; w->entry = ent; w->ctx = im; w->size = im->n;
    im->entries = 0;
    r = iso_list(w);
    if (skipped) *skipped = w->skipped;
    free(w);
    return r;
}

int main(int argc, char **argv)
{
    FILE *f = fopen(argv[1], "rb");
    image im = {0};
    uint8_t *clean;
    int skipped, round, i, rounds = argc > 2 ? atoi(argv[2]) : 20000;
    assert(f);
    fseek(f, 0, SEEK_END); im.n = (uint64_t)ftell(f); fseek(f, 0, SEEK_SET);
    im.d = malloc(im.n); clean = malloc(im.n);
    assert(fread(im.d, 1, im.n, f) == im.n);
    fclose(f);
    memcpy(clean, im.d, im.n);
    im.print = 1;
    assert(list(&im, &skipped));
    printf("entries=%d skipped=%d\n", im.entries, skipped);
    im.print = 0;
    srand(1);
    for (round = 0; round < rounds; ++round) {
        int changes = 1 + rand() % 24;
        uint64_t full = im.n;
        for (i = 0; i < changes; ++i) {                    /* the descriptors and the first directories */
            uint64_t at = 16 * 2048 + (uint64_t)rand() % (full - 16 * 2048 < 40 * 2048 ? full - 16 * 2048 : 40 * 2048);
            im.d[at] = (uint8_t)(rand() % 4 ? rand() : 0xFF);
        }
        if (rand() % 8 == 0) im.n = 16 * 2048 + (uint64_t)rand() % (full - 16 * 2048);
        list(&im, NULL);
        im.n = full;
        memcpy(im.d + 16 * 2048, clean + 16 * 2048, full - 16 * 2048 < 40 * 2048 ? full - 16 * 2048 : 40 * 2048);
    }
    puts("iso9660 host tests: PASS");
    free(im.d); free(clean);
    return 0;
}
