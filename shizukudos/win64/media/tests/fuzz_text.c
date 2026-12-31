/* SPDX-License-Identifier: GPL-2.0-only
 * libFuzzer harness for media/src/text.c (encodings of tags and subtitle files). Run through tests/fuzz.py. */
#include <stdlib.h>
#include <string.h>
#include "text.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    size_t need, got;
    char *out, *str, small[8];
    uint16_t wide[16];

    tx_is_utf8(data, size);
    need = tx_to_utf8(data, size, NULL, 0);
    out = malloc(need + 1);
    got = tx_to_utf8(data, size, out, need + 1);
    if (got > need || strlen(out) > got) abort();
    free(out);
    tx_to_utf8(data, size, small, sizeof small);

    str = malloc(size + 1);
    memcpy(str, data, size);
    str[size] = 0;
    out = malloc(size * 4 + 8);
    tx_tag(str, out, size * 4 + 8);
    tx_tag(str, small, sizeof small);
    tx_utf16(str, wide, 16);
    tx_ass_text(str, out, size * 4 + 8);
    tx_ass_text(str, small, sizeof small);
    free(out);
    free(str);
    return 0;
}
