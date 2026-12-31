/* SPDX-License-Identifier: GPL-2.0-only
 * Host test of the media engine's text handling:
 *   gcc -Wall -Wextra -Werror -g -fsanitize=address,undefined -I ../src -o /tmp/tt test_text.c ../src/text.c && /tmp/tt */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "text.h"

static void to8(const char *in, size_t n, const char *want)
{
    char out[256];
    tx_to_utf8((const unsigned char *)in, n, out, sizeof out);
    if (strcmp(out, want)) { fprintf(stderr, "got \"%s\", want \"%s\"\n", out, want); assert(0); }
}

static void tag(const char *in, const char *want)
{
    char out[256];
    tx_tag(in, out, sizeof out);
    if (strcmp(out, want)) { fprintf(stderr, "tag \"%s\": got \"%s\", want \"%s\"\n", in, out, want); assert(0); }
}

int main(void)
{
    char out[64], tiny[5];
    uint16_t w[8];

    to8("\xEF\xBB\xBF" "abc", 6, "abc");
    to8("\xC7\xD1\xB1\xDB", 4, "한글");                       /* CP949 */
    to8("\xFF\xFE\x5C\xD5\x00\xAE", 6, "한글");               /* UTF-16 LE */
    to8("\xFE\xFF\xD5\x5C\xAE\x00", 6, "한글");               /* UTF-16 BE */
    to8("caf\xE9", 4, "café");                                 /* neither: Latin-1 */
    tag("한글 제목", "한글 제목");
    tag("\xC3\x87\xC3\x91\xC2\xB1\xC3\x9B", "한글");          /* CP949 bytes read as Latin-1 */
    tag("Björk", "Björk");
    tag("Beyoncé", "Beyoncé");
    tag("Sigur Rós", "Sigur Rós");
    tag("Åke Mötley", "Åke Mötley");

    assert(tx_ass_text("0,0,Default,,0,0,0,,{\\i1}안녕{\\i0}\\N둘째 줄", out, sizeof out));
    assert(!strcmp(out, "안녕\n둘째 줄"));
    tx_ass_text("0,0,D,,0,0,0,,{\\p1}m 0 0 l 9 9{\\p0}text", out, sizeof out);
    assert(!strcmp(out, "text"));
    tx_ass_text("0,0,D,,0,0,0,,한한", tiny, sizeof tiny);      /* no split sequences */
    assert(!strcmp(tiny, "한"));
    assert(tx_utf16("a한😀", w, 8) == 4 && w[0] == 'a' && w[1] == 0xD55C && w[2] == 0xD83D && w[3] == 0xDE00);
    assert(tx_utf16("abc", w, 3) == 2 && w[2] == 0);
    assert(tx_to_utf8((const unsigned char *)"abc", 3, NULL, 0) == 4);
    puts("test_text: ok");
    return 0;
}
