/* SPDX-License-Identifier: GPL-2.0-only
 * Host test of the game library's line format and folder rules (win64/include/shzgames_format.h).
 *   cc -g -fsanitize=address,undefined -fshort-wchar -I shizukudos/win64/include \
 *      shizukudos/win64/apps/mediacenter/tests/test_games.c -o /tmp/test_games && /tmp/test_games */
#include <stdio.h>
#include <string.h>
#include "shzgames_format.h"

static int failures;
#define CHECK(x) do { if (!(x)) { printf("FAIL line %d: %s\n", __LINE__, #x); ++failures; } } while (0)

static void wide(shzg_ch *out, const char *s) { while ((*out++ = (unsigned char)*s++)) {} }
static int same(const shzg_ch *a, const char *b)
{
    while (*b && *a == (unsigned char)*b) { ++a; ++b; }
    return !*a && !*b;
}

int main(void)
{
    static shzg_record r, back;
    static shzg_ch line[SHZG_LINE], text[64], h[2], m[2], u[2];
    int n, i;

    wide(r.path, "C:\\Games\\a b\\a.exe");
    wide(r.title, "A\tgame\nname");
    wide(r.args, "-x 1");
    r.favourite = r.manual = r.windowed = r.hidden = 1;
    r.last_used = 134000000000000000ull;
    r.seconds = 3725;
    r.launches = 7;
    n = shzg_format_line(&r, line, SHZG_LINE);
    CHECK(n > 0 && line[n - 1] == '\n');
    line[n] = 0;
    CHECK(shzg_parse_line(line, &back));
    CHECK(same(back.path, "C:\\Games\\a b\\a.exe"));
    CHECK(same(back.title, "A game name"));                     /* separators never survive inside a field */
    CHECK(same(back.args, "-x 1"));
    CHECK(!back.cover[0]);
    CHECK(back.favourite && back.manual && back.windowed && back.hidden);
    CHECK(back.last_used == r.last_used && back.seconds == 3725 && back.launches == 7);

    CHECK(shzg_format_line(&r, line, 10) == -1);
    wide(line, "g1\tpath"); CHECK(!shzg_parse_line(line, &back));
    wide(line, "g2\ta\tb\tc\td\t\t1\t2\t3"); CHECK(!shzg_parse_line(line, &back));
    wide(line, "g1\t\tb\tc\td\t\t1\t2\t3"); CHECK(!shzg_parse_line(line, &back));
    wide(line, "g1\tx.exe\t\t\t\tF\t1\t2\t3"); CHECK(shzg_parse_line(line, &back) && back.favourite && !back.manual);
    for (i = 0; i < SHZG_PATH + 10; ++i) line[3 + i] = 'a';     /* a path that does not fit is rejected, not cut */
    line[0] = 'g'; line[1] = '1'; line[2] = '\t'; line[3 + i] = 0;
    CHECK(!shzg_parse_line(line, &back));

    wide(text, "unins000.exe"); CHECK(shzg_helper_exe(text));
    wide(text, "Setup.exe"); CHECK(shzg_helper_exe(text));
    wide(text, "VC_redist.x64.exe"); CHECK(shzg_helper_exe(text));
    wide(text, "doom.exe"); CHECK(!shzg_helper_exe(text));

    wide(h, "h"); wide(m, "m"); wide(u, "<");
    CHECK(shzg_play_time(0, text, 64, h, m, u) == 0 && !text[0]);
    shzg_play_time(59, text, 64, h, m, u); CHECK(same(text, "<"));
    shzg_play_time(60, text, 64, h, m, u); CHECK(same(text, "1m"));
    shzg_play_time(3600, text, 64, h, m, u); CHECK(same(text, "1h"));
    shzg_play_time(3725, text, 64, h, m, u); CHECK(same(text, "1h 2m"));
    CHECK(shzg_play_time(3725, text, 3, h, m, u) == 0 && !text[0]);

    puts(failures ? "test_games: FAIL" : "test_games: OK");
    return failures != 0;
}
