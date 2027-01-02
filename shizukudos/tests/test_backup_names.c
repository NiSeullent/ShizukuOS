/* SPDX-License-Identifier: GPL-2.0-only
 * Host test of win64/apps/shzrecovery/safe_name.h: fixed cases and random names (no accepted name may climb out). */
#include "../win64/apps/shzrecovery/safe_name.h"
#include <stdio.h>
#include <stdlib.h>

static int w(const char *s, bk_wchar *out)
{
    int n = 0;
    for (; s[n]; ++n) out[n] = (unsigned char)s[n];
    out[n] = 0;
    return n;
}

int main(void)
{
    static const char *const good[] = {"a", "Documents/a.txt", "a/", "한글", ".bashrc", "a b/c.d", "..a/b", "a..b"};
    static const char *const bad[] = {"", "/a", "a//b", "..", "../a", "a/../b", "a/..", ".", "./a", "a/.", "a.", "a /b",
                                      "c:/x", "a\\b", "a*b", "a?b", "a\"", "<", ">", "a|b", "\x01", "/", " ", "..."};
    bk_wchar buf[600];
    unsigned i, checks = 0, seed = 1;
    for (i = 0; i < sizeof good / sizeof *good; ++i, ++checks) {
        w(good[i], buf);
        if (!bk_safe_rel(buf)) { printf("FAIL refused %s\n", good[i]); return 1; }
    }
    for (i = 0; i < sizeof bad / sizeof *bad; ++i, ++checks) {
        w(bad[i], buf);
        if (bk_safe_rel(buf)) { printf("FAIL accepted \"%s\"\n", bad[i]); return 1; }
    }
    for (i = 0; i < 200000; ++i, ++checks) {
        static const char alphabet[] = "a./\\: *";
        unsigned n = (seed = seed * 1103515245u + 12345u) >> 16, k;
        char *s;
        n %= 12;
        s = malloc(n + 1);
        for (k = 0; k < n; ++k) s[k] = alphabet[((seed = seed * 1103515245u + 12345u) >> 16) % 7];
        s[n] = 0;
        w(s, buf);
        if (bk_safe_rel(buf)) {
            /* re-walk: every component is a real name */
            unsigned start = 0, j;
            for (j = 0; j <= n; ++j)
                if (j == n || s[j] == '/') {
                    if (j == start && !(j == n && j > 0)) { printf("FAIL empty component in \"%s\"\n", s); return 1; }
                    if ((j - start == 1 && s[start] == '.') || (j - start == 2 && s[start] == '.' && s[start + 1] == '.')) {
                        printf("FAIL dot component in \"%s\"\n", s);
                        return 1;
                    }
                    start = j + 1;
                }
            if (s[0] == '/') { printf("FAIL absolute \"%s\"\n", s); return 1; }
        }
        free(s);
    }
    printf("PASS: backup names %u checks\n", checks);
    return 0;
}
