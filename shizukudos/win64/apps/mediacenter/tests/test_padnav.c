/* SPDX-License-Identifier: GPL-2.0-only
 * Host check of the Media Center's controller navigation (../padnav.h): presses, repeat timing, stick hysteresis and what
 * must not act (held on connect, held while another window is in front).
 *   gcc -Wall -Wextra -Werror -fsanitize=address,undefined -o /tmp/t test_padnav.c && /tmp/t */
#include <stdio.h>
#include <string.h>
#include "../padnav.h"

static int failures;
#define CHECK(x) do { if (!(x)) { printf("FAIL line %d: %s\n", __LINE__, #x); ++failures; } } while (0)

static mcp_pad pad(uint16_t buttons, int lx, int ly, int lt, int rt)
{
    mcp_pad p = {buttons, (uint8_t)lt, (uint8_t)rt, (int16_t)lx, (int16_t)ly};
    return p;
}

#define STEP(P, ACTIVE, T) (s = (P), mcp_step(&n, &s, (ACTIVE), (T)))

int main(void)
{
    mcp_nav n;
    mcp_pad s;
    memset(&n, 0, sizeof n);

    /* held on connect: nothing until released and pressed again */
    CHECK(STEP(pad(0x1000, 0, 0, 0, 0), 1, 0) == 0);
    CHECK(STEP(pad(0x1000, 0, 0, 0, 0), 1, 1000) == 0);
    CHECK(STEP(pad(0, 0, 0, 0, 0), 1, 1010) == 0);
    CHECK(STEP(pad(0x1000, 0, 0, 0, 0), 1, 1020) == MCP_A);
    CHECK(STEP(pad(0x1000, 0, 0, 0, 0), 1, 3000) == 0);             /* A does not repeat */
    CHECK(STEP(pad(0, 0, 0, 0, 0), 1, 3010) == 0);

    /* d-pad right: once, then after the delay, then at the repeat rate */
    CHECK(STEP(pad(0x0008, 0, 0, 0, 0), 1, 5000) == MCP_RIGHT);
    CHECK(STEP(pad(0x0008, 0, 0, 0, 0), 1, 5399) == 0);
    CHECK(STEP(pad(0x0008, 0, 0, 0, 0), 1, 5400) == MCP_RIGHT);
    CHECK(STEP(pad(0x0008, 0, 0, 0, 0), 1, 5509) == 0);
    CHECK(STEP(pad(0x0008, 0, 0, 0, 0), 1, 5510) == MCP_RIGHT);
    CHECK(STEP(pad(0, 0, 0, 0, 0), 1, 5700) == 0);
    CHECK(STEP(pad(0, 0, 0, 0, 0), 1, 9000) == 0);

    /* the newest direction takes over the repeat */
    CHECK(STEP(pad(0x0008, 0, 0, 0, 0), 1, 10000) == MCP_RIGHT);
    CHECK(STEP(pad(0x000A, 0, 0, 0, 0), 1, 10100) == MCP_DOWN);
    CHECK(STEP(pad(0x000A, 0, 0, 0, 0), 1, 10500) == MCP_DOWN);
    CHECK(STEP(pad(0, 0, 0, 0, 0), 1, 10600) == 0);

    /* stick: engages at 16000, holds to 11000, one direction only */
    CHECK(STEP(pad(0, 15999, 0, 0, 0), 1, 11000) == 0);
    CHECK(STEP(pad(0, 16000, 8000, 0, 0), 1, 11010) == MCP_RIGHT);
    CHECK(STEP(pad(0, 12000, 0, 0, 0), 1, 11020) == 0);
    CHECK(STEP(pad(0, 12000, 0, 0, 0), 1, 11410) == MCP_RIGHT);     /* still held: repeats */
    CHECK(STEP(pad(0, 10999, 0, 0, 0), 1, 11420) == 0);
    CHECK(STEP(pad(0, 12000, 0, 0, 0), 1, 11430) == 0);             /* below the engage level again */
    CHECK(STEP(pad(0, 0, 32767, 0, 0), 1, 11440) == MCP_UP);
    CHECK(STEP(pad(0, 0, -32768, 0, 0), 1, 11450) == MCP_DOWN);
    CHECK(STEP(pad(0, -32768, 100, 0, 0), 1, 11460) == MCP_LEFT);
    CHECK(STEP(pad(0, 0, 0, 0, 0), 1, 11470) == 0);

    /* triggers */
    CHECK(STEP(pad(0, 0, 0, 95, 0), 1, 12000) == 0);
    CHECK(STEP(pad(0, 0, 0, 96, 255), 1, 12010) == (MCP_LT | MCP_RT));
    CHECK(STEP(pad(0, 0, 0, 50, 0), 1, 12020) == 0);
    CHECK(STEP(pad(0, 0, 0, 0, 0), 1, 12030) == 0);

    /* not in front: nothing acts, and what was held there stays quiet afterwards */
    CHECK(STEP(pad(0x2000, 0, 0, 0, 0), 0, 13000) == 0);
    CHECK(STEP(pad(0x2000, 0, 0, 0, 0), 1, 13010) == 0);
    CHECK(STEP(pad(0, 0, 0, 0, 0), 1, 13020) == 0);
    CHECK(STEP(pad(0x2000, 0, 0, 0, 0), 1, 13030) == MCP_B);

    /* unplugged and back with a button down */
    CHECK(mcp_step(&n, 0, 1, 14000) == 0 && !n.present);
    CHECK(STEP(pad(0x2000, 0, 0, 0, 0), 1, 14010) == 0);

    /* the other buttons; the clock may wrap */
    CHECK(STEP(pad(0, 0, 0, 0, 0), 1, 14020) == 0);
    CHECK(STEP(pad(0xC730, 0, 0, 0, 0), 1, 14030) == (MCP_X | MCP_Y | MCP_LB | MCP_RB | MCP_START | MCP_BACK | MCP_GUIDE));
    CHECK(STEP(pad(0, 0, 0, 0, 0), 1, 14040) == 0);
    CHECK(STEP(pad(0x0001, 0, 0, 0, 0), 1, 0xFFFFFF00u) == MCP_UP);
    CHECK(STEP(pad(0x0001, 0, 0, 0, 0), 1, 0xFFFFFFF0u) == 0);
    CHECK(STEP(pad(0x0001, 0, 0, 0, 0), 1, 0x00000090u) == MCP_UP);

    printf("%s\n", failures ? "test_padnav: FAILED" : "test_padnav: all checks passed");
    return failures != 0;
}
