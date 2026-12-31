# Popion

The game app of ShizukuOS (`POPION.EXE`): six built-in games, a library of the other games on the machine,
records, 18 achievements and settings. All games, art and music are original. Everything stays on the machine;
there is no online feature.

| Game | Controls (keyboard / pointer) |
| --- | --- |
| 프리즘 브레이커 | arrows or mouse move the paddle, Space or click launches |
| 별무리 수비대 | arrows or mouse move, fires by itself, X uses a bomb |
| 궤도 도약 | Space or click lets go of the planet |
| 젤리 연쇄 | click two neighbours or drag one |
| 네온 러너 | Space or up jumps, down slides |
| 비트 레인 | D F J K or the arrows, or click the lane |

F11 toggles full screen, Esc or P pauses. A gamepad works through XInput: d-pad or left stick, A, B, Start.
`POPION.EXE --play prism|star|orbit|jelly|neon|beat` starts one game directly (the game library uses this).

The profile is `%USERPROFILE%\Popion.sav`. The game library is shared with Media Center (`win64/include/shzgames.h`).

## Tests

    gcc -Wall -Wextra -Werror -g -O1 -fsanitize=address,undefined -I. -o /tmp/test_popion tests/test_popion.c -lm
    /tmp/test_popion

This covers the rules, the synthesiser and the profile format. Drawing, audio output and input were checked by
hand in a QEMU TCG guest; no real hardware.

## Limits

- Under QEMU TCG the games repaint about 8 to 10 times a second. Speed on real hardware has not been measured.
- A live boot has no disk account, so the profile lasts until shutdown.
