# 미디어 센터 (MEDIACENTER.EXE)

A full-screen view of what is on the machine: music, pictures, videos, games and programs. Keyboard and mouse.

- Layout reference: CouchHUD (PolyForm Noncommercial). No code or artwork of it is used here.
- Music: PCM WAV through winmm. No MP3/FLAC decoder yet. Pictures: every format of `appkit/image.h`.
- Videos are listed but cannot be played: the OS has no video decoder.
- No game controller input: the OS has no controller driver.
- Volume and mute set Core audio's output gain (`NtShzSound`).

Keys: arrows, Enter, Esc; Q/E or Tab switch tabs; F favourite; G guide panel; F5 rescan; +/-/M volume.
Player: Space pause, left/right 10 s, PgUp/PgDn track. Pictures: left/right, Space slideshow.

Host test of the WAV header walk: `gcc -Wall -Wextra -Werror -fsanitize=address,undefined -o /tmp/t tests/test_media.c && /tmp/t`
