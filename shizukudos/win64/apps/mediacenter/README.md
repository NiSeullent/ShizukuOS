# 미디어 센터 (MEDIACENTER.EXE)

A full-screen view of what is on the machine: music, pictures, videos, games and programs. Keyboard, mouse and game
controllers.

- Layout reference: CouchHUD (PolyForm Noncommercial). No code or artwork of it is used here.
- Music: PCM WAV through winmm. No MP3/FLAC decoder yet. Pictures: every format of `appkit/image.h`.
- Videos are listed but cannot be played: the OS has no video decoder.
- Game controllers through XInput (`xinput1_4.dll`): any of the four users, plugged in or out at any time.
- Volume and mute set Core audio's output gain (`NtShzSound`).

Keys: arrows, Enter, Esc; Q/E or Tab switch tabs; F favourite; G guide panel; F5 rescan; +/-/M volume.
Player: Space pause, left/right 10 s, PgUp/PgDn track. Pictures: left/right, Space slideshow.

Controller (acts only while the Media Center is in front; the hints on screen change to these names after a press):

| Control | Does |
|---|---|
| D-pad, left stick | move (held: repeats); in the player left/right seek, up/down change track |
| A | open / select; play or pause in the player; slide show over a picture |
| B | back / close; on the home screen it opens the menu, as Esc does |
| X | play or pause what is playing; slide show over a picture |
| Y | favourite |
| LB / RB | previous / next tab, track or picture |
| LT / RT | volume down / up (held: repeats) |
| Start, Guide | menu (over a picture, Start runs the slide show) |
| Back | to the playing track; otherwise back |

Host tests, of the WAV header walk and of the controller navigation (`padnav.h`):
`gcc -Wall -Wextra -Werror -fsanitize=address,undefined -o /tmp/t tests/test_media.c && /tmp/t`, and the same with
`tests/test_padnav.c`.
