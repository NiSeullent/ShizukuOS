# 미디어 센터 (MEDIACENTER.EXE)

A full-screen view of what is on the machine: music, pictures, videos, games and programs. Keyboard, mouse and game
controllers.

- Layout reference: CouchHUD (PolyForm Noncommercial). No code or artwork of it is used here.
- Music and video: the media engine (`shzmedia.dll`, win64/media): MP3, AAC, FLAC, Ogg, Opus, WAV, WMA; MP4, MKV,
  WebM, AVI and more, with SRT/SMI/ASS subtitles, tags and embedded cover art. Pictures: every format of
  `appkit/image.h`. In a film: S subtitles, A audio track.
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
| X | play or pause what is playing; slide show over a picture; on the games screen, the next filter |
| Y | favourite |
| LB / RB | previous / next tab, track or picture |
| LT / RT | volume down / up (held: repeats) |
| Start, Guide | menu (over a picture, Start runs the slide show) |
| Back | to the playing track; otherwise back |

While a game is in front the controller belongs to the game: only Guide, or Back and Start together, open the in-game
menu, which the controller then drives (A choose, B close, left/right volume, X mute).

## Games

The 게임 screen lists the built-in games, Popion's games, what is found in `%USERPROFILE%\Games`, `C:\Games` and
`<drive>:\Games`, and what you add by hand. The list is the shared library `%USERPROFILE%\Games.lst`
(`win64/include/shzgames.h`, also used by Popion).

- Enter play, F favourite, A or Insert add a game, C change the cover, V full screen / window, Delete (twice) remove,
  1/2/3 all / recent / favourites.
- Cover art is the picture you choose; without one, the program's own icon.
- Full screen: programs built on appkit scale themselves to the screen; others are only started maximized.
- In-game menu (Win+G, Shift+Tab, controller Guide or Back+Start): continue, volume, screenshot (SNIP.EXE /full: to the
  clipboard and `Pictures\Screenshots`), the game's CPU and memory use, end the game.
- Limits: play time is counted for the process that was started, so a launcher that starts another program and exits
  is counted only until it exits. The add-a-game file picker needs a mouse or keyboard.

Host test of the game library format:
`cc -fsanitize=address,undefined -fshort-wchar -I ../../include tests/test_games.c -o /tmp/g && /tmp/g`

Host test of the controller navigation (`padnav.h`):
`gcc -Wall -Wextra -Werror -fsanitize=address,undefined -o /tmp/t tests/test_padnav.c && /tmp/t`
