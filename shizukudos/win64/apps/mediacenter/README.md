# 미디어 센터 (MEDIACENTER.EXE)

A full-screen view of what is on the machine: music, pictures, videos, games and programs. Keyboard and mouse.

- Layout reference: CouchHUD (PolyForm Noncommercial). No code or artwork of it is used here.
- Music and video: the media engine (`shzmedia.dll`, win64/media): MP3, AAC, FLAC, Ogg, Opus, WAV, WMA; MP4, MKV,
  WebM, AVI and more, with SRT/SMI/ASS subtitles, tags and embedded cover art. Pictures: every format of
  `appkit/image.h`. In a film: S subtitles, A audio track.
- No game controller input: the OS has no controller driver.
- Volume and mute set Core audio's output gain (`NtShzSound`).

Keys: arrows, Enter, Esc; Q/E or Tab switch tabs; F favourite; G guide panel; F5 rescan; +/-/M volume.
Player: Space pause, left/right 10 s, PgUp/PgDn track. Pictures: left/right, Space slideshow.

