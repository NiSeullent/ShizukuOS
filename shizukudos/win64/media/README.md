# Media engine (shzmedia.dll)

Plays the video and music files of an ordinary person. The interface is `win64/include/shzmedia.h`.

## Who uses it

- `PLAYER.EXE` (`apps/player`): video and music player with folder playlist, subtitles, audio tracks, full screen.
- `MUSIC.EXE` (`apps/music`) and `MEDIACENTER.EXE` (`apps/mediacenter`).
- `winmm.dll` MCI (`dlls/winmm/mci.c`, `mci_media.c`): `mciSendString` / `mciSendCommand` with the `waveaudio` and
  `mpegvideo` device types. The engine is loaded on the first open.
- `ShellExecute` (`dlls/shell32/shell_ns.c`) opens video files with `PLAYER.EXE` and sound files with `MUSIC.EXE`.
  A `Software\Classes` entry in HKCU or HKLM takes precedence.

DirectShow and Media Foundation are not implemented yet.

## What it opens

Containers: MP4/MOV/M4A/3GP, Matroska/WebM, AVI, ASF/WMV, FLV, MPEG-PS/TS, Ogg, WAV, AIFF, FLAC, MP3, AAC (ADTS) and
the other formats FFmpeg's demuxers know. Codecs: FFmpeg's native decoders, and dav1d for AV1. Subtitles: text tracks
inside the file, and `.smi`, `.srt`, `.ass`, `.ssa`, `.vtt` files next to it (UTF-8, UTF-16 or CP949). Bitmap
subtitles (PGS, VobSub) are not shown.

Decoding is on the CPU: there is no GPU video decoding. AVX code paths are not used because the kernel saves only the
SSE state (`fxsave`). Under QEMU TCG (the CI and cloud guests) large video drops frames; that says nothing about real
hardware, which has not been measured.

## Licences

- FFmpeg (commit pinned in `shizukudos/upstream/manifest.json`), configured LGPL-2.1-or-later only: no
  `--enable-gpl`, `--enable-version3` or `--enable-nonfree`. Network protocols and file protocols are disabled; the
  engine reads files through its own I/O.
- dav1d, BSD-2-Clause.
- Their licence texts are packed under `\SHZ\LICENSES\`. The sources are fetched unmodified and built by `build.py`.

## Patents (settle before a public release)

A software licence does not cover patents. H.264, HEVC, VVC, AAC, E-AC-3, VC-1/WMV and TrueHD/MLP are still covered
by patents in many countries. They are built in by default. `SHZ_MEDIA_NO_PATENTED=1` leaves these decoders out:

    SHZ_MEDIA_NO_PATENTED=1 python3 shizukudos/win64/build.py

`build-result.json` records which build was made (`media.patented_codecs`).

## Tests

- `python3 tests/fuzz.py text` and `python3 tests/fuzz.py media --seeds DIR`: libFuzzer with ASan and UBSan on the
  host (needs clang and its sanitizer runtime).
- `gcc -fsanitize=address,undefined -I src tests/test_text.c src/text.c`: host test of the text handling.
- `tests/t_u_mci.c` (guest): a generated WAV driven through MCI.
