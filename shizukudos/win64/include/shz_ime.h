/* SPDX-License-Identifier: GPL-2.0-only
 * Input-language state shared between user32 (2-set Hangul composition) and the shell's taskbar indicator.
 * The mode is a named manual-reset event: signalled = Hangul, not signalled = Latin. */
#ifndef SHZ_IME_H
#define SHZ_IME_H
#define SHZ_IME_EVENT_NAME L"Local\\ShizukuImeHangul"
#endif
