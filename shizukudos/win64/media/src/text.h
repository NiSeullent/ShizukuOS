/* SPDX-License-Identifier: GPL-2.0-only
 * Portable text handling of the media engine (no OS calls; fuzzed on the host: tests/fuzz_text.c). */
#ifndef SHZM_TEXT_H
#define SHZM_TEXT_H
#include <stddef.h>
#include <stdint.h>

/* 1 when s[0..n) is well-formed UTF-8 */
int tx_is_utf8(const unsigned char *s, size_t n);

/* A file or tag of unknown encoding (UTF-8 with or without BOM, UTF-16 with BOM, else CP949, else Latin-1) as UTF-8.
 * Returns the number of bytes written (never more than cap - 1) and NUL-terminates. cap 0: returns the size needed. */
size_t tx_to_utf8(const unsigned char *s, size_t n, char *out, size_t cap);

/* A tag value as FFmpeg hands it over. Tags written as "ISO-8859-1" by Korean software are CP949 bytes that were then
 * widened one byte per character; those are turned back into Korean. Everything else is kept. */
size_t tx_tag(const char *utf8, char *out, size_t cap);

/* UTF-8 -> UTF-16; always terminates; returns the units written without the terminator */
size_t tx_utf16(const char *utf8, uint16_t *out, size_t cap);

/* The visible text of an ASS event line as FFmpeg's subtitle decoders produce it
 * ("ReadOrder,Layer,Style,Name,MarginL,MarginR,MarginV,Effect,Text"): overrides and drawing removed, \N as newline. */
size_t tx_ass_text(const char *event, char *out, size_t cap);
#endif
