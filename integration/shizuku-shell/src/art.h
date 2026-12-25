/* SPDX-License-Identifier: GPL-2.0-only
 * Procedural desktop background for gradient-mode themes: flat layered waves and a drop in solid colours mixed from
 * the theme's two desktop colours. Original ShizukuOS artwork, rendered once per size/theme and cached. */
#ifndef SHZ_ART_H
#define SHZ_ART_H

#include <windows.h>
#include "raster.h"

/* Portable part: fill the whole surface (opaque). Colours are 0x00RRGGBB. Host-tested. */
void ShzArtRender(SHZ_SURF *s, uint32_t top, uint32_t bottom);

/* Paint into area from a cache keyed by size and colours. FALSE: caller paints its plain gradient. */
BOOL ShzArtPaint(HDC dc, const RECT *area, COLORREF top, COLORREF bottom);
void ShzArtRelease(void);

#endif
