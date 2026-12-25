/* SPDX-License-Identifier: GPL-2.0-only
 * stb.dll: one translation unit instantiating the pinned public-domain/MIT stb headers (unmodified).
 * stbi_load() and friends return ucrtbase memory: free it with stbi_image_free(). */
#define STB_IMAGE_IMPLEMENTATION
#define STBI_NO_THREAD_LOCALS
#define STBI_MAX_DIMENSIONS 16384
#include "stb_image.h"
#define STB_IMAGE_WRITE_IMPLEMENTATION
#include "stb_image_write.h"
#define STB_RECT_PACK_IMPLEMENTATION
#include "stb_rect_pack.h"
#define STB_TRUETYPE_IMPLEMENTATION
#include "stb_truetype.h"
