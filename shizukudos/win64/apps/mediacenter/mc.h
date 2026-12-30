/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS Media Center: a full-screen, couch-distance view of what is really on this machine (music, pictures,
 * videos, games, programs). Original code and artwork; CouchHUD was used only as a layout reference. */
#ifndef MC_H
#define MC_H
#include <windows.h>
#include <stdint.h>
#include "appkit.h"
#include "image.h"
#include "shzdesign.h"

/* Desktop design tokens (win64/design); the fallbacks carry the same values for a tree that has not got them yet. */
#ifndef SHZ_DARK_ACCENT
#define SHZ_DARK_ACCENT 0x003b93ffu
#endif
#ifndef SHZ_DARK_TEXT
#define SHZ_DARK_TEXT 0x00f2f2f4u
#endif
#ifndef SHZ_DARK_GLASS_PANEL
#define SHZ_DARK_GLASS_PANEL 0x00232329u
#endif
#ifndef SHZ_DARK_GLASS_PANEL_ALPHA
#define SHZ_DARK_GLASS_PANEL_ALPHA 176u
#endif
#ifndef SHZ_RADIUS_CARD
#define SHZ_RADIUS_CARD 12
#endif
#ifndef SHZ_RADIUS_PANEL
#define SHZ_RADIUS_PANEL 20
#endif
#ifndef SHZ_ICON_DIR
#define SHZ_ICON_DIR "C:\\SHZ\\ICONS\\"
#endif

/* ---------------------------------------------------------------- library */

enum { MC_MUSIC, MC_PHOTO, MC_VIDEO, MC_GAME, MC_APP, MC_KINDS };
enum { MC_G_NOTE, MC_G_PHOTO, MC_G_FILM, MC_G_MINE, MC_G_SNAKE, MC_G_DISCS, MC_G_GRID, MC_G_GLOBE, MC_G_CALC,
       MC_G_BRUSH, MC_G_CLOCK, MC_G_BOX, MC_G_PULSE, MC_G_INFO, MC_G_TEXT };

#define MC_MAX_ITEMS 700
#define MC_TITLE 96

typedef struct mc_item {
    int kind, glyph;
    uint32_t tone;                 /* base colour of the generated cover */
    WCHAR title[MC_TITLE];
    WCHAR path[MAX_PATH];
    const WCHAR *icon;             /* desktop icon id (C:\SHZ\ICONS), NULL for media files */
    uint64_t size;
    uint64_t used;                 /* FILETIME of the last open, 0 = never */
    int favourite;
    int playable;                  /* 0: listed, but this OS cannot play it yet */
    int cover_state;               /* 0 not tried, 1 loaded, -1 none */
    ak_image cover;                /* decoded picture (photos and music folder art), already downscaled */
} mc_item;

typedef struct mc_library {
    mc_item item[MC_MAX_ITEMS];
    int count;
    int unplayable_audio;          /* unused now that every audio format has a decoder */
} mc_library;

extern mc_library mc_lib;
void mc_library_scan(void);
void mc_library_save(void);
void mc_library_touch(int index);
/* one cover per call, for idle time; returns 1 when something was decoded */
int mc_library_load_cover(int index);

/* ---------------------------------------------------------------- artwork */

typedef struct mc_surface { uint32_t *px; int w, h; } mc_surface;

int mc_surface_size(mc_surface *s, int w, int h);
void mc_surface_free(mc_surface *s);
void mc_art_render(const mc_item *it, mc_surface *dst, int title_px);
void mc_art_backdrop(const mc_item *it, mc_surface *dst);
void mc_blur(uint32_t *px, int w, int h, int radius, int passes);
/* copies src (centre-cropped to w x h) with anti-aliased rounded corners */
void mc_blit_round(mc_surface *dst, const mc_surface *src, int x, int y, int w, int h, int radius, int alpha);
void mc_fill_round(mc_surface *dst, int x, int y, int w, int h, int radius, uint32_t rgb, int alpha);
void mc_stroke_round(mc_surface *dst, int x, int y, int w, int h, int radius, int width, uint32_t rgb, int alpha);
void mc_glow(mc_surface *dst, int x, int y, int w, int h, int radius, int spread, uint32_t rgb, int alpha);
void mc_frost(mc_surface *dst, int x, int y, int w, int h, int radius, uint32_t tint, int tint_alpha);
void mc_scale_image(const ak_image *src, mc_surface *dst, int x, int y, int w, int h);

/* ---------------------------------------------------------------- audio */

enum { MC_PLAY_STOPPED, MC_PLAY_PLAYING, MC_PLAY_PAUSED };
#define MC_WM_TRACK_DONE (WM_APP + 1)   /* wparam: generation, lparam: 1 played to the end, 0 failed */
#define MC_WM_MEDIA (WM_APP + 2)        /* from the media engine: pass to mc_player_event */

int mc_player_start(HWND notify, const WCHAR *path);   /* returns the generation, 0 on failure */
void mc_player_stop(void);
void mc_player_toggle(void);
void mc_player_seek(int seconds);
int mc_player_state(void);
void mc_player_times(unsigned *position_ms, unsigned *length_ms);
const WCHAR *mc_player_error(void);
int mc_player_event(WPARAM event, LPARAM player);      /* 1: redraw */
int mc_player_is_video(void);
const WCHAR *mc_player_byline(void);                   /* "artist · album" of the tags, or "" */
int mc_player_frame(const uint32_t **pixels, int *w, int *h);
void mc_player_frame_done(void);
void mc_player_video_size(int w, int h);
void mc_player_subtitle(WCHAR *out, int cap);
const WCHAR *mc_player_next_subtitle(void);
const WCHAR *mc_player_next_audio(void);

/* The system output gain of Core audio. -1 when there is no usable device. */
int mc_volume_get(int *muted);
int mc_volume_set(int percent, int muted);
const WCHAR *mc_audio_device(void);
#endif
