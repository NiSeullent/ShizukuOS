/* SPDX-License-Identifier: GPL-2.0-only
 * Media Center screen state shared by input (main.c) and drawing (ui.c). */
#ifndef MC_UI_H
#define MC_UI_H
#include "mc.h"

enum { TAB_HOME, TAB_MUSIC, TAB_PHOTO, TAB_VIDEO, TAB_GAME, TAB_APP, TAB_COUNT };
enum { OV_NONE, OV_GUIDE, OV_PLAYER, OV_PHOTO };
enum { GR_NOTICES, GR_VOLUME, GR_OUTPUT, GR_PLAYING, GR_DESKTOP, GR_RESTART, GR_SHUTDOWN, GR_COUNT };
enum { ACT_NONE, ACT_TAB, ACT_CARD, ACT_GUIDE_ROW, ACT_VOLUME_BAR, ACT_OPEN, ACT_FAV, ACT_GUIDE, ACT_BACK,
       ACT_PREV, ACT_PLAY, ACT_NEXT, ACT_PANEL, ACT_NOWPLAYING, ACT_SEEK_BAR, ACT_FILTER, ACT_WINDOWED, ACT_COVER,
       ACT_REMOVE };
enum { GF_ALL, GF_RECENT, GF_FAVOURITE, GF_COUNT };

#define NOTICES 6
#define ANIM_MS 150

typedef struct mc_hit { RECT r; int action, arg; } mc_hit;

typedef struct mc_ui {
    int w, h, scale;                      /* scale: per cent of the 1280x720 design */
    int tab;
    int view[MC_MAX_ITEMS], count;        /* library indices shown on this tab */
    int sel[TAB_COUNT];
    int top_row;                          /* grid scrolling */
    int overlay, guide_row, guide_confirm;
    int filter;                           /* which games the game tab shows */
    int remove_armed;                     /* library index whose removal waits for a second press, -1 none */
    int anim_from;                        /* previous selection while the focus moves */
    DWORD anim_start;
    int player_item, player_generation;   /* library index of the track, -1 none */
    int photo_item, slideshow;
    DWORD osd_until;                      /* video: the controls stay on screen until then */
    DWORD slide_due;
    WCHAR toast[160];
    DWORD toast_until;
    WCHAR notice[NOTICES][160];
    WORD notice_time[NOTICES];            /* hour << 8 | minute */
    int notices, unread;
    int pad;                              /* the last input came from a controller: the hints show its buttons */
    mc_hit hit[128];
    int hits;
} mc_ui;

extern mc_ui U;

#define S(v) ((v) * U.scale / 100)

int mc_current(void);                     /* selected library index, -1 on an empty tab or the "add a game" card */
int mc_slots(void);                       /* selectable cards: the game tab has one more than it shows items */
int mc_columns(void);
void mc_paint(ak_canvas *cv);
int mc_painting_needs_frames(void);       /* 1 while something is still moving */
void mc_ui_drop_caches(void);
#endif
