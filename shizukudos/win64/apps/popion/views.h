/* SPDX-License-Identifier: GPL-2.0-only
 * The six built-in games as the application sees them: start one, step it, draw it. */
#ifndef PG_VIEWS_H
#define PG_VIEWS_H
#include "pg_core.h"

void vw_start(int game, uint32_t seed, int difficulty);
void vw_step(const pg_input *in, float dt, pg_events *ev);     /* also feeds the particle effects from ev */
void vw_draw(float seconds, int shake);
const pg_status *vw_status(void);
int vw_accuracy(void);                                         /* beat only, else 100 */
int vw_song(int game, int difficulty);                         /* the SY_SONG_* a game plays */
void vw_cover(int game, float x, float y, float w, float h, float seconds);   /* original cover art */

#endif
