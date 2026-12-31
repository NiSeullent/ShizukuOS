/* SPDX-License-Identifier: GPL-2.0-only
 * One waveOut stream fed by synth_core.h from its own thread. Without a sound device everything still works: the
 * song clock then follows the performance counter. */
#ifndef PG_AUDIO_H
#define PG_AUDIO_H
#include <windows.h>

void au_start(void);
void au_stop(void);
void au_volume(int music, int sfx);                    /* 0..100 */
void au_fx(int fx, int lift);                          /* SY_FX_* */
void au_song(int id, int loop, int lead_ms);           /* SY_SONG_*, -1 stops the music */
int au_song_id(void);
int au_song_ms(void);                                  /* what is being heard, negative during the lead-in */
void au_pause(int paused);
int au_has_device(void);

#endif
