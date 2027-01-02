/* SPDX-License-Identifier: GPL-2.0-only
 * Intel High Definition Audio codec logic without any hardware access: verb encoding, widget graph discovery, output
 * path selection and path programming, all through a caller-supplied verb transport. Written from the Intel High
 * Definition Audio Specification revision 1.0a (verbs: 7.3, parameters: 7.3.4, pin configuration default: 7.3.3.31).
 * The kernel backend (audio_hda.c) and the host test (host/test_audio_hda.c) link the same object.
 */
#ifndef K64_HDA_CODEC_H
#define K64_HDA_CODEC_H
#include <stdint.h>

/* verb transport: sends one 32-bit command; 0 and *resp on a response, nonzero on timeout/transport failure */
typedef int (*hda_verb_fn)(void *ctx, uint32_t verb, uint32_t *resp);

/* command word: CAd[31:28], indirect[27]=0, NID[26:20], verb+payload[19:0] */
static inline uint32_t hda_verb12(unsigned cad, unsigned nid, unsigned verb, unsigned payload8)
{
    return ((uint32_t)(cad & 0xf) << 28) | ((uint32_t)(nid & 0x7f) << 20) | ((uint32_t)(verb & 0xfff) << 8) | (payload8 & 0xff);
}
static inline uint32_t hda_verb4(unsigned cad, unsigned nid, unsigned verb, unsigned payload16)
{
    return ((uint32_t)(cad & 0xf) << 28) | ((uint32_t)(nid & 0x7f) << 20) | ((uint32_t)(verb & 0xf) << 16) | (payload16 & 0xffff);
}

#define HDA_GET_PARAM 0xf00u
#define HDA_GET_CONN_ENTRY 0xf02u
#define HDA_SET_CONN_SELECT 0x701u
#define HDA_SET_POWER 0x705u
#define HDA_SET_STREAM 0x706u
#define HDA_SET_PIN_CTL 0x707u
#define HDA_EXEC_PIN_SENSE 0x709u
#define HDA_GET_PIN_SENSE 0xf09u
#define HDA_SET_EAPD 0x70cu
#define HDA_GET_CONFIG 0xf1cu
#define HDA_SET_CONV_FMT 0x2u                   /* 4-bit verbs */
#define HDA_SET_AMP 0x3u

#define HDA_PAR_VENDOR 0x00u
#define HDA_PAR_NODE_COUNT 0x04u
#define HDA_PAR_FG_TYPE 0x05u
#define HDA_PAR_WIDGET_CAP 0x09u
#define HDA_PAR_PCM 0x0au
#define HDA_PAR_STREAM_FMT 0x0bu
#define HDA_PAR_PIN_CAP 0x0cu
#define HDA_PAR_AMP_IN 0x0du
#define HDA_PAR_CONN_LEN 0x0eu
#define HDA_PAR_AMP_OUT 0x12u

enum { HDA_W_OUTPUT = 0, HDA_W_INPUT = 1, HDA_W_MIXER = 2, HDA_W_SELECTOR = 3, HDA_W_PIN = 4, HDA_W_POWER = 5,
       HDA_W_VOLKNOB = 6, HDA_W_BEEP = 7, HDA_W_VENDOR = 15 };
#define HDA_WCAP_IN_AMP (1u << 1)
#define HDA_WCAP_OUT_AMP (1u << 2)
#define HDA_WCAP_AMP_OVERRIDE (1u << 3)
#define HDA_WCAP_FMT_OVERRIDE (1u << 4)
#define HDA_WCAP_DIGITAL (1u << 9)
#define HDA_WCAP_POWER (1u << 10)
#define HDA_PINCAP_TRIGGER (1u << 1)
#define HDA_PINCAP_PRESENCE (1u << 2)
#define HDA_PINCAP_HP (1u << 3)
#define HDA_PINCAP_OUT (1u << 4)
#define HDA_PINCAP_IN (1u << 5)
#define HDA_PINCAP_VREF50 (1u << 9)
#define HDA_PINCAP_VREF80 (1u << 12)
#define HDA_PINCAP_EAPD (1u << 16)
#define HDA_PCM_48K (1u << 6)
#define HDA_PCM_16BIT (1u << 17)

/* default device field of the pin configuration default */
enum { HDA_DEV_LINE_OUT = 0, HDA_DEV_SPEAKER = 1, HDA_DEV_HP = 2, HDA_DEV_LINE_IN = 8, HDA_DEV_MIC = 0xa };
#define HDA_CFG_DEVICE(c) (((c) >> 20) & 0xfu)
#define HDA_CFG_CONNECTIVITY(c) ((c) >> 30)            /* 0 jack, 1 nothing attached, 2 fixed, 3 both */

/* stream format word for 48 kHz, 16-bit, stereo (SDnFMT and the converter format verb) */
#define HDA_FMT_48K_S16_STEREO 0x0011u

#define HDA_MAX_NODES 128u
#define HDA_MAX_CONN 32u
#define HDA_MAX_DEPTH 8u
#define HDA_MAX_PATHS 8u

typedef struct {
    uint8_t present, type, nconn;
    uint8_t conn[HDA_MAX_CONN];                        /* ranges expanded: position = connection select / amp index */
    uint32_t wcap, pincap, config, pcm, stream_fmt, in_amp, out_amp;
} hda_widget;

typedef struct {
    uint8_t cad, afg;
    uint32_t vendor;
    hda_widget w[HDA_MAX_NODES];
} hda_codec;

typedef struct {
    uint8_t len;                                       /* nodes: nid[0] is the pin complex, nid[len-1] the DAC */
    uint8_t nid[HDA_MAX_DEPTH];
    uint8_t idx[HDA_MAX_DEPTH];                        /* idx[i]: connection index of nid[i] that leads to nid[i+1] */
} hda_path;

typedef struct {
    unsigned npaths;
    unsigned score;                                    /* 0: nothing usable for analog playback */
    hda_path path[HDA_MAX_PATHS];
} hda_route;

/* Reads the audio function group and every widget of codec `cad`. 0 ok, -1 no audio function group, -2 transport. */
int hda_codec_discover(hda_codec *c, unsigned cad, hda_verb_fn verb, void *ctx);
/* Paths from analog speaker / headphone / line-out pins (other analog outputs only when none of those exist) through
 * selectors and mixers back to PCM DACs. Returns route->score. */
unsigned hda_codec_select(const hda_codec *c, hda_route *route);
/* Powers, routes and unmutes the route, binds every DAC used to `stream_tag` and enables the pins. 0 or -1. */
int hda_codec_program(const hda_codec *c, const hda_route *route, unsigned stream_tag, unsigned format,
                      hda_verb_fn verb, void *ctx);
/* Headphone jack sensing: speaker pins are disabled while a headphone jack that can report presence is occupied, and
 * enabled otherwise. 0 or -1 (transport). */
int hda_codec_jack_update(const hda_codec *c, const hda_route *route, hda_verb_fn verb, void *ctx);
/* Recording: the best path from a PCM ADC back to a microphone (else line in) pin that does not cross a mixer the
 * playback route `out` uses. path->nid[0] is the ADC, nid[len-1] the pin. 1 when found. */
unsigned hda_codec_select_input(const hda_codec *c, const hda_route *out, hda_path *path);
int hda_codec_program_input(const hda_codec *c, const hda_path *path, unsigned stream_tag, unsigned format,
                            hda_verb_fn verb, void *ctx);
int hda_codec_stop_input(const hda_codec *c, const hda_path *path, hda_verb_fn verb, void *ctx);
#endif
