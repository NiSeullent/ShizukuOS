/* SPDX-License-Identifier: GPL-2.0-only -- see bt_sbc.h. */
#include "bt_sbc.h"
#include <string.h>

/* Analysis window Proto_8_80, first half; the second half mirrors it (window()). */
static const float proto[41] = {
    0.00000000E+00f, 1.56575398E-04f, 3.43256425E-04f, 5.54620202E-04f, 8.23919506E-04f, 1.13992507E-03f,
    1.47640169E-03f, 1.78371725E-03f, 2.01182542E-03f, 2.10371989E-03f, 1.99454554E-03f, 1.61656283E-03f,
    9.02154502E-04f, -1.78805361E-04f, -1.64973098E-03f, -3.49717454E-03f, 5.65949473E-03f, 8.02941163E-03f,
    1.04584443E-02f, 1.27472335E-02f, 1.46525263E-02f, 1.59045603E-02f, 1.62208471E-02f, 1.53184106E-02f,
    1.29371806E-02f, 8.85757540E-03f, 2.92408442E-03f, -4.91578024E-03f, -1.46404076E-02f, -2.61098752E-02f,
    -3.90751381E-02f, -5.31873032E-02f, 6.79989431E-02f, 8.29847578E-02f, 9.75753918E-02f, 1.11196689E-01f,
    1.23264548E-01f, 1.33264415E-01f, 1.40753505E-01f, 1.45389847E-01f, 1.46955068E-01f,
};
/* cos(n * pi / 16) for n = 0..31 */
static const float cosine[32] = {
    1.0f, 0.98078528f, 0.92387953f, 0.83146961f, 0.70710678f, 0.55557023f, 0.38268343f, 0.19509032f,
    0.0f, -0.19509032f, -0.38268343f, -0.55557023f, -0.70710678f, -0.83146961f, -0.92387953f, -0.98078528f,
    -1.0f, -0.98078528f, -0.92387953f, -0.83146961f, -0.70710678f, -0.55557023f, -0.38268343f, -0.19509032f,
    0.0f, 0.19509032f, 0.38268343f, 0.55557023f, 0.70710678f, 0.83146961f, 0.92387953f, 0.98078528f,
};
static const int offset8_48k[8] = { -4, 0, 0, 0, 0, 0, 1, 2 };

static float window(unsigned i)
{
    if (i <= 40) return proto[i];
    return (i % 16 == 0) ? -proto[80 - i] : proto[80 - i];
}

/* Eight new samples of one channel to eight subband samples. */
static void analyse(float x[80], const int16_t *pcm, float out[8])
{
    float y[16];
    unsigned i, k;
    memmove(x + 8, x, 72 * sizeof x[0]);
    for (i = 0; i < 8; ++i) x[7 - i] = (float)pcm[2 * i];
    for (i = 0; i < 16; ++i) {
        y[i] = 0;
        for (k = 0; k < 5; ++k) y[i] += window(i + 16 * k) * x[i + 16 * k];
    }
    for (k = 0; k < 8; ++k) {
        float s = 0;
        for (i = 0; i < 16; ++i) s += cosine[(unsigned)((int)(2 * k + 1) * ((int)i - 4)) & 31u] * y[i];
        out[k] = s;
    }
}

/* Smallest scale factor whose range 2^(sf+1) holds every sample. */
static unsigned scale_factor(float peak)
{
    unsigned sf = 0;
    while (sf < 15 && peak >= (float)(2u << sf)) ++sf;
    return sf;
}

/* Loudness bit allocation shared by both channels, as the decoder repeats it. */
static void allocate(const unsigned sf[2][8], uint32_t bitpool, int bits[2][8])
{
    int need[2][8], max = 0, count = 0, slice = 0, bitslice;
    unsigned ch, sb;
    for (ch = 0; ch < 2; ++ch)
        for (sb = 0; sb < 8; ++sb) {
            int n = -5;
            if (sf[ch][sb]) {
                n = (int)sf[ch][sb] - offset8_48k[sb];
                if (n > 0) n /= 2;
            }
            need[ch][sb] = n;
            if (n > max) max = n;
        }
    bitslice = max + 1;
    do {
        --bitslice;
        count += slice;
        slice = 0;
        for (ch = 0; ch < 2; ++ch)
            for (sb = 0; sb < 8; ++sb) {
                if (need[ch][sb] > bitslice + 1 && need[ch][sb] < bitslice + 16) ++slice;
                else if (need[ch][sb] == bitslice + 1) slice += 2;
            }
    } while (count + slice < (int)bitpool);
    if (count + slice == (int)bitpool) { count += slice; --bitslice; }
    for (ch = 0; ch < 2; ++ch)
        for (sb = 0; sb < 8; ++sb) {
            const int b = need[ch][sb] < bitslice + 2 ? 0 : need[ch][sb] - bitslice;
            bits[ch][sb] = b > 16 ? 16 : b;
        }
    for (ch = 0, sb = 0; count < (int)bitpool && sb < 8;) {
        if (bits[ch][sb] >= 2 && bits[ch][sb] < 16) { ++bits[ch][sb]; ++count; }
        else if (need[ch][sb] == bitslice + 1 && (int)bitpool > count + 1) { bits[ch][sb] = 2; count += 2; }
        if (ch) { ch = 0; ++sb; } else ch = 1;
    }
    for (ch = 0, sb = 0; count < (int)bitpool && sb < 8;) {
        if (bits[ch][sb] < 16) { ++bits[ch][sb]; ++count; }
        if (ch) { ch = 0; ++sb; } else ch = 1;
    }
}

static void put(uint8_t *out, uint32_t *at, uint32_t value, unsigned n)
{
    while (n--) {
        if ((value >> n) & 1u) out[*at >> 3] |= (uint8_t)(0x80u >> (*at & 7u));
        ++*at;
    }
}

/* CRC-8 x^8+x^4+x^3+x^2+1, start 0x0f, over `n` bits from bit `from`. */
static uint8_t crc_bits(uint8_t crc, const uint8_t *data, uint32_t from, uint32_t n)
{
    uint32_t i;
    for (i = from; i < from + n; ++i) {
        const unsigned bit = (data[i >> 3] >> (7u - (i & 7u))) & 1u;
        crc = (uint8_t)((crc << 1) ^ ((((crc >> 7) ^ bit) & 1u) ? 0x1du : 0));
    }
    return crc;
}

uint32_t bt_sbc_frame_length(uint32_t bitpool)
{
    return 4u + 8u + (8u + 16u * bitpool + 7u) / 8u;
}

uint32_t bt_sbc_encode(struct bt_sbc *s, const int16_t *pcm, uint32_t bitpool, uint8_t *out)
{
    float sample[16][2][8];
    unsigned sf[2][8], blk, ch, sb, join = 0;
    int bits[2][8];
    uint32_t length, at;
    if (bitpool < 2) bitpool = 2;
    if (bitpool > BT_SBC_BITPOOL_MAX) bitpool = BT_SBC_BITPOOL_MAX;
    length = bt_sbc_frame_length(bitpool);
    for (blk = 0; blk < 16; ++blk)
        for (ch = 0; ch < 2; ++ch) analyse(s->x[ch], pcm + blk * 16 + ch, sample[blk][ch]);

    for (sb = 0; sb < 8; ++sb) {
        float peak[4] = { 0, 0, 0, 0 };                  /* left, right, mid, side */
        for (blk = 0; blk < 16; ++blk) {
            const float l = sample[blk][0][sb], r = sample[blk][1][sb];
            const float v[4] = { l, r, (l + r) / 2, (l - r) / 2 };
            for (ch = 0; ch < 4; ++ch) {
                const float a = v[ch] < 0 ? -v[ch] : v[ch];
                if (a > peak[ch]) peak[ch] = a;
            }
        }
        sf[0][sb] = scale_factor(peak[0]);
        sf[1][sb] = scale_factor(peak[1]);
        if (sb < 7 && scale_factor(peak[2]) + scale_factor(peak[3]) < sf[0][sb] + sf[1][sb]) {
            join |= 0x80u >> sb;
            sf[0][sb] = scale_factor(peak[2]);
            sf[1][sb] = scale_factor(peak[3]);
            for (blk = 0; blk < 16; ++blk) {
                const float l = sample[blk][0][sb], r = sample[blk][1][sb];
                sample[blk][0][sb] = (l + r) / 2;
                sample[blk][1][sb] = (l - r) / 2;
            }
        }
    }
    allocate((const unsigned (*)[8])sf, bitpool, bits);

    memset(out, 0, length);
    out[0] = 0x9c;
    out[1] = 0xfd;                                       /* 48 kHz, 16 blocks, joint stereo, loudness, 8 subbands */
    out[2] = (uint8_t)bitpool;
    at = 32;
    put(out, &at, join, 8);
    for (ch = 0; ch < 2; ++ch)
        for (sb = 0; sb < 8; ++sb) put(out, &at, sf[ch][sb], 4);
    out[3] = crc_bits(crc_bits(0x0f, out, 8, 16), out, 32, at - 32);
    for (blk = 0; blk < 16; ++blk)
        for (ch = 0; ch < 2; ++ch)
            for (sb = 0; sb < 8; ++sb) {
                const unsigned n = (unsigned)bits[ch][sb];
                if (n) {
                    const uint32_t levels = (1u << n) - 1u;
                    const float v = (sample[blk][ch][sb] / (float)(2u << sf[ch][sb]) + 1.0f) * (float)levels / 2.0f;
                    uint32_t q = v <= 0 ? 0 : (uint32_t)v;
                    if (q >= levels) q = levels - 1u;
                    put(out, &at, q, n);
                }
            }
    return length;
}
