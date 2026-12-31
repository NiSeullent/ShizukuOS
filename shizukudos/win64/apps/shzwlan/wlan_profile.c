/* SPDX-License-Identifier: GPL-2.0-only
 * Profile XML reader and writer (see wlan_profile.h). The reader knows elements, attributes (skipped), comments,
 * processing instructions, CDATA and the predefined and numeric character references. A DOCTYPE is refused, nesting
 * and lengths are bounded, and a field that occurs twice is an error. */
#include "wlan_profile.h"

#define DEPTH 10
#define NAME_MAX_ 48
#define TEXT_MAX 300

typedef struct {
    const char *p, *end;
    char name[DEPTH][NAME_MAX_];
    unsigned depth;
    char text[TEXT_MAX];
    size_t text_len;
    int text_overflow, had_child;
    uint32_t seen;                      /* one bit per known field */
    int roots;
    wl_profile *out;
    char ssid_name[TEXT_MAX];
    size_t ssid_name_len;
    char key[TEXT_MAX];
    size_t key_len;
    int key_type, is_protected, auth, enc, onex;
} xml;

static const char *const fields[] = {
    "WLANProfile/name", "WLANProfile/SSIDConfig/SSID/hex", "WLANProfile/SSIDConfig/SSID/name",
    "WLANProfile/SSIDConfig/nonBroadcast", "WLANProfile/connectionType", "WLANProfile/connectionMode",
    "WLANProfile/MSM/security/authEncryption/authentication", "WLANProfile/MSM/security/authEncryption/encryption",
    "WLANProfile/MSM/security/authEncryption/useOneX", "WLANProfile/MSM/security/authEncryption/transitionMode",
    "WLANProfile/MSM/security/sharedKey/keyType", "WLANProfile/MSM/security/sharedKey/protected",
    "WLANProfile/MSM/security/sharedKey/keyMaterial",
};
enum { F_NAME, F_HEX, F_SSID_NAME, F_HIDDEN, F_CTYPE, F_CMODE, F_AUTH, F_ENC, F_ONEX, F_TRANSITION, F_KEYTYPE,
       F_PROTECTED, F_KEY, F_COUNT };

int wl_utf8_valid(const uint8_t *s, size_t n)
{
    size_t i = 0;
    while (i < n) {
        const uint8_t c = s[i];
        unsigned len, k;
        uint32_t v, min;
        if (c < 0x80) { ++i; continue; }
        if ((c & 0xe0) == 0xc0) { len = 2; v = c & 0x1f; min = 0x80; }
        else if ((c & 0xf0) == 0xe0) { len = 3; v = c & 0x0f; min = 0x800; }
        else if ((c & 0xf8) == 0xf0) { len = 4; v = c & 0x07; min = 0x10000; }
        else return 0;
        if (len > n - i) return 0;
        for (k = 1; k < len; ++k) {
            if ((s[i + k] & 0xc0) != 0x80) return 0;
            v = v << 6 | (s[i + k] & 0x3f);
        }
        if (v < min || v > 0x10ffff || (v >= 0xd800 && v <= 0xdfff)) return 0;
        i += len;
    }
    return 1;
}

static int space(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

static int starts(const xml *x, const char *lit)
{
    const size_t n = strlen(lit);
    return (size_t)(x->end - x->p) >= n && !memcmp(x->p, lit, n);
}

/* Moves past the next occurrence of lit; 0 when there is none. */
static int skip_past(xml *x, const char *lit)
{
    const size_t n = strlen(lit);
    while ((size_t)(x->end - x->p) >= n) {
        if (!memcmp(x->p, lit, n)) { x->p += n; return 1; }
        ++x->p;
    }
    return 0;
}

static void put(xml *x, char c)
{
    if (x->text_len < TEXT_MAX - 1) x->text[x->text_len++] = c;
    else x->text_overflow = 1;
}

static int reference(xml *x)                      /* x->p at '&' */
{
    static const struct { const char *name; char c; } named[] = {
        { "&amp;", '&' }, { "&lt;", '<' }, { "&gt;", '>' }, { "&quot;", '"' }, { "&apos;", '\'' } };
    unsigned i;
    uint32_t v = 0;
    int hex = 0, digits = 0;
    for (i = 0; i < 5; ++i)
        if (starts(x, named[i].name)) { x->p += strlen(named[i].name); put(x, named[i].c); return 1; }
    if (!starts(x, "&#")) return 0;
    x->p += 2;
    if (x->p < x->end && *x->p == 'x') { hex = 1; ++x->p; }
    while (x->p < x->end && *x->p != ';') {
        const char c = *x->p++;
        unsigned d;
        if (c >= '0' && c <= '9') d = (unsigned)(c - '0');
        else if (hex && (c | 32) >= 'a' && (c | 32) <= 'f') d = (unsigned)((c | 32) - 'a' + 10);
        else return 0;
        v = v * (hex ? 16 : 10) + d;
        if (v > 0x10ffff || ++digits > 8) return 0;
    }
    if (x->p >= x->end || !digits || !v || (v >= 0xd800 && v <= 0xdfff)) return 0;
    ++x->p;
    if (v < 0x80) put(x, (char)v);
    else if (v < 0x800) { put(x, (char)(0xc0 | v >> 6)); put(x, (char)(0x80 | (v & 63))); }
    else if (v < 0x10000) { put(x, (char)(0xe0 | v >> 12)); put(x, (char)(0x80 | (v >> 6 & 63))); put(x, (char)(0x80 | (v & 63))); }
    else { put(x, (char)(0xf0 | v >> 18)); put(x, (char)(0x80 | (v >> 12 & 63))); put(x, (char)(0x80 | (v >> 6 & 63))); put(x, (char)(0x80 | (v & 63))); }
    return 1;
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if ((c | 32) >= 'a' && (c | 32) <= 'f') return (c | 32) - 'a' + 10;
    return -1;
}

static int unhex(const char *s, size_t n, uint8_t *out, size_t cap)
{
    size_t i;
    if (n % 2 || n / 2 > cap) return -1;
    for (i = 0; i < n / 2; ++i) {
        const int a = hexval(s[2 * i]), b = hexval(s[2 * i + 1]);
        if (a < 0 || b < 0) return -1;
        out[i] = (uint8_t)(a << 4 | b);
    }
    return (int)(n / 2);
}

static int is(const char *a, const char *b) { return !strcmp(a, b); }

static int boolean(const char *s) { return is(s, "true") ? 1 : is(s, "false") ? 0 : -1; }

/* A leaf element closed: store its text when it is a known field. */
static int leaf(xml *x)
{
    char path[DEPTH * NAME_MAX_];
    size_t n = 0;
    unsigned i, f;
    char *t = x->text;
    size_t tn = x->text_len;
    wl_profile *o = x->out;
    for (i = 0; i < x->depth; ++i) {
        const size_t k = strlen(x->name[i]);
        if (i) path[n++] = '/';
        memcpy(path + n, x->name[i], k);
        n += k;
    }
    path[n] = 0;
    for (f = 0; f < F_COUNT && !is(path, fields[f]); ++f) { }
    if (f == F_COUNT) return 0;                                  /* an element this system does not use */
    if (x->seen & (1u << f)) return -1;
    x->seen |= 1u << f;
    if (x->text_overflow) return -1;
    if (f != F_SSID_NAME && f != F_KEY && f != F_NAME) {        /* tokens: surrounding white space is layout */
        while (tn && space(*t)) { ++t; --tn; }
        while (tn && space(t[tn - 1])) --tn;
    }
    t[tn] = 0;
    if (strlen(t) != tn) return -1;                              /* an embedded NUL */
    switch (f) {
    case F_NAME:
        if (!tn || tn >= WL_PROFILE_NAME_MAX || !wl_utf8_valid((const uint8_t *)t, tn)) return -1;
        for (i = 0; i < tn; ++i) if ((uint8_t)t[i] < 0x20) return -1;
        memcpy(o->name, t, tn + 1);
        break;
    case F_HEX: {
        const int k = unhex(t, tn, o->net.ssid, 32);
        if (k < 1) return -1;
        o->net.ssid_len = (uint8_t)k;
        break;
    }
    case F_SSID_NAME: memcpy(x->ssid_name, t, tn); x->ssid_name_len = tn; break;
    case F_HIDDEN: { const int b = boolean(t); if (b < 0) return -1; o->net.hidden = (uint8_t)b; break; }
    case F_CTYPE: if (!is(t, "ESS")) return -1; break;
    case F_CMODE: if (is(t, "auto")) o->autoconnect = 1; else if (is(t, "manual")) o->autoconnect = 0; else return -1; break;
    case F_AUTH: x->auth = is(t, "open") ? WL_SEC_OPEN : is(t, "WPA2PSK") ? WL_SEC_WPA2PSK : is(t, "WPA3SAE") ? WL_SEC_WPA3SAE
                                  : WL_SEC_UNSUPPORTED; break;
    case F_ENC: x->enc = is(t, "none") ? 1 : is(t, "AES") ? 2 : 3; break;
    case F_ONEX: x->onex = boolean(t); if (x->onex < 0) return -1; break;
    case F_TRANSITION: { const int b = boolean(t); if (b < 0) return -1; o->net.transition = (uint8_t)b; break; }
    case F_KEYTYPE: x->key_type = is(t, "passPhrase") ? 1 : is(t, "networkKey") ? 2 : 3; break;
    case F_PROTECTED: x->is_protected = boolean(t); if (x->is_protected < 0) return -1; break;
    case F_KEY: memcpy(x->key, t, tn + 1); x->key_len = tn; break;
    default: break;
    }
    return 0;
}

/* The element name at x->p (local part only, a namespace prefix is dropped). */
static int read_name(xml *x, char *out)
{
    size_t n = 0;
    while (x->p < x->end && !space(*x->p) && *x->p != '/' && *x->p != '>') {
        const char c = *x->p++;
        if (c == ':') { n = 0; continue; }
        if (c == '<' || c == '&' || c == '"' || c == '\'' || c == '=' || !c) return -1;
        if (n >= NAME_MAX_ - 1) return -1;
        out[n++] = c;
    }
    out[n] = 0;
    return n ? 0 : -1;
}

static int parse(xml *x)
{
    if (starts(x, "\xef\xbb\xbf")) x->p += 3;
    while (x->p < x->end) {
        const char c = *x->p;
        if (!c) return -1;
        if (c != '<') {
            if (c == '&') { if (!x->depth || !reference(x)) return -1; continue; }
            if (x->depth) put(x, c); else if (!space(c)) return -1;
            ++x->p;
            continue;
        }
        if (starts(x, "<?")) { if (!skip_past(x, "?>")) return -1; continue; }
        if (starts(x, "<!--")) { x->p += 4; if (!skip_past(x, "-->")) return -1; continue; }
        if (starts(x, "<![CDATA[")) {
            const char *a;
            x->p += 9;
            a = x->p;
            if (!x->depth || !skip_past(x, "]]>")) return -1;
            while (a < x->p - 3) put(x, *a++);
            continue;
        }
        if (starts(x, "<!")) return -1;                          /* no DOCTYPE, no entity definitions */
        if (starts(x, "</")) {
            char name[NAME_MAX_];
            x->p += 2;
            if (!x->depth || read_name(x, name)) return -1;
            while (x->p < x->end && space(*x->p)) ++x->p;
            if (x->p >= x->end || *x->p != '>') return -1;
            ++x->p;
            if (!is(name, x->name[x->depth - 1])) return -1;
            if (!x->had_child && leaf(x)) return -1;
            --x->depth;
            x->had_child = 1;
            x->text_len = 0;
            x->text_overflow = 0;
            continue;
        }
        ++x->p;
        if (x->depth >= DEPTH) return -1;
        if (read_name(x, x->name[x->depth])) return -1;
        if (!x->depth && (++x->roots > 1 || !is(x->name[0], "WLANProfile"))) return -1;
        ++x->depth;
        x->had_child = 0;
        x->text_len = 0;
        x->text_overflow = 0;
        for (;;) {                                               /* attributes */
            if (x->p >= x->end) return -1;
            if (*x->p == '"' || *x->p == '\'') {
                const char q = *x->p++;
                while (x->p < x->end && *x->p != q) ++x->p;
                if (x->p >= x->end) return -1;
                ++x->p;
                continue;
            }
            if (*x->p == '>') { ++x->p; break; }
            if (*x->p == '/' && x->p + 1 < x->end && x->p[1] == '>') {
                x->p += 2;
                if (leaf(x)) return -1;
                --x->depth;
                x->had_child = 1;
                break;
            }
            if (*x->p == '<') return -1;
            ++x->p;
        }
    }
    return x->depth || x->roots != 1 ? -1 : 0;
}

static uint32_t finish(xml *x)
{
    wl_profile *o = x->out;
    size_t i;
    if (!(x->seen & (1u << F_NAME)) || !(x->seen & (1u << F_AUTH)) || !(x->seen & (1u << F_ENC))) return WL_REASON_INVALID_PROFILE;
    if (!o->net.ssid_len) {
        if (!x->ssid_name_len || x->ssid_name_len > 32) return WL_REASON_INVALID_PROFILE;
        memcpy(o->net.ssid, x->ssid_name, x->ssid_name_len);
        o->net.ssid_len = (uint8_t)x->ssid_name_len;
    }
    if (x->auth == WL_SEC_UNSUPPORTED || x->onex == 1) return WL_REASON_PROFILE_NOT_COMPATIBLE;
    o->net.security = (uint8_t)x->auth;
    if (o->net.security != WL_SEC_WPA3SAE) o->net.transition = 0;
    if (o->net.security == WL_SEC_OPEN) {
        if (x->enc != 1 || x->key_len) return WL_REASON_PROFILE_NOT_COMPATIBLE;
        return 0;
    }
    if (x->enc != 2) return WL_REASON_PROFILE_NOT_COMPATIBLE;     /* AES only: no TKIP, no WEP */
    if (x->is_protected == 1) {
        if (x->key_len) return WL_REASON_PROFILE_NOT_COMPATIBLE;  /* there is no DPAPI to open a protected key */
        o->key_omitted = 1;
        return 0;
    }
    if (x->key_type == 2) {
        if (o->net.security != WL_SEC_WPA2PSK || x->key_len != 64 || unhex(x->key, 64, o->net.psk, 32) != 32)
            return WL_REASON_INVALID_PROFILE;
        o->net.have_psk = 1;
        return 0;
    }
    if (x->key_type != 1 || x->key_len < 8 || x->key_len > 63) return WL_REASON_INVALID_PROFILE;
    for (i = 0; i < x->key_len; ++i)
        if ((uint8_t)x->key[i] < 0x20 || (uint8_t)x->key[i] == 0x7f) return WL_REASON_INVALID_PROFILE;
    memcpy(o->net.passphrase, x->key, x->key_len + 1);
    return 0;
}

uint32_t wl_profile_parse(const char *text, size_t len, wl_profile *out)
{
    xml x;
    uint32_t r;
    memset(out, 0, sizeof *out);
    out->autoconnect = 1;
    if (!len || len > WL_PROFILE_XML_MAX) return WL_REASON_INVALID_PROFILE;
    memset(&x, 0, sizeof x);
    x.p = text;
    x.end = text + len;
    x.out = out;
    r = parse(&x) ? WL_REASON_INVALID_PROFILE : finish(&x);
    if (r) wl_wipe(out, sizeof *out);
    wl_wipe(&x, sizeof x);
    return r;
}

typedef struct { char *o; size_t cap, n; int full; } wr;

static void raw(wr *w, const char *s, size_t n)
{
    if (w->full || n >= w->cap - w->n) { w->full = 1; return; }
    memcpy(w->o + w->n, s, n);
    w->n += n;
}
static void lit(wr *w, const char *s) { raw(w, s, strlen(s)); }
static void text(wr *w, const char *s, size_t n)
{
    size_t i;
    for (i = 0; i < n; ++i)
        switch (s[i]) {
        case '&': lit(w, "&amp;"); break;
        case '<': lit(w, "&lt;"); break;
        case '>': lit(w, "&gt;"); break;
        case '"': lit(w, "&quot;"); break;
        case '\'': lit(w, "&apos;"); break;
        default: raw(w, s + i, 1);
        }
}
static void element(wr *w, const char *tag, const char *value)
{
    lit(w, "<"); lit(w, tag); lit(w, ">");
    text(w, value, strlen(value));
    lit(w, "</"); lit(w, tag); lit(w, ">\r\n");
}
static void hex_element(wr *w, const char *tag, const uint8_t *p, size_t n)
{
    static const char d[] = "0123456789ABCDEF";
    char s[65];
    size_t i;
    for (i = 0; i < n && i < 32; ++i) { s[2 * i] = d[p[i] >> 4]; s[2 * i + 1] = d[p[i] & 15]; }
    s[2 * i] = 0;
    element(w, tag, s);
    wl_wipe(s, sizeof s);
}

size_t wl_profile_write(const wl_profile *p, char *out, size_t cap, int with_key)
{
    wr w = { out, cap, 0, 0 };
    size_t i;
    int printable = wl_utf8_valid(p->net.ssid, p->net.ssid_len);
    if (!cap) return 0;
    for (i = 0; i < p->net.ssid_len; ++i) if (p->net.ssid[i] < 0x20) printable = 0;
    lit(&w, "<?xml version=\"1.0\"?>\r\n<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">\r\n");
    element(&w, "name", p->name);
    lit(&w, "<SSIDConfig>\r\n<SSID>\r\n");
    hex_element(&w, "hex", p->net.ssid, p->net.ssid_len);
    if (printable) { lit(&w, "<name>"); text(&w, (const char *)p->net.ssid, p->net.ssid_len); lit(&w, "</name>\r\n"); }
    lit(&w, "</SSID>\r\n");
    if (p->net.hidden) element(&w, "nonBroadcast", "true");
    lit(&w, "</SSIDConfig>\r\n");
    element(&w, "connectionType", "ESS");
    element(&w, "connectionMode", p->autoconnect ? "auto" : "manual");
    lit(&w, "<MSM>\r\n<security>\r\n<authEncryption>\r\n");
    element(&w, "authentication", p->net.security == WL_SEC_OPEN ? "open" : p->net.security == WL_SEC_WPA2PSK ? "WPA2PSK" : "WPA3SAE");
    element(&w, "encryption", p->net.security == WL_SEC_OPEN ? "none" : "AES");
    element(&w, "useOneX", "false");
    if (p->net.security == WL_SEC_WPA3SAE && p->net.transition)
        lit(&w, "<transitionMode xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v4\">true</transitionMode>\r\n");
    lit(&w, "</authEncryption>\r\n");
    if (p->net.security != WL_SEC_OPEN) {
        const int psk = !p->net.passphrase[0] && p->net.have_psk;
        lit(&w, "<sharedKey>\r\n");
        element(&w, "keyType", psk ? "networkKey" : "passPhrase");
        element(&w, "protected", with_key ? "false" : "true");
        if (!with_key) lit(&w, "<keyMaterial></keyMaterial>\r\n");
        else if (psk) hex_element(&w, "keyMaterial", p->net.psk, 32);
        else element(&w, "keyMaterial", p->net.passphrase);
        lit(&w, "</sharedKey>\r\n");
    }
    lit(&w, "</security>\r\n</MSM>\r\n</WLANProfile>\r\n");
    if (w.full) { wl_wipe(out, cap); return 0; }
    out[w.n] = 0;
    return w.n;
}
