/* SPDX-License-Identifier: GPL-2.0-only
 * HTTP/1.1 client engine of winhttp.dll and wininet.dll (see shzhttp.h): URLs, cookies, the keep-alive connection pool,
 * TCP through ws2_32, TLS through shztls.c, request/response framing (Content-Length, chunked, close-delimited),
 * redirects, Basic authentication, header queries, gzip/deflate decoding, handle lifetime and the async worker.
 * Freestanding: only kernel32, ntdll (memcpy/memset/memcmp/strlen) and ws2_32. */
#include "shzhttp.h"

#define POOL_MAX 16
#define POOL_IDLE_MS 60000u
#define HEAD_MAX 65536u
#define REPLAY_MAX (4u << 20)
#define PEEK_CAP 16384u
#define COMPRESSED_MAX (64u << 20)
#define ERROR_HEADER_EXISTS_ 12155

struct hx_conn {
    struct hx_conn *next;
    SOCKET s;
    hx_tls *tls;
    hx_req *cur;                              /* whose timeouts and cancel flag the socket waits use */
    char key[600];
    ULONGLONG idle_since;
    DWORD pos, len;
    char buf[16384];
};

/* ================================================================ memory and strings */
void *hx_alloc(size_t n) { return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n ? n : 1); }
void hx_free(void *p) { if (p) HeapFree(GetProcessHeap(), 0, p); }

char *hx_strndup(const char *s, size_t n)
{
    char *d = hx_alloc(n + 1);
    if (d && n) memcpy(d, s, n);
    return d;
}
char *hx_strdup(const char *s) { return s ? hx_strndup(s, strlen(s)) : 0; }

void hb_add(hx_buf *b, const void *d, size_t n)
{
    if (b->oom) return;
    if (b->n + n + 1 > b->cap) {
        size_t cap = b->cap ? b->cap * 2 : 256;
        char *p;
        while (cap < b->n + n + 1) cap *= 2;
        p = b->p ? HeapReAlloc(GetProcessHeap(), 0, b->p, cap) : HeapAlloc(GetProcessHeap(), 0, cap);
        if (!p) { b->oom = 1; return; }
        b->p = p;
        b->cap = cap;
    }
    if (n) memcpy(b->p + b->n, d, n);
    b->n += n;
    b->p[b->n] = 0;
}
void hb_str(hx_buf *b, const char *s) { hb_add(b, s, strlen(s)); }
void hb_uint(hx_buf *b, unsigned long long v)
{
    char d[24];
    int i = 24;
    do { d[--i] = (char)('0' + v % 10); v /= 10; } while (v);
    hb_add(b, d + i, (size_t)(24 - i));
}
void hb_reset(hx_buf *b) { b->n = 0; b->oom = 0; if (b->p) b->p[0] = 0; }
void hb_free(hx_buf *b) { hx_free(b->p); memset(b, 0, sizeof *b); }
const char *hb_cstr(const hx_buf *b) { return b->p ? b->p : ""; }

static char low(char c) { return c >= 'A' && c <= 'Z' ? (char)(c + 32) : c; }
int hx_ieqn(const char *a, const char *b, size_t n)
{
    size_t i;
    for (i = 0; i < n; ++i) {
        if (low(a[i]) != low(b[i])) return 0;
        if (!a[i]) break;
    }
    return 1;
}
int hx_ieq(const char *a, const char *b) { while (*a && low(*a) == low(*b)) { ++a; ++b; } return low(*a) == low(*b); }
const char *hx_ifind(const char *hay, const char *needle)
{
    const size_t n = strlen(needle);
    for (; *hay; ++hay)
        if (hx_ieqn(hay, needle, n)) return hay;
    return 0;
}

char *hx_w2u(const WCHAR *s, size_t n)
{
    int in, out;
    char *d;
    if (!s) return 0;
    in = n == (size_t)-1 ? (int)wcslen(s) : (int)n;
    out = in ? WideCharToMultiByte(CP_UTF8, 0, s, in, 0, 0, 0, 0) : 0;
    d = hx_alloc((size_t)out + 1);
    if (d && out) WideCharToMultiByte(CP_UTF8, 0, s, in, d, out, 0, 0);
    return d;
}
char *hx_w2b(const WCHAR *s, size_t n)
{
    size_t i;
    char *d;
    if (!s) return 0;
    if (n == (size_t)-1) n = wcslen(s);
    d = hx_alloc(n + 1);
    if (d)
        for (i = 0; i < n; ++i) d[i] = s[i] > 0xff ? '?' : (char)s[i];
    return d;
}
WCHAR *hx_b2w(const char *s, size_t n)
{
    size_t i;
    WCHAR *d;
    if (n == (size_t)-1) n = strlen(s);
    d = hx_alloc((n + 1) * sizeof(WCHAR));
    if (d)
        for (i = 0; i < n; ++i) d[i] = (unsigned char)s[i];
    return d;
}

/* ================================================================ URLs */
int hx_split_url(const char *url, hx_url *u)
{
    const char *p = url, *auth, *end, *at = 0, *h, *he, *q;
    memset(u, 0, sizeof *u);
    u->scheme = url;
    while ((low(*p) >= 'a' && low(*p) <= 'z') || (p > url && ((*p >= '0' && *p <= '9') || *p == '+' || *p == '-' || *p == '.'))) ++p;
    if (p == url || p[0] != ':' || p[1] != '/' || p[2] != '/') return 0;
    u->scheme_len = (size_t)(p - url);
    auth = p + 3;
    for (end = auth; *end && *end != '/' && *end != '?' && *end != '#'; ++end) ;
    for (h = auth; h < end; ++h)
        if (*h == '@') at = h;
    h = auth;
    if (at) {
        const char *c = auth;
        while (c < at && *c != ':') ++c;
        u->user = auth;
        u->user_len = (size_t)(c - auth);
        if (c < at) { u->pass = c + 1; u->pass_len = (size_t)(at - c - 1); }
        h = at + 1;
    }
    if (h < end && *h == '[') {
        for (he = h + 1; he < end && *he != ']'; ++he) ;
        if (he == end) return 0;
        ++he;
    } else {
        for (he = h; he < end && *he != ':'; ++he) ;
    }
    u->host = h;
    u->host_len = (size_t)(he - h);
    if (he < end) {
        unsigned long port = 0;
        if (*he != ':') return 0;
        for (q = he + 1; q < end; ++q) {
            if (*q < '0' || *q > '9') return 0;
            port = port * 10 + (unsigned)(*q - '0');
            if (port > 65535) return 0;
            u->has_port = 1;
        }
        u->port = (int)port;
    }
    u->path = end;
    for (q = end; *q && *q != '?' && *q != '#'; ++q) ;
    u->path_len = (size_t)(q - end);
    u->extra = q;
    u->extra_len = strlen(q);
    return 1;                                /* the host may be empty (file:///x): callers that need one check */
}

/* RFC 3986 5.2.4 on an absolute path. */
static void add_without_dots(hx_buf *out, const char *path, size_t n)
{
    const size_t base = out->n;
    size_t i = 0;
    while (i < n) {
        size_t j = i + 1;
        while (j < n && path[j] != '/') ++j;
        if (j - i == 2 && path[i + 1] == '.') {
            if (j == n) hb_add(out, "/", 1);
        } else if (j - i == 3 && path[i + 1] == '.' && path[i + 2] == '.') {
            while (out->n > base && out->p[out->n - 1] != '/') --out->n;
            if (out->n > base) --out->n;
            if (out->p) out->p[out->n] = 0;
            if (j == n) hb_add(out, "/", 1);
        } else {
            hb_add(out, path + i, j - i);
        }
        i = j;
    }
    if (out->n == base) hb_add(out, "/", 1);
}

char *hx_resolve_url(const char *base, const char *ref)
{
    hx_url b;
    hx_buf out = { 0 }, path = { 0 };
    const char *p, *q;
    size_t prefix;
    for (p = ref; *p && *p != ':' && *p != '/' && *p != '?' && *p != '#'; ++p) ;
    if (*p == ':' && p != ref) return hx_strdup(ref);                  /* absolute */
    if (!hx_split_url(base, &b)) return 0;
    prefix = (size_t)(b.path - base);
    if (ref[0] == '/' && ref[1] == '/') {
        hb_add(&out, base, b.scheme_len);
        hb_str(&out, ":");
        hb_str(&out, ref);
    } else if (!*ref || *ref == '#') {
        hb_add(&out, base, strlen(base));
    } else {
        hb_add(&out, base, prefix);
        if (*ref == '?') {
            if (b.path_len) hb_add(&out, b.path, b.path_len); else hb_str(&out, "/");
            hb_str(&out, ref);
        } else {
            for (q = ref; *q && *q != '?' && *q != '#'; ++q) ;
            if (*ref != '/') {
                size_t dir = b.path_len;
                while (dir && b.path[dir - 1] != '/') --dir;
                if (dir) hb_add(&path, b.path, dir); else hb_str(&path, "/");
            }
            hb_add(&path, ref, (size_t)(q - ref));
            add_without_dots(&out, hb_cstr(&path), path.n);
            hb_str(&out, q);
            hb_free(&path);
        }
    }
    if (out.oom) { hb_free(&out); return 0; }
    return out.p;
}

/* Request target bytes: space, controls and non-ASCII (UTF-8) are percent-encoded, the fragment is dropped. */
static void add_target(hx_buf *b, const char *s, size_t n)
{
    static const char hex[] = "0123456789ABCDEF";
    size_t i;
    for (i = 0; i < n && s[i] != '#'; ++i) {
        const unsigned char c = (unsigned char)s[i];
        if (c <= 0x20 || c >= 0x7f) {
            char e[3] = { '%', hex[c >> 4], hex[c & 15] };
            hb_add(b, e, 3);
        } else {
            hb_add(b, s + i, 1);
        }
    }
}

static int host_ok(const char *h)
{
    for (; *h; ++h)
        if ((unsigned char)*h <= 0x20 || *h == '/' || *h == '\\' || (unsigned char)*h == 0x7f) return 0;
    return 1;
}

DWORD hx_set_url(hx_req *r, const char *url)
{
    hx_url u;
    int tls;
    if (!hx_split_url(url, &u)) return HX_ERR_INVALID_URL;
    if (u.scheme_len == 4 && hx_ieqn(u.scheme, "http", 4)) tls = 0;
    else if (u.scheme_len == 5 && hx_ieqn(u.scheme, "https", 5)) tls = 1;
    else return HX_ERR_UNRECOGNIZED_SCHEME;
    if (!u.host_len || u.host_len >= sizeof r->host) return HX_ERR_INVALID_URL;
    memcpy(r->host, u.host, u.host_len);
    r->host[u.host_len] = 0;
    if (!host_ok(r->host)) return HX_ERR_INVALID_URL;
    r->tls = tls;
    r->port = (unsigned short)(u.has_port && u.port ? u.port : tls ? 443 : 80);
    hb_reset(&r->path);
    if (!u.path_len) hb_str(&r->path, "/");
    add_target(&r->path, u.path, u.path_len);
    add_target(&r->path, u.extra, u.extra_len);
    return HX_OK;
}

static void add_hostport(const hx_req *r, hx_buf *b, int always_port)
{
    hb_str(b, r->host);
    if (always_port || r->port != (r->tls ? 443 : 80)) { hb_str(b, ":"); hb_uint(b, r->port); }
}

void hx_full_url(const hx_req *r, hx_buf *out)
{
    hb_str(out, r->tls ? "https://" : "http://");
    add_hostport(r, out, 0);
    hb_str(out, r->path.n ? r->path.p : "/");
}

/* ================================================================ one-time setup */
static INIT_ONCE g_once = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION g_obj_lock, g_pool_lock;
static hx_obj *g_objs;
static hx_conn *g_pool;

static BOOL CALLBACK init_cb(PINIT_ONCE o, PVOID p, PVOID *c)
{
    (void)o; (void)p; (void)c;
    InitializeCriticalSection(&g_obj_lock);
    InitializeCriticalSection(&g_pool_lock);
    return TRUE;
}
static void init_once(void) { InitOnceExecuteOnce(&g_once, init_cb, 0, 0); }

/* ================================================================ handles */
void hx_obj_ref(hx_obj *o) { InterlockedIncrement(&o->refs); }

void hx_obj_add(hx_obj *o, DWORD type, hx_obj *parent, void (*destroy)(hx_obj *o))
{
    init_once();
    o->type = type;
    o->refs = 1;
    o->destroy = destroy;
    o->parent = parent;
    if (parent) hx_obj_ref(parent);
    EnterCriticalSection(&g_obj_lock);
    o->next = g_objs;
    g_objs = o;
    LeaveCriticalSection(&g_obj_lock);
}

hx_obj *hx_obj_get(const void *handle)
{
    hx_obj *o;
    init_once();
    EnterCriticalSection(&g_obj_lock);
    for (o = g_objs; o && (const void *)o != handle; o = o->next) ;
    if (o) hx_obj_ref(o);
    LeaveCriticalSection(&g_obj_lock);
    return o;
}

int hx_obj_unlist(hx_obj *o)
{
    hx_obj **pp;
    int found = 0;
    EnterCriticalSection(&g_obj_lock);
    for (pp = &g_objs; *pp; pp = &(*pp)->next)
        if (*pp == o) { *pp = o->next; found = 1; break; }
    LeaveCriticalSection(&g_obj_lock);
    return found;
}

hx_obj *hx_obj_child(const hx_obj *parent)
{
    hx_obj *o;
    EnterCriticalSection(&g_obj_lock);
    for (o = g_objs; o && o->parent != parent; o = o->next) ;
    if (o) hx_obj_ref(o);
    LeaveCriticalSection(&g_obj_lock);
    return o;
}

void hx_obj_put(hx_obj *o)
{
    while (o && InterlockedDecrement(&o->refs) == 0) {
        hx_obj *parent = o->parent;
        o->destroy(o);
        o = parent;
    }
}

/* ================================================================ async worker */
struct hx_worker {
    CRITICAL_SECTION cs;
    CONDITION_VARIABLE cv;
    hx_op *head, *tail;
    int started, closing;
    void *owner;
    void (*run)(void *owner, hx_op *op, int cancelled);
    void (*closed)(void *owner);
};

static DWORD WINAPI worker_main(LPVOID arg)
{
    hx_worker *w = arg;
    void *owner = w->owner;
    void (*closed)(void *) = w->closed;
    EnterCriticalSection(&w->cs);
    for (;;) {
        hx_op *op;
        int cancelled;
        while (!w->head && !w->closing) SleepConditionVariableCS(&w->cv, &w->cs, INFINITE);
        if (!w->head) break;
        op = w->head;
        w->head = op->next;
        if (!w->head) w->tail = 0;
        cancelled = w->closing;
        LeaveCriticalSection(&w->cs);
        w->run(owner, op, cancelled);
        hx_free(op);
        EnterCriticalSection(&w->cs);
    }
    LeaveCriticalSection(&w->cs);
    closed(owner);                            /* may destroy the owner and with it the worker: do not touch w again */
    return 0;
}

hx_worker *hx_worker_new(void *owner, void (*run)(void *, hx_op *, int), void (*closed)(void *))
{
    hx_worker *w = hx_alloc(sizeof *w);
    if (!w) return 0;
    InitializeCriticalSection(&w->cs);
    InitializeConditionVariable(&w->cv);
    w->owner = owner;
    w->run = run;
    w->closed = closed;
    return w;
}

BOOL hx_worker_post(hx_worker *w, hx_op *op)
{
    BOOL ok = TRUE;
    EnterCriticalSection(&w->cs);
    if (w->closing) {
        ok = FALSE;
    } else if (!w->started) {
        HANDLE th = CreateThread(0, 0, worker_main, w, 0, 0);
        if (th) { CloseHandle(th); w->started = 1; } else ok = FALSE;
    }
    if (ok) {
        op->next = 0;
        if (w->tail) w->tail->next = op; else w->head = op;
        w->tail = op;
        WakeConditionVariable(&w->cv);
    }
    LeaveCriticalSection(&w->cs);
    if (!ok) hx_free(op);
    return ok;
}

void hx_worker_close(hx_worker *w)
{
    int started;
    EnterCriticalSection(&w->cs);
    w->closing = 1;
    started = w->started;
    if (started) WakeConditionVariable(&w->cv);
    LeaveCriticalSection(&w->cs);
    if (!started) w->closed(w->owner);
}

void hx_worker_free(hx_worker *w)
{
    hx_op *op;
    if (!w) return;
    while ((op = w->head) != 0) { w->head = op->next; hx_free(op); }
    DeleteCriticalSection(&w->cs);
    hx_free(w);
}

/* ================================================================ dates */
static const char MONTHS[] = "janfebmaraprmayjunjulaugsepoctnovdec";

int hx_parse_date(const char *s, SYSTEMTIME *t)
{
    int day = -1, mon = -1, year = -1, h = -1, m = 0, sec = 0;
    FILETIME ft;
    while (*s) {
        const char *e;
        while (*s == ' ' || *s == ',' || *s == '-' || *s == ';') ++s;
        for (e = s; *e && *e != ' ' && *e != ',' && *e != '-' && *e != ';'; ++e) ;
        if (e == s) break;
        if (*s >= '0' && *s <= '9') {
            const char *c = s;
            int v = 0;
            while (c < e && *c >= '0' && *c <= '9' && v < 100000) v = v * 10 + (*c++ - '0');
            if (c < e && *c == ':') {
                h = v; v = 0; ++c;
                while (c < e && *c >= '0' && *c <= '9') v = v * 10 + (*c++ - '0');
                m = v; v = 0;
                if (c < e && *c == ':') ++c;
                while (c < e && *c >= '0' && *c <= '9') v = v * 10 + (*c++ - '0');
                sec = v;
            } else if (day < 0 && e - s <= 2) {
                day = v;
            } else {
                year = e - s <= 2 ? (v < 70 ? 2000 + v : 1900 + v) : v;
            }
        } else if (e - s >= 3 && mon < 0) {
            int i;
            for (i = 0; i < 12; ++i)
                if (hx_ieqn(s, MONTHS + 3 * i, 3)) mon = i + 1;
        }
        s = e;
    }
    if (day < 1 || day > 31 || mon < 0 || year < 1601 || year > 30000 || h < 0 || h > 23 || m > 59 || sec > 59) return 0;
    memset(t, 0, sizeof *t);
    t->wYear = (WORD)year; t->wMonth = (WORD)mon; t->wDay = (WORD)day;
    t->wHour = (WORD)h; t->wMinute = (WORD)m; t->wSecond = (WORD)sec;
    if (!SystemTimeToFileTime(t, &ft) || !FileTimeToSystemTime(&ft, t)) return 0;     /* fills wDayOfWeek */
    return 1;
}

static ULONGLONG now_ft(void)
{
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    return ((ULONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
}

/* ================================================================ cookies */
typedef struct cookie {
    struct cookie *next;
    char *name, *value, *domain, *path;
    int host_only, secure;
    ULONGLONG expires;                        /* FILETIME; 0: session cookie */
} cookie;
struct hx_jar { CRITICAL_SECTION cs; cookie *list; int count; };

hx_jar *hx_jar_new(void)
{
    hx_jar *j = hx_alloc(sizeof *j);
    if (j) InitializeCriticalSection(&j->cs);
    return j;
}
static void cookie_free(cookie *c) { hx_free(c->name); hx_free(c->value); hx_free(c->domain); hx_free(c->path); hx_free(c); }
void hx_jar_clear(hx_jar *j)
{
    cookie *c;
    EnterCriticalSection(&j->cs);
    while ((c = j->list) != 0) { j->list = c->next; cookie_free(c); }
    j->count = 0;
    LeaveCriticalSection(&j->cs);
}
void hx_jar_free(hx_jar *j)
{
    if (!j) return;
    hx_jar_clear(j);
    DeleteCriticalSection(&j->cs);
    hx_free(j);
}

static void trim(const char **s, const char **e)
{
    while (*s < *e && (**s == ' ' || **s == '\t')) ++*s;
    while (*e > *s && ((*e)[-1] == ' ' || (*e)[-1] == '\t')) --*e;
}

static int domain_match(const char *host, const char *domain, int host_only)
{
    const size_t hl = strlen(host), dl = strlen(domain);
    if (hx_ieq(host, domain)) return 1;
    return !host_only && hl > dl && host[hl - dl - 1] == '.' && hx_ieq(host + hl - dl, domain);
}

static int path_match(const char *req, const char *path)
{
    const size_t n = strlen(path);
    size_t i;
    for (i = 0; i < n; ++i)
        if (req[i] != path[i]) return 0;
    return path[n - 1] == '/' || !req[n] || req[n] == '/' || req[n] == '?';
}

void hx_jar_set(hx_jar *j, const char *host, const char *path, const char *line)
{
    const char *end = line + strlen(line), *p = line, *semi, *eq, *ns, *ne, *vs, *ve;
    cookie *c, **pp;
    int have_maxage = 0, expired = 0;
    if (strlen(line) > 8192) return;
    for (semi = p; semi < end && *semi != ';'; ++semi) ;
    for (eq = p; eq < semi && *eq != '='; ++eq) ;
    if (eq == semi) return;
    ns = p; ne = eq; vs = eq + 1; ve = semi;
    trim(&ns, &ne); trim(&vs, &ve);
    if (ns == ne) return;
    c = hx_alloc(sizeof *c);
    if (!c) return;
    c->name = hx_strndup(ns, (size_t)(ne - ns));
    c->value = hx_strndup(vs, (size_t)(ve - vs));
    c->host_only = 1;
    for (p = semi; p < end; p = semi) {
        const char *as, *ae;
        ++p;
        for (semi = p; semi < end && *semi != ';'; ++semi) ;
        for (eq = p; eq < semi && *eq != '='; ++eq) ;
        as = p; ae = eq; vs = eq < semi ? eq + 1 : semi; ve = semi;
        trim(&as, &ae); trim(&vs, &ve);
        if (ae - as == 6 && hx_ieqn(as, "secure", 6)) {
            c->secure = 1;
        } else if (ae - as == 6 && hx_ieqn(as, "domain", 6) && ve > vs) {
            if (*vs == '.') ++vs;
            hx_free(c->domain);
            c->domain = hx_strndup(vs, (size_t)(ve - vs));
            c->host_only = 0;
        } else if (ae - as == 4 && hx_ieqn(as, "path", 4) && ve > vs && *vs == '/') {
            hx_free(c->path);
            c->path = hx_strndup(vs, (size_t)(ve - vs));
        } else if (ae - as == 7 && hx_ieqn(as, "max-age", 7) && ve > vs) {
            long long v = 0;
            const int neg = *vs == '-';
            const char *d = vs + neg;
            for (; d < ve && *d >= '0' && *d <= '9' && v < 1000000000ll; ++d) v = v * 10 + (*d - '0');
            have_maxage = 1;
            expired = neg || v == 0;
            c->expires = now_ft() + (ULONGLONG)v * 10000000ull;
        } else if (ae - as == 7 && hx_ieqn(as, "expires", 7) && !have_maxage) {
            char *text = hx_strndup(vs, (size_t)(ve - vs));
            SYSTEMTIME st;
            FILETIME ft;
            if (text && hx_parse_date(text, &st) && SystemTimeToFileTime(&st, &ft)) {
                c->expires = ((ULONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
                expired = c->expires <= now_ft();
            }
            hx_free(text);
        }
    }
    if (c->domain) {
        /* A Domain attribute must cover the sending host and name more than a top-level label (no public suffix list here). */
        const char *d;
        for (d = c->domain; *d && *d != '.'; ++d) ;
        if (!domain_match(host, c->domain, 0) || (!*d && !hx_ieq(host, c->domain))) { cookie_free(c); return; }
    } else {
        c->domain = hx_strdup(host);
    }
    if (!c->path) {
        size_t n = 0, k;
        for (k = 0; path[k] && path[k] != '?'; ++k)
            if (path[k] == '/') n = k;
        c->path = n ? hx_strndup(path, n) : hx_strdup("/");
    }
    if (!c->name || !c->value || !c->domain || !c->path) { cookie_free(c); return; }
    EnterCriticalSection(&j->cs);
    for (pp = &j->list; *pp; pp = &(*pp)->next) {
        cookie *o = *pp;
        if (!strcmp(o->name, c->name) && hx_ieq(o->domain, c->domain) && !strcmp(o->path, c->path)) {
            *pp = o->next;
            cookie_free(o);
            --j->count;
            break;
        }
    }
    if (expired || j->count >= 300) {
        cookie_free(c);
    } else {
        for (pp = &j->list; *pp; pp = &(*pp)->next) ;
        *pp = c;
        ++j->count;
    }
    LeaveCriticalSection(&j->cs);
}

void hx_jar_get(hx_jar *j, const char *host, const char *path, int secure, hx_buf *out)
{
    cookie **pp;
    const ULONGLONG now = now_ft();
    const size_t start = out->n;
    EnterCriticalSection(&j->cs);
    for (pp = &j->list; *pp; ) {
        cookie *c = *pp;
        if (c->expires && c->expires <= now) { *pp = c->next; cookie_free(c); --j->count; continue; }
        if (domain_match(host, c->domain, c->host_only) && path_match(path, c->path) && (!c->secure || secure)) {
            if (out->n != start) hb_str(out, "; ");
            hb_str(out, c->name);
            hb_str(out, "=");
            hb_str(out, c->value);
        }
        pp = &c->next;
    }
    LeaveCriticalSection(&j->cs);
}

/* ================================================================ sockets */
static void notify_str(hx_req *r, DWORD st, const char *s) { if (r->notify) r->notify(r->notify_ctx, st, s, (DWORD)strlen(s) + 1); }
static void notify_dw(hx_req *r, DWORD st, DWORD v) { if (r->notify) r->notify(r->notify_ctx, st, &v, sizeof v); }
static void notify_none(hx_req *r, DWORD st) { if (r->notify) r->notify(r->notify_ctx, st, 0, 0); }

/* Waits in 50 ms slices so closing the request handle (cancel) is noticed. */
static DWORD sock_wait(hx_req *r, SOCKET s, int for_write, int timeout_ms)
{
    const ULONGLONG start = GetTickCount64();
    for (;;) {
        fd_set fds, ex;
        struct timeval tv = { 0, 50000 };
        int n;
        if (r->cancel) return HX_ERR_CANCELLED;
        FD_ZERO(&fds);
        FD_SET(s, &fds);
        FD_ZERO(&ex);
        FD_SET(s, &ex);
        n = select(0, for_write ? 0 : &fds, for_write ? &fds : 0, &ex, &tv);
        if (n == SOCKET_ERROR) return HX_ERR_CONNECTION;
        if (n > 0) return HX_OK;
        if (timeout_ms > 0 && GetTickCount64() - start >= (ULONGLONG)timeout_ms) return HX_ERR_TIMEOUT;
    }
}

static DWORD sock_send(void *ctx, const void *d, DWORD n)
{
    hx_conn *c = ctx;
    const char *p = d;
    while (n) {
        const int chunk = n > 65536u ? 65536 : (int)n;
        const int k = send(c->s, p, chunk, 0);
        if (k > 0) { p += k; n -= (DWORD)k; continue; }
        if (k == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) {
            const DWORD e = sock_wait(c->cur, c->s, 1, c->cur->t.send);
            if (e) return e;
            continue;
        }
        return HX_ERR_CONNECTION;
    }
    return HX_OK;
}

static DWORD sock_recv(void *ctx, void *d, DWORD cap, DWORD *got)
{
    hx_conn *c = ctx;
    *got = 0;
    for (;;) {
        int k;
        const DWORD e = sock_wait(c->cur, c->s, 0, c->cur->t.recv);
        if (e) return e;
        k = recv(c->s, d, cap > 65536u ? 65536 : (int)cap, 0);
        if (k >= 0) { *got = (DWORD)k; return HX_OK; }
        if (WSAGetLastError() != WSAEWOULDBLOCK) return HX_ERR_CONNECTION;
    }
}

static DWORD conn_write(hx_conn *c, const void *d, DWORD n)
{
    hx_io io = { c, sock_send, sock_recv };
    return c->tls ? hx_tls_write(c->tls, &io, d, n) : sock_send(c, d, n);
}

static DWORD conn_recv(hx_conn *c, void *d, DWORD cap, DWORD *got)
{
    hx_io io = { c, sock_send, sock_recv };
    return c->tls ? hx_tls_read(c->tls, &io, d, cap, got) : sock_recv(c, d, cap, got);
}

/* Up to `want` bytes, buffered ones first; *got == 0 means the peer closed. */
static DWORD conn_some(hx_conn *c, void *d, DWORD want, DWORD *got)
{
    if (c->pos == c->len) {
        DWORD e;
        if (want >= sizeof c->buf) return conn_recv(c, d, want, got);
        c->pos = c->len = 0;
        e = conn_recv(c, c->buf, sizeof c->buf, got);
        if (e || !*got) return e;
        c->len = *got;
    }
    if (want > c->len - c->pos) want = c->len - c->pos;
    memcpy(d, c->buf + c->pos, want);
    c->pos += want;
    *got = want;
    return HX_OK;
}

/* One line without its CR LF. */
static DWORD conn_line(hx_conn *c, hx_buf *line, size_t max)
{
    hb_reset(line);
    for (;;) {
        DWORD i;
        if (c->pos == c->len) {
            DWORD got = 0, e;
            c->pos = c->len = 0;
            e = conn_recv(c, c->buf, sizeof c->buf, &got);
            if (e) return e;
            if (!got) return HX_ERR_CONNECTION;
            c->len = got;
        }
        for (i = c->pos; i < c->len && c->buf[i] != '\n'; ++i) ;
        hb_add(line, c->buf + c->pos, i - c->pos);
        if (line->n > max || line->oom) return HX_ERR_BAD_RESPONSE;
        if (i < c->len) {
            c->pos = i + 1;
            if (line->n && line->p[line->n - 1] == '\r') line->p[--line->n] = 0;
            return HX_OK;
        }
        c->pos = c->len;
    }
}

static void conn_close(hx_conn *c)
{
    if (!c) return;
    hx_tls_free(c->tls);
    if (c->s != INVALID_SOCKET) closesocket(c->s);
    hx_free(c);
}

static void drop_conn(hx_req *r)
{
    if (r->conn) {
        notify_none(r, HX_ST_CLOSING);
        conn_close(r->conn);
        r->conn = 0;
        notify_none(r, HX_ST_CLOSED);
    }
}

static void pool_put(hx_conn *c)
{
    hx_conn **pp, *old = 0;
    int n = 0;
    c->cur = 0;
    c->idle_since = GetTickCount64();
    EnterCriticalSection(&g_pool_lock);
    c->next = g_pool;
    g_pool = c;
    for (pp = &g_pool; *pp; pp = &(*pp)->next)
        if (++n > POOL_MAX) { old = *pp; *pp = 0; break; }
    LeaveCriticalSection(&g_pool_lock);
    while (old) { hx_conn *next = old->next; conn_close(old); old = next; }
}

static hx_conn *pool_take(const char *key)
{
    for (;;) {
        hx_conn **pp, *c = 0;
        fd_set fds;
        struct timeval tv = { 0, 0 };
        EnterCriticalSection(&g_pool_lock);
        for (pp = &g_pool; *pp; pp = &(*pp)->next)
            if (!strcmp((*pp)->key, key)) { c = *pp; *pp = c->next; break; }
        LeaveCriticalSection(&g_pool_lock);
        if (!c) return 0;
        FD_ZERO(&fds);
        FD_SET(c->s, &fds);
        /* an idle connection that became readable was closed (or sent something unsolicited) by the server */
        if (c->pos == c->len && GetTickCount64() - c->idle_since < POOL_IDLE_MS && select(0, &fds, 0, 0, &tv) == 0) return c;
        conn_close(c);
    }
}

static INIT_ONCE g_wsa_once = INIT_ONCE_STATIC_INIT;
static BOOL CALLBACK wsa_cb(PINIT_ONCE o, PVOID p, PVOID *c)
{
    WSADATA d;
    (void)o; (void)p; (void)c;
    return WSAStartup(MAKEWORD(2, 2), &d) == 0;
}

/* Numeric text of an IPv4 or IPv6 address (with the zone of a link-local one) for the status callbacks. */
#define IPTEXT_MAX 64
static void ip_text(const struct addrinfo *ai, char *out)
{
    if (getnameinfo(ai->ai_addr, (socklen_t)ai->ai_addrlen, out, IPTEXT_MAX, 0, 0, NI_NUMERICHOST)) out[0] = 0;
}

/* RFC 8305 ("Happy Eyeballs"): addresses are tried in the resolver's order with the two families interleaved; while an
 * attempt has neither succeeded nor failed, the next address is started after CONNECT_STAGGER_MS, so a path of one family
 * that silently drops packets delays the other by that much only. The first connected socket wins. */
#define CONNECT_STAGGER_MS 250
#define CONNECT_MAX 8

static unsigned interleave(const struct addrinfo *list, const struct addrinfo **out)
{
    const struct addrinfo *a = list, *b = list;
    const int first = list->ai_family;
    unsigned n = 0;
    while (n < CONNECT_MAX) {
        while (a && a->ai_family != first) a = a->ai_next;
        while (b && b->ai_family == first) b = b->ai_next;
        if (!a && !b) break;
        if (a) { out[n++] = a; a = a->ai_next; }
        if (b && n < CONNECT_MAX) { out[n++] = b; b = b->ai_next; }
    }
    return n;
}

static void set_port(struct sockaddr_storage *sa, unsigned short port)
{
    if (sa->ss_family == AF_INET6) ((struct sockaddr_in6 *)sa)->sin6_port = htons(port);
    else ((struct sockaddr_in *)sa)->sin_port = htons(port);
}

static DWORD tcp_connect(hx_req *r, hx_conn *c, const char *host, unsigned short port)
{
    struct addrinfo hints, *list = 0;
    const struct addrinfo *order[CONNECT_MAX];
    SOCKET s[CONNECT_MAX];
    unsigned n, started = 0, pending = 0, i, winner = CONNECT_MAX;
    ULONGLONG last_start = 0;
    int next_now = 0;                                   /* an attempt failed: start the next address without waiting */
    DWORD err = HX_ERR_CANNOT_CONNECT;
    char ip[IPTEXT_MAX], name[256];
    size_t len = strlen(host);
    InitOnceExecuteOnce(&g_wsa_once, wsa_cb, 0, 0);
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    notify_str(r, HX_ST_RESOLVING, host);
    if (len >= 2 && len < sizeof name && host[0] == '[' && host[len - 1] == ']') {   /* IPv6 literal of a URL */
        memcpy(name, host + 1, len - 2);
        name[len - 2] = 0;
        host = name;
        hints.ai_flags = AI_NUMERICHOST;
    }
    if (getaddrinfo(host, 0, &hints, &list) || !list) return HX_ERR_NAME_NOT_RESOLVED;
    ip_text(list, ip);
    notify_str(r, HX_ST_RESOLVED, ip);
    n = interleave(list, order);
    while (winner == CONNECT_MAX) {
        fd_set writable, failed;
        struct timeval tv = { 0, 50000 };
        const ULONGLONG now = GetTickCount64();
        int ready;
        if (r->cancel) { err = HX_ERR_CANCELLED; break; }
        if (started < n && (!pending || next_now || now - last_start >= CONNECT_STAGGER_MS)) {
            struct sockaddr_storage sa;
            const struct addrinfo *ai = order[started];
            u_long nonblock = 1;
            memset(&sa, 0, sizeof sa);
            memcpy(&sa, ai->ai_addr, ai->ai_addrlen < sizeof sa ? ai->ai_addrlen : sizeof sa);
            set_port(&sa, port);
            ip_text(ai, ip);
            s[started] = socket(ai->ai_family, SOCK_STREAM, IPPROTO_TCP);
            if (s[started] != INVALID_SOCKET) {
                ioctlsocket(s[started], FIONBIO, &nonblock);
                notify_str(r, HX_ST_CONNECTING, ip);
                last_start = now;
                if (connect(s[started], (struct sockaddr *)&sa, (int)ai->ai_addrlen) == 0) winner = started;
                else if (WSAGetLastError() != WSAEWOULDBLOCK) { closesocket(s[started]); s[started] = INVALID_SOCKET; }
                else ++pending;
            }
            ++started;
            next_now = 0;
            continue;
        }
        if (!pending) break;                            /* every address has failed */
        if (r->t.connect > 0 && now - last_start >= (ULONGLONG)r->t.connect) { err = HX_ERR_TIMEOUT; break; }
        FD_ZERO(&writable);
        FD_ZERO(&failed);
        for (i = 0; i < started; ++i)
            if (s[i] != INVALID_SOCKET) { FD_SET(s[i], &writable); FD_SET(s[i], &failed); }
        ready = select(0, 0, &writable, &failed, &tv);
        if (ready == SOCKET_ERROR) { err = HX_ERR_CONNECTION; break; }
        for (i = 0; ready > 0 && i < started && winner == CONNECT_MAX; ++i) {
            int so_err = 0, so_len = sizeof so_err;
            if (s[i] == INVALID_SOCKET || (!FD_ISSET(s[i], &writable) && !FD_ISSET(s[i], &failed))) continue;
            if (!getsockopt(s[i], SOL_SOCKET, SO_ERROR, (char *)&so_err, &so_len) && !so_err && FD_ISSET(s[i], &writable)) winner = i;
            else { closesocket(s[i]); s[i] = INVALID_SOCKET; --pending; next_now = 1; }
        }
    }
    for (i = 0; i < started; ++i)
        if (i != winner && s[i] != INVALID_SOCKET) closesocket(s[i]);
    if (winner != CONNECT_MAX) {
        c->s = s[winner];
        ip_text(order[winner], ip);
        notify_str(r, HX_ST_CONNECTED, ip);
        err = HX_OK;
    }
    freeaddrinfo(list);
    return err;
}

static int status_of_line(const char *s)
{
    int v = 0, i;
    if (!hx_ieqn(s, "HTTP/", 5)) return -1;
    while (*s && *s != ' ') ++s;
    while (*s == ' ') ++s;
    for (i = 0; i < 3; ++i) {
        if (s[i] < '0' || s[i] > '9') return -1;
        v = v * 10 + (s[i] - '0');
    }
    return v;
}

/* CONNECT through an HTTP proxy before the TLS handshake. */
static DWORD proxy_tunnel(hx_req *r, hx_conn *c)
{
    hx_buf b = { 0 };
    DWORD e;
    int status = -1, i;
    hb_str(&b, "CONNECT ");
    add_hostport(r, &b, 1);
    hb_str(&b, " HTTP/1.1\r\nHost: ");
    add_hostport(r, &b, 1);
    hb_str(&b, "\r\n\r\n");
    e = b.oom ? ERROR_NOT_ENOUGH_MEMORY : sock_send(c, b.p, (DWORD)b.n);
    if (!e) {
        for (i = 0; i < 100; ++i) {
            e = conn_line(c, &b, 8192);
            if (e || !b.n) break;
            if (status < 0) status = status_of_line(b.p);
        }
        if (!e && (status != 200 || c->pos != c->len)) e = HX_ERR_CANNOT_CONNECT;
    }
    hb_free(&b);
    return e;
}

static DWORD get_conn(hx_req *r)
{
    hx_conn *c;
    hx_buf key = { 0 };
    DWORD e;
    hb_str(&key, r->tls ? "s " : "c ");
    add_hostport(r, &key, 1);
    hb_str(&key, " ");
    hb_uint(&key, r->ignore & HX_IGN_ALL);
    if (r->proxy_host) { hb_str(&key, " via "); hb_str(&key, r->proxy_host); hb_str(&key, ":"); hb_uint(&key, r->proxy_port); }
    if (key.oom || key.n >= sizeof c->key) { hb_free(&key); return ERROR_NOT_ENOUGH_MEMORY; }
    init_once();
    c = pool_take(key.p);
    if (c) {
        c->cur = r;
        r->conn = c;
        r->reused = 1;
        hb_free(&key);
        return HX_OK;
    }
    c = hx_alloc(sizeof *c);
    if (!c) { hb_free(&key); return ERROR_NOT_ENOUGH_MEMORY; }
    c->s = INVALID_SOCKET;
    c->cur = r;
    memcpy(c->key, key.p, key.n + 1);
    hb_free(&key);
    e = tcp_connect(r, c, r->proxy_host ? r->proxy_host : r->host, r->proxy_host ? r->proxy_port : r->port);
    if (!e && r->proxy_host && r->tls) e = proxy_tunnel(r, c);
    if (!e && r->tls) {
        hx_io io = { c, sock_send, sock_recv };
        char name[256];
        size_t n = strlen(r->host);
        memcpy(name, r->host, n + 1);
        if (n && name[n - 1] == '.') name[n - 1] = 0;
        if (n >= 2 && name[0] == '[' && name[n - 1] == ']') { memmove(name, name + 1, n - 2); name[n - 2] = 0; }
        r->secure_flags = 0;
        /* Certificate errors are only skipped when the caller asked to ignore all of them; a partial request keeps
         * Schannel's full validation (fails closed). */
        e = hx_tls_connect(&io, name, (r->ignore & HX_IGN_ALL) == HX_IGN_ALL, &c->tls, &r->secure_flags);
        if (e == HX_ERR_SECURE_FAILURE || e == HX_ERR_SECURE_CHANNEL)
            notify_dw(r, HX_ST_SECURE_FAILURE, r->secure_flags ? r->secure_flags : HX_SEC_CHANNEL_ERROR);
    }
    if (e) { conn_close(c); return e; }
    r->conn = c;
    r->reused = 0;
    return HX_OK;
}

/* ================================================================ request headers */
static hx_header *find_req_header(const hx_req *r, const char *name)
{
    hx_header *h;
    for (h = r->headers; h; h = h->next)
        if (hx_ieq(h->name, name)) return h;
    return 0;
}
const char *hx_find_header(const hx_req *r, const char *name)
{
    const hx_header *h = find_req_header(r, name);
    return h ? h->value : 0;
}

static void remove_headers(hx_req *r, const char *name)
{
    hx_header **pp = &r->headers;
    while (*pp) {
        hx_header *h = *pp;
        if (hx_ieq(h->name, name)) { *pp = h->next; hx_free(h->name); hx_free(h->value); hx_free(h); }
        else pp = &h->next;
    }
}

static DWORD append_header(hx_req *r, const char *name, const char *value)
{
    hx_header **pp, *h = hx_alloc(sizeof *h);
    if (h) { h->name = hx_strdup(name); h->value = hx_strdup(value); }
    if (!h || !h->name || !h->value) { if (h) { hx_free(h->name); hx_free(h->value); } hx_free(h); return ERROR_NOT_ENOUGH_MEMORY; }
    for (pp = &r->headers; *pp; pp = &(*pp)->next) ;
    *pp = h;
    return HX_OK;
}

static DWORD apply_header(hx_req *r, const char *name, const char *value, DWORD mods)
{
    hx_header *h = find_req_header(r, name);
    if (mods & HX_REPLACE) {
        if (!h && !(mods & (HX_ADD | HX_ADD_IF_NEW))) return HX_ERR_HEADER_NOT_FOUND;
        remove_headers(r, name);
        return *value ? append_header(r, name, value) : HX_OK;
    }
    if (h && (mods & HX_ADD_IF_NEW)) return ERROR_HEADER_EXISTS_;
    if (!*value) return HX_OK;
    if (h && (mods & (HX_COALESCE_COMMA | HX_COALESCE_SEMI))) {
        hx_buf b = { 0 };
        hb_str(&b, h->value);
        hb_str(&b, mods & HX_COALESCE_COMMA ? ", " : "; ");
        hb_str(&b, value);
        if (b.oom) { hb_free(&b); return ERROR_NOT_ENOUGH_MEMORY; }
        hx_free(h->value);
        h->value = b.p;
        return HX_OK;
    }
    return append_header(r, name, value);
}

DWORD hx_add_headers(hx_req *r, const char *text, size_t len, DWORD mods)
{
    const char *p = text, *end = text + len;
    DWORD result = HX_OK;
    while (p < end) {
        const char *nl = p, *colon, *ns, *ne, *vs, *ve, *k;
        char *name, *value;
        DWORD e;
        while (nl < end && *nl != '\n') ++nl;
        ve = nl;
        if (ve > p && ve[-1] == '\r') --ve;
        if (ve == p) { p = nl + 1; continue; }
        for (colon = p; colon < ve && *colon != ':'; ++colon) ;
        if (colon == ve) return ERROR_INVALID_PARAMETER;
        ns = p; ne = colon; vs = colon + 1;
        trim(&ns, &ne);
        trim(&vs, &ve);
        if (ns == ne) return ERROR_INVALID_PARAMETER;
        for (k = ns; k < ne; ++k)
            if ((unsigned char)*k <= 0x20 || *k == 0x7f) return ERROR_INVALID_PARAMETER;
        for (k = vs; k < ve; ++k)
            if ((unsigned char)*k < 0x20 && *k != '\t') return ERROR_INVALID_PARAMETER;
        name = hx_strndup(ns, (size_t)(ne - ns));
        value = hx_strndup(vs, (size_t)(ve - vs));
        e = name && value ? apply_header(r, name, value, mods) : ERROR_NOT_ENOUGH_MEMORY;
        hx_free(name);
        hx_free(value);
        if (e) result = e;
        p = nl + 1;
    }
    return result;
}

/* ================================================================ exchange */
static void base64(hx_buf *out, const char *d, size_t n)
{
    static const char t[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i;
    for (i = 0; i < n; i += 3) {
        const unsigned v = ((unsigned char)d[i] << 16) | (i + 1 < n ? (unsigned char)d[i + 1] << 8 : 0) |
                           (i + 2 < n ? (unsigned char)d[i + 2] : 0);
        char q[4] = { t[v >> 18], t[(v >> 12) & 63], i + 1 < n ? t[(v >> 6) & 63] : '=', i + 2 < n ? t[v & 63] : '=' };
        hb_add(out, q, 4);
    }
}

static void add_line(hx_buf *b, const char *name, const char *value)
{
    hb_str(b, name);
    hb_str(b, ": ");
    hb_str(b, value);
    hb_str(b, "\r\n");
}

static void build_head(hx_req *r, hx_buf *b)
{
    hx_header *h;
    const hx_header *cookie_h = find_req_header(r, "Cookie");
    hx_buf v = { 0 };
    const int bodyish = !strcmp(r->verb, "POST") || !strcmp(r->verb, "PUT") || !strcmp(r->verb, "PATCH");
    hb_reset(b);
    hb_str(b, r->verb);
    hb_str(b, " ");
    if (r->proxy_host && !r->tls) { hb_str(b, "http://"); add_hostport(r, b, 0); }
    hb_str(b, r->path.n ? r->path.p : "/");
    hb_str(b, r->http10 ? " HTTP/1.0\r\n" : " HTTP/1.1\r\n");
    if (!find_req_header(r, "Host")) {
        hb_str(b, "Host: ");
        add_hostport(r, b, 0);
        hb_str(b, "\r\n");
    }
    if (r->agent && *r->agent && !find_req_header(r, "User-Agent")) add_line(b, "User-Agent", r->agent);
    if (!find_req_header(r, "Content-Length") && !find_req_header(r, "Transfer-Encoding") && (r->body_total || bodyish)) {
        hb_str(b, "Content-Length: ");
        hb_uint(b, r->body_total);
        hb_str(b, "\r\n");
    }
    if (!find_req_header(r, "Connection")) add_line(b, "Connection", r->no_keepalive ? "close" : "Keep-Alive");
    if (r->decompress && !find_req_header(r, "Accept-Encoding"))
        add_line(b, "Accept-Encoding", r->decompress == HX_DEC_GZIP ? "gzip" : r->decompress == HX_DEC_DEFLATE ? "deflate" : "gzip, deflate");
    if (r->jar && !r->no_cookies) {
        if (cookie_h) { hb_str(&v, cookie_h->value); hb_str(&v, "; "); }
        {
            const size_t before = v.n;
            hx_jar_get(r->jar, r->host, r->path.n ? r->path.p : "/", r->tls, &v);
            if (v.n != before) add_line(b, "Cookie", v.p);
            else if (cookie_h) add_line(b, "Cookie", cookie_h->value);
        }
        hb_reset(&v);
    } else if (cookie_h) {
        add_line(b, "Cookie", cookie_h->value);
    }
    if (r->user && *r->user && (!r->auth_on_challenge || r->auth_sent) && !find_req_header(r, "Authorization")) {
        hx_buf up = { 0 };
        hb_str(&up, r->user);
        hb_str(&up, ":");
        hb_str(&up, r->pass ? r->pass : "");
        hb_str(&v, "Basic ");
        base64(&v, hb_cstr(&up), up.n);
        add_line(b, "Authorization", hb_cstr(&v));
        hb_free(&up);
    }
    for (h = r->headers; h; h = h->next)
        if (h != cookie_h) add_line(b, h->name, h->value);
    hb_str(b, "\r\n");
    hb_free(&v);
}

static void reset_response(hx_req *r)
{
    if (r->conn) drop_conn(r);                /* an unfinished exchange: the stream position is unknown */
    hb_reset(&r->resp_head);
    r->have_response = r->sent = 0;
    r->body_done = 0;
    r->framing = r->chunk_state = 0;
    r->remaining = 0;
    r->status = 0;
    r->peek_off = r->peek_len = 0;
    r->dec_wanted = r->dec_ready = 0;
    hx_free(r->dec);
    r->dec = 0;
    r->dec_len = r->dec_off = 0;
}

/* Connect (or take a pooled connection) and send the head plus the buffered body. */
static DWORD transmit(hx_req *r)
{
    int attempt;
    for (attempt = 0;; ++attempt) {
        DWORD e;
        if (!r->conn) {
            e = get_conn(r);
            if (e) return e;
        }
        r->conn->cur = r;
        build_head(r, &r->req_head);
        if (r->req_head.oom) return ERROR_NOT_ENOUGH_MEMORY;
        notify_none(r, HX_ST_SENDING);
        if (r->body.n && r->body.n <= 4096) {             /* one segment for small requests */
            hx_buf all = { 0 };
            hb_add(&all, r->req_head.p, r->req_head.n);
            hb_add(&all, r->body.p, r->body.n);
            e = all.oom ? ERROR_NOT_ENOUGH_MEMORY : conn_write(r->conn, all.p, (DWORD)all.n);
            hb_free(&all);
        } else {
            e = conn_write(r->conn, r->req_head.p, (DWORD)r->req_head.n);
            if (!e && r->body.n) e = conn_write(r->conn, r->body.p, (DWORD)r->body.n);
        }
        if (!e) {
            notify_dw(r, HX_ST_SENT, (DWORD)(r->req_head.n + r->body.n));
            r->sent = 1;
            r->body_sent = r->body.n;
            return HX_OK;
        }
        {
            const int stale = r->reused && !attempt && e == HX_ERR_CONNECTION;
            drop_conn(r);
            if (!stale) return e;
        }
    }
}

DWORD hx_send(hx_req *r, const void *data, DWORD len, unsigned long long total)
{
    reset_response(r);
    if (total < len) total = len;
    hb_reset(&r->body);
    if (len) hb_add(&r->body, data, len);
    if (r->body.oom) return ERROR_NOT_ENOUGH_MEMORY;
    r->body_total = total;
    r->body_sent = 0;
    r->body_replayable = 1;
    r->redirects = 0;
    r->auth_sent = 0;
    return transmit(r);
}

DWORD hx_write(hx_req *r, const void *data, DWORD len, DWORD *written)
{
    DWORD e;
    if (written) *written = 0;
    if (!r->sent || r->have_response || !r->conn) return HX_ERR_HANDLE_STATE;
    if (!len) return HX_OK;
    e = conn_write(r->conn, data, len);
    if (e) { drop_conn(r); r->sent = 0; return e; }
    r->body_sent += len;
    if (r->body_replayable) {
        if (r->body.n + len <= REPLAY_MAX) hb_add(&r->body, data, len);
        if (r->body.n != r->body_sent || r->body.oom) { r->body_replayable = 0; hb_free(&r->body); }
    }
    if (written) *written = len;
    return HX_OK;
}

/* ---- response headers ---- */
static int next_header(const char **p, const char **name, size_t *nlen, const char **val, size_t *vlen)
{
    const char *s = *p, *e, *c, *vs, *ve;
    while (*s) {
        for (e = s; *e && !(e[0] == '\r' && e[1] == '\n'); ++e) ;
        if (e == s) return 0;
        *p = *e ? e + 2 : e;
        for (c = s; c < e && *c != ':'; ++c) ;
        if (c < e) {
            vs = c + 1; ve = e;
            trim(&vs, &ve);
            *name = s; *nlen = (size_t)(c - s); *val = vs; *vlen = (size_t)(ve - vs);
            return 1;
        }
        s = *p;
    }
    return 0;
}

static const char *first_line_end(const char *block)
{
    while (*block && !(block[0] == '\r' && block[1] == '\n')) ++block;
    return *block ? block + 2 : block;
}

/* The index-th header called `name` in a CRLF block whose first line is the status/request line. */
static const char *block_header(const char *block, const char *name, DWORD index, size_t *vlen)
{
    const char *p = first_line_end(block), *n, *v;
    size_t nl, vl, want = strlen(name);
    while (next_header(&p, &n, &nl, &v, &vl))
        if (nl == want && hx_ieqn(n, name, want) && !index--) { *vlen = vl; return v; }
    return 0;
}

static int header_has_token(const char *block, const char *name, const char *token)
{
    DWORD i;
    size_t vl;
    const char *v;
    for (i = 0; (v = block_header(block, name, i, &vl)) != 0; ++i) {
        const char *p = v, *end = v + vl;
        while (p < end) {
            const char *s, *e;
            for (e = p; e < end && *e != ','; ++e) ;
            s = p;
            p = e + 1;
            trim(&s, &e);
            if ((size_t)(e - s) == strlen(token) && hx_ieqn(s, token, strlen(token))) return 1;
        }
    }
    return 0;
}

static DWORD read_head(hx_req *r, int *got_any)
{
    hx_buf line = { 0 };
    DWORD e;
    int lines = 0;
    *got_any = 0;
    for (;;) {
        hb_reset(&r->resp_head);
        e = conn_line(r->conn, &line, HEAD_MAX);
        if (e) { if (line.n || r->conn->len) *got_any = 1; break; }
        *got_any = 1;
        r->status = status_of_line(line.n ? line.p : "");
        if (r->status < 100) { e = HX_ERR_BAD_RESPONSE; break; }
        r->minor = hx_ieqn(line.p, "HTTP/1.0", 8) ? 0 : 1;
        hb_add(&r->resp_head, line.p, line.n);
        for (;;) {
            e = conn_line(r->conn, &line, HEAD_MAX);
            if (e || !line.n) break;
            if (++lines > 1000 || r->resp_head.n + line.n > HEAD_MAX) { e = HX_ERR_BAD_RESPONSE; break; }
            if (line.p[0] == ' ' || line.p[0] == '\t') hb_add(&r->resp_head, " ", 1);      /* obsolete line folding */
            else hb_add(&r->resp_head, "\r\n", 2);
            hb_add(&r->resp_head, line.p, line.n);
        }
        if (e) break;
        hb_add(&r->resp_head, "\r\n\r\n", 4);
        if (r->resp_head.oom) { e = ERROR_NOT_ENOUGH_MEMORY; break; }
        if (r->status >= 200 || r->status == 101) break;     /* skip 100 Continue and other interim responses */
        if (lines > 500) { e = HX_ERR_BAD_RESPONSE; break; }
        ++lines;
    }
    hb_free(&line);
    return e;
}

static DWORD setup_framing(hx_req *r)
{
    const char *block = r->resp_head.p, *v;
    size_t vl;
    DWORD i;
    r->keep = r->minor >= 1 ? !(header_has_token(block, "Connection", "close") || header_has_token(block, "Proxy-Connection", "close"))
                            : header_has_token(block, "Connection", "keep-alive") || header_has_token(block, "Proxy-Connection", "keep-alive");
    r->body_done = 0;
    r->chunk_state = 0;
    if (!strcmp(r->verb, "HEAD") || r->status == 204 || r->status == 304 || r->status == 101) {
        r->framing = 1;
        r->remaining = 0;
        if (r->status == 101) r->keep = 0;
        return HX_OK;
    }
    if (block_header(block, "Transfer-Encoding", 0, &vl)) {
        if (header_has_token(block, "Transfer-Encoding", "chunked")) r->framing = 2;
        else { r->framing = 3; r->keep = 0; }
        return HX_OK;
    }
    if (block_header(block, "Content-Length", 0, &vl)) {
        unsigned long long len = 0;
        for (i = 0; (v = block_header(block, "Content-Length", i, &vl)) != 0; ++i) {
            unsigned long long x = 0;
            size_t k;
            if (!vl || vl > 18) return HX_ERR_BAD_RESPONSE;
            for (k = 0; k < vl; ++k) {
                if (v[k] < '0' || v[k] > '9') return HX_ERR_BAD_RESPONSE;
                x = x * 10 + (unsigned)(v[k] - '0');
            }
            if (i && x != len) return HX_ERR_BAD_RESPONSE;
            len = x;
        }
        r->framing = 1;
        r->remaining = len;
        return HX_OK;
    }
    r->framing = 3;
    r->keep = 0;
    return HX_OK;
}

static void finish_body(hx_req *r)
{
    hx_conn *c = r->conn;
    r->body_done = 1;
    if (!c) return;
    if (r->keep && !r->no_keepalive && r->body_sent >= r->body_total && c->pos == c->len && !r->cancel) {
        r->conn = 0;
        pool_put(c);
    } else {
        drop_conn(r);
    }
}

/* Some body bytes (blocking until at least one, or the end). */
static DWORD body_read(hx_req *r, void *buf, DWORD cap, DWORD *got)
{
    DWORD e = HX_OK, want;
    hx_buf line = { 0 };
    *got = 0;
    if (r->body_done || !cap) return HX_OK;
    if (!r->conn) return HX_ERR_CONNECTION;
    r->conn->cur = r;
    if (r->framing == 1) {
        want = r->remaining < cap ? (DWORD)r->remaining : cap;
        if (want) {
            e = conn_some(r->conn, buf, want, got);
            if (!e && !*got) e = HX_ERR_CONNECTION;                    /* truncated */
            r->remaining -= *got;
        }
        if (!e && !r->remaining) finish_body(r);
    } else if (r->framing == 3) {
        e = conn_some(r->conn, buf, cap, got);
        if (!e && !*got) finish_body(r);
    } else {
        for (;;) {
            if (r->chunk_state == 2) {                                  /* CRLF after the data */
                e = conn_line(r->conn, &line, 2);
                if (e) break;
                if (line.n) { e = HX_ERR_BAD_RESPONSE; break; }
                r->chunk_state = 0;
            }
            if (r->chunk_state == 0) {
                unsigned long long size = 0;
                size_t k;
                e = conn_line(r->conn, &line, 4096);
                if (e) break;
                for (k = 0; k < line.n; ++k) {
                    const char c = low(line.p[k]);
                    const int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
                    if (d < 0) break;
                    if (size >> 56) { k = 0; break; }
                    size = size * 16 + (unsigned)d;
                }
                if (!k || (k < line.n && line.p[k] != ';' && line.p[k] != ' ' && line.p[k] != '\t')) { e = HX_ERR_BAD_RESPONSE; break; }
                if (!size) {
                    int n = 0;
                    do e = conn_line(r->conn, &line, 8192); while (!e && line.n && ++n < 100);   /* trailers */
                    if (!e) finish_body(r);
                    break;
                }
                r->remaining = size;
                r->chunk_state = 1;
            }
            want = r->remaining < cap ? (DWORD)r->remaining : cap;
            e = conn_some(r->conn, buf, want, got);
            if (!e && !*got) e = HX_ERR_CONNECTION;
            r->remaining -= *got;
            if (!r->remaining) r->chunk_state = 2;
            break;
        }
    }
    hb_free(&line);
    if (e) drop_conn(r);
    return e;
}

static void drain(hx_req *r)
{
    char tmp[2048];
    DWORD got, total = 0;
    while (!r->body_done && total < (1u << 20)) {
        if (body_read(r, tmp, sizeof tmp, &got)) break;
        total += got;
    }
    if (!r->body_done) drop_conn(r);
}

static int idempotent(const char *verb)
{
    return !strcmp(verb, "GET") || !strcmp(verb, "HEAD") || !strcmp(verb, "OPTIONS") || !strcmp(verb, "PUT") ||
           !strcmp(verb, "DELETE") || !strcmp(verb, "TRACE");
}

/* 0: not followed, *err set when the redirect must fail the request; 1: the request was re-sent. */
static int follow_redirect(hx_req *r, DWORD *err)
{
    const int s = r->status;
    const char *loc;
    size_t vl;
    char *ref, *url;
    hx_buf cur = { 0 };
    hx_url u;
    int to_get, new_tls, other_host;
    *err = HX_OK;
    if ((s != 301 && s != 302 && s != 303 && s != 307 && s != 308) || r->redirect_policy == HX_REDIRECT_NEVER) return 0;
    loc = block_header(r->resp_head.p, "Location", 0, &vl);
    if (!loc || !vl) return 0;
    if (r->redirects >= r->max_redirects) { *err = HX_ERR_REDIRECT_FAILED; return 0; }
    to_get = s == 303 ? strcmp(r->verb, "HEAD") != 0 && strcmp(r->verb, "GET") != 0
                      : (s == 301 || s == 302) && !strcmp(r->verb, "POST");
    if (!to_get && (!r->body_replayable || r->body_sent < r->body_total)) return 0;     /* the body cannot be sent again */
    ref = hx_strndup(loc, vl);
    hx_full_url(r, &cur);
    url = ref && !cur.oom ? hx_resolve_url(cur.p, ref) : 0;
    hx_free(ref);
    if (!url || !hx_split_url(url, &u)) { hx_free(url); hb_free(&cur); *err = HX_ERR_REDIRECT_FAILED; return 0; }
    new_tls = u.scheme_len == 5 && hx_ieqn(u.scheme, "https", 5);
    if (r->tls && !new_tls && r->redirect_policy != HX_REDIRECT_ALWAYS) { hx_free(url); hb_free(&cur); *err = HX_ERR_REDIRECT_FAILED; return 0; }
    other_host = !(u.host_len == strlen(r->host) && hx_ieqn(u.host, r->host, u.host_len)) || new_tls != r->tls ||
                 (u.has_port ? u.port : new_tls ? 443 : 80) != r->port;
    notify_str(r, HX_ST_REDIRECT, url);
    drain(r);
    *err = hx_set_url(r, url);
    hx_free(url);
    hb_free(&cur);
    if (*err) return 0;
    ++r->redirects;
    if (to_get) {
        memcpy(r->verb, "GET", 4);
        hb_reset(&r->body);
        r->body_total = r->body_sent = 0;
        r->body_replayable = 1;
        remove_headers(r, "Content-Length");
        remove_headers(r, "Content-Type");
        remove_headers(r, "Transfer-Encoding");
    }
    if (other_host) {
        /* credentials and explicit cookies belong to the origin they were given for */
        remove_headers(r, "Authorization");
        remove_headers(r, "Host");
        remove_headers(r, "Cookie");
        hx_free(r->user); hx_free(r->pass);
        r->user = r->pass = 0;
        r->auth_sent = 0;
    }
    return 1;
}

static void store_cookies(hx_req *r)
{
    DWORD i;
    size_t vl;
    const char *v;
    if (!r->jar || r->no_cookies) return;
    for (i = 0; i < 100 && (v = block_header(r->resp_head.p, "Set-Cookie", i, &vl)) != 0; ++i) {
        char *c = hx_strndup(v, vl);
        if (c) hx_jar_set(r->jar, r->host, r->path.n ? r->path.p : "/", c);
        hx_free(c);
    }
}

DWORD hx_receive(hx_req *r)
{
    int retried = 0;
    DWORD e;
    if (r->have_response) return HX_OK;
    if (!r->sent || !r->conn) return HX_ERR_HANDLE_STATE;
    for (;;) {
        int got_any = 0;
        r->conn->cur = r;
        notify_none(r, HX_ST_RECEIVING);
        e = read_head(r, &got_any);
        if (e) {
            /* a kept-alive connection the server had already closed: send once more on a new one */
            const int stale = !got_any && r->reused && !retried && e == HX_ERR_CONNECTION && idempotent(r->verb) &&
                              r->body_replayable && r->body_sent >= r->body_total;
            drop_conn(r);
            if (stale) {
                retried = 1;
                e = transmit(r);
                if (!e) continue;
            }
            r->sent = 0;
            return e;
        }
        notify_dw(r, HX_ST_RECEIVED, (DWORD)r->resp_head.n);
        store_cookies(r);
        e = setup_framing(r);
        if (e) { drop_conn(r); r->sent = 0; return e; }
        if (r->framing == 1 && !r->remaining) finish_body(r);
        if (follow_redirect(r, &e)) {
            r->body_done = 0;
            e = transmit(r);
            if (e) { r->sent = 0; return e; }
            continue;
        }
        if (e) { drop_conn(r); r->sent = 0; return e; }
        if (r->status == 401 && r->auth_on_challenge && r->user && !r->auth_sent && r->body_replayable &&
            r->body_sent >= r->body_total) {
            size_t vl;
            const char *v;
            DWORD i;
            int basic = 0;
            for (i = 0; (v = block_header(r->resp_head.p, "WWW-Authenticate", i, &vl)) != 0; ++i)
                if (vl >= 5 && hx_ieqn(v, "Basic", 5)) basic = 1;
            if (basic) {
                drain(r);
                r->auth_sent = 1;
                r->body_done = 0;
                e = transmit(r);
                if (e) { r->sent = 0; return e; }
                continue;
            }
        }
        break;
    }
    r->have_response = 1;
    {
        size_t vl;
        const char *v = block_header(r->resp_head.p, "Content-Encoding", 0, &vl);
        r->dec_wanted = v && (((r->decompress & HX_DEC_GZIP) && ((vl == 4 && hx_ieqn(v, "gzip", 4)) || (vl == 6 && hx_ieqn(v, "x-gzip", 6)))) ||
                              ((r->decompress & HX_DEC_DEFLATE) && vl == 7 && hx_ieqn(v, "deflate", 7)));
        if (r->dec_wanted) r->dec_ready = 0;
    }
    return HX_OK;
}

static DWORD decode_all(hx_req *r)
{
    hx_buf z = { 0 };
    char tmp[8192];
    DWORD got, e = HX_OK;
    int gzip;
    size_t vl;
    const char *v;
    if (r->dec_ready) return HX_OK;
    while (!r->body_done) {
        e = body_read(r, tmp, sizeof tmp, &got);
        if (e) break;
        hb_add(&z, tmp, got);
        if (z.n > COMPRESSED_MAX || z.oom) { e = ERROR_NOT_ENOUGH_MEMORY; drop_conn(r); break; }
    }
    if (!e && z.n) {
        v = block_header(r->resp_head.p, "Content-Encoding", 0, &vl);
        gzip = v && vl != 7;
        if (hx_inflate((const unsigned char *)z.p, z.n, gzip, &r->dec, &r->dec_len)) e = HX_ERR_BAD_RESPONSE;
    }
    hb_free(&z);
    if (!e) r->dec_ready = 1;
    return e;
}

DWORD hx_available(hx_req *r, DWORD *avail)
{
    DWORD e;
    *avail = 0;
    if (!r->have_response) return HX_ERR_HANDLE_STATE;
    if (r->dec_wanted) {
        e = decode_all(r);
        if (!e) *avail = r->dec_len - r->dec_off > 0x10000000 ? 0x10000000 : (DWORD)(r->dec_len - r->dec_off);
        return e;
    }
    if (r->peek_off == r->peek_len) {
        DWORD got = 0;
        r->peek_off = r->peek_len = 0;
        if (r->body_done) return HX_OK;
        if (!r->peek && !(r->peek = hx_alloc(PEEK_CAP))) return ERROR_NOT_ENOUGH_MEMORY;
        e = body_read(r, r->peek, PEEK_CAP, &got);
        if (e) return e;
        r->peek_len = got;
    }
    *avail = r->peek_len - r->peek_off;
    return HX_OK;
}

DWORD hx_read(hx_req *r, void *buf, DWORD len, DWORD *got)
{
    char *out = buf;
    DWORD e = HX_OK, k;
    *got = 0;
    if (!r->have_response) return HX_ERR_HANDLE_STATE;
    if (r->dec_wanted) {
        e = decode_all(r);
        if (e) return e;
        k = r->dec_len - r->dec_off < len ? (DWORD)(r->dec_len - r->dec_off) : len;
        if (k) memcpy(buf, r->dec + r->dec_off, k);
        r->dec_off += k;
        *got = k;
        return HX_OK;
    }
    if (r->peek_off < r->peek_len) {
        k = r->peek_len - r->peek_off < len ? r->peek_len - r->peek_off : len;
        memcpy(out, r->peek + r->peek_off, k);
        r->peek_off += k;
        *got = k;
    }
    while (*got < len && !r->body_done) {
        hx_conn *c = r->conn;
        if (*got && !(c && (c->pos < c->len || (c->tls && hx_tls_pending(c->tls))))) break;    /* do not block for more */
        e = body_read(r, out + *got, len - *got, &k);
        if (e) break;
        *got += k;
        if (!k) break;
    }
    return *got ? HX_OK : e;
}

/* ================================================================ header queries */
static const char *const QUERY_NAMES[] = {
    "Mime-Version", "Content-Type", "Content-Transfer-Encoding", "Content-ID", "Content-Description", "Content-Length",
    "Content-Language", "Allow", "Public", "Date", "Expires", "Last-Modified", "Message-ID", "URI", "Derived-From", "Cost",
    "Link", "Pragma", 0, 0, 0, 0, 0, "Connection", "Accept", "Accept-Charset", "Accept-Encoding", "Accept-Language",
    "Authorization", "Content-Encoding", "Forwarded", "From", "If-Modified-Since", "Location", "Orig-URI", "Referer",
    "Retry-After", "Server", "Title", "User-Agent", "WWW-Authenticate", "Proxy-Authenticate", "Accept-Ranges", "Set-Cookie",
    "Cookie", 0, "Refresh", "Content-Disposition", "Age", "Cache-Control", "Content-Base", "Content-Location", "Content-MD5",
    "Content-Range", "ETag", "Host", "If-Match", "If-None-Match", "If-Range", "If-Unmodified-Since", "Max-Forwards",
    "Proxy-Authorization", "Range", "Transfer-Encoding", "Upgrade", "Vary", "Via", "Warning", "Expect", "Proxy-Connection",
    "Unless-Modified-Since", 0, 0, 0, 0, "Proxy-Support", "Authentication-Info", "Passport-Urls", "Passport-Config"
};

DWORD hx_query(hx_req *r, DWORD level, const char *custom, void *buf, DWORD *len, DWORD *index, int wide)
{
    const DWORD id = level & 0xffff, unit = wide ? 2 : 1;
    const int want_req = (level & HX_Q_REQUEST) != 0;
    const char *block, *val = 0, *s;
    hx_buf tmp = { 0 }, out = { 0 };
    size_t vlen = 0, need, i;
    DWORD result = HX_OK;
    int by_name = 0;

    if (!len) return ERROR_INVALID_PARAMETER;
    if (!want_req && !r->have_response && id != HX_Q_METHOD) return HX_ERR_HANDLE_STATE;
    if (want_req) {
        if (r->req_head.n) block = r->req_head.p;
        else { build_head(r, &tmp); block = hb_cstr(&tmp); }
    } else {
        block = hb_cstr(&r->resp_head);
    }

    if (id == HX_Q_RAW_CRLF) {
        val = block;
        vlen = strlen(block);
    } else if (id == HX_Q_RAW) {
        for (s = block; *s; ) {
            const char *e = s;
            while (*e && !(e[0] == '\r' && e[1] == '\n')) ++e;
            if (e == s) break;
            hb_add(&out, s, (size_t)(e - s));
            hb_add(&out, "", 1);
            s = *e ? e + 2 : e;
        }
        val = hb_cstr(&out);
        vlen = out.n;                          /* the terminator below is the second NUL */
    } else if (id == HX_Q_VERSION) {
        if (want_req) {
            val = r->http10 ? "HTTP/1.0" : "HTTP/1.1";
            vlen = 8;
        } else {
            val = block;
            while (val[vlen] && val[vlen] != ' ' && val[vlen] != '\r') ++vlen;
        }
    } else if (id == HX_Q_STATUS_CODE || id == HX_Q_STATUS_TEXT) {
        if (want_req) result = HX_ERR_HEADER_NOT_FOUND;
        else {
            s = block;
            while (*s && *s != ' ' && *s != '\r') ++s;
            while (*s == ' ') ++s;
            if (id == HX_Q_STATUS_TEXT) {
                while (*s >= '0' && *s <= '9') ++s;
                if (*s == ' ') ++s;
                val = s;
                while (val[vlen] && val[vlen] != '\r') ++vlen;
            } else {
                val = s;
                while (val[vlen] >= '0' && val[vlen] <= '9') ++vlen;
            }
        }
    } else if (id == HX_Q_METHOD) {
        val = r->verb;
        vlen = strlen(val);
    } else {
        const char *name = id == HX_Q_CUSTOM ? custom : id < sizeof QUERY_NAMES / sizeof *QUERY_NAMES ? QUERY_NAMES[id] : 0;
        by_name = 1;
        if (id == HX_Q_CUSTOM && (!name || !*name)) result = ERROR_INVALID_PARAMETER;
        else if (!name || !(val = block_header(block, name, index ? *index : 0, &vlen))) result = HX_ERR_HEADER_NOT_FOUND;
    }

    if (result) goto done;

    if (level & (HX_Q_NUMBER | HX_Q_NUMBER64)) {
        const DWORD size = level & HX_Q_NUMBER64 ? 8 : 4;
        unsigned long long v = 0;
        for (i = 0; i < vlen && val[i] >= '0' && val[i] <= '9'; ++i) v = v * 10 + (unsigned)(val[i] - '0');
        if (!i) { result = HX_ERR_HEADER_NOT_FOUND; goto done; }
        if (!buf || *len < size) { *len = size; result = ERROR_INSUFFICIENT_BUFFER; goto done; }
        if (size == 8) *(unsigned long long *)buf = v; else *(DWORD *)buf = (DWORD)v;
        *len = size;
    } else if (level & HX_Q_SYSTEMTIME) {
        SYSTEMTIME st;
        char *text = hx_strndup(val, vlen);
        const int ok = text && hx_parse_date(text, &st);
        hx_free(text);
        if (!ok) { result = HX_ERR_BAD_RESPONSE; goto done; }
        if (!buf || *len < sizeof st) { *len = sizeof st; result = ERROR_INSUFFICIENT_BUFFER; goto done; }
        memcpy(buf, &st, sizeof st);
        *len = sizeof st;
    } else {
        need = (vlen + 1) * unit;
        if (!buf || *len < need) { *len = (DWORD)need; result = ERROR_INSUFFICIENT_BUFFER; goto done; }
        if (wide) {
            WCHAR *w = buf;
            for (i = 0; i < vlen; ++i) w[i] = (unsigned char)val[i];
            w[vlen] = 0;
        } else {
            memcpy(buf, val, vlen);
            ((char *)buf)[vlen] = 0;
        }
        *len = (DWORD)(vlen * unit);
    }
    if (by_name && index) ++*index;
done:
    hb_free(&tmp);
    hb_free(&out);
    return result;
}

DWORD hx_probe(hx_req *r)
{
    const DWORD e = get_conn(r);
    if (!e) drop_conn(r);
    return e;
}

/* ================================================================ request objects */
void hx_req_init(hx_req *r)
{
    memset(r, 0, sizeof *r);
    memcpy(r->verb, "GET", 4);
    r->redirect_policy = HX_REDIRECT_NO_HTTPS_TO_HTTP;
    r->max_redirects = 10;
    r->t.connect = 60000;
    r->t.send = 30000;
    r->t.recv = 30000;
    r->body_replayable = 1;
}

void hx_req_destroy(hx_req *r)
{
    hx_header *h;
    r->notify = 0;
    reset_response(r);
    while ((h = r->headers) != 0) { r->headers = h->next; hx_free(h->name); hx_free(h->value); hx_free(h); }
    hb_free(&r->path);
    hb_free(&r->body);
    hb_free(&r->req_head);
    hb_free(&r->resp_head);
    hx_free(r->agent);
    hx_free(r->proxy_host);
    hx_free(r->user);
    hx_free(r->pass);
    hx_free(r->peek);
}
