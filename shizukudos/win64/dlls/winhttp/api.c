/* SPDX-License-Identifier: GPL-2.0-only
 * winhttp.dll: the WinHTTP API over the shared HTTP/1.1 engine (shzhttp.c, shztls.c, inflate.c); the URL functions are
 * in winhttp.c.
 *
 *   Handles      WinHttpOpen -> session, WinHttpConnect -> connection, WinHttpOpenRequest -> request; reference counted and
 *                validated (a wrong-type handle is ERROR_WINHTTP_INCORRECT_HANDLE_TYPE, a stale one ERROR_INVALID_HANDLE).
 *                WinHttpCloseHandle aborts what the request is doing and sends HANDLE_CLOSING as its last notification.
 *   Requests     synchronous and asynchronous (WINHTTP_FLAG_ASYNC: one worker thread per request, completions through the
 *                status callback). HTTP/1.1 keep-alive, Content-Length / chunked / close-delimited bodies, redirects,
 *                cookies, Basic authentication, request bodies by SendRequest and WriteData, header queries, timeouts,
 *                gzip/deflate when WINHTTP_OPTION_DECOMPRESSION asks for it, HTTPS through Schannel (secur32), a named
 *                proxy (CONNECT for https).
 *   Not here     NTLM/Negotiate/Digest authentication, client certificates, WebSocket, HTTP/2, the resolve timeout.
 *   Proxy        no auto-detection (no WPAD client or PAC engine): the detection functions fail as WinHTTP does when
 *                detection finds nothing, and the resolver answers "direct connection".
 *   Utility      WinHttpTimeFromSystemTime / ToSystemTime (RFC 1123).
 */
#pragma GCC diagnostic ignored "-Wattributes"   /* mingw declares winhttp.h functions dllimport; this file defines them */
#include "shzhttp.h"
#include <winhttp.h>

#ifndef DLLAPI
#define DLLAPI __declspec(dllexport)
#endif
#define ERROR_WINHTTP_UNABLE_TO_DOWNLOAD_SCRIPT_ 12167
#ifndef WINHTTP_OPTION_DECOMPRESSION
#define WINHTTP_OPTION_DECOMPRESSION 118
#endif
enum { H_SESSION = 1, H_CONNECT, H_REQUEST, H_RESOLVER };
enum { OP_SEND = 1, OP_RECEIVE, OP_QUERY, OP_READ, OP_WRITE };

typedef struct whandle {
    hx_obj obj;                               /* first: the HINTERNET is this address */
    WINHTTP_STATUS_CALLBACK callback;
    DWORD cb_flags;
    DWORD_PTR context;
    int t_resolve, t_connect, t_send, t_recv;
    DWORD redirect_policy, max_redirects, max_conns, retries, decompression, disable, security;
    int async, version10;
    /* session */
    hx_jar *jar;
    char *agent;
    char *proxy, *bypass;                     /* WINHTTP_ACCESS_TYPE_NAMED_PROXY lists */
    /* connection */
    char host[256];
    INTERNET_PORT port;
    /* request */
    hx_req *rq;
    hx_worker *worker;
    DWORD last_error;
    /* resolver */
    LONG proxy_ready;
} whandle;

static size_t wlen(const WCHAR *s) { size_t n = 0; while (s[n]) ++n; return n; }
static int wncmp_i(const WCHAR *a, const WCHAR *b, size_t n, int fold)
{
    size_t i;
    for (i = 0; i < n; ++i) {
        WCHAR x = a[i], y = b[i];
        if (fold) { if (x >= 'A' && x <= 'Z') x += 32; if (y >= 'A' && y <= 'Z') y += 32; }
        if (x != y) return (int)x - (int)y;
        if (!x) break;
    }
    return 0;
}
#define _wcsnicmp(a, b, n) wncmp_i(a, b, n, 1)
#define wcsncmp(a, b, n) wncmp_i(a, b, n, 0)

/* ---------------------------------------------------------------- handles */
static void notify(whandle *h, DWORD status, void *info, DWORD len)
{
    if (h->callback && (h->cb_flags & status)) h->callback((HINTERNET)h, h->context, status, info, len);
}

static void destroy(hx_obj *o)
{
    whandle *h = (whandle *)o;
    if (h->rq) {
        h->rq->notify = 0;
        hx_req_destroy(h->rq);
        hx_free(h->rq);
    }
    hx_worker_free(h->worker);
    if (o->type == H_SESSION) hx_jar_free(h->jar);
    hx_free(h->agent);
    hx_free(h->proxy);
    hx_free(h->bypass);
    hx_free(h);
}

static whandle *hnew(DWORD type, whandle *parent)
{
    whandle *h = hx_alloc(sizeof *h);
    if (!h) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    h->t_connect = 60000; h->t_send = 30000; h->t_recv = 30000;
    h->redirect_policy = WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP;
    h->max_redirects = 10;
    h->max_conns = 0xffffffffu; h->retries = 5;
    if (parent) {
        h->callback = parent->callback; h->cb_flags = parent->cb_flags; h->context = parent->context;
        h->t_resolve = parent->t_resolve; h->t_connect = parent->t_connect; h->t_send = parent->t_send; h->t_recv = parent->t_recv;
        h->redirect_policy = parent->redirect_policy; h->max_redirects = parent->max_redirects;
        h->decompression = parent->decompression; h->disable = parent->disable; h->security = parent->security;
        h->async = parent->async;
    }
    hx_obj_add(&h->obj, type, parent ? &parent->obj : 0, destroy);
    return h;
}

/* The handle with one more reference (release with hput), or NULL with the last error set. */
static whandle *hget(HINTERNET p, DWORD type)
{
    whandle *h = (whandle *)hx_obj_get(p);
    if (!h) { SetLastError(ERROR_INVALID_HANDLE); return 0; }
    if (type && h->obj.type != type) { hx_obj_put(&h->obj); SetLastError(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE); return 0; }
    return h;
}
static void hput(whandle *h) { hx_obj_put(&h->obj); }

static BOOL done(whandle *h, DWORD err)
{
    hput(h);
    SetLastError(err);
    return err == 0;
}

/* The last callback of a handle, then the reference of the handle itself is dropped. */
static void closed(void *owner)
{
    whandle *h = owner;
    HINTERNET p = h;
    notify(h, WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING, &p, sizeof p);
    hput(h);
}

/* Engine notifications: names and URLs arrive as Latin-1 bytes, WinHTTP hands out UTF-16. */
static void engine_notify(void *ctx, DWORD status, const void *info, DWORD len)
{
    whandle *h = ctx;
    if (!h->callback || !(h->cb_flags & status)) return;
    if (status == HX_ST_RESOLVING || status == HX_ST_RESOLVED || status == HX_ST_CONNECTING || status == HX_ST_CONNECTED ||
        status == HX_ST_REDIRECT) {
        WCHAR *w = hx_b2w(info, (size_t)-1);
        if (w) notify(h, status, w, (DWORD)wlen(w) + 1);
        hx_free(w);
    } else {
        DWORD v = 0;
        if (info && len == 4) v = *(const DWORD *)info;
        notify(h, status, info ? &v : 0, info ? 4 : 0);
    }
}

/* ---------------------------------------------------------------- session, connection, request */
DLLAPI HINTERNET WINAPI WinHttpOpen(LPCWSTR agent, DWORD access, LPCWSTR proxy, LPCWSTR bypass, DWORD flags)
{
    whandle *s;
    if (access > WINHTTP_ACCESS_TYPE_NAMED_PROXY && access != 4 /* AUTOMATIC_PROXY */) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    if (access == WINHTTP_ACCESS_TYPE_NAMED_PROXY && (!proxy || !*proxy)) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    if (flags & ~(DWORD)WINHTTP_FLAG_ASYNC) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    s = hnew(H_SESSION, 0);
    if (!s) return 0;
    s->async = (flags & WINHTTP_FLAG_ASYNC) != 0;
    s->jar = hx_jar_new();
    s->agent = agent ? hx_w2b(agent, (size_t)-1) : 0;
    if (access == WINHTTP_ACCESS_TYPE_NAMED_PROXY) {
        s->proxy = hx_w2b(proxy, (size_t)-1);
        s->bypass = bypass ? hx_w2b(bypass, (size_t)-1) : 0;
    }
    SetLastError(0);
    return s;
}

DLLAPI HINTERNET WINAPI WinHttpConnect(HINTERNET session, LPCWSTR server, INTERNET_PORT port, DWORD reserved)
{
    whandle *s = hget(session, H_SESSION), *c = 0;
    char *host;
    if (!s) return 0;
    if (!server || !*server || reserved || wlen(server) >= sizeof c->host) { done(s, ERROR_INVALID_PARAMETER); return 0; }
    c = hnew(H_CONNECT, s);
    if (!c) { hput(s); return 0; }
    host = hx_w2u(server, (size_t)-1);
    if (host && strlen(host) < sizeof c->host) memcpy(c->host, host, strlen(host) + 1);
    hx_free(host);
    c->port = port;
    notify(c, WINHTTP_CALLBACK_STATUS_HANDLE_CREATED, &c, sizeof c);
    done(s, 0);
    return c;
}

/* "[scheme=][http://]host[:port]" entries separated by ';' or spaces; the bypass list takes '*' prefixes and <local>. */
static int bypassed(const char *list, const char *host)
{
    while (list && *list) {
        const char *e;
        size_t n, hl = strlen(host);
        while (*list == ';' || *list == ' ') ++list;
        for (e = list; *e && *e != ';' && *e != ' '; ++e) ;
        n = (size_t)(e - list);
        if (n == 7 && hx_ieqn(list, "<local>", 7)) {
            size_t i;
            for (i = 0; i < hl && host[i] != '.'; ++i) ;
            if (i == hl) return 1;
        } else if (n && list[0] == '*') {
            if (hl >= n - 1 && hx_ieqn(host + hl - (n - 1), list + 1, n - 1)) return 1;
        } else if (n && list[n - 1] == '*') {
            if (hl >= n - 1 && hx_ieqn(host, list, n - 1)) return 1;
        } else if (n && n == hl && hx_ieqn(host, list, n)) {
            return 1;
        }
        list = e;
    }
    return 0;
}

static void set_proxy(hx_req *r, const char *list, const char *bypass)
{
    const char *scheme = r->tls ? "https=" : "http=";
    hx_free(r->proxy_host);
    r->proxy_host = 0;
    if (!list || bypassed(bypass, r->host)) return;
    while (*list) {
        const char *e, *p = list, *q;
        unsigned port = 80;
        while (*p == ';' || *p == ' ') ++p;
        for (e = p; *e && *e != ';' && *e != ' '; ++e) ;
        list = e;
        for (q = p; q < e && *q != '='; ++q) ;
        if (q < e) {
            if (!hx_ieqn(p, scheme, strlen(scheme))) continue;
            p = q + 1;
        }
        if (e - p > 7 && hx_ieqn(p, "http://", 7)) p += 7;
        for (q = p; q < e && *q != ':' && *q != '/'; ++q) ;
        if (q == p) continue;
        r->proxy_host = hx_strndup(p, (size_t)(q - p));
        if (q < e && *q == ':') {
            port = 0;
            for (++q; q < e && *q >= '0' && *q <= '9' && port < 65536; ++q) port = port * 10 + (unsigned)(*q - '0');
        }
        r->proxy_port = (unsigned short)port;
        return;
    }
}

static void apply_config(whandle *h)
{
    hx_req *r = h->rq;
    r->t.connect = h->t_connect;
    r->t.send = h->t_send;
    r->t.recv = h->t_recv;
    r->redirect_policy = h->disable & WINHTTP_DISABLE_REDIRECTS ? HX_REDIRECT_NEVER : (int)h->redirect_policy;
    r->max_redirects = (int)h->max_redirects;
    r->decompress = h->decompression & 3;
    r->no_cookies = (h->disable & WINHTTP_DISABLE_COOKIES) != 0;
    r->no_keepalive = (h->disable & WINHTTP_DISABLE_KEEP_ALIVE) != 0;
    r->ignore = h->security;
}

static void run_op(void *owner, hx_op *op, int cancelled);

DLLAPI HINTERNET WINAPI WinHttpOpenRequest(HINTERNET conn, LPCWSTR verb, LPCWSTR path, LPCWSTR version, LPCWSTR referrer,
                                           LPCWSTR *types, DWORD flags)
{
    whandle *c = hget(conn, H_CONNECT), *r = 0, *s;
    hx_buf url = { 0 };
    char *u = 0;
    DWORD e = 0;
    size_t i;
    if (!c) return 0;
    s = (whandle *)c->obj.parent;
    r = hnew(H_REQUEST, c);
    if (!r) { hput(c); return 0; }
    r->rq = hx_alloc(sizeof *r->rq);
    if (!r->rq) { e = ERROR_NOT_ENOUGH_MEMORY; goto out; }
    hx_req_init(r->rq);
    if (verb && *verb) {
        for (i = 0; verb[i] && i < sizeof r->rq->verb - 1; ++i) {
            if (verb[i] <= 0x20 || verb[i] >= 0x7f) { e = ERROR_INVALID_PARAMETER; goto out; }
            r->rq->verb[i] = (char)(verb[i] >= 'a' && verb[i] <= 'z' ? verb[i] - 32 : verb[i]);
        }
        r->rq->verb[i] = 0;
    }
    hb_str(&url, flags & WINHTTP_FLAG_SECURE ? "https://" : "http://");
    if (c->host[0] != '[' && hx_ifind(c->host, ":")) { hb_str(&url, "["); hb_str(&url, c->host); hb_str(&url, "]"); }  /* IPv6 */
    else hb_str(&url, c->host);
    if (c->port) { hb_str(&url, ":"); hb_uint(&url, c->port); }
    if (!path || *path != '/') hb_str(&url, "/");
    if (path && *path) {
        u = hx_w2u(path, (size_t)-1);
        if (u) hb_str(&url, u);
    }
    e = url.oom ? ERROR_NOT_ENOUGH_MEMORY : hx_set_url(r->rq, url.p);
    if (e) goto out;
    r->rq->jar = s->jar;
    r->rq->agent = hx_strdup(s->agent);
    r->rq->notify = engine_notify;
    r->rq->notify_ctx = r;
    set_proxy(r->rq, s->proxy, s->bypass);
    r->version10 = version && version[0] && !_wcsnicmp(version, L"HTTP/1.0", 9);
    r->rq->http10 = r->version10;
    if (referrer && *referrer) {
        char *ref = hx_w2b(referrer, (size_t)-1);
        hx_buf line = { 0 };
        if (ref) { hb_str(&line, "Referer: "); hb_str(&line, ref); hx_add_headers(r->rq, hb_cstr(&line), line.n, HX_ADD | HX_REPLACE); }
        hb_free(&line);
        hx_free(ref);
    }
    if (types && *types) {
        hx_buf line = { 0 };
        hb_str(&line, "Accept: ");
        for (i = 0; types[i] && i < 32; ++i) {
            char *t = hx_w2b(types[i], (size_t)-1);
            if (i) hb_str(&line, ", ");
            if (t) hb_str(&line, t);
            hx_free(t);
        }
        hx_add_headers(r->rq, hb_cstr(&line), line.n, HX_ADD | HX_REPLACE);
        hb_free(&line);
    }
    apply_config(r);
    if (r->async && !(r->worker = hx_worker_new(r, run_op, closed))) e = ERROR_NOT_ENOUGH_MEMORY;
out:
    hb_free(&url);
    hx_free(u);
    hput(c);
    if (e) {
        hx_obj_unlist(&r->obj);
        hput(r);
        SetLastError(e);
        return 0;
    }
    notify(r, WINHTTP_CALLBACK_STATUS_HANDLE_CREATED, &r, sizeof r);
    SetLastError(0);
    return r;
}

DLLAPI BOOL WINAPI WinHttpCloseHandle(HINTERNET p)
{
    whandle *h = hget(p, 0);
    if (!h) return FALSE;
    if (!hx_obj_unlist(&h->obj)) return done(h, ERROR_INVALID_HANDLE);
    if (h->rq) InterlockedExchange(&h->rq->cancel, 1);
    if (h->worker) hx_worker_close(h->worker);             /* closed() runs on the worker after the pending operations */
    else closed(h);
    return done(h, 0);
}

/* ---------------------------------------------------------------- settings */
DLLAPI BOOL WINAPI WinHttpSetTimeouts(HINTERNET p, int resolve, int connect_ms, int send_ms, int recv_ms)
{
    whandle *h = hget(p, 0);
    if (!h) return FALSE;
    if (resolve < -1 || connect_ms < -1 || send_ms < -1 || recv_ms < -1) return done(h, ERROR_INVALID_PARAMETER);
    h->t_resolve = resolve; h->t_connect = connect_ms; h->t_send = send_ms; h->t_recv = recv_ms;
    if (h->rq) apply_config(h);
    return done(h, 0);
}

DLLAPI WINHTTP_STATUS_CALLBACK WINAPI WinHttpSetStatusCallback(HINTERNET p, WINHTTP_STATUS_CALLBACK cb, DWORD flags,
                                                               DWORD_PTR reserved)
{
    whandle *h = hget(p, 0);
    WINHTTP_STATUS_CALLBACK old;
    if (!h) return WINHTTP_INVALID_STATUS_CALLBACK;
    if (reserved) { done(h, ERROR_INVALID_PARAMETER); return WINHTTP_INVALID_STATUS_CALLBACK; }
    old = h->callback;
    h->callback = cb;
    h->cb_flags = flags;
    done(h, 0);
    return old;
}

/* A WCHAR string option: the length is in characters and may include the terminator. */
static void set_string(char **d, const WCHAR *s, DWORD len)
{
    size_t n = 0;
    while (n < len && s[n]) ++n;
    hx_free(*d);
    *d = hx_w2u(s, n);
}

DLLAPI BOOL WINAPI WinHttpSetOption(HINTERNET p, DWORD opt, LPVOID buf, DWORD len)
{
    whandle *h = hget(p, 0);
    DWORD *dst = 0, v;
    DWORD_PTR pv;
    if (!h) return FALSE;
    switch (opt) {
    case WINHTTP_OPTION_CONTEXT_VALUE:
        if (len != sizeof(DWORD_PTR) || !buf) return done(h, ERROR_INSUFFICIENT_BUFFER);
        memcpy(&pv, buf, sizeof pv);
        h->context = pv;
        return done(h, 0);
    case WINHTTP_OPTION_USERNAME:
    case WINHTTP_OPTION_PASSWORD:
        if (!h->rq) return done(h, ERROR_WINHTTP_INCORRECT_HANDLE_TYPE);
        if (!buf) return done(h, ERROR_INVALID_PARAMETER);
        set_string(opt == WINHTTP_OPTION_USERNAME ? &h->rq->user : &h->rq->pass, buf, len);
        return done(h, 0);
    case WINHTTP_OPTION_USER_AGENT:
        if (h->obj.type != H_SESSION) return done(h, ERROR_WINHTTP_INCORRECT_HANDLE_TYPE);
        if (!buf) return done(h, ERROR_INVALID_PARAMETER);
        set_string(&h->agent, buf, len);
        return done(h, 0);
    case WINHTTP_OPTION_PROXY: {
        const WINHTTP_PROXY_INFO *pi = buf;
        if (len != sizeof *pi || !buf) return done(h, ERROR_INVALID_PARAMETER);
        hx_free(h->proxy); hx_free(h->bypass);
        h->proxy = h->bypass = 0;
        if (pi->dwAccessType == WINHTTP_ACCESS_TYPE_NAMED_PROXY && pi->lpszProxy) {
            h->proxy = hx_w2b(pi->lpszProxy, (size_t)-1);
            h->bypass = pi->lpszProxyBypass ? hx_w2b(pi->lpszProxyBypass, (size_t)-1) : 0;
        }
        if (h->rq) set_proxy(h->rq, h->proxy, h->bypass);
        return done(h, 0);
    }
    case WINHTTP_OPTION_CLIENT_CERT_CONTEXT:
        return done(h, buf ? ERROR_NOT_SUPPORTED : 0);       /* only "no client certificate" */
    default:
        break;
    }
    switch (opt) {
    case WINHTTP_OPTION_CONNECT_TIMEOUT: dst = (DWORD *)&h->t_connect; break;
    case WINHTTP_OPTION_SEND_TIMEOUT: dst = (DWORD *)&h->t_send; break;
    case WINHTTP_OPTION_RECEIVE_TIMEOUT:
    case WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT: dst = (DWORD *)&h->t_recv; break;
    case WINHTTP_OPTION_RESOLVE_TIMEOUT: dst = (DWORD *)&h->t_resolve; break;
    case WINHTTP_OPTION_REDIRECT_POLICY: dst = &h->redirect_policy; break;
    case WINHTTP_OPTION_MAX_HTTP_AUTOMATIC_REDIRECTS: dst = &h->max_redirects; break;
    case WINHTTP_OPTION_MAX_CONNS_PER_SERVER:
    case WINHTTP_OPTION_MAX_CONNS_PER_1_0_SERVER: dst = &h->max_conns; break;
    case WINHTTP_OPTION_CONNECT_RETRIES: dst = &h->retries; break;
    case WINHTTP_OPTION_DECOMPRESSION: dst = &h->decompression; break;
    case WINHTTP_OPTION_DISABLE_FEATURE: dst = &h->disable; break;
    case WINHTTP_OPTION_SECURITY_FLAGS: dst = &h->security; break;
    case WINHTTP_OPTION_ENABLE_FEATURE:               /* SSL revocation / revert impersonation: nothing to switch */
    case WINHTTP_OPTION_SECURE_PROTOCOLS:             /* Schannel negotiates the version */
    case WINHTTP_OPTION_AUTOLOGON_POLICY:
    case WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL:         /* a preference; HTTP/1.1 is what is spoken */
    case WINHTTP_OPTION_MAX_RESPONSE_HEADER_SIZE:
    case WINHTTP_OPTION_MAX_RESPONSE_DRAIN_SIZE:
        return done(h, len == 4 && buf ? 0 : ERROR_INSUFFICIENT_BUFFER);
    default:
        return done(h, ERROR_WINHTTP_INVALID_OPTION);
    }
    if (len != 4 || !buf) return done(h, ERROR_INSUFFICIENT_BUFFER);
    memcpy(&v, buf, 4);
    if (opt == WINHTTP_OPTION_DISABLE_FEATURE) v |= *dst;
    *dst = v;
    if (h->rq) apply_config(h);
    return done(h, 0);
}

static BOOL query_string(whandle *h, const char *s, void *buf, DWORD *len)
{
    WCHAR *w = hx_b2w(s, (size_t)-1);
    DWORD need;
    if (!w) return done(h, ERROR_NOT_ENOUGH_MEMORY);
    need = (DWORD)(wlen(w) + 1) * 2;
    if (!buf || *len < need) { *len = need; hx_free(w); return done(h, ERROR_INSUFFICIENT_BUFFER); }
    memcpy(buf, w, need);
    *len = need - 2;
    hx_free(w);
    return done(h, 0);
}

DLLAPI BOOL WINAPI WinHttpQueryOption(HINTERNET p, DWORD opt, LPVOID buf, LPDWORD len)
{
    whandle *h = hget(p, 0);
    DWORD v;
    void *pv;
    if (!h) return FALSE;
    if (!len) return done(h, ERROR_INVALID_PARAMETER);
    switch (opt) {
    case WINHTTP_OPTION_CONTEXT_VALUE:
    case WINHTTP_OPTION_PARENT_HANDLE:
        if (*len < sizeof pv || !buf) { *len = sizeof pv; return done(h, ERROR_INSUFFICIENT_BUFFER); }
        pv = opt == WINHTTP_OPTION_CONTEXT_VALUE ? (void *)h->context : (void *)h->obj.parent;
        memcpy(buf, &pv, sizeof pv);
        *len = sizeof pv;
        return done(h, 0);
    case WINHTTP_OPTION_URL: {
        hx_buf u = { 0 };
        BOOL ok;
        if (!h->rq) return done(h, ERROR_WINHTTP_INCORRECT_HANDLE_TYPE);
        hx_full_url(h->rq, &u);
        ok = query_string(h, hb_cstr(&u), buf, len);
        v = GetLastError();
        hb_free(&u);
        SetLastError(v);
        return ok;
    }
    case WINHTTP_OPTION_HANDLE_TYPE: v = h->obj.type == H_SESSION ? 1 : h->obj.type == H_CONNECT ? 2 : h->obj.type == H_REQUEST ? 3 : 4; break;
    case WINHTTP_OPTION_CONNECT_TIMEOUT: v = (DWORD)h->t_connect; break;
    case WINHTTP_OPTION_SEND_TIMEOUT: v = (DWORD)h->t_send; break;
    case WINHTTP_OPTION_RECEIVE_TIMEOUT: v = (DWORD)h->t_recv; break;
    case WINHTTP_OPTION_RESOLVE_TIMEOUT: v = (DWORD)h->t_resolve; break;
    case WINHTTP_OPTION_REDIRECT_POLICY: v = h->redirect_policy; break;
    case WINHTTP_OPTION_MAX_HTTP_AUTOMATIC_REDIRECTS: v = h->max_redirects; break;
    case WINHTTP_OPTION_MAX_CONNS_PER_SERVER: v = h->max_conns; break;
    case WINHTTP_OPTION_CONNECT_RETRIES: v = h->retries; break;
    case WINHTTP_OPTION_SECURITY_FLAGS:
        v = h->security;
        if (h->rq && h->rq->tls) v |= SECURITY_FLAG_SECURE | SECURITY_FLAG_STRENGTH_STRONG;
        break;
    case WINHTTP_OPTION_EXTENDED_ERROR: v = h->last_error; break;
    default: return done(h, ERROR_WINHTTP_INVALID_OPTION);
    }
    if (*len < 4 || !buf) { *len = 4; return done(h, ERROR_INSUFFICIENT_BUFFER); }
    memcpy(buf, &v, 4);
    *len = 4;
    return done(h, 0);
}

DLLAPI BOOL WINAPI WinHttpSetCredentials(HINTERNET p, DWORD target, DWORD scheme, LPCWSTR user, LPCWSTR pass, LPVOID params)
{
    whandle *h = hget(p, H_REQUEST);
    if (!h) return FALSE;
    if (params || target > 1 || !user != !pass) return done(h, ERROR_INVALID_PARAMETER);
    if (target != 0 /* SERVER */ || scheme != WINHTTP_AUTH_SCHEME_BASIC) return done(h, ERROR_NOT_SUPPORTED);
    hx_free(h->rq->user); hx_free(h->rq->pass);
    h->rq->user = hx_w2u(user, (size_t)-1);
    h->rq->pass = hx_w2u(pass, (size_t)-1);
    return done(h, 0);
}

DLLAPI BOOL WINAPI WinHttpQueryAuthSchemes(HINTERNET p, LPDWORD supported, LPDWORD first, LPDWORD target)
{
    whandle *h = hget(p, H_REQUEST);
    DWORD all = 0, one = 0, code = 0, n = 4, index = 0, i, len;
    char line[1024];
    if (!h) return FALSE;
    if (!supported || !first || !target) return done(h, ERROR_INVALID_PARAMETER);
    if (hx_query(h->rq, HX_Q_STATUS_CODE | HX_Q_NUMBER, 0, &code, &n, 0, 0)) return done(h, ERROR_WINHTTP_INCORRECT_HANDLE_STATE);
    if (code != 401 && code != 407) return done(h, ERROR_INVALID_OPERATION);
    for (i = 0; i < 16; ++i) {
        static const struct { const char *name; DWORD bit; } schemes[] = {
            { "Basic", WINHTTP_AUTH_SCHEME_BASIC }, { "NTLM", WINHTTP_AUTH_SCHEME_NTLM }, { "Passport", WINHTTP_AUTH_SCHEME_PASSPORT },
            { "Digest", WINHTTP_AUTH_SCHEME_DIGEST }, { "Negotiate", WINHTTP_AUTH_SCHEME_NEGOTIATE } };
        unsigned k;
        len = sizeof line;
        if (hx_query(h->rq, HX_Q_CUSTOM, code == 401 ? "WWW-Authenticate" : "Proxy-Authenticate", line, &len, &index, 0)) break;
        for (k = 0; k < 5; ++k)
            if (hx_ieqn(line, schemes[k].name, strlen(schemes[k].name))) {
                all |= schemes[k].bit;
                if (!one) one = schemes[k].bit;
            }
    }
    if (!all) return done(h, ERROR_INVALID_OPERATION);
    *supported = all;
    *first = one;
    *target = code == 401 ? WINHTTP_AUTH_TARGET_SERVER : WINHTTP_AUTH_TARGET_PROXY;
    return done(h, 0);
}

/* ---------------------------------------------------------------- the exchange */
DLLAPI BOOL WINAPI WinHttpAddRequestHeaders(HINTERNET req, LPCWSTR headers, DWORD len, DWORD mods)
{
    whandle *h = hget(req, H_REQUEST);
    char *text;
    DWORD e;
    if (!h) return FALSE;
    if (!headers || (!len && !*headers) || !(mods & (WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE | WINHTTP_ADDREQ_FLAG_ADD_IF_NEW | WINHTTP_ADDREQ_FLAG_COALESCE)))
        return done(h, ERROR_INVALID_PARAMETER);
    text = hx_w2b(headers, len == (DWORD)-1L || !len ? wlen(headers) : len);
    if (!text) return done(h, ERROR_NOT_ENOUGH_MEMORY);
    e = hx_add_headers(h->rq, text, strlen(text), mods);
    hx_free(text);
    return done(h, e);
}

static void complete(whandle *h, DWORD api, DWORD err, DWORD status, void *info, DWORD len)
{
    if (err) {
        WINHTTP_ASYNC_RESULT res;
        res.dwResult = api;
        res.dwError = err;
        h->last_error = err;
        notify(h, WINHTTP_CALLBACK_STATUS_REQUEST_ERROR, &res, sizeof res);
    } else {
        notify(h, status, info, len);
    }
}

static void run_op(void *owner, hx_op *op, int cancelled)
{
    whandle *h = owner;
    hx_req *r = h->rq;
    DWORD e = cancelled ? ERROR_WINHTTP_OPERATION_CANCELLED : 0, n = 0;
    if (op->context) h->context = op->context;
    switch (op->kind) {
    case OP_SEND:
        if (!e) e = hx_send(r, op->data, op->len, op->total);
        complete(h, API_SEND_REQUEST, e, WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE, 0, 0);
        break;
    case OP_RECEIVE:
        if (!e) e = hx_receive(r);
        complete(h, API_RECEIVE_RESPONSE, e, WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE, 0, 0);
        break;
    case OP_QUERY:
        if (!e) e = hx_available(r, &n);
        if (!e && op->out) *op->out = n;
        complete(h, API_QUERY_DATA_AVAILABLE, e, WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE, &n, sizeof n);
        break;
    case OP_READ:
        if (!e) e = hx_read(r, op->buf, op->len, &n);
        if (!e && op->out) *op->out = n;
        complete(h, API_READ_DATA, e, WINHTTP_CALLBACK_STATUS_READ_COMPLETE, op->buf, n);
        break;
    case OP_WRITE:
        if (!e) e = hx_write(r, op->buf, op->len, &n);
        if (!e && op->out) *op->out = n;
        complete(h, API_WRITE_DATA, e, WINHTTP_CALLBACK_STATUS_WRITE_COMPLETE, &n, sizeof n);
        break;
    }
}

static hx_op *new_op(int kind, void *buf, DWORD len, DWORD *out, const void *data, DWORD data_len)
{
    hx_op *op = hx_alloc(sizeof *op + data_len);
    if (!op) return 0;
    op->kind = kind;
    op->buf = buf;
    op->len = len;
    op->out = out;
    if (data_len) memcpy(op->data, data, data_len);
    return op;
}

/* Queues an operation of an asynchronous request; drops the caller's reference. */
static BOOL post(whandle *h, hx_op *op)
{
    if (!op) return done(h, ERROR_NOT_ENOUGH_MEMORY);
    if (!hx_worker_post(h->worker, op)) return done(h, ERROR_WINHTTP_OPERATION_CANCELLED);
    return done(h, 0);
}

DLLAPI BOOL WINAPI WinHttpSendRequest(HINTERNET req, LPCWSTR headers, DWORD headers_len, LPVOID optional, DWORD optional_len,
                                      DWORD total, DWORD_PTR context)
{
    whandle *h = hget(req, H_REQUEST);
    hx_op *op;
    DWORD e;
    if (!h) return FALSE;
    if (optional_len && !optional) return done(h, ERROR_INVALID_PARAMETER);
    if (headers && headers_len) {
        char *text = hx_w2b(headers, headers_len == (DWORD)-1L ? wlen(headers) : headers_len);
        e = text ? hx_add_headers(h->rq, text, strlen(text), HX_ADD | HX_REPLACE) : ERROR_NOT_ENOUGH_MEMORY;
        hx_free(text);
        if (e) return done(h, e);
    }
    if (!h->async) {
        if (context) h->context = context;
        e = hx_send(h->rq, optional, optional_len, total);
        h->last_error = e;
        return done(h, e);
    }
    op = new_op(OP_SEND, 0, optional_len, 0, optional, optional_len);
    if (op) { op->total = total; op->context = context; }
    return post(h, op);
}

DLLAPI BOOL WINAPI WinHttpReceiveResponse(HINTERNET req, LPVOID reserved)
{
    whandle *h = hget(req, H_REQUEST);
    DWORD e;
    if (!h) return FALSE;
    if (reserved) return done(h, ERROR_INVALID_PARAMETER);
    if (!h->async) {
        e = hx_receive(h->rq);
        h->last_error = e;
        return done(h, e);
    }
    return post(h, new_op(OP_RECEIVE, 0, 0, 0, 0, 0));
}

DLLAPI BOOL WINAPI WinHttpQueryDataAvailable(HINTERNET req, LPDWORD available)
{
    whandle *h = hget(req, H_REQUEST);
    DWORD e, n = 0;
    if (!h) { if (available) *available = 0; return FALSE; }
    if (h->async) return post(h, new_op(OP_QUERY, 0, 0, available, 0, 0));
    e = hx_available(h->rq, &n);
    h->last_error = e;
    if (available) *available = n;
    return done(h, e);
}

DLLAPI BOOL WINAPI WinHttpReadData(HINTERNET req, LPVOID buf, DWORD len, LPDWORD got)
{
    whandle *h = hget(req, H_REQUEST);
    DWORD e, n = 0;
    if (!h) { if (got) *got = 0; return FALSE; }
    if (len && !buf) return done(h, ERROR_INVALID_PARAMETER);
    if (h->async) return post(h, new_op(OP_READ, buf, len, got, 0, 0));
    e = hx_read(h->rq, buf, len, &n);
    h->last_error = e;
    if (got) *got = n;
    return done(h, e);
}

DLLAPI BOOL WINAPI WinHttpWriteData(HINTERNET req, LPCVOID buf, DWORD len, LPDWORD put)
{
    whandle *h = hget(req, H_REQUEST);
    DWORD e, n = 0;
    if (!h) { if (put) *put = 0; return FALSE; }
    if (len && !buf) return done(h, ERROR_INVALID_PARAMETER);
    if (h->async) return post(h, new_op(OP_WRITE, (void *)buf, len, put, 0, 0));
    e = hx_write(h->rq, buf, len, &n);
    h->last_error = e;
    if (put) *put = n;
    return done(h, e);
}

DLLAPI BOOL WINAPI WinHttpQueryHeaders(HINTERNET req, DWORD level, LPCWSTR name, LPVOID buf, LPDWORD len, LPDWORD index)
{
    whandle *h = hget(req, H_REQUEST);
    char *n = 0;
    DWORD e;
    if (!h) return FALSE;
    if ((level & 0xffff) == WINHTTP_QUERY_CUSTOM) {
        if (!name) return done(h, ERROR_INVALID_PARAMETER);
        n = hx_w2b(name, (size_t)-1);
    }
    e = hx_query(h->rq, level, n, buf, len, index, 1);
    hx_free(n);
    return done(h, e);
}

/* ---------------------------------------------------------------- proxy */
DLLAPI BOOL WINAPI WinHttpCheckPlatform(void) { return TRUE; }

DLLAPI BOOL WINAPI WinHttpGetIEProxyConfigForCurrentUser(WINHTTP_CURRENT_USER_IE_PROXY_CONFIG *cfg)
{
    if (!cfg) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    memset(cfg, 0, sizeof *cfg);                             /* no auto-detect, no config URL, no proxy, no bypass list */
    return TRUE;
}

DLLAPI BOOL WINAPI WinHttpGetDefaultProxyConfiguration(WINHTTP_PROXY_INFO *info)
{
    if (!info) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    memset(info, 0, sizeof *info);
    info->dwAccessType = WINHTTP_ACCESS_TYPE_NO_PROXY;
    return TRUE;
}

DLLAPI BOOL WINAPI WinHttpSetDefaultProxyConfiguration(WINHTTP_PROXY_INFO *info)
{
    (void)info;
    SetLastError(ERROR_ACCESS_DENIED);                       /* a machine-wide setting: no store, and it needs administrator rights */
    return FALSE;
}

DLLAPI BOOL WINAPI WinHttpDetectAutoProxyConfigUrl(DWORD flags, LPWSTR *url)
{
    if (!url) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    *url = 0;
    (void)flags;
    SetLastError(ERROR_WINHTTP_AUTODETECTION_FAILED);
    return FALSE;
}

static DWORD proxy_error(const WINHTTP_AUTOPROXY_OPTIONS *o)
{
    if (!o || !(o->dwFlags & (WINHTTP_AUTOPROXY_AUTO_DETECT | WINHTTP_AUTOPROXY_CONFIG_URL))) return ERROR_INVALID_PARAMETER;
    if (o->dwFlags & WINHTTP_AUTOPROXY_AUTO_DETECT) return ERROR_WINHTTP_AUTODETECTION_FAILED;
    return ERROR_WINHTTP_UNABLE_TO_DOWNLOAD_SCRIPT_;
}

DLLAPI BOOL WINAPI WinHttpGetProxyForUrl(HINTERNET session, LPCWSTR url, WINHTTP_AUTOPROXY_OPTIONS *opts, WINHTTP_PROXY_INFO *info)
{
    whandle *s = hget(session, H_SESSION);
    if (!s) return FALSE;
    if (!url || !info) return done(s, ERROR_INVALID_PARAMETER);
    return done(s, proxy_error(opts));
}

DLLAPI DWORD WINAPI WinHttpCreateProxyResolver(HINTERNET session, HINTERNET *out)
{
    whandle *s = hget(session, H_SESSION), *r;
    if (!out) return ERROR_INVALID_PARAMETER;
    *out = 0;
    if (!s) return GetLastError();
    r = hnew(H_RESOLVER, s);
    hput(s);
    if (!r) return ERROR_NOT_ENOUGH_MEMORY;
    *out = r;
    return ERROR_SUCCESS;
}

typedef struct { whandle *r; DWORD err; } async_t;
static DWORD WINAPI resolver_thread(LPVOID a)
{
    async_t *x = a;
    whandle *r = x->r;
    WINHTTP_ASYNC_RESULT res;
    const DWORD err = x->err;
    res.dwResult = 0;
    res.dwError = err;
    HeapFree(GetProcessHeap(), 0, x);
    r->proxy_ready = err == 0 ? 1 : 2;
    notify(r, WINHTTP_CALLBACK_STATUS_GETPROXYFORURL_COMPLETE, &res, sizeof res);
    hput(r);
    return 0;
}

DLLAPI DWORD WINAPI WinHttpGetProxyForUrlEx(HINTERNET resolver, PCWSTR url, WINHTTP_AUTOPROXY_OPTIONS *opts, DWORD_PTR ctx)
{
    whandle *r = hget(resolver, H_RESOLVER);
    async_t *a;
    HANDLE th;
    DWORD e;
    if (!r) return GetLastError();
    if (!url || !opts) { hput(r); return ERROR_INVALID_PARAMETER; }
    r->context = ctx;
    e = 0;
    if (opts->dwFlags & WINHTTP_AUTOPROXY_AUTO_DETECT) e = ERROR_WINHTTP_AUTODETECTION_FAILED;
    else if (opts->dwFlags & WINHTTP_AUTOPROXY_CONFIG_URL) e = ERROR_WINHTTP_UNABLE_TO_DOWNLOAD_SCRIPT_;
    a = HeapAlloc(GetProcessHeap(), 0, sizeof *a);
    if (!a) { hput(r); return ERROR_NOT_ENOUGH_MEMORY; }
    a->r = r; a->err = e;                                    /* the thread owns the reference taken above */
    r->proxy_ready = 0;
    th = CreateThread(0, 0, resolver_thread, a, 0, 0);
    if (!th) { HeapFree(GetProcessHeap(), 0, a); hput(r); return GetLastError(); }
    CloseHandle(th);
    return ERROR_IO_PENDING;
}

DLLAPI DWORD WINAPI WinHttpGetProxyResult(HINTERNET resolver, WINHTTP_PROXY_RESULT *res)
{
    whandle *r = hget(resolver, H_RESOLVER);
    LONG ready;
    if (!r) return GetLastError();
    ready = r->proxy_ready;
    hput(r);
    if (!res) return ERROR_INVALID_PARAMETER;
    memset(res, 0, sizeof *res);
    if (ready != 1) return ready == 2 ? ERROR_WINHTTP_AUTODETECTION_FAILED : ERROR_INVALID_OPERATION;
    res->pEntries = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *res->pEntries);
    if (!res->pEntries) return ERROR_NOT_ENOUGH_MEMORY;
    res->cEntries = 1;
    res->pEntries[0].fProxy = FALSE;                         /* a direct connection */
    res->pEntries[0].fBypass = FALSE;
    return ERROR_SUCCESS;
}

DLLAPI VOID WINAPI WinHttpFreeProxyResult(WINHTTP_PROXY_RESULT *res)
{
    if (!res) return;
    if (res->pEntries) HeapFree(GetProcessHeap(), 0, res->pEntries);
    res->pEntries = 0;
    res->cEntries = 0;
}

/* ---------------------------------------------------------------- dates (RFC 1123: "Sun, 06 Nov 1994 08:49:37 GMT") */
static const WCHAR *DAYS[] = { L"Sun", L"Mon", L"Tue", L"Wed", L"Thu", L"Fri", L"Sat" };
static const WCHAR *MONS[] = { L"Jan", L"Feb", L"Mar", L"Apr", L"May", L"Jun", L"Jul", L"Aug", L"Sep", L"Oct", L"Nov", L"Dec" };

DLLAPI BOOL WINAPI WinHttpTimeFromSystemTime(const SYSTEMTIME *t, LPWSTR out)
{
    WCHAR *p = out;
    unsigned v[5], i;
    if (!t || !out || t->wDayOfWeek > 6 || t->wMonth < 1 || t->wMonth > 12 || t->wYear > 9999 || t->wDay < 1 || t->wDay > 31 || t->wHour > 23 || t->wMinute > 59 || t->wSecond > 59) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    memcpy(p, DAYS[t->wDayOfWeek], 6); p += 3; *p++ = ','; *p++ = ' ';
    *p++ = (WCHAR)('0' + t->wDay / 10); *p++ = (WCHAR)('0' + t->wDay % 10); *p++ = ' ';
    memcpy(p, MONS[t->wMonth - 1], 6); p += 3; *p++ = ' ';
    *p++ = (WCHAR)('0' + t->wYear / 1000); *p++ = (WCHAR)('0' + t->wYear / 100 % 10); *p++ = (WCHAR)('0' + t->wYear / 10 % 10); *p++ = (WCHAR)('0' + t->wYear % 10); *p++ = ' ';
    v[0] = t->wHour; v[1] = t->wMinute; v[2] = t->wSecond;
    for (i = 0; i < 3; ++i) { *p++ = (WCHAR)('0' + v[i] / 10); *p++ = (WCHAR)('0' + v[i] % 10); *p++ = i < 2 ? ':' : ' '; }
    *p++ = 'G'; *p++ = 'M'; *p++ = 'T'; *p = 0;
    return TRUE;
}

static int num(const WCHAR **p, int digits, unsigned *out)
{
    unsigned v = 0; int i;
    for (i = 0; i < digits; ++i, ++*p) { if (**p < '0' || **p > '9') return 0; v = v * 10 + (unsigned)(**p - '0'); }
    *out = v;
    return 1;
}

DLLAPI BOOL WINAPI WinHttpTimeToSystemTime(LPCWSTR s, SYSTEMTIME *t)
{
    unsigned d, y, h, m, sec, i, wd = 8, mo = 13;
    const WCHAR *p = s;
    if (!s || !t) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    for (i = 0; i < 7; ++i) if (!wcsncmp(p, DAYS[i], 3)) wd = i;
    if (wd > 6 || p[3] != ',' || p[4] != ' ') { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    p += 5;
    if (!num(&p, 2, &d) || *p++ != ' ') { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    for (i = 0; i < 12; ++i) if (!wcsncmp(p, MONS[i], 3)) mo = i + 1;
    if (mo > 12 || p[3] != ' ') { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    p += 4;
    if (!num(&p, 4, &y) || *p++ != ' ' || !num(&p, 2, &h) || *p++ != ':' || !num(&p, 2, &m) || *p++ != ':' || !num(&p, 2, &sec) || *p++ != ' ' || wcsncmp(p, L"GMT", 3) || d < 1 || d > 31 || h > 23 || m > 59 || sec > 59) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    memset(t, 0, sizeof *t);
    t->wYear = (WORD)y; t->wMonth = (WORD)mo; t->wDayOfWeek = (WORD)wd; t->wDay = (WORD)d; t->wHour = (WORD)h; t->wMinute = (WORD)m; t->wSecond = (WORD)sec;
    return TRUE;
}
