/* SPDX-License-Identifier: GPL-2.0-only
 * wininet.dll: the WinINet HTTP(S) API over the HTTP/1.1 engine shared with winhttp.dll (engine.c, tls.c, inflate.c).
 *
 *   InternetOpen / Connect / HttpOpenRequest / HttpSendRequest(Ex) / InternetWriteFile / HttpEndRequest /
 *   InternetReadFile(Ex) / InternetQueryDataAvailable / InternetOpenUrl / HttpQueryInfo / InternetSetOption /
 *   InternetQueryOption / InternetCloseHandle (closes child handles too), ANSI and Unicode; INTERNET_FLAG_ASYNC with
 *   INTERNET_STATUS_REQUEST_COMPLETE; a process-wide session cookie store (InternetSet/GetCookie); Basic authentication
 *   from InternetConnect's user name after a 401; InternetCrackUrl / CreateUrl / CanonicalizeUrl / CombineUrl.
 *   Not here: FTP, Gopher, the persistent URL cache, NTLM/Negotiate/Digest, client certificates, UI dialogs, WPAD/PAC
 *   (INTERNET_OPEN_TYPE_PRECONFIG is a direct connection: there is no system proxy setting). */
#pragma GCC diagnostic ignored "-Wattributes"   /* mingw declares wininet.h functions dllimport; this file defines them */
#include "../winhttp/shzhttp.h"
#include <wininet.h>

#ifndef DLLAPI
#define DLLAPI __declspec(dllexport)
#endif
#define ERR_INCORRECT_TYPE 12018
#define ERR_INVALID_OPTION 12009
#define ERR_SEC_DATE 12037
#define ERR_SEC_CN 12038
#define ERR_INVALID_CA 12045
#define ERR_CERT_REVOKED 12170
#define ERR_INVALID_CERT 12169
#define OPT_HTTP_DECODING 65
#define OPT_SUPPRESS_BEHAVIOR 81

enum { T_NET = 1, T_CONNECT, T_REQUEST };
enum { OP_SEND = 1, OP_END, OP_READ, OP_QUERY, OP_OPENURL };

typedef struct ihandle {
    hx_obj obj;                               /* first: the HINTERNET is this address */
    INTERNET_STATUS_CALLBACK callback;
    int callback_wide;
    DWORD_PTR context;
    DWORD flags;                              /* open / request flags */
    DWORD t_connect, t_send, t_recv, retries, security, decoding;
    int async, internal;                      /* internal: InternetOpenUrl's hidden connection handle */
    char *agent, *proxy, *bypass;             /* InternetOpen */
    char host[256];                           /* InternetConnect */
    INTERNET_PORT port;
    char *user, *pass;
    hx_req *rq;                               /* requests */
    hx_worker *worker;
} ihandle;

static size_t wlen(const WCHAR *s) { size_t n = 0; while (s[n]) ++n; return n; }

static INIT_ONCE g_jar_once = INIT_ONCE_STATIC_INIT;
static hx_jar *g_jar;
static BOOL CALLBACK jar_cb(PINIT_ONCE o, PVOID p, PVOID *c) { (void)o; (void)p; (void)c; g_jar = hx_jar_new(); return g_jar != 0; }
static hx_jar *jar(void) { InitOnceExecuteOnce(&g_jar_once, jar_cb, 0, 0); return g_jar; }

/* ---------------------------------------------------------------- handles and callbacks */
static void notify(ihandle *h, DWORD status, void *info, DWORD len)
{
    if (h->callback && h->context) h->callback((HINTERNET)h, h->context, status, info, len);
}

static void engine_notify(void *ctx, DWORD status, const void *info, DWORD len)
{
    ihandle *h = ctx;
    static const struct { DWORD hx, wi; } map[] = {
        { HX_ST_RESOLVING, INTERNET_STATUS_RESOLVING_NAME }, { HX_ST_RESOLVED, INTERNET_STATUS_NAME_RESOLVED },
        { HX_ST_CONNECTING, INTERNET_STATUS_CONNECTING_TO_SERVER }, { HX_ST_CONNECTED, INTERNET_STATUS_CONNECTED_TO_SERVER },
        { HX_ST_SENDING, INTERNET_STATUS_SENDING_REQUEST }, { HX_ST_SENT, INTERNET_STATUS_REQUEST_SENT },
        { HX_ST_RECEIVING, INTERNET_STATUS_RECEIVING_RESPONSE }, { HX_ST_RECEIVED, INTERNET_STATUS_RESPONSE_RECEIVED },
        { HX_ST_CLOSING, INTERNET_STATUS_CLOSING_CONNECTION }, { HX_ST_CLOSED, INTERNET_STATUS_CONNECTION_CLOSED },
        { HX_ST_REDIRECT, INTERNET_STATUS_REDIRECT } };
    unsigned i;
    DWORD v = 0;
    if (!h->callback || !h->context) return;
    for (i = 0; i < sizeof map / sizeof *map && map[i].hx != status; ++i) ;
    if (i == sizeof map / sizeof *map) return;
    if (status == HX_ST_RESOLVING || status == HX_ST_RESOLVED || status == HX_ST_CONNECTING || status == HX_ST_CONNECTED ||
        status == HX_ST_REDIRECT) {
        if (h->callback_wide) {
            WCHAR *w = hx_b2w(info, (size_t)-1);
            if (w) notify(h, map[i].wi, w, (DWORD)wlen(w) + 1);
            hx_free(w);
        } else {
            notify(h, map[i].wi, (void *)info, len);
        }
    } else {
        if (info && len == 4) v = *(const DWORD *)info;
        notify(h, map[i].wi, info ? &v : 0, info ? 4 : 0);
    }
}

static void destroy(hx_obj *o)
{
    ihandle *h = (ihandle *)o;
    if (h->rq) {
        h->rq->notify = 0;
        hx_req_destroy(h->rq);
        hx_free(h->rq);
    }
    hx_worker_free(h->worker);
    hx_free(h->agent); hx_free(h->proxy); hx_free(h->bypass);
    hx_free(h->user); hx_free(h->pass);
    hx_free(h);
}

static ihandle *hnew(DWORD type, ihandle *parent, DWORD_PTR context)
{
    ihandle *h = hx_alloc(sizeof *h);
    if (!h) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    h->t_connect = 60000; h->t_send = 30000; h->t_recv = 30000; h->retries = 5;
    if (parent) {
        h->callback = parent->callback; h->callback_wide = parent->callback_wide;
        h->t_connect = parent->t_connect; h->t_send = parent->t_send; h->t_recv = parent->t_recv;
        h->retries = parent->retries; h->security = parent->security; h->decoding = parent->decoding;
        h->async = parent->async;
    }
    h->context = context;
    hx_obj_add(&h->obj, type, parent ? &parent->obj : 0, destroy);
    return h;
}

static ihandle *hget(HINTERNET p, DWORD type)
{
    ihandle *h = (ihandle *)hx_obj_get(p);
    if (!h) { SetLastError(ERROR_INVALID_HANDLE); return 0; }
    if (type && h->obj.type != type) { hx_obj_put(&h->obj); SetLastError(ERR_INCORRECT_TYPE); return 0; }
    return h;
}
static void hput(ihandle *h) { hx_obj_put(&h->obj); }

static BOOL done(ihandle *h, DWORD err)
{
    hput(h);
    SetLastError(err);
    return err == 0;
}

static void closed(void *owner)
{
    ihandle *h = owner;
    HINTERNET p = h;
    notify(h, INTERNET_STATUS_HANDLE_CLOSING, &p, sizeof p);
    hput(h);
}

/* The handle stops being valid; its references go away once nothing uses it. The caller holds one reference. */
static void close_one(ihandle *h)
{
    if (!hx_obj_unlist(&h->obj)) return;
    if (h->rq) InterlockedExchange(&h->rq->cancel, 1);
    if (h->worker) hx_worker_close(h->worker);
    else closed(h);
}

static void close_tree(ihandle *h)
{
    hx_obj *c;
    while ((c = hx_obj_child(&h->obj)) != 0) {
        close_tree((ihandle *)c);
        hx_obj_put(c);
    }
    close_one(h);
}

DLLAPI BOOL WINAPI InternetCloseHandle(HINTERNET p)
{
    ihandle *h = hget(p, 0), *parent;
    if (!h) return FALSE;
    parent = (ihandle *)h->obj.parent;
    close_tree(h);
    if (parent && parent->internal) {
        hx_obj_ref(&parent->obj);
        close_one(parent);
        hput(parent);
    }
    return done(h, 0);
}

/* Engine errors are the ERROR_INTERNET_ numbers except certificate failures, which WinINet reports one by one. */
static DWORD map_error(DWORD e, const hx_req *r)
{
    if (e != HX_ERR_SECURE_FAILURE) return e;
    if (r->secure_flags & HX_SEC_CN_INVALID) return ERR_SEC_CN;
    if (r->secure_flags & HX_SEC_DATE_INVALID) return ERR_SEC_DATE;
    if (r->secure_flags & HX_SEC_INVALID_CA) return ERR_INVALID_CA;
    if (r->secure_flags & HX_SEC_CERT_REVOKED) return ERR_CERT_REVOKED;
    return ERR_INVALID_CERT;
}

/* ---------------------------------------------------------------- open / connect / request (byte strings inside) */
static HINTERNET do_open(const char *agent, DWORD access, const char *proxy, const char *bypass, DWORD flags)
{
    ihandle *h;
    if (access != INTERNET_OPEN_TYPE_PRECONFIG && access != INTERNET_OPEN_TYPE_DIRECT && access != INTERNET_OPEN_TYPE_PROXY &&
        access != INTERNET_OPEN_TYPE_PRECONFIG_WITH_NO_AUTOPROXY) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    if (access == INTERNET_OPEN_TYPE_PROXY && (!proxy || !*proxy)) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    h = hnew(T_NET, 0, 0);
    if (!h) return 0;
    h->flags = flags;
    h->async = (flags & INTERNET_FLAG_ASYNC) != 0;
    h->agent = hx_strdup(agent);
    if (access == INTERNET_OPEN_TYPE_PROXY) {
        h->proxy = hx_strdup(proxy);
        h->bypass = hx_strdup(bypass);
    }
    SetLastError(0);
    return h;
}

static ihandle *new_connect(ihandle *s, const char *host, INTERNET_PORT port, const char *user, const char *pass, DWORD flags,
                            DWORD_PTR context)
{
    ihandle *c = hnew(T_CONNECT, s, context);
    if (!c) return 0;
    memcpy(c->host, host, strlen(host) + 1);
    c->port = port;
    c->flags = flags;
    if (user && *user) { c->user = hx_strdup(user); c->pass = hx_strdup(pass ? pass : ""); }
    return c;
}

static HINTERNET do_connect(HINTERNET net, const char *host, INTERNET_PORT port, const char *user, const char *pass,
                            DWORD service, DWORD flags, DWORD_PTR context)
{
    ihandle *s = hget(net, T_NET), *c;
    if (!s) return 0;
    if (!host || !*host || strlen(host) >= sizeof s->host) { done(s, ERROR_INVALID_PARAMETER); return 0; }
    if (service != INTERNET_SERVICE_HTTP) { done(s, ERROR_NOT_SUPPORTED); return 0; }     /* no FTP or Gopher client */
    c = new_connect(s, host, port, user, pass, flags, context);
    hput(s);
    if (!c) return 0;
    notify(c, INTERNET_STATUS_HANDLE_CREATED, &c, sizeof c);
    SetLastError(0);
    return c;
}

/* The proxy entry for this request from "[scheme=]host[:port]" lists (InternetOpen's INTERNET_OPEN_TYPE_PROXY). */
static void set_proxy(hx_req *r, const char *list, const char *bypass)
{
    const char *scheme = r->tls ? "https=" : "http=";
    hx_free(r->proxy_host);
    r->proxy_host = 0;
    if (!list) return;
    if (bypass && (hx_ifind(bypass, r->host) || (hx_ifind(bypass, "<local>") && !hx_ifind(r->host, ".")))) return;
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

static void apply_config(ihandle *h)
{
    hx_req *r = h->rq;
    r->t.connect = (int)h->t_connect;
    r->t.send = (int)h->t_send;
    r->t.recv = (int)h->t_recv;
    r->ignore = h->security;
    r->decompress = h->decoding ? HX_DEC_GZIP | HX_DEC_DEFLATE : 0;
}

static void run_op(void *owner, hx_op *op, int cancelled);

/* A new request handle below `c`; `target` is the object name ("/path?query"). */
static ihandle *new_request(ihandle *c, const char *verb, const char *target, const char *version, const char *referrer,
                            const char *accept, DWORD flags, DWORD_PTR context)
{
    ihandle *h = hnew(T_REQUEST, c, context), *s = (ihandle *)c->obj.parent;
    hx_buf url = { 0 };
    hx_req *r;
    DWORD e = 0;
    size_t i;
    if (!h) return 0;
    h->flags = flags;
    r = h->rq = hx_alloc(sizeof *r);
    if (!r) { e = ERROR_NOT_ENOUGH_MEMORY; goto out; }
    hx_req_init(r);
    if (verb && *verb) {
        for (i = 0; verb[i] && i < sizeof r->verb - 1; ++i) {
            if ((unsigned char)verb[i] <= 0x20 || (unsigned char)verb[i] >= 0x7f) { e = ERROR_INVALID_PARAMETER; goto out; }
            r->verb[i] = verb[i] >= 'a' && verb[i] <= 'z' ? (char)(verb[i] - 32) : verb[i];
        }
        r->verb[i] = 0;
    }
    hb_str(&url, flags & INTERNET_FLAG_SECURE ? "https://" : "http://");
    if (c->host[0] != '[' && hx_ifind(c->host, ":")) { hb_str(&url, "["); hb_str(&url, c->host); hb_str(&url, "]"); }  /* IPv6 */
    else hb_str(&url, c->host);
    if (c->port && !((flags & INTERNET_FLAG_SECURE) && c->port == 80)) { hb_str(&url, ":"); hb_uint(&url, c->port); }
    if (!target || *target != '/') hb_str(&url, "/");
    if (target) hb_str(&url, target);
    e = url.oom ? ERROR_NOT_ENOUGH_MEMORY : hx_set_url(r, url.p);
    if (e) goto out;
    r->jar = jar();
    r->no_cookies = (flags & INTERNET_FLAG_NO_COOKIES) != 0;
    r->redirect_policy = flags & INTERNET_FLAG_NO_AUTO_REDIRECT ? HX_REDIRECT_NEVER
                       : flags & INTERNET_FLAG_IGNORE_REDIRECT_TO_HTTP ? HX_REDIRECT_ALWAYS : HX_REDIRECT_NO_HTTPS_TO_HTTP;
    r->agent = hx_strdup(s->agent);
    if (c->user && !(flags & INTERNET_FLAG_NO_AUTH)) { r->user = hx_strdup(c->user); r->pass = hx_strdup(c->pass); r->auth_on_challenge = 1; }
    r->notify = engine_notify;
    r->notify_ctx = h;
    r->http10 = version && hx_ieqn(version, "HTTP/1.0", 8);
    set_proxy(r, s->proxy, s->bypass);
    if (flags & INTERNET_FLAG_IGNORE_CERT_CN_INVALID) h->security |= SECURITY_FLAG_IGNORE_CERT_CN_INVALID;
    if (flags & INTERNET_FLAG_IGNORE_CERT_DATE_INVALID) h->security |= SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
    if (referrer && *referrer) {
        hx_buf line = { 0 };
        hb_str(&line, "Referer: ");
        hb_str(&line, referrer);
        hx_add_headers(r, hb_cstr(&line), line.n, HX_ADD | HX_REPLACE);
        hb_free(&line);
    }
    if (accept && *accept) {
        hx_buf line = { 0 };
        hb_str(&line, "Accept: ");
        hb_str(&line, accept);
        hx_add_headers(r, hb_cstr(&line), line.n, HX_ADD | HX_REPLACE);
        hb_free(&line);
    }
    if (flags & INTERNET_FLAG_PRAGMA_NOCACHE) hx_add_headers(r, "Pragma: no-cache", 16, HX_ADD | HX_REPLACE);
    apply_config(h);
    if (h->async && !(h->worker = hx_worker_new(h, run_op, closed))) e = ERROR_NOT_ENOUGH_MEMORY;
out:
    hb_free(&url);
    if (e) {
        hx_obj_unlist(&h->obj);
        hput(h);
        SetLastError(e);
        return 0;
    }
    return h;
}

/* ---------------------------------------------------------------- the exchange */
static BOOL is_async(const ihandle *h) { return h->async && h->context && h->callback && h->worker; }

static DWORD do_exchange(ihandle *h, const void *body, DWORD len, unsigned long long total, int receive)
{
    DWORD e = hx_send(h->rq, body, len, total);
    if (!e && receive) e = hx_receive(h->rq);
    return map_error(e, h->rq);
}

static DWORD read_full(ihandle *h, void *buf, DWORD len, DWORD *got)
{
    DWORD e = 0, k = 0;
    *got = 0;
    while (*got < len) {
        e = hx_read(h->rq, (char *)buf + *got, len - *got, &k);
        if (e || !k) break;
        *got += k;
    }
    return map_error(e, h->rq);
}

static void request_complete(ihandle *h, DWORD_PTR result, DWORD err)
{
    INTERNET_ASYNC_RESULT res;
    res.dwResult = result;
    res.dwError = err;
    notify(h, INTERNET_STATUS_REQUEST_COMPLETE, &res, sizeof res);
}

static void run_op(void *owner, hx_op *op, int cancelled)
{
    ihandle *h = owner;
    DWORD e = cancelled ? HX_ERR_CANCELLED : 0, n = 0;
    if (op->context) h->context = op->context;
    switch (op->kind) {
    case OP_SEND:                             /* HttpSendRequest (flags bit 0: receive too), HttpSendRequestEx */
        if (!e) e = do_exchange(h, op->data, op->len, op->total, op->flags & 1);
        request_complete(h, e == 0, e);
        break;
    case OP_END:
        if (!e) e = map_error(hx_receive(h->rq), h->rq);
        request_complete(h, e == 0, e);
        break;
    case OP_OPENURL: {
        INTERNET_ASYNC_RESULT res;
        res.dwResult = (DWORD_PTR)h;
        res.dwError = 0;
        notify(h, INTERNET_STATUS_HANDLE_CREATED, &res, sizeof res);
        if (!e) e = do_exchange(h, 0, 0, 0, 1);
        request_complete(h, (DWORD_PTR)h, e);
        break;
    }
    case OP_READ:
        if (!e) e = op->flags & 1 ? map_error(hx_read(h->rq, op->buf, op->len, &n), h->rq) : read_full(h, op->buf, op->len, &n);
        if (op->out) *op->out = n;
        request_complete(h, e == 0, e);
        break;
    case OP_QUERY:
        if (!e) e = map_error(hx_available(h->rq, &n), h->rq);
        if (!e && op->out) *op->out = n;
        request_complete(h, e == 0, e);
        break;
    }
}

/* Queues an operation; returns FALSE with ERROR_IO_PENDING (the asynchronous answer), dropping the caller's reference. */
static BOOL post(ihandle *h, int kind, void *buf, DWORD len, DWORD *out, const void *data, DWORD data_len,
                 unsigned long long total, DWORD flags)
{
    hx_op *op = hx_alloc(sizeof *op + data_len);
    if (!op) return done(h, ERROR_NOT_ENOUGH_MEMORY);
    op->kind = kind;
    op->buf = buf;
    op->len = len;
    op->out = out;
    op->total = total;
    op->flags = flags;
    if (data_len) memcpy(op->data, data, data_len);
    if (!hx_worker_post(h->worker, op)) return done(h, HX_ERR_CANCELLED);
    return done(h, ERROR_IO_PENDING);
}

static BOOL send_common(ihandle *h, const char *headers, size_t headers_len, const void *body, DWORD len,
                        unsigned long long total, int receive)
{
    DWORD e;
    if (len && !body) return done(h, ERROR_INVALID_PARAMETER);
    if (headers && headers_len) {
        e = hx_add_headers(h->rq, headers, headers_len, HX_ADD | HX_REPLACE);
        if (e) return done(h, e);
    }
    apply_config(h);
    if (is_async(h)) return post(h, OP_SEND, 0, len, 0, body, len, total, receive ? 1 : 0);
    return done(h, do_exchange(h, body, len, total, receive));
}

DLLAPI BOOL WINAPI HttpSendRequestA(HINTERNET req, LPCSTR headers, DWORD headers_len, LPVOID optional, DWORD optional_len)
{
    ihandle *h = hget(req, T_REQUEST);
    if (!h) return FALSE;
    return send_common(h, headers, headers ? (headers_len == (DWORD)-1L ? strlen(headers) : headers_len) : 0, optional,
                       optional_len, optional_len, 1);
}

DLLAPI BOOL WINAPI HttpSendRequestW(HINTERNET req, LPCWSTR headers, DWORD headers_len, LPVOID optional, DWORD optional_len)
{
    ihandle *h = hget(req, T_REQUEST);
    char *text = 0;
    BOOL ok;
    DWORD err;
    if (!h) return FALSE;
    if (headers) text = hx_w2b(headers, headers_len == (DWORD)-1L ? wlen(headers) : headers_len);
    ok = send_common(h, text, text ? strlen(text) : 0, optional, optional_len, optional_len, 1);
    err = GetLastError();
    hx_free(text);
    SetLastError(err);
    return ok;
}

static BOOL send_ex(ihandle *h, const char *headers, size_t headers_len, const void *buf, DWORD len, DWORD total)
{
    return send_common(h, headers, headers_len, buf, len, total, 0);
}

DLLAPI BOOL WINAPI HttpSendRequestExA(HINTERNET req, LPINTERNET_BUFFERSA in, LPINTERNET_BUFFERSA out, DWORD flags,
                                      DWORD_PTR context)
{
    ihandle *h = hget(req, T_REQUEST);
    (void)out; (void)flags;
    if (!h) return FALSE;
    if (context) h->context = context;
    if (!in) return send_ex(h, 0, 0, 0, 0, 0);
    if (in->dwStructSize != sizeof *in) return done(h, ERROR_INVALID_PARAMETER);
    return send_ex(h, in->lpcszHeader, in->lpcszHeader ? (in->dwHeadersLength == (DWORD)-1L ? strlen(in->lpcszHeader) : in->dwHeadersLength) : 0,
                   in->lpvBuffer, in->dwBufferLength, in->dwBufferTotal);
}

DLLAPI BOOL WINAPI HttpSendRequestExW(HINTERNET req, LPINTERNET_BUFFERSW in, LPINTERNET_BUFFERSW out, DWORD flags,
                                      DWORD_PTR context)
{
    ihandle *h = hget(req, T_REQUEST);
    char *text = 0;
    BOOL ok;
    DWORD err;
    (void)out; (void)flags;
    if (!h) return FALSE;
    if (context) h->context = context;
    if (!in) return send_ex(h, 0, 0, 0, 0, 0);
    if (in->dwStructSize != sizeof *in) return done(h, ERROR_INVALID_PARAMETER);
    if (in->lpcszHeader)
        text = hx_w2b(in->lpcszHeader, in->dwHeadersLength == (DWORD)-1L ? wlen(in->lpcszHeader) : in->dwHeadersLength);
    ok = send_ex(h, text, text ? strlen(text) : 0, in->lpvBuffer, in->dwBufferLength, in->dwBufferTotal);
    err = GetLastError();
    hx_free(text);
    SetLastError(err);
    return ok;
}

static BOOL end_request(HINTERNET req, DWORD_PTR context)
{
    ihandle *h = hget(req, T_REQUEST);
    if (!h) return FALSE;
    if (context) h->context = context;
    if (is_async(h)) return post(h, OP_END, 0, 0, 0, 0, 0, 0, 0);
    return done(h, map_error(hx_receive(h->rq), h->rq));
}
DLLAPI BOOL WINAPI HttpEndRequestA(HINTERNET req, LPINTERNET_BUFFERSA out, DWORD flags, DWORD_PTR context)
{ (void)out; (void)flags; return end_request(req, context); }
DLLAPI BOOL WINAPI HttpEndRequestW(HINTERNET req, LPINTERNET_BUFFERSW out, DWORD flags, DWORD_PTR context)
{ (void)out; (void)flags; return end_request(req, context); }

DLLAPI BOOL WINAPI InternetWriteFile(HINTERNET req, LPCVOID buf, DWORD len, LPDWORD written)
{
    ihandle *h = hget(req, T_REQUEST);
    DWORD e, n = 0;
    if (!h) return FALSE;
    if (!written || (len && !buf)) return done(h, ERROR_INVALID_PARAMETER);
    e = map_error(hx_write(h->rq, buf, len, &n), h->rq);
    *written = n;
    return done(h, e);
}

DLLAPI BOOL WINAPI InternetReadFile(HINTERNET req, LPVOID buf, DWORD len, LPDWORD got)
{
    ihandle *h = hget(req, T_REQUEST);
    DWORD e, n = 0;
    if (!h) return FALSE;
    if (!got || (len && !buf)) return done(h, ERROR_INVALID_PARAMETER);
    *got = 0;
    if (is_async(h)) return post(h, OP_READ, buf, len, got, 0, 0, 0, 0);
    e = read_full(h, buf, len, &n);
    *got = n;
    return done(h, e);
}

static BOOL read_ex(HINTERNET req, void **buf, DWORD *len, DWORD flags, DWORD_PTR context)
{
    ihandle *h = hget(req, T_REQUEST);
    DWORD e, n = 0, want;
    const DWORD partial = (flags & IRF_NO_WAIT) != 0;          /* return what is there instead of filling the buffer */
    if (!h) return FALSE;
    if (context) h->context = context;
    want = *len;
    if (is_async(h)) return post(h, OP_READ, *buf, want, len, 0, 0, 0, partial);
    e = partial ? map_error(hx_read(h->rq, *buf, want, &n), h->rq) : read_full(h, *buf, want, &n);
    *len = n;
    return done(h, e);
}
DLLAPI BOOL WINAPI InternetReadFileExA(HINTERNET req, LPINTERNET_BUFFERSA out, DWORD flags, DWORD_PTR context)
{
    if (!out || out->dwStructSize != sizeof *out) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    return read_ex(req, &out->lpvBuffer, &out->dwBufferLength, flags, context);
}
DLLAPI BOOL WINAPI InternetReadFileExW(HINTERNET req, LPINTERNET_BUFFERSW out, DWORD flags, DWORD_PTR context)
{
    if (!out || out->dwStructSize != sizeof *out) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    return read_ex(req, &out->lpvBuffer, &out->dwBufferLength, flags, context);
}

DLLAPI BOOL WINAPI InternetQueryDataAvailable(HINTERNET req, LPDWORD available, DWORD flags, DWORD_PTR context)
{
    ihandle *h = hget(req, T_REQUEST);
    DWORD e, n = 0;
    (void)flags;
    if (!h) return FALSE;
    if (context) h->context = context;
    if (is_async(h)) return post(h, OP_QUERY, 0, 0, available, 0, 0, 0, 0);
    e = map_error(hx_available(h->rq, &n), h->rq);
    if (available) *available = n;
    return done(h, e);
}

DLLAPI DWORD WINAPI InternetSetFilePointer(HINTERNET req, LONG low, PVOID high, DWORD method, DWORD_PTR context)
{
    (void)req; (void)low; (void)high; (void)method; (void)context;
    SetLastError(ERROR_NOT_SUPPORTED);                        /* there is no URL cache to seek in */
    return INVALID_SET_FILE_POINTER;
}

/* ---------------------------------------------------------------- InternetOpen / Connect / OpenRequest / OpenUrl */
DLLAPI HINTERNET WINAPI InternetOpenA(LPCSTR agent, DWORD access, LPCSTR proxy, LPCSTR bypass, DWORD flags)
{ return do_open(agent, access, proxy, bypass, flags); }

DLLAPI HINTERNET WINAPI InternetOpenW(LPCWSTR agent, DWORD access, LPCWSTR proxy, LPCWSTR bypass, DWORD flags)
{
    char *a = agent ? hx_w2b(agent, (size_t)-1) : 0, *p = proxy ? hx_w2b(proxy, (size_t)-1) : 0,
         *b = bypass ? hx_w2b(bypass, (size_t)-1) : 0;
    HINTERNET h = do_open(a, access, p, b, flags);
    DWORD e = GetLastError();
    hx_free(a); hx_free(p); hx_free(b);
    SetLastError(e);
    return h;
}

DLLAPI HINTERNET WINAPI InternetConnectA(HINTERNET net, LPCSTR server, INTERNET_PORT port, LPCSTR user, LPCSTR pass,
                                         DWORD service, DWORD flags, DWORD_PTR context)
{ return do_connect(net, server, port, user, pass, service, flags, context); }

DLLAPI HINTERNET WINAPI InternetConnectW(HINTERNET net, LPCWSTR server, INTERNET_PORT port, LPCWSTR user, LPCWSTR pass,
                                         DWORD service, DWORD flags, DWORD_PTR context)
{
    char *s = hx_w2u(server, (size_t)-1), *u = hx_w2u(user, (size_t)-1), *p = hx_w2u(pass, (size_t)-1);
    HINTERNET h = do_connect(net, s, port, u, p, service, flags, context);
    DWORD e = GetLastError();
    hx_free(s); hx_free(u); hx_free(p);
    SetLastError(e);
    return h;
}

static HINTERNET open_request(HINTERNET conn, const char *verb, const char *target, const char *version, const char *referrer,
                              const char *accept, DWORD flags, DWORD_PTR context)
{
    ihandle *c = hget(conn, T_CONNECT), *r;
    if (!c) return 0;
    r = new_request(c, verb, target, version, referrer, accept, flags, context);
    hput(c);
    if (!r) return 0;
    notify(r, INTERNET_STATUS_HANDLE_CREATED, &r, sizeof r);
    SetLastError(0);
    return r;
}

DLLAPI HINTERNET WINAPI HttpOpenRequestA(HINTERNET conn, LPCSTR verb, LPCSTR object, LPCSTR version, LPCSTR referrer,
                                         LPCSTR *types, DWORD flags, DWORD_PTR context)
{
    hx_buf accept = { 0 };
    HINTERNET h;
    DWORD i, e;
    for (i = 0; types && types[i] && i < 32; ++i) { if (i) hb_str(&accept, ", "); hb_str(&accept, types[i]); }
    h = open_request(conn, verb, object, version, referrer, accept.p, flags, context);
    e = GetLastError();
    hb_free(&accept);
    SetLastError(e);
    return h;
}

DLLAPI HINTERNET WINAPI HttpOpenRequestW(HINTERNET conn, LPCWSTR verb, LPCWSTR object, LPCWSTR version, LPCWSTR referrer,
                                         LPCWSTR *types, DWORD flags, DWORD_PTR context)
{
    char *v = hx_w2b(verb, (size_t)-1), *o = hx_w2u(object, (size_t)-1), *ver = hx_w2b(version, (size_t)-1),
         *ref = hx_w2b(referrer, (size_t)-1);
    hx_buf accept = { 0 };
    HINTERNET h;
    DWORD i, e;
    for (i = 0; types && types[i] && i < 32; ++i) {
        char *t = hx_w2b(types[i], (size_t)-1);
        if (i) hb_str(&accept, ", ");
        if (t) hb_str(&accept, t);
        hx_free(t);
    }
    h = open_request(conn, v, o, ver, ref, accept.p, flags, context);
    e = GetLastError();
    hx_free(v); hx_free(o); hx_free(ver); hx_free(ref);
    hb_free(&accept);
    SetLastError(e);
    return h;
}

static HINTERNET open_url(HINTERNET net, const char *url, const char *headers, size_t headers_len, DWORD flags,
                          DWORD_PTR context)
{
    ihandle *s = hget(net, T_NET), *c = 0, *r = 0;
    hx_url u;
    hx_buf host = { 0 }, user = { 0 }, pass = { 0 }, target = { 0 };
    DWORD e = 0;
    int tls;
    if (!s) return 0;
    if (!url || !hx_split_url(url, &u)) { e = HX_ERR_INVALID_URL; goto fail; }
    if (u.scheme_len == 4 && hx_ieqn(url, "http", 4)) tls = 0;
    else if (u.scheme_len == 5 && hx_ieqn(url, "https", 5)) tls = 1;
    else { e = HX_ERR_UNRECOGNIZED_SCHEME; goto fail; }
    if (!u.host_len || u.host_len >= sizeof s->host) { e = HX_ERR_INVALID_URL; goto fail; }
    hb_add(&host, u.host, u.host_len);
    if (u.user_len) hb_add(&user, u.user, u.user_len);
    if (u.pass_len) hb_add(&pass, u.pass, u.pass_len);
    if (!u.path_len) hb_str(&target, "/");
    hb_add(&target, u.path, u.path_len);
    hb_add(&target, u.extra, u.extra_len);
    c = new_connect(s, hb_cstr(&host), (INTERNET_PORT)(u.has_port ? u.port : tls ? 443 : 80), user.p, pass.p, flags, context);
    if (!c) { e = ERROR_NOT_ENOUGH_MEMORY; goto fail; }
    c->internal = 1;
    c->callback = 0;                          /* the application never sees this handle */
    r = new_request(c, "GET", hb_cstr(&target), 0, 0, 0, tls ? flags | INTERNET_FLAG_SECURE : flags & ~(DWORD)INTERNET_FLAG_SECURE, context);
    if (!r) { e = GetLastError(); goto fail; }
    r->callback = s->callback;
    r->callback_wide = s->callback_wide;
    if (headers && headers_len) e = hx_add_headers(r->rq, headers, headers_len, HX_ADD | HX_REPLACE);
    if (e) goto fail;
    if (is_async(r)) {
        hx_op *op = hx_alloc(sizeof *op);
        if (!op) { e = ERROR_NOT_ENOUGH_MEMORY; goto fail; }
        op->kind = OP_OPENURL;
        if (!hx_worker_post(r->worker, op)) { e = HX_ERR_CANCELLED; goto fail; }
        e = ERROR_IO_PENDING;
    } else {
        notify(r, INTERNET_STATUS_HANDLE_CREATED, &r, sizeof r);
        e = do_exchange(r, 0, 0, 0, 1);
        if (e) goto fail;
    }
    hput(c);                                  /* r keeps its parent alive */
    hput(s);
    hb_free(&host); hb_free(&user); hb_free(&pass); hb_free(&target);
    SetLastError(e);
    return e ? 0 : (HINTERNET)r;
fail:
    if (r) { hx_obj_ref(&r->obj); close_one(r); hput(r); }
    if (c) { close_one(c); hput(c); }
    hput(s);
    hb_free(&host); hb_free(&user); hb_free(&pass); hb_free(&target);
    SetLastError(e);
    return 0;
}

DLLAPI HINTERNET WINAPI InternetOpenUrlA(HINTERNET net, LPCSTR url, LPCSTR headers, DWORD headers_len, DWORD flags,
                                         DWORD_PTR context)
{
    return open_url(net, url, headers, headers ? (headers_len == (DWORD)-1L ? strlen(headers) : headers_len) : 0, flags, context);
}

DLLAPI HINTERNET WINAPI InternetOpenUrlW(HINTERNET net, LPCWSTR url, LPCWSTR headers, DWORD headers_len, DWORD flags,
                                         DWORD_PTR context)
{
    char *u = hx_w2u(url, (size_t)-1),
         *h = headers ? hx_w2b(headers, headers_len == (DWORD)-1L ? wlen(headers) : headers_len) : 0;
    HINTERNET r = open_url(net, u, h, h ? strlen(h) : 0, flags, context);
    DWORD e = GetLastError();
    hx_free(u); hx_free(h);
    SetLastError(e);
    return r;
}

/* ---------------------------------------------------------------- headers */
static BOOL add_headers(HINTERNET req, const char *text, size_t len, DWORD mods)
{
    ihandle *h = hget(req, T_REQUEST);
    if (!h) return FALSE;
    if (!text) return done(h, ERROR_INVALID_PARAMETER);
    return done(h, hx_add_headers(h->rq, text, len, mods));
}
DLLAPI BOOL WINAPI HttpAddRequestHeadersA(HINTERNET req, LPCSTR headers, DWORD len, DWORD mods)
{
    return add_headers(req, headers, headers ? (len == (DWORD)-1L || !len ? strlen(headers) : len) : 0, mods);
}
DLLAPI BOOL WINAPI HttpAddRequestHeadersW(HINTERNET req, LPCWSTR headers, DWORD len, DWORD mods)
{
    char *t = headers ? hx_w2b(headers, len == (DWORD)-1L || !len ? wlen(headers) : len) : 0;
    BOOL ok = add_headers(req, t, t ? strlen(t) : 0, mods);
    DWORD e = GetLastError();
    hx_free(t);
    SetLastError(e);
    return ok;
}

static BOOL query_info(HINTERNET req, DWORD level, void *buf, DWORD *len, DWORD *index, int wide)
{
    ihandle *h = hget(req, T_REQUEST);
    char *name = 0;
    DWORD e;
    if (!h) return FALSE;
    if ((level & 0xffff) == HTTP_QUERY_CUSTOM) {              /* the header name is passed in the buffer */
        if (!buf) return done(h, ERROR_INVALID_PARAMETER);
        name = wide ? hx_w2b(buf, (size_t)-1) : hx_strdup(buf);
    }
    e = hx_query(h->rq, level, name, buf, len, index, wide);
    hx_free(name);
    return done(h, e);
}
DLLAPI BOOL WINAPI HttpQueryInfoA(HINTERNET req, DWORD level, LPVOID buf, LPDWORD len, LPDWORD index)
{ return query_info(req, level, buf, len, index, 0); }
DLLAPI BOOL WINAPI HttpQueryInfoW(HINTERNET req, DWORD level, LPVOID buf, LPDWORD len, LPDWORD index)
{ return query_info(req, level, buf, len, index, 1); }

/* ---------------------------------------------------------------- options */
static BOOL set_option(HINTERNET p, DWORD opt, LPVOID buf, DWORD len, int wide)
{
    ihandle *h = 0;
    DWORD v = 0, err = 0;
    if (opt == INTERNET_OPTION_END_BROWSER_SESSION) { hx_jar_clear(jar()); SetLastError(0); return TRUE; }
    if (opt == INTERNET_OPTION_SETTINGS_CHANGED || opt == INTERNET_OPTION_REFRESH || opt == OPT_SUPPRESS_BEHAVIOR ||
        (!p && (opt == INTERNET_OPTION_PER_CONNECTION_OPTION || opt == INTERNET_OPTION_PROXY))) { SetLastError(0); return TRUE; }
    if (!p) {                                  /* process-wide defaults are not kept */
        SetLastError(ERR_INCORRECT_TYPE);
        return FALSE;
    }
    h = hget(p, 0);
    if (!h) return FALSE;
    if (buf && len >= 4) memcpy(&v, buf, 4);
    switch (opt) {
    case INTERNET_OPTION_CONTEXT_VALUE:
        if (!buf || len < sizeof(DWORD_PTR)) err = ERROR_INVALID_PARAMETER;
        else memcpy(&h->context, buf, sizeof h->context);
        break;
    case INTERNET_OPTION_CALLBACK:
        if (!buf || len < sizeof h->callback) err = ERROR_INVALID_PARAMETER;
        else memcpy(&h->callback, buf, sizeof h->callback);
        break;
    case INTERNET_OPTION_CONNECT_TIMEOUT: h->t_connect = v; break;
    case INTERNET_OPTION_SEND_TIMEOUT:
    case INTERNET_OPTION_DATA_SEND_TIMEOUT: h->t_send = v; break;
    case INTERNET_OPTION_RECEIVE_TIMEOUT:
    case INTERNET_OPTION_DATA_RECEIVE_TIMEOUT: h->t_recv = v; break;
    case INTERNET_OPTION_CONNECT_RETRIES: h->retries = v; break;
    case INTERNET_OPTION_SECURITY_FLAGS: h->security = v; break;
    case OPT_HTTP_DECODING: h->decoding = v != 0; break;
    case INTERNET_OPTION_USERNAME:
    case INTERNET_OPTION_PASSWORD:
    case INTERNET_OPTION_USER_AGENT: {
        char *s = 0;
        char **dst;
        if (!buf) { err = ERROR_INVALID_PARAMETER; break; }
        if (wide) {
            size_t n = 0;
            while (n < len && ((const WCHAR *)buf)[n]) ++n;
            s = hx_w2u(buf, n);
        } else {
            size_t n = 0;
            while (n < len && ((const char *)buf)[n]) ++n;
            s = hx_strndup(buf, n);
        }
        if (opt == INTERNET_OPTION_USER_AGENT) dst = h->rq ? &h->rq->agent : &h->agent;
        else if (h->rq) { dst = opt == INTERNET_OPTION_USERNAME ? &h->rq->user : &h->rq->pass; h->rq->auth_on_challenge = 1; }
        else dst = opt == INTERNET_OPTION_USERNAME ? &h->user : &h->pass;
        hx_free(*dst);
        *dst = s;
        break;
    }
    case INTERNET_OPTION_MAX_CONNS_PER_SERVER:
    case INTERNET_OPTION_MAX_CONNS_PER_1_0_SERVER:
    case INTERNET_OPTION_IGNORE_OFFLINE:
    case INTERNET_OPTION_HTTP_VERSION:
    case INTERNET_OPTION_READ_BUFFER_SIZE:
    case INTERNET_OPTION_WRITE_BUFFER_SIZE:
        break;
    default:
        err = ERR_INVALID_OPTION;
        break;
    }
    if (!err && h->rq) apply_config(h);
    return done(h, err);
}
DLLAPI BOOL WINAPI InternetSetOptionA(HINTERNET p, DWORD opt, LPVOID buf, DWORD len) { return set_option(p, opt, buf, len, 0); }
DLLAPI BOOL WINAPI InternetSetOptionW(HINTERNET p, DWORD opt, LPVOID buf, DWORD len) { return set_option(p, opt, buf, len, 1); }

static BOOL query_option(HINTERNET p, DWORD opt, LPVOID buf, LPDWORD len, int wide)
{
    ihandle *h;
    DWORD v = 0;
    if (!len) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    h = hget(p, 0);
    if (!h) return FALSE;
    switch (opt) {
    case INTERNET_OPTION_CONTEXT_VALUE:
    case INTERNET_OPTION_PARENT_HANDLE: {
        void *pv = opt == INTERNET_OPTION_CONTEXT_VALUE ? (void *)h->context : (void *)h->obj.parent;
        if (!buf || *len < sizeof pv) { *len = sizeof pv; return done(h, ERROR_INSUFFICIENT_BUFFER); }
        memcpy(buf, &pv, sizeof pv);
        *len = sizeof pv;
        return done(h, 0);
    }
    case INTERNET_OPTION_URL: {
        hx_buf u = { 0 };
        DWORD need, e = 0;
        if (!h->rq) return done(h, ERR_INCORRECT_TYPE);
        hx_full_url(h->rq, &u);
        need = (DWORD)(u.n + 1) * (wide ? 2 : 1);
        if (!buf || *len < need) { *len = need; e = ERROR_INSUFFICIENT_BUFFER; }
        else {
            if (wide) { WCHAR *w = buf; size_t i; for (i = 0; i <= u.n; ++i) w[i] = (unsigned char)u.p[i]; }
            else memcpy(buf, u.p, u.n + 1);
            *len = (DWORD)u.n * (wide ? 2 : 1);
        }
        hb_free(&u);
        return done(h, e);
    }
    case INTERNET_OPTION_HANDLE_TYPE:
        v = h->obj.type == T_NET ? INTERNET_HANDLE_TYPE_INTERNET : h->obj.type == T_CONNECT ? INTERNET_HANDLE_TYPE_CONNECT_HTTP
                                                                                           : INTERNET_HANDLE_TYPE_HTTP_REQUEST;
        break;
    case INTERNET_OPTION_CONNECT_TIMEOUT: v = h->t_connect; break;
    case INTERNET_OPTION_SEND_TIMEOUT:
    case INTERNET_OPTION_DATA_SEND_TIMEOUT: v = h->t_send; break;
    case INTERNET_OPTION_RECEIVE_TIMEOUT:
    case INTERNET_OPTION_DATA_RECEIVE_TIMEOUT: v = h->t_recv; break;
    case INTERNET_OPTION_CONNECT_RETRIES: v = h->retries; break;
    case INTERNET_OPTION_REQUEST_FLAGS: v = 0; break;
    case INTERNET_OPTION_SECURITY_FLAGS:
        v = h->security;
        if (h->rq && h->rq->tls) v |= SECURITY_FLAG_SECURE | SECURITY_FLAG_STRENGTH_STRONG;
        break;
    case OPT_HTTP_DECODING: v = h->decoding; break;
    default: return done(h, ERR_INVALID_OPTION);
    }
    if (!buf || *len < 4) { *len = 4; return done(h, ERROR_INSUFFICIENT_BUFFER); }
    memcpy(buf, &v, 4);
    *len = 4;
    return done(h, 0);
}
DLLAPI BOOL WINAPI InternetQueryOptionA(HINTERNET p, DWORD opt, LPVOID buf, LPDWORD len) { return query_option(p, opt, buf, len, 0); }
DLLAPI BOOL WINAPI InternetQueryOptionW(HINTERNET p, DWORD opt, LPVOID buf, LPDWORD len) { return query_option(p, opt, buf, len, 1); }

static INTERNET_STATUS_CALLBACK set_callback(HINTERNET p, INTERNET_STATUS_CALLBACK cb, int wide)
{
    ihandle *h = hget(p, 0);
    INTERNET_STATUS_CALLBACK old;
    if (!h) return INTERNET_INVALID_STATUS_CALLBACK;
    old = h->callback;
    h->callback = cb;
    h->callback_wide = wide;
    done(h, 0);
    return old;
}
DLLAPI INTERNET_STATUS_CALLBACK WINAPI InternetSetStatusCallbackA(HINTERNET p, INTERNET_STATUS_CALLBACK cb) { return set_callback(p, cb, 0); }
DLLAPI INTERNET_STATUS_CALLBACK WINAPI InternetSetStatusCallbackW(HINTERNET p, INTERNET_STATUS_CALLBACK cb) { return set_callback(p, cb, 1); }
/* The unsuffixed name is an export of wininet.dll too (it is the ANSI one). */
DLLAPI INTERNET_STATUS_CALLBACK WINAPI InternetSetStatusCallback(HINTERNET p, INTERNET_STATUS_CALLBACK cb) { return set_callback(p, cb, 0); }

/* ---------------------------------------------------------------- connectivity */
DLLAPI DWORD WINAPI InternetAttemptConnect(DWORD reserved) { (void)reserved; return ERROR_SUCCESS; }
DLLAPI BOOL WINAPI InternetAutodial(DWORD flags, HWND parent) { (void)flags; (void)parent; return TRUE; }
DLLAPI BOOL WINAPI InternetAutodialHangup(DWORD reserved) { (void)reserved; return TRUE; }

/* "Connected" when an adapter has an IPv4 address (iphlpapi, loaded when asked). */
static BOOL connected(LPDWORD flags)
{
    typedef ULONG (WINAPI *get_fn)(void *, PULONG);
    HMODULE m = LoadLibraryW(L"iphlpapi.dll");
    get_fn get = m ? (get_fn)(void *)GetProcAddress(m, "GetAdaptersInfo") : 0;
    BOOL up = FALSE;
    ULONG n = 0;
    void *buf = 0;
    if (get && get(0, &n) == ERROR_BUFFER_OVERFLOW && n && (buf = hx_alloc(n)) != 0 && get(buf, &n) == ERROR_SUCCESS) {
        /* IP_ADAPTER_INFO: Next, ComboIndex, AdapterName[260], Description[132], AddressLength, Address[8], Index, Type,
         * DhcpEnabled, CurrentIpAddress, IpAddressList { Next, IpAddress[16], ... } */
        struct adapter { struct adapter *next; DWORD combo; char name[260], desc[132]; UINT alen; BYTE addr[8]; DWORD index; UINT type, dhcp;
                         void *current; struct { void *next; char ip[16]; char mask[16]; DWORD ctx; } list; } *a = buf;
        for (; a; a = a->next)
            if (a->list.ip[0] && strcmp(a->list.ip, "0.0.0.0")) up = TRUE;
    }
    hx_free(buf);
    if (m) FreeLibrary(m);
    if (flags) *flags = up ? INTERNET_CONNECTION_LAN : INTERNET_CONNECTION_OFFLINE;
    SetLastError(0);
    return up;
}
DLLAPI BOOL WINAPI InternetGetConnectedState(LPDWORD flags, DWORD reserved) { (void)reserved; return connected(flags); }
static BOOL connected_ex(LPDWORD flags, void *name, DWORD n, int wide)
{
    const BOOL up = connected(flags);
    if (name && n) {
        static const char lan[] = "LAN Connection";
        DWORD i;
        for (i = 0; i < n && i < sizeof lan; ++i) {
            if (wide) ((WCHAR *)name)[i] = (WCHAR)lan[i]; else ((char *)name)[i] = lan[i];
        }
        if (i == n) { if (wide) ((WCHAR *)name)[n - 1] = 0; else ((char *)name)[n - 1] = 0; }
    }
    return up;
}
DLLAPI BOOL WINAPI InternetGetConnectedStateExA(LPDWORD flags, LPSTR name, DWORD n, DWORD reserved) { (void)reserved; return connected_ex(flags, name, n, 0); }
DLLAPI BOOL WINAPI InternetGetConnectedStateExW(LPDWORD flags, LPWSTR name, DWORD n, DWORD reserved) { (void)reserved; return connected_ex(flags, name, n, 1); }
DLLAPI BOOL WINAPI InternetGetConnectedStateEx(LPDWORD flags, LPSTR name, DWORD n, DWORD reserved) { (void)reserved; return connected_ex(flags, name, n, 0); }

static BOOL check_connection(const char *url)
{
    hx_req *r = hx_alloc(sizeof *r);
    DWORD e;
    if (!r) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    hx_req_init(r);
    r->t.connect = 10000;
    e = url ? hx_set_url(r, url) : ERROR_INVALID_PARAMETER;    /* without a URL Windows tries a configured server */
    if (!e) e = hx_probe(r);
    hx_req_destroy(r);
    hx_free(r);
    SetLastError(e);
    return !e;
}
DLLAPI BOOL WINAPI InternetCheckConnectionA(LPCSTR url, DWORD flags, DWORD reserved) { (void)flags; (void)reserved; return check_connection(url); }
DLLAPI BOOL WINAPI InternetCheckConnectionW(LPCWSTR url, DWORD flags, DWORD reserved)
{
    char *u = hx_w2u(url, (size_t)-1);
    BOOL ok = check_connection(u);
    DWORD e = GetLastError();
    (void)flags; (void)reserved;
    hx_free(u);
    SetLastError(e);
    return ok;
}

DLLAPI BOOL WINAPI InternetGetLastResponseInfoA(LPDWORD err, LPSTR buf, LPDWORD len)
{
    if (!err || !len) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    *err = 0;                                  /* only FTP and Gopher servers send response text */
    if (buf && *len) buf[0] = 0;
    *len = 0;
    return TRUE;
}
DLLAPI BOOL WINAPI InternetGetLastResponseInfoW(LPDWORD err, LPWSTR buf, LPDWORD len)
{
    if (!err || !len) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    *err = 0;
    if (buf && *len) buf[0] = 0;
    *len = 0;
    return TRUE;
}

DLLAPI DWORD WINAPI InternetErrorDlg(HWND wnd, HINTERNET req, DWORD error, DWORD flags, LPVOID *data)
{
    (void)wnd; (void)req; (void)flags; (void)data;
    return error ? ERROR_CANCELLED : ERROR_SUCCESS;           /* no dialogs: the user cannot accept anything */
}

/* The persistent URL cache does not exist. */
DLLAPI BOOL WINAPI DeleteUrlCacheEntryA(LPCSTR url) { (void)url; SetLastError(ERROR_FILE_NOT_FOUND); return FALSE; }
DLLAPI BOOL WINAPI DeleteUrlCacheEntryW(LPCWSTR url) { (void)url; SetLastError(ERROR_FILE_NOT_FOUND); return FALSE; }
DLLAPI BOOL WINAPI DeleteUrlCacheEntry(LPCSTR url) { (void)url; SetLastError(ERROR_FILE_NOT_FOUND); return FALSE; }
DLLAPI BOOL WINAPI InternetFindNextFileA(HINTERNET f, LPVOID data) { (void)f; (void)data; SetLastError(ERROR_NO_MORE_FILES); return FALSE; }
DLLAPI BOOL WINAPI InternetFindNextFileW(HINTERNET f, LPVOID data) { (void)f; (void)data; SetLastError(ERROR_NO_MORE_FILES); return FALSE; }

/* ---------------------------------------------------------------- cookies */
static BOOL set_cookie(const char *url, const char *name, const char *data)
{
    hx_url u;
    hx_buf host = { 0 }, path = { 0 }, line = { 0 };
    if (!url || !data || !hx_split_url(url, &u) || !u.host_len) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    hb_add(&host, u.host, u.host_len);
    if (!u.path_len) hb_str(&path, "/"); else hb_add(&path, u.path, u.path_len);
    if (name && *name) { hb_str(&line, name); hb_str(&line, "="); }
    hb_str(&line, data);
    hx_jar_set(jar(), hb_cstr(&host), hb_cstr(&path), hb_cstr(&line));
    hb_free(&host); hb_free(&path); hb_free(&line);
    SetLastError(0);
    return TRUE;
}
DLLAPI BOOL WINAPI InternetSetCookieA(LPCSTR url, LPCSTR name, LPCSTR data) { return set_cookie(url, name, data); }
DLLAPI BOOL WINAPI InternetSetCookieW(LPCWSTR url, LPCWSTR name, LPCWSTR data)
{
    char *u = hx_w2u(url, (size_t)-1), *n = hx_w2b(name, (size_t)-1), *d = hx_w2b(data, (size_t)-1);
    BOOL ok = set_cookie(u, n, d);
    DWORD e = GetLastError();
    hx_free(u); hx_free(n); hx_free(d);
    SetLastError(e);
    return ok;
}

/* *size in characters, terminator included when it says how much is needed. */
static BOOL get_cookie(const char *url, void *data, DWORD *size, int wide)
{
    hx_url u;
    hx_buf host = { 0 }, path = { 0 }, out = { 0 };
    DWORD e = 0;
    if (!url || !size || !hx_split_url(url, &u) || !u.host_len) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    hb_add(&host, u.host, u.host_len);
    if (!u.path_len) hb_str(&path, "/"); else hb_add(&path, u.path, u.path_len);
    hx_jar_get(jar(), hb_cstr(&host), hb_cstr(&path), u.scheme_len == 5, &out);
    if (!out.n) e = ERROR_NO_MORE_ITEMS;
    else if (!data) *size = (DWORD)out.n + 1;
    else if (*size < out.n + 1) { *size = (DWORD)out.n + 1; e = ERROR_INSUFFICIENT_BUFFER; }
    else {
        if (wide) { size_t i; for (i = 0; i <= out.n; ++i) ((WCHAR *)data)[i] = (unsigned char)out.p[i]; }
        else memcpy(data, out.p, out.n + 1);
        *size = (DWORD)out.n;
    }
    hb_free(&host); hb_free(&path); hb_free(&out);
    SetLastError(e);
    return !e;
}
DLLAPI BOOL WINAPI InternetGetCookieA(LPCSTR url, LPCSTR name, LPSTR data, LPDWORD size) { (void)name; return get_cookie(url, data, size, 0); }
DLLAPI BOOL WINAPI InternetGetCookieW(LPCWSTR url, LPCWSTR name, LPWSTR data, LPDWORD size)
{
    char *u = hx_w2u(url, (size_t)-1);
    BOOL ok = get_cookie(u, data, size, 1);
    DWORD e = GetLastError();
    (void)name;
    hx_free(u);
    SetLastError(e);
    return ok;
}
DLLAPI BOOL WINAPI InternetGetCookieExA(LPCSTR url, LPCSTR name, LPSTR data, LPDWORD size, DWORD flags, LPVOID reserved)
{ (void)flags; (void)reserved; return InternetGetCookieA(url, name, data, size); }
DLLAPI BOOL WINAPI InternetGetCookieExW(LPCWSTR url, LPCWSTR name, LPWSTR data, LPDWORD size, DWORD flags, LPVOID reserved)
{ (void)flags; (void)reserved; return InternetGetCookieW(url, name, data, size); }
DLLAPI DWORD WINAPI InternetSetCookieExA(LPCSTR url, LPCSTR name, LPCSTR data, DWORD flags, DWORD_PTR reserved)
{ (void)flags; (void)reserved; return set_cookie(url, name, data) ? COOKIE_STATE_ACCEPT : 0; }
DLLAPI DWORD WINAPI InternetSetCookieExW(LPCWSTR url, LPCWSTR name, LPCWSTR data, DWORD flags, DWORD_PTR reserved)
{ (void)flags; (void)reserved; return InternetSetCookieW(url, name, data) ? COOKIE_STATE_ACCEPT : 0; }

/* ---------------------------------------------------------------- dates */
static const char *const DAY[] = { "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
static const char *const MON[] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };

static void add_padded(hx_buf *b, unsigned v, int digits)
{
    char d[4];
    int i;
    for (i = digits - 1; i >= 0; --i) { d[i] = (char)('0' + v % 10); v /= 10; }
    hb_add(b, d, (size_t)digits);
}

static BOOL format_time(const SYSTEMTIME *t, DWORD format, hx_buf *b)
{
    if (!t || format != INTERNET_RFC1123_FORMAT || t->wDayOfWeek > 6 || t->wMonth < 1 || t->wMonth > 12) return FALSE;
    hb_str(b, DAY[t->wDayOfWeek]); hb_str(b, ", "); add_padded(b, t->wDay, 2); hb_str(b, " "); hb_str(b, MON[t->wMonth - 1]);
    hb_str(b, " "); add_padded(b, t->wYear, 4); hb_str(b, " "); add_padded(b, t->wHour, 2); hb_str(b, ":");
    add_padded(b, t->wMinute, 2); hb_str(b, ":"); add_padded(b, t->wSecond, 2); hb_str(b, " GMT");
    return !b->oom;
}
DLLAPI BOOL WINAPI InternetTimeFromSystemTimeA(const SYSTEMTIME *t, DWORD format, LPSTR out, DWORD size)
{
    hx_buf b = { 0 };
    DWORD e = 0;
    if (!out || !format_time(t, format, &b)) e = ERROR_INVALID_PARAMETER;
    else if (size < b.n + 1) e = ERROR_INSUFFICIENT_BUFFER;
    else memcpy(out, b.p, b.n + 1);
    hb_free(&b);
    SetLastError(e);
    return !e;
}
DLLAPI BOOL WINAPI InternetTimeFromSystemTimeW(const SYSTEMTIME *t, DWORD format, LPWSTR out, DWORD size)
{
    hx_buf b = { 0 };
    DWORD e = 0;
    size_t i;
    if (!out || !format_time(t, format, &b)) e = ERROR_INVALID_PARAMETER;
    else if (size < (b.n + 1) * 2) e = ERROR_INSUFFICIENT_BUFFER;
    else for (i = 0; i <= b.n; ++i) out[i] = (unsigned char)b.p[i];
    hb_free(&b);
    SetLastError(e);
    return !e;
}
DLLAPI BOOL WINAPI InternetTimeFromSystemTime(const SYSTEMTIME *t, DWORD format, LPSTR out, DWORD size)
{ return InternetTimeFromSystemTimeA(t, format, out, size); }
DLLAPI BOOL WINAPI InternetTimeToSystemTimeA(LPCSTR s, SYSTEMTIME *t, DWORD reserved)
{
    if (!s || !t || reserved || !hx_parse_date(s, t)) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
DLLAPI BOOL WINAPI InternetTimeToSystemTimeW(LPCWSTR s, SYSTEMTIME *t, DWORD reserved)
{
    char *a = hx_w2b(s, (size_t)-1);
    BOOL ok = InternetTimeToSystemTimeA(a, t, reserved);
    hx_free(a);
    return ok;
}
DLLAPI BOOL WINAPI InternetTimeToSystemTime(LPCSTR s, SYSTEMTIME *t, DWORD reserved) { return InternetTimeToSystemTimeA(s, t, reserved); }
