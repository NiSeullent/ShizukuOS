/* SPDX-License-Identifier: GPL-2.0-only
 * The HTTP/1.1 client engine shared by winhttp.dll and wininet.dll. Each DLL compiles its own copy (wininet/engine.c includes
 * shzhttp.c), so it has its own connection pool and cookie store, as the two Windows DLLs do. This header includes neither
 * winhttp.h nor wininet.h (they define the same names differently); error, status and flag numbers below are the WinHTTP
 * ones, which wininet shares for errors (ERROR_INTERNET_* == ERROR_WINHTTP_* for these). */
#ifndef SHZHTTP_H
#define SHZHTTP_H
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <string.h>

#define HX_OK 0
#define HX_ERR_OUT_OF_HANDLES 12001
#define HX_ERR_TIMEOUT 12002
#define HX_ERR_INTERNAL 12004
#define HX_ERR_INVALID_URL 12005
#define HX_ERR_UNRECOGNIZED_SCHEME 12006
#define HX_ERR_NAME_NOT_RESOLVED 12007
#define HX_ERR_CANCELLED 12017
#define HX_ERR_HANDLE_STATE 12019
#define HX_ERR_CANNOT_CONNECT 12029
#define HX_ERR_CONNECTION 12030
#define HX_ERR_HEADER_NOT_FOUND 12150
#define HX_ERR_BAD_RESPONSE 12152
#define HX_ERR_REDIRECT_FAILED 12156
#define HX_ERR_SECURE_CHANNEL 12157
#define HX_ERR_SECURE_FAILURE 12175

/* notification codes (WINHTTP_CALLBACK_STATUS_*) */
#define HX_ST_RESOLVING 0x00000001
#define HX_ST_RESOLVED 0x00000002
#define HX_ST_CONNECTING 0x00000004
#define HX_ST_CONNECTED 0x00000008
#define HX_ST_SENDING 0x00000010
#define HX_ST_SENT 0x00000020
#define HX_ST_RECEIVING 0x00000040
#define HX_ST_RECEIVED 0x00000080
#define HX_ST_CLOSING 0x00000100
#define HX_ST_CLOSED 0x00000200
#define HX_ST_REDIRECT 0x00004000
#define HX_ST_SECURE_FAILURE 0x00010000

/* WINHTTP_CALLBACK_STATUS_FLAG_* (secure failure detail) */
#define HX_SEC_INVALID_CERT 0x00000002
#define HX_SEC_CERT_REVOKED 0x00000004
#define HX_SEC_INVALID_CA 0x00000008
#define HX_SEC_CN_INVALID 0x00000010
#define HX_SEC_DATE_INVALID 0x00000020
#define HX_SEC_CHANNEL_ERROR 0x80000000u

/* certificate errors the caller asked to ignore (SECURITY_FLAG_IGNORE_* values) */
#define HX_IGN_UNKNOWN_CA 0x00000100
#define HX_IGN_CN 0x00001000
#define HX_IGN_DATE 0x00002000
#define HX_IGN_ALL (HX_IGN_UNKNOWN_CA | HX_IGN_CN | HX_IGN_DATE)

#define HX_DEC_GZIP 1
#define HX_DEC_DEFLATE 2

#define HX_REDIRECT_NEVER 0
#define HX_REDIRECT_NO_HTTPS_TO_HTTP 1
#define HX_REDIRECT_ALWAYS 2

/* AddRequestHeaders modifiers (WINHTTP_ADDREQ_FLAG_* == HTTP_ADDREQ_FLAG_*) */
#define HX_ADD_IF_NEW 0x10000000u
#define HX_ADD 0x20000000u
#define HX_COALESCE_COMMA 0x40000000u
#define HX_COALESCE_SEMI 0x01000000u
#define HX_REPLACE 0x80000000u

/* header query level flags (WINHTTP_QUERY_FLAG_* == HTTP_QUERY_FLAG_*) */
#define HX_Q_REQUEST 0x80000000u
#define HX_Q_SYSTEMTIME 0x40000000u
#define HX_Q_NUMBER 0x20000000u
#define HX_Q_NUMBER64 0x08000000u
#define HX_Q_VERSION 18
#define HX_Q_STATUS_CODE 19
#define HX_Q_STATUS_TEXT 20
#define HX_Q_RAW 21
#define HX_Q_RAW_CRLF 22
#define HX_Q_METHOD 45
#define HX_Q_CUSTOM 65535

#define HX_TO_END 0xffffffffffffffffull

/* ---- growable byte string (always NUL terminated when non-empty) ---- */
typedef struct { char *p; size_t n, cap; int oom; } hx_buf;

void *hx_alloc(size_t n);                    /* zeroed */
void hx_free(void *p);
char *hx_strndup(const char *s, size_t n);
char *hx_strdup(const char *s);
void hb_add(hx_buf *b, const void *d, size_t n);
void hb_str(hx_buf *b, const char *s);
void hb_uint(hx_buf *b, unsigned long long v);
void hb_reset(hx_buf *b);
void hb_free(hx_buf *b);
const char *hb_cstr(const hx_buf *b);
int hx_ieq(const char *a, const char *b);
int hx_ieqn(const char *a, const char *b, size_t n);
const char *hx_ifind(const char *hay, const char *needle);
char *hx_w2u(const WCHAR *s, size_t n);      /* UTF-8; n == (size_t)-1 -> NUL terminated */
char *hx_w2b(const WCHAR *s, size_t n);      /* Latin-1 header bytes (characters above U+00FF become '?') */
WCHAR *hx_b2w(const char *s, size_t n);      /* Latin-1 -> UTF-16 */

/* ---- URL ---- */
typedef struct {
    const char *scheme, *user, *pass, *host, *path, *extra;
    size_t scheme_len, user_len, pass_len, host_len, path_len, extra_len;
    int port, has_port;
} hx_url;
int hx_split_url(const char *url, hx_url *u);            /* "scheme://[user[:pass]@]host[:port][/path][?q][#f]"; 0 = bad */
char *hx_resolve_url(const char *base, const char *ref);  /* RFC 3986 reference resolution (for Location) */

/* ---- cookies ---- */
typedef struct hx_jar hx_jar;
hx_jar *hx_jar_new(void);
void hx_jar_free(hx_jar *j);
void hx_jar_clear(hx_jar *j);
void hx_jar_set(hx_jar *j, const char *host, const char *path, const char *cookie);   /* a Set-Cookie value */
void hx_jar_get(hx_jar *j, const char *host, const char *path, int secure, hx_buf *out);

/* ---- TLS (Schannel through secur32.dll, loaded on first use) ---- */
typedef struct hx_tls hx_tls;
typedef struct {
    void *ctx;
    DWORD (*send)(void *ctx, const void *d, DWORD n);                  /* sends everything or fails */
    DWORD (*recv)(void *ctx, void *d, DWORD cap, DWORD *got);          /* *got == 0: the peer closed */
} hx_io;
DWORD hx_tls_connect(const hx_io *io, const char *host, int manual_validation, hx_tls **out, DWORD *secure_flags);
DWORD hx_tls_write(hx_tls *t, const hx_io *io, const void *d, DWORD n);
DWORD hx_tls_read(hx_tls *t, const hx_io *io, void *d, DWORD cap, DWORD *got);
DWORD hx_tls_pending(const hx_tls *t);
void hx_tls_free(hx_tls *t);

/* ---- inflate (vendored LodePNG) ---- */
int hx_inflate(const unsigned char *in, size_t n, int gzip, unsigned char **out, size_t *outlen);   /* 0 = ok; hx_free out */

/* ---- request ---- */
typedef struct hx_header { struct hx_header *next; char *name, *value; } hx_header;
typedef struct hx_conn hx_conn;
typedef struct { int connect, send, recv; } hx_timeouts;          /* milliseconds; <= 0: no limit */

typedef struct hx_req {
    /* configuration */
    char verb[32];
    int tls;
    char host[256];
    unsigned short port;
    hx_buf path;                              /* begins with '/', includes the query */
    hx_header *headers;                       /* added by the application */
    char *agent;
    char *proxy_host;
    unsigned short proxy_port;
    DWORD ignore;                             /* HX_IGN_* */
    DWORD decompress;                         /* HX_DEC_* */
    int redirect_policy, max_redirects;
    hx_jar *jar;
    int no_cookies, no_keepalive, http10;
    char *user, *pass;                        /* Basic credentials */
    int auth_on_challenge;                    /* send them only after a 401 (wininet) */
    hx_timeouts t;
    volatile LONG cancel;
    void (*notify)(void *ctx, DWORD status, const void *info, DWORD len);   /* info strings are NUL-terminated Latin-1 */
    void *notify_ctx;

    /* exchange state */
    hx_conn *conn;
    int reused;
    unsigned long long body_total, body_sent;
    hx_buf body;                              /* request body kept for re-sending (redirect, authentication) */
    int body_replayable, has_length;
    int sent, have_response, redirects, auth_sent;
    hx_buf req_head;                          /* request line + headers as last sent */

    /* response */
    int status, minor;
    hx_buf resp_head;                         /* status line + headers, CRLF separated, empty line at the end */
    int framing, chunk_state, body_done, keep;
    unsigned long long remaining;
    char *peek;
    DWORD peek_off, peek_len;
    int dec_wanted, dec_ready;
    unsigned char *dec;
    size_t dec_len, dec_off;
    DWORD secure_flags;
} hx_req;

void hx_req_init(hx_req *r);
void hx_req_destroy(hx_req *r);
DWORD hx_set_url(hx_req *r, const char *url);                              /* scheme, host, port, path */
void hx_full_url(const hx_req *r, hx_buf *out);
DWORD hx_add_headers(hx_req *r, const char *text, size_t len, DWORD mods);
DWORD hx_probe(hx_req *r);                               /* connect (and handshake), then close */
const char *hx_find_header(const hx_req *r, const char *name);
DWORD hx_send(hx_req *r, const void *data, DWORD len, unsigned long long total);
DWORD hx_write(hx_req *r, const void *data, DWORD len, DWORD *written);
DWORD hx_receive(hx_req *r);
DWORD hx_read(hx_req *r, void *buf, DWORD len, DWORD *got);                /* *got == 0: end of the body */
DWORD hx_available(hx_req *r, DWORD *avail);
/* Returns HX_OK, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER, HX_ERR_HEADER_NOT_FOUND or HX_ERR_HANDLE_STATE.
 * *len: in bytes; out: bytes written without the terminator, or the size needed. custom: header name for HX_Q_CUSTOM. */
DWORD hx_query(hx_req *r, DWORD level, const char *custom, void *buf, DWORD *len, DWORD *index, int wide);
int hx_parse_date(const char *s, SYSTEMTIME *t);

/* ---- reference-counted handles ---- */
typedef struct hx_obj {
    struct hx_obj *next, *parent;
    DWORD type;
    LONG refs;
    void (*destroy)(struct hx_obj *o);        /* last reference gone */
} hx_obj;
void hx_obj_add(hx_obj *o, DWORD type, hx_obj *parent, void (*destroy)(hx_obj *o));
hx_obj *hx_obj_get(const void *handle);       /* live handle -> one more reference, else NULL */
int hx_obj_unlist(hx_obj *o);                 /* the handle becomes invalid; returns 0 if it already was */
hx_obj *hx_obj_child(const hx_obj *parent);   /* any live child, with a reference */
void hx_obj_ref(hx_obj *o);
void hx_obj_put(hx_obj *o);

/* ---- one worker thread per asynchronous request ---- */
typedef struct hx_op {
    struct hx_op *next;
    int kind;
    void *buf;
    DWORD len;
    DWORD *out;
    DWORD_PTR context;
    DWORD flags;
    unsigned long long total;
    unsigned char data[];                     /* private copy of the request data */
} hx_op;
typedef struct hx_worker hx_worker;
/* The worker thread calls run() for each posted op, and closed() exactly once after hx_worker_close(); the owner keeps a
 * reference for the thread until closed() and frees the worker (hx_worker_free) when the owner itself is destroyed. */
hx_worker *hx_worker_new(void *owner, void (*run)(void *owner, hx_op *op, int cancelled), void (*closed)(void *owner));
BOOL hx_worker_post(hx_worker *w, hx_op *op);    /* takes op (freed with hx_free); FALSE: closing or no thread */
void hx_worker_close(hx_worker *w);              /* pending ops run cancelled, then closed(owner) */
void hx_worker_free(hx_worker *w);
#endif
