/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef SHZ_AUTH_ABI_H
#define SHZ_AUTH_ABI_H
#include <stdint.h>
#include "../accounts/account.h"
#define SHZ_AUTH_VERSION 1u
#define SHZ_AUTH_QUERY 0x200u
#define SHZ_AUTH_REGISTER 0x201u
#define SHZ_AUTH_LOGIN_LAUNCH 0x202u
#define SHZ_AUTH_ELEVATE_LAUNCH 0x203u
#define SHZ_AUTH_SANDBOX_LAUNCH 0x204u
#define SHZ_AUTH_LOCK 0x207u             /* lock the caller's signed-in session: output = shz_auth_reply */
#define SHZ_AUTH_UNLOCK 0x208u           /* input = shz_auth_secret (current); lock screen process only */
#define SHZ_AUTH_PASSWORD 0x209u         /* input = shz_auth_secret (current and next): the caller's own password */
#define SHZ_AUTH_LOGOFF 0x20au           /* end the caller's signed-in session; the sign-in screen comes back */
#define SHZ_AUTH_USERS 0x20bu            /* output = shz_auth_users */
#define SHZ_AUTH_USER_ADD 0x20cu         /* input = shz_auth_manage: a standard account, with an administrator's password */
#define SHZ_AUTH_USER_REMOVE 0x20du      /* input = shz_auth_manage (user only); the account's files stay on disk */
#define SHZ_AUTH_EVENTS 0x20eu           /* output = shz_auth_events: what happened since boot (the caller's own;
                                          * an administrator sees every account's) */
#define SHZ_AUTH_USER_LIMIT 16u
#define SHZ_EVENT_CRASH 1u               /* a program ended by an unhandled exception: code, address, name */
#define SHZ_EVENT_SIGNED_IN 2u
#define SHZ_EVENT_SIGN_IN_FAILED 3u      /* name = the account tried */
#define SHZ_EVENT_SIGNED_OUT 4u
#define SHZ_EVENT_LOCKED 5u
#define SHZ_EVENT_UNLOCKED 6u
#define SHZ_EVENT_UNLOCK_FAILED 7u
#define SHZ_EVENT_PASSWORD_CHANGED 8u
#define SHZ_EVENT_ACCOUNT_ADDED 9u       /* name = the new account */
#define SHZ_EVENT_ACCOUNT_REMOVED 10u
#define SHZ_EVENT_LIMIT 64u
#define SHZ_AUTH_VOLATILE 1u
typedef struct {uint32_t version,roles,password_bytes,reserved;char user[32];uint8_t password[128];char image[260],command[512];} shz_auth_request;
typedef struct {uint32_t version,flags,accounts,reserved;shz_subject subject;uint64_t child_pid;} shz_auth_reply;
typedef struct {uint32_t version,current_bytes,next_bytes,reserved;uint8_t current[128],next[128];} shz_auth_secret;
typedef struct {
    uint32_t version,count,current_uid,owner_uid;            /* owner: the first account, which stays */
    struct {uint32_t uid,roles;char name[32];} user[SHZ_AUTH_USER_LIMIT];
} shz_auth_users;
typedef struct {
    uint32_t version,admin_bytes,password_bytes,reserved;
    char admin[32];uint8_t admin_password[128];              /* an administrator account and its password */
    char user[32];uint8_t password[128];                     /* the account to add or remove */
} shz_auth_manage;
typedef struct {
    unsigned long long seq;              /* grows by one per event */
    unsigned long long age_ms;           /* how long before this call it happened */
    unsigned int kind, uid, code, pid;
    unsigned long long address;
    char name[32];
} shz_auth_event;
typedef struct {
    unsigned int version, count;
    unsigned long long last_seq;
    shz_auth_event event[SHZ_EVENT_LIMIT];   /* oldest first */
} shz_auth_events;
#endif
