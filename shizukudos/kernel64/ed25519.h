/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef K64_ED25519_H
#define K64_ED25519_H
#include <stddef.h>
#include <stdint.h>
#define SHZ_ED25519_MESSAGE_MAX 256u
/* 0 when `signature` is a valid Ed25519 signature of `message` under the public key, -1 otherwise. */
int shz_ed25519_verify(const uint8_t signature[64], const uint8_t *message, size_t length, const uint8_t key[32]);
#endif
