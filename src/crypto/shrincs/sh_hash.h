/* The hash of a SHRINCS key: SHA-256 (SHRINCS, draft BIP-363) or Keccak-256
 * (ETHSHRINCS, the same scheme with Keccak-256 for the EVM). */
#pragma once
#include <stddef.h>
#include <stdint.h>
#include "sh_sha256.h"
#include "sh_keccak.h"

#define SH_ALG_SHA256 0
#define SH_ALG_KECCAK 1

typedef struct {
    uint8_t alg;
    union {
        sh_sha256_t sha;
        sh_keccak_t kec;
    } u;
} sh_hash_t;

static inline void sh_hash_init(sh_hash_t *s, uint8_t alg) {
    s->alg = alg;
    if (alg == SH_ALG_KECCAK) sh_keccak_init(&s->u.kec);
    else sh_sha256_init(&s->u.sha);
}
static inline void sh_hash_update(sh_hash_t *s, const uint8_t *d, size_t n) {
    if (s->alg == SH_ALG_KECCAK) sh_keccak_update(&s->u.kec, d, n);
    else sh_sha256_update(&s->u.sha, d, n);
}
static inline void sh_hash_final(sh_hash_t *s, uint8_t out[32]) {
    if (s->alg == SH_ALG_KECCAK) sh_keccak_final(&s->u.kec, out);
    else sh_sha256_final(&s->u.sha, out);
}
/* HMAC block size */
static inline size_t sh_hash_block(uint8_t alg) {
    return alg == SH_ALG_KECCAK ? 136 : 64;
}
