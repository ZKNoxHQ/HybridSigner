/* Host shim of the few Ledger cx_* calls hss_core.c uses, on the portable
 * SHA-256 of ledger-shrincs (src/shrincs/sh_sha256.c). Test harness only. */
#pragma once
#include <stddef.h>
#include <stdint.h>
#include "sh_sha256.h"
typedef int cx_err_t;
#define CX_LAST 1
typedef struct { sh_sha256_t s; } cx_sha256_t;
typedef cx_sha256_t cx_hash_t;
static inline cx_err_t cx_sha256_init_no_throw(cx_sha256_t *c) { sh_sha256_init(&c->s); return 0; }
static inline cx_err_t cx_hash_no_throw(cx_hash_t *c, int flags, const uint8_t *in, size_t len, uint8_t *out, size_t outlen) {
    (void) outlen;
    if (len) sh_sha256_update(&c->s, in, len);
    if (flags & CX_LAST) sh_sha256_final(&c->s, out);
    return 0;
}
static inline void cx_hash_sha256(const uint8_t *in, size_t len, uint8_t *out, size_t outlen) {
    (void) outlen;
    sh_sha256_t s; sh_sha256_init(&s); sh_sha256_update(&s, in, len); sh_sha256_final(&s, out);
}
