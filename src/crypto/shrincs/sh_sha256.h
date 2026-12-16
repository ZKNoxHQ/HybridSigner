/* Portable SHA-256 with a copyable state (midstate reuse). Same code on the
 * host test harness and on the device: no syscall, no allocation. */
#pragma once
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t h[8];
    uint8_t buf[64];
    uint32_t blen;    /* bytes in buf */
    uint64_t total;   /* bytes absorbed */
} sh_sha256_t;

void sh_sha256_init(sh_sha256_t *s);
void sh_sha256_update(sh_sha256_t *s, const uint8_t *d, size_t n);
void sh_sha256_final(sh_sha256_t *s, uint8_t out[32]);
void sh_sha256(const uint8_t *d, size_t n, uint8_t out[32]);
