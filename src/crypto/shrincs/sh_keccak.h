/* Portable Keccak-256 (the Ethereum variant: pad 0x01) with a copyable state,
 * for ETHSHRINCS. Same code on the host test harness and on the device. */
#pragma once
#include <stddef.h>
#include <stdint.h>

#define SH_KECCAK_RATE 136

typedef struct {
    uint64_t a[25];
    uint32_t pos; /* bytes absorbed in the current block */
} sh_keccak_t;

void sh_keccak_init(sh_keccak_t *s);
void sh_keccak_update(sh_keccak_t *s, const uint8_t *d, size_t n);
void sh_keccak_final(sh_keccak_t *s, uint8_t out[32]);
