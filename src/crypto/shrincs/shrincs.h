/* SHRINCS / ETHSHRINCS signer core (draft BIP-363 "SHRINCS", shrincs-bip v0.2.0 as verified
 * by ZKNoxHQ/ethshrincs): key generation, stateful (FXMSS / WOTS+C) and
 * stateless (SLH-DSA n=16, k=10, a=13, d=5, h'=9, w=16) signing.
 * Portable C99, no allocation, bounded stack (no recursion). */
#pragma once
#include <stddef.h>
#include <stdint.h>
#include "sh_hash.h"

#define SHRINCS_PK_SIZE 48
#define SHRINCS_SL_SIG_SIZE 5777
#define SHRINCS_FXMSS_HEIGHT 255
#define SHRINCS_SHAPE_UNBALANCED 0
#define SHRINCS_SHAPE_BALANCED 1
/* Unbalanced depth cap: leaf-index width ceil(min(depth, 32) / 8) is the same
 * for shrincs-bip v0.2.0 (64-bit cap, the ethshrincs contract) and later
 * revisions (32-bit cap) only up to 32. */
#define SHRINCS_UXMSS_MAX_DEPTH 32
/* Balanced trees are re-hashed in full at every signature: 2^depth leaves. */
#define SHRINCS_BXMSS_MAX_DEPTH 12
#define SHRINCS_SF_SIG_SIZE(p) (1u + 16u + (((p) < 32 ? (p) : 32) + 7u) / 8u + 2u + 512u + 16u * (p))
#define SHRINCS_SF_SIG_MAX SHRINCS_SF_SIG_SIZE(SHRINCS_UXMSS_MAX_DEPTH)

typedef struct {
    uint8_t sk_seed[16];
    uint8_t sk_prf[16];
    uint8_t pk_seed[16];
    uint8_t sl_root[16];
    uint8_t sf_root[16];
    uint8_t shape;
    uint8_t depth;
    uint8_t alg;     /* SH_ALG_SHA256 (SHRINCS) or SH_ALG_KECCAK (ETHSHRINCS) */
    sh_hash_t mid;   /* hash state after the tweaked-hash prefix: pk_seed || 0^48 (SHA-256), pk_seed (Keccak) */
} shrincs_key_t;

/* seed = sk_seed || sk_prf || pk_seed. Returns 0 on a structure the signer does not support. */
int shrincs_key_init(shrincs_key_t *k, const uint8_t seed[48], uint8_t shape, uint8_t depth);
/* Same with the hash: SH_ALG_SHA256 (SHRINCS) or SH_ALG_KECCAK (ETHSHRINCS: every SHA-256 replaced by
 * Keccak-256, no 48-byte pad in the tweaked hash, HMAC-Keccak-256 with its 136-byte block). */
int shrincs_key_init_alg(shrincs_key_t *k, const uint8_t seed[48], uint8_t shape, uint8_t depth, uint8_t alg);
/* Expensive parts of key generation (sl_root: 512 WOTS-TW keys, ~287k hashes). */
void shrincs_compute_sl_root(shrincs_key_t *k);
void shrincs_compute_sf_root(shrincs_key_t *k);
void shrincs_public_key(const shrincs_key_t *k, uint8_t pk[48]);

/* Number of stateful signatures of the tree. */
uint32_t shrincs_sf_capacity(uint8_t shape, uint8_t depth);
/* Leaf of the ctr-th stateful signature: returns 0 when ctr is past the tree. */
int shrincs_leaf_select(uint8_t shape, uint8_t depth, uint32_t ctr, uint32_t *index, uint8_t *height);

/* Stateful signature with counter ctr (sl_root and sf_root must be set).
 * Returns its length, 0 on error. out: SHRINCS_SF_SIG_MAX bytes (or more for balanced). */
size_t shrincs_sign_sf(const shrincs_key_t *k, uint32_t ctr, const uint8_t *msg, size_t mlen,
                       const uint8_t *ctx, size_t ctxlen, uint8_t *out);
/* Stateless signature (deterministic when opt_rand == NULL). out: SHRINCS_SL_SIG_SIZE bytes. */
size_t shrincs_sign_sl(const shrincs_key_t *k, const uint8_t *msg, size_t mlen, const uint8_t *ctx,
                       size_t ctxlen, const uint8_t *opt_rand, uint8_t *out);

/* Optional progress hook (device UI / watchdog); may be NULL. Called every few thousand hashes. */
extern void (*shrincs_progress_hook)(void);
