#pragma once

/* State that must survive app updates: the stateful keys (HSS counter and
 * trees, SHRINCS slots). It lives in the SDK App Storage (HAVE_APP_STORAGE),
 * which the OS keeps across an app update, unlike the app's own NVM.
 *
 * Fail-safe rules:
 *  - Missing storage or another layout: every stateful key reads as EMPTY.
 *  - Corrupted storage (a write cut by a power loss: the SDK finds a bad CRC
 *    at start-up and resets its header, but leaves the data): the data is
 *    reopened, never erased, and the caller retires every stateful key (HSS
 *    exhausted, SHRINCS stateless-only), since a torn counter cannot be
 *    trusted.
 *  - App Storage restored from a backup or kept across an update: detected by
 *    the app's own NVM, which both erase (app_main.c), with the same effect.
 * A counter is never reset under an existing key. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pq_signers.h"

#ifdef HS_HAVE_HSS
#include "hss_core.h"

typedef struct {
    uint16_t q;  // next signature index, 0 to 1024
    uint8_t state;
    uint8_t phase;
    uint32_t epoch;  // random per key, matched by the NVM mirror
} hss_counter_t;

typedef struct {
    hss_counter_t ctr;
    uint8_t test_key;  // HAVE_TEST_INS builds only: secrets from test_seed
    uint8_t pad[3];
    uint8_t test_seed[32];
    hss_tree_sec_t top;
    hss_tree_sec_t bot;
    uint8_t top_nodes[HSS_NODES_LEN];
    uint8_t bot_nodes[HSS_NODES_LEN];
    uint8_t tsig[HSS_TS_LEN];
} hss_store_t;
#endif

#ifdef HS_HAVE_SHRINCS
typedef struct {
    uint8_t magic; /* SHRINCS_SLOT_MAGIC once the key exists */
    uint8_t shape; /* 0 unbalanced (UXMSS), 1 balanced (BXMSS) */
    uint8_t depth;
    uint8_t exhausted; /* 1: stateful path closed for good */
    uint32_t next_ctr; /* next unused stateful counter */
    uint32_t epoch;    /* random per slot, matched by the NVM mirror */
    uint8_t pk[48];
    uint8_t path_len;
    uint8_t alg; /* 0 SHA-256 (SHRINCS), 1 Keccak-256 (ETHSHRINCS); was padding, so 0 in older slots */
    uint8_t pad[2];
    uint32_t path[MAX_BIP32_PATH];
} shrincs_slot_t;
#endif

#define HS_STORAGE_MAGIC   0x48594231u /* "HYB1" */
#define HS_STORAGE_VERSION 2u

typedef struct {
    uint32_t magic;
    uint32_t version;
#ifdef HS_HAVE_HSS
    hss_store_t hss;
#endif
#ifdef HS_HAVE_SHRINCS
    shrincs_slot_t shrincs[HS_SHRINCS_SLOTS];
#endif
    uint32_t tail; /* written on its own to reopen the data after a header reset */
} hs_storage_t;

#define HS_ST_OFF(field) offsetof(hs_storage_t, field)

/*
 * Counter mirrors in the app's own NVM (R1: an App Storage image restored
 * under an installed app, whose NVM is kept). Each stateful counter is
 * written to its mirror BEFORE the App Storage; a key whose stored epoch
 * differs from its mirror, or whose stored counter is below it, is retired.
 * The NVM is erased by every update or reinstall: mirrors are then zero, and
 * the marker check retires everything anyway.
 */
typedef struct {
    uint32_t epoch;
    uint32_t ctr;
} hs_mirror_t;

#define HS_MIRROR_HSS        0
#define HS_MIRROR_SHRINCS(i) (1 + (i))
#define HS_MIRRORS           (1 + HS_SHRINCS_SLOTS)

hs_mirror_t hs_mirror_get(size_t which);
/** Written and read back. False on error: the caller must not go on. */
bool hs_mirror_set(size_t which, uint32_t epoch, uint32_t ctr);
/** True when (epoch, ctr) read from App Storage is not behind its mirror. */
bool hs_mirror_ok(size_t which, uint32_t epoch, uint32_t ctr);
/** A random non-zero epoch for a new key. */
uint32_t hs_new_epoch(void);

/**
 * At start-up: lay the storage out if it is empty or of another layout.
 * Returns true when it was found corrupted and reopened: the caller must then
 * retire every stateful key before serving any APDU.
 */
bool hs_storage_init(void);

/** False on any error: the caller treats the key as EMPTY. */
bool hs_storage_read(size_t off, void *dst, size_t len);

/** False on any error. */
bool hs_storage_write(size_t off, const void *src, size_t len);
