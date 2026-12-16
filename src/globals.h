#pragma once

#include <stdint.h>

#include "ux.h"

#include "io.h"
#include "types.h"
#include "constants.h"
#include "pq_signers.h"

/**
 * Global context: the one pending operation of the app (see types.h).
 */
extern global_ctx_t G_context;

/**
 * Shared output buffer: the public key after KEYGEN / PQ_STEP, the PQ
 * signature after RUN, scratch for the schemes in between. Read by
 * GET_PK_CHUNK / GET_SIG_CHUNK only while `kind` says it holds what they ask
 * for. Every new operation claims it (hs_out_claim), which wipes it and bumps
 * `gen`, so nothing of a previous operation or signer can be read back.
 */
typedef enum {
    OUT_NONE = 0,
    OUT_SCRATCH,  // a scheme's work in progress: not readable
    OUT_PK,       // public key of `scheme`
    OUT_SIG,      // signature of `scheme`
} out_kind_e;

typedef struct {
    uint8_t buf[HS_OUT_MAX];
    uint16_t len;
    uint8_t kind;    // out_kind_e
    uint8_t scheme;  // PQ scheme id of the content
    uint32_t gen;    // bumped by every claim
} hs_out_t;

extern hs_out_t G_out;

/** Wipe the output buffer and give it to (kind, scheme). */
void hs_out_claim(out_kind_e kind, uint8_t scheme);

/** Mark the buffer as holding len bytes of (kind, scheme) without wiping it. */
void hs_out_publish(out_kind_e kind, uint8_t scheme, size_t len);

/**
 * Global structure for NVM settings. The keys of the NVM-backed signers have
 * their own records (pq_falcon.c, pq_hss.c, pq_shrincs.c).
 */
typedef struct internal_storage_t {
    // Blind signing: allow signing a bare 32-byte hash or a UserOp the device
    // cannot decode. OFF on first boot; enabling it requires confirming a
    // warning in Settings.
    uint8_t blind_signing_allowed;
    uint8_t initialized;
    // HS_NVM_MARKER once the stateful keys of the App Storage were checked
    // against this install. The app's NVM is erased by every update,
    // reinstall or restore, the App Storage is not: a missing marker means
    // the stored counters may be stale (see app_main.c).
    uint8_t stateful_marker;
} internal_storage_t;

#define HS_NVM_MARKER 0x5Au

extern const internal_storage_t N_storage_real;
#define N_storage (*(volatile internal_storage_t *) PIC(&N_storage_real))

#define BLIND_SIGNING_ALLOWED() (N_storage.blind_signing_allowed == 0x01)
