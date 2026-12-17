#pragma once

/**
 * HybridSigner signer interface.
 *
 * The app knows two kinds of signers, each described by a constant table entry:
 *
 *  - classical signers (hs_ec_signer_t): ECDSA on a curve supported by the OS
 *    BIP32 derivation. Today: secp256k1. Adding a curve (secp256r1, ...) is one
 *    table entry in ec_signers.c plus the curve in CURVE_APP_LOAD_PARAMS.
 *  - post-quantum signers (hs_pq_signer_t): ML-DSA-44/65/87, Falcon-512/1024,
 *    HSS, SHRINCS. Each scheme lives in its own pq_<scheme>.c and exports one
 *    or more hs_pq_signer_t; registry.c lists them.
 *
 * The APDU layer (src/handler) never calls a scheme directly: it looks the
 * signer up by its wire id (hs_pq_find / hs_ec_find) and calls through the
 * table. A signer that is compiled out of a device build (not enough RAM, see
 * the Makefile) is simply absent from the table, and its id answers
 * SW_SCHEME_UNAVAILABLE.
 *
 * Contexts. keygen / step / sign are only ever called from APDU context (never
 * from a UI callback), so a scheme may put its scratch memory on the stack: the
 * deepest scheme sets the stack the app needs, not the sum of the schemes.
 * The single shared output buffer (G_out, src/globals.h, HS_OUT_MAX bytes)
 * holds the public key after keygen and the signature after sign; the pk / sig
 * pointers given to keygen / step / sign are that buffer, and a scheme may use
 * all of it as scratch before writing its result.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "bip32.h"
#include "constants.h"

/* ---------------------------------------------------------------- wire ids */

/* Post-quantum scheme ids (P2 of the PQ instructions). 0x00 / 0x01 are the
 * ML-DSA selectors of ecml-signer, unchanged. */
#define HS_PQ_MLDSA44    0x00
#define HS_PQ_MLDSA65    0x01
#define HS_PQ_MLDSA87    0x02
#define HS_PQ_FALCON512  0x10
#define HS_PQ_FALCON1024 0x11
#define HS_PQ_HSS        0x20
#define HS_PQ_SHRINCS    0x30
#define HS_PQ_ETHSHRINCS 0x31 /* SHRINCS with Keccak-256 */

/* Classical scheme ids (P1 of HYBRID_SIGN_HASH, P2 of GET_PUBLIC_KEY and
 * ECDSA_SIGN_HASH). */
#define HS_EC_SECP256K1 0x00

/* ------------------------------------------------------------------ status */

typedef enum {
    HS_OK = 0,
    HS_PENDING,        /* key under construction: call PQ_STEP */
    HS_ERR_PARAM,      /* malformed scheme parameters */
    HS_ERR_NO_KEY,     /* no key for this path on the device */
    HS_ERR_STATE,      /* key busy (being built / renewed) or wrong sequence */
    HS_ERR_EXHAUSTED,  /* stateful key has no signature left */
    HS_ERR_FULL,       /* no free key slot */
    HS_ERR_CONFIRM,    /* the operation needs an on-device confirmation */
    HS_ERR_CRYPTO,     /* derivation or computation failed */
} hs_status_t;

/* ------------------------------------------------------------------- paths */

typedef struct {
    uint32_t path[MAX_BIP32_PATH];
    uint8_t len;
} hs_path_t;

/* --------------------------------------------------------- classical signer */

typedef struct {
    uint8_t id;
    const char *name; /* review label, e.g. "ECDSA secp256k1" */
    uint8_t curve;    /* cx_curve_t */
} hs_ec_signer_t;

const hs_ec_signer_t *hs_ec_find(uint8_t id);

/** Uncompressed public key (65 bytes) and chain code (32 bytes) of path. */
int hs_ec_get_pubkey(const hs_ec_signer_t *s,
                     const hs_path_t *path,
                     uint8_t pubkey[65],
                     uint8_t chain_code[32]);

/** Deterministic ECDSA (RFC 6979) of a 32-byte hash. DER signature, parity in *v. */
int hs_ec_sign_hash(const hs_ec_signer_t *s,
                    const hs_path_t *path,
                    const uint8_t hash[32],
                    uint8_t *der,
                    size_t *der_len,
                    uint8_t *v);

/* ------------------------------------------------------------- PQ signers */

#define HS_F_STATEFUL       0x01 /* one-time leaves, counter in NVM */
#define HS_F_NVM_KEY        0x02 /* key (or its state) is stored in NVM */
#define HS_F_STATELESS_MODE 0x04 /* accepts HS_SIGN_OPT_STATELESS (SHRINCS) */
#define HS_F_DEVICE_KEY     0x10 /* random device key: the path is ignored (HSS) */

/* Sign options byte (optional last byte of the sign APDUs). */
#define HS_SIGN_OPT_STATELESS 0x01

/* Key state reported by GET_INFO. */
#define HS_KEY_NONE     0
#define HS_KEY_READY    1
#define HS_KEY_BUILDING 2

typedef struct {
    uint8_t key_state; /* HS_KEY_* */
    uint8_t exhausted; /* stateful: no stateful signature left */
    uint32_t next;     /* stateful: index of the next signature */
    uint32_t capacity; /* stateful: number of signatures; 0xFFFFFFFF otherwise */
    uint16_t done;     /* HS_KEY_BUILDING: work done */
    uint16_t total;    /* HS_KEY_BUILDING: total work */
} hs_key_info_t;

/** What the user approves: filled by prepare(), shown on screen, checked again by sign(). */
typedef struct {
    uint32_t index;    /* stateful: the leaf that will be used */
    uint32_t capacity; /* stateful: number of leaves */
    uint8_t stateless; /* SHRINCS: the stateless path will be used */
} hs_ticket_t;

/** Key creation that needs the user's approval (stateful schemes). */
typedef struct {
    bool confirmed;      /* set only by the on-device approval of this request */
    bool replace;        /* an existing key of the scheme will be destroyed */
    uint32_t start;      /* first signature index of the new key */
    uint32_t capacity;   /* number of stateful signatures */
    uint8_t params[40];  /* scheme parameters, as received */
    uint8_t params_len;
} hs_keygen_req_t;

typedef struct hs_pq_signer_s {
    uint8_t id;
    uint8_t flags;
    const char *name; /* review label, e.g. "ML-DSA-65" */
    uint16_t pk_len;
    uint16_t sig_max_len;

    /**
     * Parse and check the KEYGEN parameters (bytes after the path) and tell
     * whether the request needs an on-device confirmation. Returns HS_OK when
     * keygen() may run straight away, HS_ERR_CONFIRM when the user must approve
     * *req first, another status on error. NULL: no parameters accepted, no
     * confirmation.
     */
    hs_status_t (*keygen_check)(const hs_path_t *path,
                                const uint8_t *params,
                                size_t params_len,
                                hs_keygen_req_t *req);

    /**
     * Load or create the key of path and write its public key to pk.
     * HS_OK: pk_len bytes written. HS_PENDING: the key is being built, call
     * step() until it returns HS_OK (stateful schemes).
     */
    hs_status_t (*keygen)(const hs_path_t *path, const hs_keygen_req_t *req, uint8_t *pk);

    /** Continue building a key (NULL when never pending). HS_OK: done, pk written. */
    hs_status_t (*step)(uint8_t budget, uint8_t *pk, hs_key_info_t *progress);

    /** State of the key of path. */
    hs_status_t (*info)(const hs_path_t *path, hs_key_info_t *info);

    /**
     * Before the review: check that the key of path can sign now and fill the
     * ticket shown to the user. No secret is derived here.
     */
    hs_status_t (*prepare)(const hs_path_t *path, uint8_t opts, hs_ticket_t *ticket);

    /**
     * After approval, APDU context. Stateful schemes check that the ticket is
     * still current and spend the leaf in NVM BEFORE computing anything.
     */
    hs_status_t (*sign)(const hs_path_t *path,
                        const hs_ticket_t *ticket,
                        const uint8_t hash[32],
                        uint8_t *sig,
                        size_t *sig_len);

    /**
     * Stateful schemes only (NULL otherwise). Close stateful paths for good
     * (HSS exhausted, SHRINCS stateless-only). all = true: every key (the
     * app's NVM was erased by an update / reinstall / restore, or the App
     * Storage was found corrupted). all = false: only the keys whose stored
     * counter is behind its NVM mirror (an older App Storage restored under
     * the installed app). True when done; false on a storage error.
     */
    bool (*retire)(bool all);
} hs_pq_signer_t;

/** Every registered signer's retire(all); false if one failed. */
bool hs_pq_retire_all(bool all);

/**
 * True once the stateful keys were checked against this install (marker in
 * the app NVM). Otherwise retries retire(true) and the marker; stateful
 * signing is refused while it returns false.
 */
bool hs_stateful_ready(void);

const hs_pq_signer_t *hs_pq_find(uint8_t id);
size_t hs_pq_count(void);
const hs_pq_signer_t *hs_pq_at(size_t i);

/* ------------------------------------------------------------- derivation */

/**
 * SLIP-0010 ed25519-mode node of path (every component forced hardened), with
 * the HMAC key `label` in place of "ed25519 seed". This is the ecml-signer
 * derivation of the ML-DSA seed, used by every PQ scheme with its own label.
 * key: the node's 32-byte private key; chain: its chain code (may be NULL).
 */
int hs_slip10_node(const hs_path_t *path, const char *label, uint8_t key[32], uint8_t chain[32]);

/* Const tables live in flash at their link address: pointers read from them
 * go through PIC() before use. */
#define HS_FN(s, f)   ((__typeof__((s)->f)) PIC((s)->f))
#define HS_NAME(s)    ((const char *) PIC((s)->name))
