#pragma once

#include <stddef.h>  // size_t
#include <stdint.h>  // uint*_t
#include <stdbool.h>

#include "bip32.h"

#include "constants.h"
#include "signer.h"

/**
 * Instructions (CLA 0xE0). doc/APDU.md is the reference.
 */
typedef enum {
    GET_VERSION = 0x03,         /// version of the application
    GET_APP_NAME = 0x04,        /// name of the application
    GET_PUBLIC_KEY = 0x05,      /// classical public key of a BIP32 path (P2 = classical id)
    SET_SETTING = 0x0d,         /// test builds only: write an NVM setting
    PQ_KEYGEN = 0x11,           /// PQ key of a BIP32 path (P2 = PQ id)
    GET_SIG_CHUNK = 0x12,       /// slice of the PQ signature
    GET_PK_CHUNK = 0x13,        /// slice of the PQ public key
    ECDSA_SIGN_HASH = 0x15,     /// classical signature of a 32-byte hash (P2 = classical id)
    HYBRID_SIGN_HASH = 0x16,    /// classical + PQ signature of a 32-byte hash (P1 / P2)
    HYBRID_SIGN_USEROP = 0x17,  /// hybrid clear-signing of an ERC-4337 v0.7 UserOperation
    PQ_SIGN_HASH = 0x18,        /// PQ signature of a 32-byte hash (P2 = PQ id)
    PQ_STEP = 0x19,             /// continue building a stateful key
    PQ_GET_INFO = 0x1a,         /// state of the PQ key of a path
    RUN = 0x1b,                 /// compute the operation the user approved
    LIST_SIGNERS = 0x1c,        /// signers of this build
} command_e;

/**
 * State of the pending operation. Only one exists at a time, whatever the
 * signer: a new operation replaces it, a review blocks every other APDU, and
 * an approval is good for the next APDU only, which must be RUN.
 */
typedef enum {
    STATE_NONE = 0,  /// nothing pending
    STATE_REVIEW,    /// on-screen review open: every APDU is refused
    STATE_APPROVED,  /// approved: RUN expected next
} state_e;

typedef enum {
    REQ_NONE = 0,
    REQ_ADDRESS,      /// GET_PUBLIC_KEY with display
    REQ_ECDSA_HASH,   /// ECDSA_SIGN_HASH
    REQ_PQ_HASH,      /// PQ_SIGN_HASH
    REQ_HYBRID_HASH,  /// HYBRID_SIGN_HASH
    REQ_USEROP,       /// HYBRID_SIGN_USEROP
    REQ_PQ_KEYGEN,    /// PQ_KEYGEN that creates or replaces a stateful key
} request_type_e;

typedef struct {
    state_e state;
    request_type_e req_type;
    hs_path_t path;
    const hs_ec_signer_t *ec;  /// classical half (NULL if none)
    const hs_pq_signer_t *pq;  /// PQ half (NULL if none)
    uint8_t hash[32];          /// what is signed
    uint8_t sign_opts;         /// HS_SIGN_OPT_*
    hs_ticket_t ticket;        /// what the user approved (stateful index...)
    hs_keygen_req_t keygen;    /// REQ_PQ_KEYGEN: what the user approved
    // GET_PUBLIC_KEY
    uint8_t raw_public_key[65];
    uint8_t chain_code[32];
} global_ctx_t;

/** Drop the pending operation (wipes it). */
void hs_context_reset(void);
