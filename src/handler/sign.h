#pragma once

#include <stdint.h>

#include "buffer.h"

/** ECDSA_SIGN_HASH (P2 = classical id), PQ_SIGN_HASH (P2 = PQ id), HYBRID_SIGN_HASH (P1 / P2). */
int handler_sign_hash(uint8_t ins, buffer_t *cdata, uint8_t p1, uint8_t p2);

/** RUN: compute the approved operation. */
int handler_run(uint8_t p1, uint8_t p2, size_t lc);

/** Before the review of a signature: check the PQ key can sign and fill the ticket. */
int hs_prepare_pq(void);
