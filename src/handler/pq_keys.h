#pragma once

#include <stdint.h>

#include "buffer.h"
#include "signer.h"

int handler_pq_keygen(buffer_t *cdata, uint8_t p1, uint8_t p2);
int handler_pq_step(buffer_t *cdata, uint8_t p1, uint8_t p2);
int handler_pq_get_info(buffer_t *cdata, uint8_t p1, uint8_t p2);
int handler_list_signers(uint8_t p1, uint8_t p2);

/** Response of KEYGEN / RUN(keygen): status (0 ready, 1 building) || pk_len (2). */
int hs_send_keygen_result(const hs_pq_signer_t *s, hs_status_t st);
