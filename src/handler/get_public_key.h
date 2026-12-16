#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "buffer.h"

/** GET_PUBLIC_KEY: P1 = 1 to verify the address on screen, P2 = classical id. */
int handler_get_public_key(buffer_t *cdata, uint8_t p1, uint8_t p2);

/** Response: 65 || pubkey (65) || 32 || chain code (32). */
int hs_send_pubkey(void);
