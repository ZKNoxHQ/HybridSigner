#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "buffer.h"
#include "signer.h"

/** Map a signer status to the status word of the APDU (doc/APDU.md). */
uint16_t hs_status_sw(hs_status_t st);

/** Read path_len (1..MAX_BIP32_PATH) || path (4 * path_len, BE) from buf. */
bool hs_read_path(buffer_t *buf, hs_path_t *path);

/** Review answers (UI context): approval waits for RUN, rejection drops the operation. */
void hs_review_choice(bool approved);
