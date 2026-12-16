#pragma once
#include "status_words.h"

/* App-specific status words (doc/APDU.md). The standard ones used are
 * 9000, 6985 (rejected by the user), 6A86, 6A87, 6A80, 6D00, 6E00, 6600. */

/** Blind signing refused: the user has not enabled it in Settings. */
#define SW_BLIND_SIGNING_DISABLED 0xB00A
/** Stateful key exhausted: no one-time signature left. */
#define SW_KEY_EXHAUSTED 0xB00B
/** Scheme id unknown, or not carried by this device build. */
#define SW_SCHEME_UNAVAILABLE 0xB00C
/** Wrong sequence: a review is open, no approval to RUN, key being built... */
#define SW_BAD_STATE 0x6986
/** No key for this path on the device: PQ_KEYGEN first. */
#define SW_NO_KEY 0x6A88
/** No free key slot, or the slot of this path has another structure. */
#define SW_NO_SLOT 0x6A84
