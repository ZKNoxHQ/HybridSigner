/*****************************************************************************
 *   Ledger App Boilerplate.
 *   (c) 2020 Ledger SAS.
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 *****************************************************************************/

#include <stdint.h>  // uint*_t
#include <string.h>  // memset, explicit_bzero

#include "os.h"
#include "ux.h"

#include "types.h"
#include "globals.h"
#include "io.h"
#include "sw.h"
#include "menu.h"
#include "dispatcher.h"
#include "stack_watermark.h"
#include "hs_storage.h"
#include "signer.h"

const internal_storage_t N_storage_real;

/**
 * Handle APDU command received and send back APDU response using handlers.
 */
void app_main() {
    // Length of APDU command received in G_io_apdu_buffer
    int input_len = 0;
    // Structured APDU command
    command_t cmd;

    io_init();

    // DEBUG_STACK_WATERMARK=1 builds only: paint the free stack (see src/debug).
    stack_watermark_init();

    ui_menu_main();

    // Reset context
    hs_context_reset();
    hs_out_claim(OUT_NONE, 0);
    bool reopened = hs_storage_init();

    // Stateful keys (HSS, SHRINCS) and rollback. The App Storage survives an
    // update and can be restored from a Ledger Live backup; the app's own NVM
    // does neither. When that NVM is fresh, or the App Storage was found
    // corrupted, a stored counter may be older than the key's real use:
    // retire every stateful path before serving any APDU. Retire first,
    // marker last, so that a cut between the two retires again.
    if (reopened && N_storage.stateful_marker == HS_NVM_MARKER) {
        // clear the marker first: hs_stateful_ready() retires everything and
        // only then writes it back, at the next try if this one fails
        uint8_t zero = 0;
        nvm_write((void *) &N_storage.stateful_marker, &zero, sizeof(zero));
    }

    // Initialize the NVM data if required
    if (N_storage.initialized != 0x01) {
        internal_storage_t storage;
        // Blind signing is opt-in: default OFF on a fresh install.
        storage.blind_signing_allowed = 0x00;
        storage.initialized = 0x01;
        storage.stateful_marker = N_storage.stateful_marker;
        nvm_write((void *) &N_storage, &storage, sizeof(internal_storage_t));
    }
    // retire all if needed, then the keys behind their NVM mirror (an older
    // App Storage restored under this install). A failure here leaves the
    // marker unset: stateful prepare() refuses and retries.
    if (hs_stateful_ready()) {
        hs_pq_retire_all(false);
    }

    for (;;) {
        // Receive command bytes in G_io_apdu_buffer
        if ((input_len = io_recv_command()) < 0) {
            PRINTF("=> io_recv_command failure\n");
            return;
        }

        // Parse APDU command from G_io_apdu_buffer
        if (!apdu_parser(&cmd, G_io_apdu_buffer, input_len)) {
            PRINTF("=> /!\\ BAD LENGTH: %.*H\n", input_len, G_io_apdu_buffer);
            io_send_sw(SWO_WRONG_DATA_LENGTH);
            continue;
        }

        PRINTF("=> CLA=%02X | INS=%02X | P1=%02X | P2=%02X | Lc=%02X | CData=%.*H\n",
               cmd.cla,
               cmd.ins,
               cmd.p1,
               cmd.p2,
               cmd.lc,
               cmd.lc,
               cmd.data);

        // Dispatch structured APDU command to handler
        if (apdu_dispatcher(&cmd) < 0) {
            PRINTF("=> apdu_dispatcher failure\n");
            return;
        }

        // DEBUG_STACK_WATERMARK=1 builds only: peak stack depth so far.
        stack_watermark_report();
    }
}
