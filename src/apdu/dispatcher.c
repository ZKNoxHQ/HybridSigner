/* APDU dispatcher. doc/APDU.md is the reference.
 *
 * One pending operation for the whole app, whatever the signer:
 *   - while a review is open, every APDU is refused (SW_BAD_STATE): what the
 *     screen shows is what RUN will sign;
 *   - an approval is good for the next APDU only, which must be RUN; any other
 *     APDU drops it;
 *   - a UserOp being collected (HYBRID_SIGN_USEROP P1 = 0..2) is dropped by any
 *     other instruction.
 */
#include <stdint.h>
#include <stdbool.h>

#include "buffer.h"
#include "io.h"
#include "ledger_assert.h"

#include "dispatcher.h"
#include "constants.h"
#include "globals.h"
#include "types.h"
#include "sw.h"
#include "get_version.h"
#include "get_app_name.h"
#include "get_public_key.h"
#include "pq_keys.h"
#include "pq_chunks.h"
#include "sign.h"
#include "hybrid_sign_userop.h"
#include "test_settings.h"

int apdu_dispatcher(const command_t *cmd) {
    LEDGER_ASSERT(cmd != NULL, "NULL cmd");

    if (cmd->cla != CLA) {
        return io_send_sw(SWO_INVALID_CLA);
    }
    if (G_context.state == STATE_REVIEW) {
        return io_send_sw(SW_BAD_STATE);
    }
    if (G_context.state == STATE_APPROVED && cmd->ins != RUN) {
        hs_context_reset();
    }
    if (cmd->ins != HYBRID_SIGN_USEROP) {
        userop_reset();
    }

    buffer_t buf = {.ptr = cmd->data, .size = cmd->lc, .offset = 0};
    if (buf.ptr == NULL) {
        buf.size = 0;
    }

    switch (cmd->ins) {
        case GET_VERSION:
            if (cmd->p1 != 0 || cmd->p2 != 0) return io_send_sw(SWO_INCORRECT_P1_P2);
            return handler_get_version();

        case GET_APP_NAME:
            if (cmd->p1 != 0 || cmd->p2 != 0) return io_send_sw(SWO_INCORRECT_P1_P2);
            return handler_get_app_name();

        case GET_PUBLIC_KEY:
            return handler_get_public_key(&buf, cmd->p1, cmd->p2);

        case LIST_SIGNERS:
            return handler_list_signers(cmd->p1, cmd->p2);

        case PQ_KEYGEN:
            return handler_pq_keygen(&buf, cmd->p1, cmd->p2);

        case PQ_STEP:
            return handler_pq_step(&buf, cmd->p1, cmd->p2);

        case PQ_GET_INFO:
            return handler_pq_get_info(&buf, cmd->p1, cmd->p2);

        case GET_PK_CHUNK:
            return handler_cmd_get_pk_chunk(&buf, cmd->p1, cmd->p2);

        case GET_SIG_CHUNK:
            return handler_cmd_get_sig_chunk(&buf, cmd->p1, cmd->p2);

        case ECDSA_SIGN_HASH:
        case PQ_SIGN_HASH:
        case HYBRID_SIGN_HASH:
            return handler_sign_hash(cmd->ins, &buf, cmd->p1, cmd->p2);

        case HYBRID_SIGN_USEROP:
            if (cmd->p1 > 0x03) {
                userop_reset();
                return io_send_sw(SWO_INCORRECT_P1_P2);
            }
            return handler_hybrid_sign_userop(&buf, cmd->p1, cmd->p2);

        case RUN:
            return handler_run(cmd->p1, cmd->p2, cmd->lc);

#ifdef HAVE_TEST_INS
        case SET_SETTING:
            if (cmd->lc != 0) return io_send_sw(SWO_WRONG_DATA_LENGTH);
            return handler_set_setting(cmd->p1, cmd->p2);
#endif

        default:
            return io_send_sw(SWO_INVALID_INS);
    }
}
