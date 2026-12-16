#include <string.h>

#include "os.h"
#include "io.h"

#include "get_public_key.h"
#include "common.h"
#include "globals.h"
#include "display.h"
#include "sw.h"

int hs_send_pubkey(void) {
    uint8_t resp[1 + 65 + 1 + 32];
    resp[0] = 65;
    memcpy(resp + 1, G_context.raw_public_key, 65);
    resp[66] = 32;
    memcpy(resp + 67, G_context.chain_code, 32);
    return io_send_response_pointer(resp, sizeof(resp), SWO_SUCCESS);
}

int handler_get_public_key(buffer_t *cdata, uint8_t p1, uint8_t p2) {
    const hs_ec_signer_t *ec = hs_ec_find(p2);
    if (ec == NULL) return io_send_sw(SW_SCHEME_UNAVAILABLE);
    if (p1 > 1) return io_send_sw(SWO_INCORRECT_P1_P2);

    hs_context_reset();
    if (!hs_read_path(cdata, &G_context.path) || cdata->offset != cdata->size) {
        return io_send_sw(SWO_WRONG_DATA_LENGTH);
    }
    G_context.ec = ec;
    if (hs_ec_get_pubkey(ec, &G_context.path, G_context.raw_public_key, G_context.chain_code) != 0) {
        hs_context_reset();
        return io_send_sw(SWO_SECURITY_ISSUE);
    }
    if (p1 == 0) {
        int ret = hs_send_pubkey();
        hs_context_reset();
        return ret;
    }
    G_context.req_type = REQ_ADDRESS;
    G_context.state = STATE_REVIEW;
    return ui_review_address();
}
