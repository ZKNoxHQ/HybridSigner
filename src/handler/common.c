#include <string.h>

#include "os.h"
#include "io.h"

#include "common.h"
#include "globals.h"
#include "sw.h"

uint16_t hs_status_sw(hs_status_t st) {
    switch (st) {
        case HS_OK:
            return SWO_SUCCESS;
        case HS_ERR_PARAM:
            return SWO_INCORRECT_DATA;
        case HS_ERR_NO_KEY:
            return SW_NO_KEY;
        case HS_ERR_EXHAUSTED:
            return SW_KEY_EXHAUSTED;
        case HS_ERR_FULL:
            return SW_NO_SLOT;
        case HS_PENDING:
        case HS_ERR_STATE:
        case HS_ERR_CONFIRM:
            return SW_BAD_STATE;
        case HS_ERR_CRYPTO:
        default:
            return SWO_SECURITY_ISSUE;
    }
}

bool hs_read_path(buffer_t *buf, hs_path_t *path) {
    memset(path, 0, sizeof(*path));
    if (!buffer_read_u8(buf, &path->len) || path->len == 0 || path->len > MAX_BIP32_PATH) {
        return false;
    }
    return buffer_read_bip32_path(buf, path->path, path->len);
}

void hs_review_choice(bool approved) {
    if (G_context.state != STATE_REVIEW) {
        return;
    }
    if (approved) {
        if (G_context.req_type == REQ_PQ_KEYGEN) {
            G_context.keygen.confirmed = true;
        }
        G_context.state = STATE_APPROVED;
        io_send_sw(SWO_SUCCESS);
    } else {
        hs_context_reset();
        io_send_sw(SWO_CONDITIONS_NOT_SATISFIED);
    }
}
