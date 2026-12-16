/* Hash signing (classical, PQ, hybrid) and RUN.
 *
 * Every signature is two-phase:
 *   1. ECDSA_SIGN_HASH / PQ_SIGN_HASH / HYBRID_SIGN_HASH / HYBRID_SIGN_USEROP
 *      parse the request, ask the signer whether its key can sign (prepare:
 *      no secret derived), and open the review. The review answers 9000
 *      (approved) or 6985 (rejected).
 *   2. RUN, the very next APDU, derives the keys and computes the signatures
 *      in APDU context (the review callback is too shallow a stack for
 *      Falcon / ML-DSA-87 on Stax and Flex). Stateful signers spend their leaf
 *      in NVM before computing. Any other APDU drops the approval.
 */
#include <string.h>

#include "os.h"
#include "io.h"

#include "sign.h"
#include "common.h"
#include "pq_keys.h"
#include "globals.h"
#include "display.h"
#include "types.h"
#include "sw.h"

#define MAX_DER_SIG_LEN 72

int hs_prepare_pq(void) {
    if (G_context.pq == NULL) return 0;
    hs_status_t st =
        HS_FN(G_context.pq, prepare)(&G_context.path, G_context.sign_opts, &G_context.ticket);
    return st == HS_OK ? 0 : (int) hs_status_sw(st);
}

int handler_sign_hash(uint8_t ins, buffer_t *cdata, uint8_t p1, uint8_t p2) {
    const hs_ec_signer_t *ec = NULL;
    const hs_pq_signer_t *pq = NULL;
    request_type_e req;

    switch (ins) {
        case ECDSA_SIGN_HASH:
            if (p1 != 0) return io_send_sw(SWO_INCORRECT_P1_P2);
            ec = hs_ec_find(p2);
            if (ec == NULL) return io_send_sw(SW_SCHEME_UNAVAILABLE);
            req = REQ_ECDSA_HASH;
            break;
        case PQ_SIGN_HASH:
            if (p1 != 0) return io_send_sw(SWO_INCORRECT_P1_P2);
            pq = hs_pq_find(p2);
            if (pq == NULL) return io_send_sw(SW_SCHEME_UNAVAILABLE);
            req = REQ_PQ_HASH;
            break;
        case HYBRID_SIGN_HASH:
            ec = hs_ec_find(p1);
            pq = hs_pq_find(p2);
            if (ec == NULL || pq == NULL) return io_send_sw(SW_SCHEME_UNAVAILABLE);
            req = REQ_HYBRID_HASH;
            break;
        default:
            return io_send_sw(SWO_INVALID_INS);
    }
    // a bare hash: nothing about the preimage can be shown
    if (!BLIND_SIGNING_ALLOWED()) return io_send_sw(SW_BLIND_SIGNING_DISABLED);

    hs_context_reset();
    hs_out_claim(OUT_NONE, 0);
    if (!hs_read_path(cdata, &G_context.path) || cdata->size - cdata->offset < 32) {
        hs_context_reset();
        return io_send_sw(SWO_WRONG_DATA_LENGTH);
    }
    memcpy(G_context.hash, cdata->ptr + cdata->offset, 32);
    cdata->offset += 32;
    size_t rest = cdata->size - cdata->offset;
    if (rest > 1 || (rest == 1 && pq == NULL)) {
        hs_context_reset();
        return io_send_sw(SWO_WRONG_DATA_LENGTH);
    }
    G_context.sign_opts = rest == 1 ? cdata->ptr[cdata->offset] : 0;
    G_context.ec = ec;
    G_context.pq = pq;
    G_context.req_type = req;

    int sw = hs_prepare_pq();
    if (sw != 0) {
        hs_context_reset();
        return io_send_sw((uint16_t) sw);
    }
    G_context.state = STATE_REVIEW;
    return ui_review_sign();
}

static void put16(uint8_t *p, size_t v) {
    p[0] = (uint8_t) (v >> 8);
    p[1] = (uint8_t) v;
}

static int run_sign(void) {
    // ec_len (1) || DER (ec_len) || v (1) || pq_sig_len (2)
    uint8_t resp[1 + MAX_DER_SIG_LEN + 1 + 2];
    size_t der_len = MAX_DER_SIG_LEN, pq_len = 0, o = 0;
    uint8_t v = 0;

    memset(resp, 0, sizeof(resp));
    hs_out_claim(OUT_SCRATCH, G_context.pq != NULL ? G_context.pq->id : 0);
    ui_busy("Signing");
    if (G_context.ec != NULL) {
        if (hs_ec_sign_hash(G_context.ec, &G_context.path, G_context.hash, resp + 1, &der_len, &v) !=
            0) {
            ui_idle();
            hs_out_claim(OUT_NONE, 0);
            return io_send_sw(SWO_SECURITY_ISSUE);
        }
        resp[0] = (uint8_t) der_len;
        o = 1 + der_len;
        resp[o++] = v;
    } else {
        resp[0] = 0;
        resp[1] = 0;
        o = 2;
    }
    if (G_context.pq != NULL) {
        hs_status_t st = HS_FN(G_context.pq, sign)(&G_context.path,
                                                   &G_context.ticket,
                                                   G_context.hash,
                                                   G_out.buf,
                                                   &pq_len);
        if (st != HS_OK || pq_len == 0 || pq_len > G_context.pq->sig_max_len) {
            ui_idle();
            hs_out_claim(OUT_NONE, 0);
            explicit_bzero(resp, sizeof(resp));
            return io_send_sw(hs_status_sw(st == HS_OK ? HS_ERR_CRYPTO : st));
        }
        hs_out_publish(OUT_SIG, G_context.pq->id, pq_len);
    }
    ui_idle();
    put16(resp + o, pq_len);
    o += 2;
    return io_send_response_pointer(resp, o, SWO_SUCCESS);
}

int handler_run(uint8_t p1, uint8_t p2, size_t lc) {
    if (p1 != 0 || p2 != 0) return io_send_sw(SWO_INCORRECT_P1_P2);
    if (lc != 0) return io_send_sw(SWO_WRONG_DATA_LENGTH);
    if (G_context.state != STATE_APPROVED) return io_send_sw(SW_BAD_STATE);
    // one computation per approval, whatever happens next
    G_context.state = STATE_NONE;

    int ret;
    switch (G_context.req_type) {
        case REQ_ECDSA_HASH:
        case REQ_PQ_HASH:
        case REQ_HYBRID_HASH:
        case REQ_USEROP:
            ret = run_sign();
            break;
        case REQ_PQ_KEYGEN: {
            const hs_pq_signer_t *s = G_context.pq;
            hs_out_claim(OUT_SCRATCH, s->id);
            ui_busy("Creating key");
            hs_status_t st = HS_FN(s, keygen)(&G_context.path, &G_context.keygen, G_out.buf);
            ui_idle();
            ret = hs_send_keygen_result(s, st);
            break;
        }
        default:
            ret = io_send_sw(SW_BAD_STATE);
            break;
    }
    hs_context_reset();
    return ret;
}
