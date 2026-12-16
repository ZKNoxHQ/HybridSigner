/* PQ_KEYGEN, PQ_STEP, PQ_GET_INFO, LIST_SIGNERS. */
#include <string.h>

#include "os.h"
#include "io.h"

#include "pq_keys.h"
#include "common.h"
#include "globals.h"
#include "display.h"
#include "sw.h"

static void put16(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t) (v >> 8);
    p[1] = (uint8_t) v;
}

static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t) (v >> 24);
    p[1] = (uint8_t) (v >> 16);
    p[2] = (uint8_t) (v >> 8);
    p[3] = (uint8_t) v;
}

int hs_send_keygen_result(const hs_pq_signer_t *s, hs_status_t st) {
    uint8_t out[3];
    if (st == HS_OK) {
        hs_out_publish(OUT_PK, s->id, s->pk_len);
        out[0] = 0;
        put16(out + 1, s->pk_len);
    } else if (st == HS_PENDING) {
        hs_out_claim(OUT_NONE, 0);
        out[0] = 1;
        put16(out + 1, 0);
    } else {
        hs_out_claim(OUT_NONE, 0);
        return io_send_sw(hs_status_sw(st));
    }
    return io_send_response_pointer(out, sizeof(out), SWO_SUCCESS);
}

int handler_pq_keygen(buffer_t *cdata, uint8_t p1, uint8_t p2) {
    const hs_pq_signer_t *s = hs_pq_find(p2);
    if (s == NULL) return io_send_sw(SW_SCHEME_UNAVAILABLE);
    if (p1 != 0) return io_send_sw(SWO_INCORRECT_P1_P2);

    hs_context_reset();
    if (!hs_read_path(cdata, &G_context.path)) return io_send_sw(SWO_WRONG_DATA_LENGTH);
    const uint8_t *params = cdata->ptr + cdata->offset;
    size_t params_len = cdata->size - cdata->offset;

    hs_status_t st = HS_OK;
    if (s->keygen_check != NULL) {
        st = HS_FN(s, keygen_check)(&G_context.path, params, params_len, &G_context.keygen);
    } else if (params_len != 0) {
        st = HS_ERR_PARAM;
    }
    if (st == HS_ERR_CONFIRM) {
        // creating (or replacing) a stateful key: the user approves first,
        // then the host sends RUN, which builds it in APDU context
        G_context.pq = s;
        G_context.req_type = REQ_PQ_KEYGEN;
        G_context.state = STATE_REVIEW;
        return ui_review_keygen();
    }
    if (st != HS_OK) {
        hs_context_reset();
        return io_send_sw(hs_status_sw(st));
    }
    hs_out_claim(OUT_SCRATCH, s->id);
    if (s->flags & HS_F_NVM_KEY) ui_busy("Loading key");
    st = HS_FN(s, keygen)(&G_context.path, &G_context.keygen, G_out.buf);
    if (s->flags & HS_F_NVM_KEY) ui_idle();
    hs_context_reset();
    return hs_send_keygen_result(s, st);
}

int handler_pq_step(buffer_t *cdata, uint8_t p1, uint8_t p2) {
    const hs_pq_signer_t *s = hs_pq_find(p2);
    if (s == NULL) return io_send_sw(SW_SCHEME_UNAVAILABLE);
    if (cdata->size != 0) return io_send_sw(SWO_WRONG_DATA_LENGTH);
    if (s->step == NULL) return io_send_sw(SW_BAD_STATE);
    if (p1 > 32) return io_send_sw(SWO_INCORRECT_P1_P2);
    hs_context_reset();

    hs_key_info_t pr;
    hs_status_t st = HS_FN(s, step)(p1, G_out.buf, &pr);
    if (st != HS_OK && st != HS_PENDING) {
        hs_out_claim(OUT_NONE, 0);
        return io_send_sw(hs_status_sw(st));
    }
    uint8_t out[7];
    out[0] = st == HS_OK ? 0 : 1;
    put16(out + 1, pr.done);
    put16(out + 3, pr.total);
    if (st == HS_OK) {
        hs_out_publish(OUT_PK, s->id, s->pk_len);
        put16(out + 5, s->pk_len);
    } else {
        put16(out + 5, 0);
    }
    return io_send_response_pointer(out, sizeof(out), SWO_SUCCESS);
}

int handler_pq_get_info(buffer_t *cdata, uint8_t p1, uint8_t p2) {
    const hs_pq_signer_t *s = hs_pq_find(p2);
    hs_path_t path;
    hs_key_info_t info;
    if (s == NULL) return io_send_sw(SW_SCHEME_UNAVAILABLE);
    if (p1 != 0) return io_send_sw(SWO_INCORRECT_P1_P2);
    if (!hs_read_path(cdata, &path) || cdata->offset != cdata->size) {
        return io_send_sw(SWO_WRONG_DATA_LENGTH);
    }
    hs_status_t st = HS_FN(s, info)(&path, &info);
    if (st != HS_OK) return io_send_sw(hs_status_sw(st));

    // key_state (1) || flags (1) || next (4) || capacity (4) || done (2) || total (2)
    // || pk_len (2) || sig_max_len (2)
    uint8_t out[18];
    out[0] = info.key_state;
    out[1] = (uint8_t) ((s->flags & 0x07) | (info.exhausted ? 0x08 : 0));
    put32(out + 2, info.next);
    put32(out + 6, info.capacity);
    put16(out + 10, info.done);
    put16(out + 12, info.total);
    put16(out + 14, s->pk_len);
    put16(out + 16, s->sig_max_len);
    return io_send_response_pointer(out, sizeof(out), SWO_SUCCESS);
}

int handler_list_signers(uint8_t p1, uint8_t p2) {
    // n_pq (1) || n_pq x [id (1) || flags (1) || pk_len (2) || sig_max_len (2)]
    // || n_ec (1) || n_ec x [id (1)]
    uint8_t out[1 + 16 * 6 + 1 + 8];
    size_t o = 0;
    if (p1 != 0 || p2 != 0) return io_send_sw(SWO_INCORRECT_P1_P2);
    size_t n = hs_pq_count();
    out[o++] = (uint8_t) n;
    for (size_t i = 0; i < n && i < 16; i++) {
        const hs_pq_signer_t *s = hs_pq_at(i);
        out[o++] = s->id;
        out[o++] = s->flags;
        put16(out + o, s->pk_len);
        put16(out + o + 2, s->sig_max_len);
        o += 4;
    }
    uint8_t n_ec = 0;
    size_t n_ec_pos = o++;
    for (uint16_t id = 0; id < 0x100; id++) {
        if (hs_ec_find((uint8_t) id) != NULL && n_ec < 8) {
            out[o++] = (uint8_t) id;
            n_ec++;
        }
    }
    out[n_ec_pos] = n_ec;
    return io_send_response_pointer(out, o, SWO_SUCCESS);
}
