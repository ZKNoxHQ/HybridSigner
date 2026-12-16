#include <stdint.h>

#include "io.h"

#include "pq_chunks.h"
#include "globals.h"
#include "sw.h"

// P1 is a chunk index; each chunk is up to 255 bytes (APDU response limit).
#define PQ_CHUNK_STRIDE 255U

/* Only what the last operation published, and only up to its real length. */
static int send_chunk(out_kind_e kind, uint8_t p1, uint8_t p2) {
    if (G_out.kind != kind) {
        return io_send_sw(SW_BAD_STATE);
    }
    uint32_t offset = (uint32_t) p1 * PQ_CHUNK_STRIDE;
    uint32_t end = offset + (uint32_t) p2;
    if (p2 == 0 || end > G_out.len) {
        return io_send_sw(SWO_WRONG_DATA_LENGTH);
    }
    return io_send_response_pointer(G_out.buf + offset, p2, SWO_SUCCESS);
}

int handler_cmd_get_pk_chunk(buffer_t *cdata, uint8_t p1, uint8_t p2) {
    if (cdata->size != 0) return io_send_sw(SWO_WRONG_DATA_LENGTH);
    return send_chunk(OUT_PK, p1, p2);
}

int handler_cmd_get_sig_chunk(buffer_t *cdata, uint8_t p1, uint8_t p2) {
    if (cdata->size != 0) return io_send_sw(SWO_WRONG_DATA_LENGTH);
    return send_chunk(OUT_SIG, p1, p2);
}
