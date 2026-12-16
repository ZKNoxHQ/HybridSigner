#include <string.h>

#include "os.h"

#include "globals.h"

global_ctx_t G_context;
hs_out_t G_out;

void hs_context_reset(void) {
    explicit_bzero(&G_context, sizeof(G_context));
}

void hs_out_claim(out_kind_e kind, uint8_t scheme) {
    uint32_t gen = G_out.gen + 1;
    explicit_bzero(&G_out, sizeof(G_out));
    G_out.kind = (uint8_t) kind;
    G_out.scheme = scheme;
    G_out.gen = gen;
}

void hs_out_publish(out_kind_e kind, uint8_t scheme, size_t len) {
    if (len > sizeof(G_out.buf)) {
        hs_out_claim(OUT_NONE, 0);
        return;
    }
    G_out.kind = (uint8_t) kind;
    G_out.scheme = scheme;
    G_out.len = (uint16_t) len;
}
