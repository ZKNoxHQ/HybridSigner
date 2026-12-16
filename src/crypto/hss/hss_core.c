#include "hss_core.h"

#include <string.h>

#include "cx.h"

#define D_PBLC 0x8080
#define D_MESG 0x8181
#define D_LEAF 0x8282
#define D_INTR 0x8383

void hss_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t) (v >> 24);
    p[1] = (uint8_t) (v >> 16);
    p[2] = (uint8_t) (v >> 8);
    p[3] = (uint8_t) v;
}

void hss_u16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t) (v >> 8);
    p[1] = (uint8_t) v;
}

static void upd(cx_sha256_t *ctx, int flags, const uint8_t *in, size_t len, uint8_t *out, size_t outlen) {
    cx_err_t e = cx_hash_no_throw((cx_hash_t *) ctx, flags, in, len, out, outlen);
    (void) e;
}

static void sha256(const uint8_t *in, size_t len, uint8_t out[32]) {
    cx_hash_sha256(in, len, out, 32);
}

// one SHA-256 block: I (16) || q (4) || i (2) || j (1) || x (24) = 47 bytes
void hss_chain(const uint8_t I[16], uint32_t q, uint16_t i, uint8_t x[HSS_N], uint8_t start, uint8_t end) {
    uint8_t buf[47];
    uint8_t out[32];
    if (start >= end) return;
    memcpy(buf, I, 16);
    hss_u32(buf + 16, q);
    hss_u16(buf + 20, i);
    memcpy(buf + 23, x, HSS_N);
    for (uint8_t j = start; j < end; j++) {
        buf[22] = j;
        sha256(buf, sizeof(buf), out);
        memcpy(buf + 23, out, HSS_N);
    }
    memcpy(x, buf + 23, HSS_N);
    // intermediate chain values are one-time secrets until the chain ends
    explicit_bzero(buf, sizeof(buf));
    explicit_bzero(out, sizeof(out));
}

void hss_ots_secret(const hss_tree_sec_t *t, uint32_t q, uint16_t i, uint8_t out[HSS_N]) {
    uint8_t buf[47];
    uint8_t h[32];
    memcpy(buf, t->I, 16);
    hss_u32(buf + 16, q);
    hss_u16(buf + 20, i);
    buf[22] = 0xFF;
    memcpy(buf + 23, t->seed, HSS_N);
    sha256(buf, sizeof(buf), h);
    memcpy(out, h, HSS_N);
    explicit_bzero(buf, sizeof(buf));  // holds the tree seed
    explicit_bzero(h, sizeof(h));
}

void hss_leaf(const hss_tree_sec_t *t, uint32_t q, uint8_t out[HSS_N]) {
    cx_sha256_t ctx;
    uint8_t hdr[22];
    uint8_t x[HSS_N];
    uint8_t k[32];
    cx_sha256_init_no_throw(&ctx);
    memcpy(hdr, t->I, 16);
    hss_u32(hdr + 16, q);
    hss_u16(hdr + 20, D_PBLC);
    upd(&ctx, 0, hdr, sizeof(hdr), NULL, 0);
    for (uint16_t i = 0; i < HSS_P; i++) {
        hss_ots_secret(t, q, i, x);
        hss_chain(t->I, q, i, x, 0, 3);
        upd(&ctx, 0, x, HSS_N, NULL, 0);
    }
    explicit_bzero(x, sizeof(x));
    upd(&ctx, CX_LAST, NULL, 0, k, 32);
    // T[r] = H(I || u32(r) || D_LEAF || K)
    uint8_t buf[22 + HSS_N];
    memcpy(buf, t->I, 16);
    hss_u32(buf + 16, HSS_LEAVES + q);
    hss_u16(buf + 20, D_LEAF);
    memcpy(buf + 22, k, HSS_N);
    sha256(buf, sizeof(buf), k);
    memcpy(out, k, HSS_N);
}

void hss_interior(const uint8_t I[16], uint8_t *nodes) {
    uint8_t buf[22 + 2 * HSS_N];
    uint8_t h[32];
    memcpy(buf, I, 16);
    hss_u16(buf + 20, D_INTR);
    for (uint32_t r = HSS_LEAVES - 1; r >= 1; r--) {
        hss_u32(buf + 16, r);
        memcpy(buf + 22, nodes + (2 * r - 1) * HSS_N, 2 * HSS_N);  // T[2r] || T[2r+1], adjacent
        sha256(buf, sizeof(buf), h);
        memcpy(nodes + (r - 1) * HSS_N, h, HSS_N);
    }
}

void hss_msg_digits(const uint8_t I[16], uint32_t leaf, const uint8_t C[HSS_N], const uint8_t *msg, size_t len,
                    uint8_t qc[HSS_N + 2]) {
    cx_sha256_t ctx;
    uint8_t hdr[22];
    uint8_t h[32];
    cx_sha256_init_no_throw(&ctx);
    memcpy(hdr, I, 16);
    hss_u32(hdr + 16, leaf);
    hss_u16(hdr + 20, D_MESG);
    upd(&ctx, 0, hdr, sizeof(hdr), NULL, 0);
    upd(&ctx, 0, C, HSS_N, NULL, 0);
    upd(&ctx, CX_LAST, msg, len, h, 32);
    memcpy(qc, h, HSS_N);
    uint16_t sum = 0;
    for (uint16_t i = 0; i < HSS_N * 4; i++) sum += 3 - hss_digit(qc, i);
    hss_u16(qc + HSS_N, (uint16_t) (sum << 6));
}

void hss_lms_public(const uint8_t I[16], const uint8_t *nodes, uint8_t out[48]) {
    hss_u32(out, HSS_LMS_TYPE);
    hss_u32(out + 4, HSS_OTS_TYPE);
    memcpy(out + 8, I, 16);
    memcpy(out + 24, nodes, HSS_N);  // T[1]
}

void hss_type_and_path(const uint8_t *nodes, uint32_t leaf, uint8_t out[4 + 5 * HSS_N]) {
    hss_u32(out, HSS_LMS_TYPE);
    uint32_t r = HSS_LEAVES + leaf;
    for (int k = 0; k < 5; k++) {
        memcpy(out + 4 + k * HSS_N, nodes + ((r ^ 1) - 1) * HSS_N, HSS_N);
        r >>= 1;
    }
}
