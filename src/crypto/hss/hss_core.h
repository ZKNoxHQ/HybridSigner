#pragma once
// HSS with two levels of LMS_SHA256_M24_H5 / LMOTS_SHA256_N24_W2 (RFC 8554, RFC 9858, NIST SP 800-208): the
// parameter set of the ZKNOX Keycard applet keycard-hss 0.1.0. Hash: SHA-256/192 (SHA-256, first 24 bytes).
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define HSS_N          24
#define HSS_P          101
#define HSS_LEAVES     32
#define HSS_MAX_Q      1024
#define HSS_NODES_LEN  (63 * HSS_N)  // node r (1..63) at (r - 1) * N
#define HSS_TS_LEN     2632          // Nspk || LMS signature of the bottom tree || bottom public key
#define HSS_PK_LEN     52
#define HSS_LMS_TYPE   0x0A          // LMS_SHA256_M24_H5
#define HSS_OTS_TYPE   0x06          // LMOTS_SHA256_N24_W2
#define HSS_MAX_MSG    240

// offsets in the tree signature (keycard-hss HssApplet TS_*)
#define TS_Q    4
#define TS_OTS  8
#define TS_C    12
#define TS_Y    36
#define TS_LMS  2460
#define TS_PATH 2464
#define TS_PUB  2584

typedef struct {
    uint8_t I[16];
    uint8_t seed[HSS_N];
} hss_tree_sec_t;

/** x <- chain(x) for j in [start, end) (RFC 8554 algorithm 3/4 inner loop). */
void hss_chain(const uint8_t I[16], uint32_t q, uint16_t i, uint8_t x[HSS_N], uint8_t start, uint8_t end);

/** Secret x_q[i] of RFC 8554 Appendix A. */
void hss_ots_secret(const hss_tree_sec_t *t, uint32_t q, uint16_t i, uint8_t out[HSS_N]);

/** Leaf node T[32 + q] of a tree (one-time public key K, then H(I || u32(r) || D_LEAF || K)). */
void hss_leaf(const hss_tree_sec_t *t, uint32_t q, uint8_t out[HSS_N]);

/** The 31 interior nodes of a tree from its 32 leaves, in place (nodes: 63 x N). */
void hss_interior(const uint8_t I[16], uint8_t *nodes);

/** Q = H(I || u32(leaf) || D_MESG || C || msg) followed by its checksum: 26 bytes. */
void hss_msg_digits(const uint8_t I[16], uint32_t leaf, const uint8_t C[HSS_N], const uint8_t *msg, size_t len,
                    uint8_t qc[HSS_N + 2]);

/** Winternitz digit i (w = 2) of Q || checksum. */
static inline uint8_t hss_digit(const uint8_t *qc, uint16_t i) {
    return (uint8_t) ((qc[i >> 2] >> (6 - 2 * (i & 3))) & 3);
}

/** u32(LMS) || u32(OTS) || I || root: the LMS public key of a tree (48 bytes). */
void hss_lms_public(const uint8_t I[16], const uint8_t *nodes, uint8_t out[48]);

/** u32(LMS type) || 5-node path of `leaf` (124 bytes). */
void hss_type_and_path(const uint8_t *nodes, uint32_t leaf, uint8_t out[4 + 5 * HSS_N]);

void hss_u32(uint8_t *p, uint32_t v);
void hss_u16(uint8_t *p, uint16_t v);
