/* Host harness of the ZKNOX-HSS device core (ledger-hss/src/hss_core.c, compiled
 * unmodified): builds the test-key HSS key and signatures exactly as main.c does
 * (rnd = SHA-256(seed || u8(label) || u16(index))) and prints hex.
 *   hss_core_host <seed32hex> <msghex> q1 [q2 ...]   -> line 1: pk, then one signature per q
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "hss_core.h"
#include "cx.h"

static uint8_t seed[32];
static void rnd(uint8_t label, uint16_t index, uint8_t *out, size_t len) {
    uint8_t b[35], h[32];
    memcpy(b, seed, 32); b[32] = label; hss_u16(b + 33, index);
    cx_hash_sha256(b, 35, h, 32); memcpy(out, h, len);
}
static int unhex(const char *s, uint8_t *o, size_t max) {
    size_t n = strlen(s) / 2; if (n > max) return -1;
    for (size_t i = 0; i < n; i++) { unsigned v; sscanf(s + 2 * i, "%2x", &v); o[i] = (uint8_t) v; }
    return (int) n;
}
static void phex(const uint8_t *d, size_t n) { for (size_t i = 0; i < n; i++) printf("%02x", d[i]); }
static void tree(hss_tree_sec_t *t, uint8_t li, uint8_t ls, uint16_t idx, uint8_t *nodes) {
    rnd(li, idx, t->I, 16); rnd(ls, idx, t->seed, HSS_N);
    for (uint32_t q = 0; q < HSS_LEAVES; q++) hss_leaf(t, q, nodes + (HSS_LEAVES - 1 + q) * HSS_N);
    hss_interior(t->I, nodes);
}
static void lms_sig(const hss_tree_sec_t *t, const uint8_t *nodes, uint32_t q, const uint8_t C[HSS_N],
                    const uint8_t *msg, size_t len) {
    uint8_t qc[HSS_N + 2], b[4], y[HSS_N], tp[4 + 5 * HSS_N];
    hss_msg_digits(t->I, q, C, msg, len, qc);
    hss_u32(b, q); phex(b, 4); hss_u32(b, HSS_OTS_TYPE); phex(b, 4); phex(C, HSS_N);
    for (uint16_t i = 0; i < HSS_P; i++) { hss_ots_secret(t, q, i, y); hss_chain(t->I, q, i, y, 0, hss_digit(qc, i)); phex(y, HSS_N); }
    hss_type_and_path(nodes, q, tp); phex(tp, sizeof tp);
}
int main(int argc, char **argv) {
    static uint8_t top_nodes[HSS_NODES_LEN], bot_nodes[HSS_NODES_LEN];
    uint8_t msg[256], pub[48], b[4], C[HSS_N];
    hss_tree_sec_t top, bot;
    if (argc < 4 || unhex(argv[1], seed, 32) != 32) { fprintf(stderr, "usage\n"); return 2; }
    int ml = unhex(argv[2], msg, sizeof msg);
    tree(&top, 0, 1, 0, top_nodes);
    hss_lms_public(top.I, top_nodes, pub);
    hss_u32(b, 2); phex(b, 4); phex(pub, 48); printf("\n");
    for (int a = 3; a < argc; a++) {
        uint16_t q = (uint16_t) atoi(argv[a]), t = q >> 5;
        tree(&bot, 2, 3, t, bot_nodes);
        hss_u32(b, 1); phex(b, 4);
        hss_lms_public(bot.I, bot_nodes, pub);
        rnd(4, t, C, HSS_N); lms_sig(&top, top_nodes, t, C, pub, 48);
        phex(pub, 48);
        rnd(5, q, C, HSS_N); lms_sig(&bot, bot_nodes, q & 31, C, msg, (size_t) ml);
        printf("\n");
    }
    return 0;
}
