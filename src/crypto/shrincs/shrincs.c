#include <string.h>
#include "shrincs.h"

/* Wipe that the compiler cannot drop (secrets: sk_seed/sk_prf blocks, chain
 * starts, FORS secrets, HMAC pads). */
static void wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *) p;
    while (n--) *v++ = 0;
}

void (*shrincs_progress_hook)(void) = 0;

/* ---- address types ---------------------------------------------------------------------------- */
enum {
    SL_WOTS_TW_HASH = 0,
    SL_WOTS_TW_PK = 1,
    SL_XMSS_TREE = 2,
    SL_FORS_TREE = 3,
    SL_FORS_ROOTS = 4,
    SL_WOTS_TW_PRF = 5,
    SL_FORS_PRF = 6,
    SF_WOTS_C_HASH = 16,
    SF_WOTS_C_PK = 17,
    SF_FXMSS_TREE = 18,
    SF_WOTS_C_PRF = 21,
    SF_WOTS_C_GRIND = 22
};

#define WC_CHAINS 32 /* WOTS+C chains (w = 16) */
#define WC_SUM 240
#define WT_CHAINS 35 /* WOTS-TW: 32 + 3 checksum digits */
#define XMSS_H 9
#define LAYERS 5
#define FORS_H 13
#define FORS_K 10

static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t) (v >> 24);
    p[1] = (uint8_t) (v >> 16);
    p[2] = (uint8_t) (v >> 8);
    p[3] = (uint8_t) v;
}

static void adrs(uint8_t a[22], uint8_t height, uint64_t index, uint8_t type, uint32_t w1, uint32_t w2,
                 uint32_t w3) {
    a[0] = height;
    for (int i = 0; i < 8; i++) a[1 + i] = (uint8_t) (index >> (56 - 8 * i));
    a[9] = type;
    put32(a + 10, w1);
    put32(a + 14, w2);
    put32(a + 18, w3);
}

static uint32_t g_hash_count;
static void tick(void) {
    if ((++g_hash_count & 0x1FFF) == 0 && shrincs_progress_hook) shrincs_progress_hook();
}

/* SHA-256(pk_seed || 0^48 || a || m)[:16] or Keccak-256(pk_seed || a || m)[:16], from the cached state after the prefix. */
static void th(const shrincs_key_t *k, const uint8_t a[22], const uint8_t *m, size_t mlen, uint8_t out[16]) {
    sh_hash_t s = k->mid;
    uint8_t d[32];
    sh_hash_update(&s, a, 22);
    sh_hash_update(&s, m, mlen);
    sh_hash_final(&s, d);
    memcpy(out, d, 16);
    // a PRF call leaves sk_seed in the block buffer and a chain start in d
    wipe(&s, sizeof(s));
    wipe(d, sizeof(d));
    tick();
}

/* base_2b of FIPS 205 (big-endian bit stream), trailing missing bits = 0 */
static void base_2b(const uint8_t *x, size_t xlen, unsigned b, unsigned out_len, uint16_t *out) {
    size_t j = 0;
    unsigned bits = 0;
    uint32_t total = 0;
    for (unsigned o = 0; o < out_len; o++) {
        while (bits < b) {
            total = (total << 8) | (j < xlen ? x[j] : 0);
            j++;
            bits += 8;
        }
        bits -= b;
        out[o] = (uint16_t) (total >> bits);
        total &= (1u << bits) - 1u;
    }
}

/* ---- key ------------------------------------------------------------------------------------------ */
int shrincs_key_init(shrincs_key_t *k, const uint8_t seed[48], uint8_t shape, uint8_t depth) {
    return shrincs_key_init_alg(k, seed, shape, depth, SH_ALG_SHA256);
}

int shrincs_key_init_alg(shrincs_key_t *k, const uint8_t seed[48], uint8_t shape, uint8_t depth, uint8_t alg) {
    if (depth == 0 || (alg != SH_ALG_SHA256 && alg != SH_ALG_KECCAK)) return 0;
    if (shape == SHRINCS_SHAPE_UNBALANCED) {
        if (depth > SHRINCS_UXMSS_MAX_DEPTH) return 0;
    } else if (shape == SHRINCS_SHAPE_BALANCED) {
        if (depth > SHRINCS_BXMSS_MAX_DEPTH) return 0;
    } else {
        return 0;
    }
    uint8_t first[64];
    memset(k, 0, sizeof *k);
    memcpy(k->sk_seed, seed, 16);
    memcpy(k->sk_prf, seed + 16, 16);
    memcpy(k->pk_seed, seed + 32, 16);
    k->shape = shape;
    k->depth = depth;
    k->alg = alg;
    memset(first, 0, 64);
    memcpy(first, k->pk_seed, 16);
    sh_hash_init(&k->mid, alg);
    /* SHA-256: pk_seed || 0^48 fills the first block; Keccak: pk_seed alone (no pad) */
    sh_hash_update(&k->mid, first, alg == SH_ALG_KECCAK ? 16 : 64);
    return 1;
}

void shrincs_public_key(const shrincs_key_t *k, uint8_t pk[48]) {
    memcpy(pk, k->pk_seed, 16);
    memcpy(pk + 16, k->sl_root, 16);
    memcpy(pk + 32, k->sf_root, 16);
}

/* ---- generic tree hash with authentication path capture ------------------------------------------- */
typedef void (*leaf_fn)(const shrincs_key_t *k, const void *arg, uint32_t leaf, uint8_t out[16]);
typedef void (*node_fn)(const shrincs_key_t *k, const void *arg, unsigned h, uint32_t idx, const uint8_t lr[32],
                        uint8_t out[16]);

/* Perfect tree of height H over leaves 0 .. 2^H - 1; node (h, idx) local to the tree.
 * auth (H x 16 bytes) receives the path of leaf `target` when non-NULL. */
static void treehash(const shrincs_key_t *k, unsigned H, leaf_fn lf, node_fn nf, const void *arg, uint32_t target,
                     uint8_t *auth, uint8_t root[16]) {
    uint8_t stack[16][16];
    uint8_t sh[16];
    uint8_t lr[32];
    unsigned sp = 0;
    for (uint32_t leaf = 0; leaf < (1u << H); leaf++) {
        uint8_t node[16];
        unsigned h = 0;
        uint32_t idx = leaf;
        lf(k, arg, leaf, node);
        if (auth && idx == (target ^ 1u)) memcpy(auth, node, 16);
        while (sp > 0 && sh[sp - 1] == h) {
            memcpy(lr, stack[sp - 1], 16);
            memcpy(lr + 16, node, 16);
            sp--;
            h++;
            idx >>= 1;
            nf(k, arg, h, idx, lr, node);
            if (auth && h < H && idx == ((target >> h) ^ 1u)) memcpy(auth + 16 * h, node, 16);
        }
        memcpy(stack[sp], node, 16);
        sh[sp] = (uint8_t) h;
        sp++;
    }
    memcpy(root, stack[0], 16);
}

/* ---- WOTS+C (stateful leaves) ---------------------------------------------------------------------- */
static void wc_sk(const shrincs_key_t *k, uint8_t height, uint64_t index, uint32_t chain, uint8_t out[16]) {
    uint8_t a[22];
    adrs(a, height, index, SF_WOTS_C_PRF, ((uint32_t) k->shape << 24) | ((uint32_t) k->depth << 16), chain, 0);
    th(k, a, k->sk_seed, 16, out);
}

static void wc_chain(const shrincs_key_t *k, uint8_t height, uint64_t index, uint32_t chain, unsigned start,
                     unsigned stop, uint8_t node[16]) {
    uint8_t a[22];
    for (unsigned j = start; j < stop; j++) {
        adrs(a, height, index, SF_WOTS_C_HASH, 0, chain, j);
        th(k, a, node, 16, node);
    }
}

static void wc_pk(const shrincs_key_t *k, uint8_t height, uint64_t index, uint8_t out[16]) {
    uint8_t a[22], tip[16], d[32];
    sh_hash_t s = k->mid;
    adrs(a, height, index, SF_WOTS_C_PK, 0, 0, 0);
    sh_hash_update(&s, a, 22);
    for (uint32_t i = 0; i < WC_CHAINS; i++) {
        wc_sk(k, height, index, i, tip);
        wc_chain(k, height, index, i, 0, 15, tip);
        sh_hash_update(&s, tip, 16);
    }
    sh_hash_final(&s, d);
    memcpy(out, d, 16);
    tick();
}

static void fx_parent(const shrincs_key_t *k, uint8_t height, uint64_t index, const uint8_t lr[32], uint8_t out[16]) {
    uint8_t a[22];
    adrs(a, height, index, SF_FXMSS_TREE, 0, 0, 0);
    th(k, a, lr, 32, out);
}

/* balanced FXMSS: leaves at height 255 - depth */
static void bx_leaf(const shrincs_key_t *k, const void *arg, uint32_t leaf, uint8_t out[16]) {
    (void) arg;
    wc_pk(k, (uint8_t) (SHRINCS_FXMSS_HEIGHT - k->depth), leaf, out);
}
static void bx_node(const shrincs_key_t *k, const void *arg, unsigned h, uint32_t idx, const uint8_t lr[32],
                    uint8_t out[16]) {
    (void) arg;
    fx_parent(k, (uint8_t) (SHRINCS_FXMSS_HEIGHT - k->depth + h), idx, lr, out);
}

/* unbalanced FXMSS: L_q = leaf (index 1, height 255 - q), q = 1..d; last leaf (index 0, height 255 - d);
 * spine S_d = last leaf, S_q = H(S_{q+1} || L_{q+1}) at (index 0, height 255 - q); root = S_0.
 * Computes S_from (from >= 1 .. d) or the root (from = 0). */
static void ux_spine(const shrincs_key_t *k, unsigned from, uint8_t out[16]) {
    uint8_t lr[32];
    unsigned d = k->depth;
    wc_pk(k, (uint8_t) (SHRINCS_FXMSS_HEIGHT - d), 0, out); /* S_d */
    for (unsigned q = d; q > from; q--) {
        /* S_{q-1} = H(S_q || L_q) */
        memcpy(lr, out, 16);
        wc_pk(k, (uint8_t) (SHRINCS_FXMSS_HEIGHT - q), 1, lr + 16);
        fx_parent(k, (uint8_t) (SHRINCS_FXMSS_HEIGHT - (q - 1)), 0, lr, out);
    }
}

void shrincs_compute_sf_root(shrincs_key_t *k) {
    if (k->shape == SHRINCS_SHAPE_UNBALANCED) {
        ux_spine(k, 0, k->sf_root);
    } else {
        treehash(k, k->depth, bx_leaf, bx_node, 0, 0, 0, k->sf_root);
    }
}

uint32_t shrincs_sf_capacity(uint8_t shape, uint8_t depth) {
    if (shape == SHRINCS_SHAPE_UNBALANCED) return (uint32_t) depth + 1u;
    return 1u << depth;
}

int shrincs_leaf_select(uint8_t shape, uint8_t depth, uint32_t ctr, uint32_t *index, uint8_t *height) {
    if (shape == SHRINCS_SHAPE_UNBALANCED) {
        if (ctr == depth) {
            *index = 0;
            *height = (uint8_t) (SHRINCS_FXMSS_HEIGHT - depth);
            return 1;
        }
        if (ctr < depth) {
            *index = 1;
            *height = (uint8_t) (SHRINCS_FXMSS_HEIGHT - 1 - ctr);
            return 1;
        }
        return 0;
    }
    if (ctr < (1u << depth)) {
        *index = ctr;
        *height = (uint8_t) (SHRINCS_FXMSS_HEIGHT - depth);
        return 1;
    }
    return 0;
}

/* ---- WOTS-TW / XMSS (stateless hypertree) ------------------------------------------------------- */
typedef struct {
    uint8_t layer;
    uint64_t tree;
} xmss_arg_t;

static void wt_sk(const shrincs_key_t *k, uint8_t layer, uint64_t tree, uint32_t kp, uint32_t chain, uint8_t out[16]) {
    uint8_t a[22];
    adrs(a, layer, tree, SL_WOTS_TW_PRF, kp, chain, 0);
    th(k, a, k->sk_seed, 16, out);
}

static void wt_chain(const shrincs_key_t *k, uint8_t layer, uint64_t tree, uint32_t kp, uint32_t chain,
                     unsigned start, unsigned stop, uint8_t node[16]) {
    uint8_t a[22];
    for (unsigned j = start; j < stop; j++) {
        adrs(a, layer, tree, SL_WOTS_TW_HASH, kp, chain, j);
        th(k, a, node, 16, node);
    }
}

static void xmss_leaf(const shrincs_key_t *k, const void *arg, uint32_t kp, uint8_t out[16]) {
    const xmss_arg_t *x = (const xmss_arg_t *) arg;
    uint8_t a[22], tip[16], d[32];
    sh_hash_t s = k->mid;
    adrs(a, x->layer, x->tree, SL_WOTS_TW_PK, kp, 0, 0);
    sh_hash_update(&s, a, 22);
    for (uint32_t i = 0; i < WT_CHAINS; i++) {
        wt_sk(k, x->layer, x->tree, kp, i, tip);
        wt_chain(k, x->layer, x->tree, kp, i, 0, 15, tip);
        sh_hash_update(&s, tip, 16);
    }
    sh_hash_final(&s, d);
    memcpy(out, d, 16);
    tick();
}

static void xmss_node(const shrincs_key_t *k, const void *arg, unsigned h, uint32_t idx, const uint8_t lr[32],
                      uint8_t out[16]) {
    const xmss_arg_t *x = (const xmss_arg_t *) arg;
    uint8_t a[22];
    adrs(a, x->layer, x->tree, SL_XMSS_TREE, 0, h, idx);
    th(k, a, lr, 32, out);
}

void shrincs_compute_sl_root(shrincs_key_t *k) {
    xmss_arg_t x = {LAYERS - 1, 0};
    treehash(k, XMSS_H, xmss_leaf, xmss_node, &x, 0, 0, k->sl_root);
}

static void wt_indexes(const uint8_t msg[16], uint16_t idx[WT_CHAINS]) {
    unsigned sum = 0;
    base_2b(msg, 16, 4, 32, idx);
    for (int i = 0; i < 32; i++) sum += idx[i];
    unsigned c = 32 * 15 - sum;
    idx[32] = (uint16_t) ((c >> 8) & 15);
    idx[33] = (uint16_t) ((c >> 4) & 15);
    idx[34] = (uint16_t) (c & 15);
}

/* XMSS signature (WOTS-TW || auth) of msg at leaf kp of tree (layer, tree); root out. */
static void xmss_sign(const shrincs_key_t *k, uint8_t layer, uint64_t tree, uint32_t kp, const uint8_t msg[16],
                      uint8_t *sig, uint8_t root[16]) {
    uint16_t idx[WT_CHAINS];
    xmss_arg_t x = {layer, tree};
    wt_indexes(msg, idx);
    for (uint32_t i = 0; i < WT_CHAINS; i++) {
        uint8_t *n = sig + 16 * i;
        wt_sk(k, layer, tree, kp, i, n);
        wt_chain(k, layer, tree, kp, i, 0, idx[i], n);
    }
    treehash(k, XMSS_H, xmss_leaf, xmss_node, &x, kp, sig + 16 * WT_CHAINS, root);
}

/* ---- FORS --------------------------------------------------------------------------------------------- */
typedef struct {
    uint64_t tree;
    uint32_t kp;
    uint32_t base; /* forest-wide index of the tree's first leaf */
} fors_arg_t;

static void fors_sk(const shrincs_key_t *k, uint64_t tree, uint32_t kp, uint32_t gidx, uint8_t out[16]) {
    uint8_t a[22];
    adrs(a, 0, tree, SL_FORS_PRF, kp, 0, gidx);
    th(k, a, k->sk_seed, 16, out);
}

static void fors_leaf(const shrincs_key_t *k, const void *arg, uint32_t leaf, uint8_t out[16]) {
    const fors_arg_t *f = (const fors_arg_t *) arg;
    uint8_t a[22], sk[16];
    fors_sk(k, f->tree, f->kp, f->base + leaf, sk);
    adrs(a, 0, f->tree, SL_FORS_TREE, f->kp, 0, f->base + leaf);
    th(k, a, sk, 16, out);
    wipe(sk, sizeof(sk));
}

static void fors_node(const shrincs_key_t *k, const void *arg, unsigned h, uint32_t idx, const uint8_t lr[32],
                      uint8_t out[16]) {
    const fors_arg_t *f = (const fors_arg_t *) arg;
    uint8_t a[22];
    adrs(a, 0, f->tree, SL_FORS_TREE, f->kp, h, (f->base >> h) + idx);
    th(k, a, lr, 32, out);
}

/* ---- signing ------------------------------------------------------------------------------------------ */
size_t shrincs_sign_sl(const shrincs_key_t *k, const uint8_t *msg, size_t mlen, const uint8_t *ctx, size_t ctxlen,
                       const uint8_t *opt_rand, uint8_t *out) {
    if (ctxlen > 255) return 0;
    uint8_t pre[2] = {0, (uint8_t) ctxlen};
    uint8_t R[16], inner[32], digest[32], zero4[4] = {0, 0, 0, 0};
    sh_hash_t s;
    /* contextualized message M' = 0 || len(ctx) || ctx || sf_root || msg */
    /* R = HMAC(sk_prf, opt_rand || M')[:16] */
    {
        const size_t B = sh_hash_block(k->alg);
        uint8_t pad[136], ih[32];
        memset(pad, 0, sizeof(pad));
        memcpy(pad, k->sk_prf, 16);
        for (size_t i = 0; i < B; i++) pad[i] ^= 0x36;
        sh_hash_init(&s, k->alg);
        sh_hash_update(&s, pad, B);
        sh_hash_update(&s, opt_rand ? opt_rand : k->pk_seed, 16);
        sh_hash_update(&s, pre, 2);
        sh_hash_update(&s, ctx, ctxlen);
        sh_hash_update(&s, k->sf_root, 16);
        sh_hash_update(&s, msg, mlen);
        sh_hash_final(&s, ih);
        for (size_t i = 0; i < B; i++) pad[i] ^= 0x36 ^ 0x5C;
        sh_hash_init(&s, k->alg);
        sh_hash_update(&s, pad, B);
        sh_hash_update(&s, ih, 32);
        sh_hash_final(&s, ih);
        memcpy(R, ih, 16);
        wipe(pad, sizeof(pad));
        wipe(ih, sizeof(ih));
        wipe(&s, sizeof(s));
    }
    /* H_msg_sl = H(R || pk_seed || SHA256(R || pk_seed || sl_root || M') || 0^4) */
    sh_hash_init(&s, k->alg);
    sh_hash_update(&s, R, 16);
    sh_hash_update(&s, k->pk_seed, 16);
    sh_hash_update(&s, k->sl_root, 16);
    sh_hash_update(&s, pre, 2);
    sh_hash_update(&s, ctx, ctxlen);
    sh_hash_update(&s, k->sf_root, 16);
    sh_hash_update(&s, msg, mlen);
    sh_hash_final(&s, inner);
    sh_hash_init(&s, k->alg);
    sh_hash_update(&s, R, 16);
    sh_hash_update(&s, k->pk_seed, 16);
    sh_hash_update(&s, inner, 32);
    sh_hash_update(&s, zero4, 4);
    sh_hash_final(&s, digest);

    uint64_t tree = 0;
    for (int i = 17; i < 22; i++) tree = (tree << 8) | digest[i];
    tree &= (((uint64_t) 1) << 36) - 1;
    uint32_t leaf = (((uint32_t) digest[22] << 8) | digest[23]) & 511u;

    uint8_t *p = out;
    *p++ = 0xFF;
    memcpy(p, R, 16);
    p += 16;

    /* FORS */
    uint16_t fidx[FORS_K];
    uint8_t roots[16 * FORS_K];
    base_2b(digest, 17, FORS_H, FORS_K, fidx);
    for (uint32_t i = 0; i < FORS_K; i++) {
        fors_arg_t f = {tree, leaf, i << FORS_H};
        fors_sk(k, tree, leaf, f.base + fidx[i], p);
        treehash(k, FORS_H, fors_leaf, fors_node, &f, fidx[i], p + 16, roots + 16 * i);
        p += 16 * (FORS_H + 1);
    }
    uint8_t a[22], node[16];
    adrs(a, 0, tree, SL_FORS_ROOTS, leaf, 0, 0);
    th(k, a, roots, sizeof roots, node);

    /* hypertree */
    for (uint8_t layer = 0; layer < LAYERS; layer++) {
        xmss_sign(k, layer, tree, leaf, node, p, node);
        p += 16 * (WT_CHAINS + XMSS_H);
        leaf = (uint32_t) (tree & 511u);
        tree >>= XMSS_H;
    }
    return (size_t) (p - out);
}

size_t shrincs_sign_sf(const shrincs_key_t *k, uint32_t ctr, const uint8_t *msg, size_t mlen, const uint8_t *ctx,
                       size_t ctxlen, uint8_t *out) {
    uint32_t index;
    uint8_t height;
    if (ctxlen > 255) return 0;
    if (!shrincs_leaf_select(k->shape, k->depth, ctr, &index, &height)) return 0;
    unsigned p_depth = SHRINCS_FXMSS_HEIGHT - height;
    uint8_t leaf9[9];
    leaf9[0] = height;
    for (int i = 0; i < 8; i++) leaf9[1 + i] = (uint8_t) (((uint64_t) index) >> (56 - 8 * i));
    uint8_t pre[2] = {0, (uint8_t) ctxlen};
    /* bound message B = 0 || len(ctx) || ctx || sl_root || msg */
    uint8_t R[16], inner[32], digest[32];
    sh_hash_t s;
    {
        const size_t B = sh_hash_block(k->alg);
        uint8_t key[136];
        memset(key, 0, sizeof(key));
        memcpy(key, k->sk_prf, 16);
        memset(key + 16, 0xFF, 48); /* 64-byte HMAC key sk_prf || 0xFF^48, zero-padded to the block */
        uint8_t pad[136], ih[32];
        for (size_t i = 0; i < B; i++) pad[i] = key[i] ^ 0x36;
        sh_hash_init(&s, k->alg);
        sh_hash_update(&s, pad, B);
        sh_hash_update(&s, k->pk_seed, 16);
        sh_hash_update(&s, leaf9, 9);
        sh_hash_update(&s, pre, 2);
        sh_hash_update(&s, ctx, ctxlen);
        sh_hash_update(&s, k->sl_root, 16);
        sh_hash_update(&s, msg, mlen);
        sh_hash_final(&s, ih);
        for (size_t i = 0; i < B; i++) pad[i] = key[i] ^ 0x5C;
        sh_hash_init(&s, k->alg);
        sh_hash_update(&s, pad, B);
        sh_hash_update(&s, ih, 32);
        sh_hash_final(&s, ih);
        memcpy(R, ih, 16);
        wipe(key, sizeof(key));
        wipe(pad, sizeof(pad));
        wipe(ih, sizeof(ih));
        wipe(&s, sizeof(s));
    }
    /* H_msg_sf = H(R || pk_seed || SHA256(R || pk_seed || sf_root || leaf9 || B) || leaf9) */
    sh_hash_init(&s, k->alg);
    sh_hash_update(&s, R, 16);
    sh_hash_update(&s, k->pk_seed, 16);
    sh_hash_update(&s, k->sf_root, 16);
    sh_hash_update(&s, leaf9, 9);
    sh_hash_update(&s, pre, 2);
    sh_hash_update(&s, ctx, ctxlen);
    sh_hash_update(&s, k->sl_root, 16);
    sh_hash_update(&s, msg, mlen);
    sh_hash_final(&s, inner);
    sh_hash_init(&s, k->alg);
    sh_hash_update(&s, R, 16);
    sh_hash_update(&s, k->pk_seed, 16);
    sh_hash_update(&s, inner, 32);
    sh_hash_update(&s, leaf9, 9);
    sh_hash_final(&s, digest);

    /* WOTS+C grinding: smallest counter whose 32 nibbles sum to 240 */
    uint16_t idx[WC_CHAINS];
    uint32_t counter;
    {
        uint8_t blk[52];
        uint8_t a[22];
        adrs(a, height, index, SF_WOTS_C_GRIND, 0, 0, 0);
        memcpy(blk, a, 10);
        memcpy(blk + 10, digest, 32);
        memset(blk + 42, 0, 10);
        for (counter = 0; counter < 65536u; counter++) {
            uint8_t hsh[32];
            blk[50] = (uint8_t) (counter >> 8);
            blk[51] = (uint8_t) counter;
            s = k->mid;
            sh_hash_update(&s, blk, 52);
            sh_hash_final(&s, hsh);
            tick();
            base_2b(hsh, 16, 4, WC_CHAINS, idx);
            unsigned sum = 0;
            for (int i = 0; i < WC_CHAINS; i++) sum += idx[i];
            if (sum == WC_SUM) break;
        }
        if (counter == 65536u) return 0;
    }

    uint8_t *p = out;
    *p++ = height;
    memcpy(p, R, 16);
    p += 16;
    unsigned ib = ((p_depth < 32 ? p_depth : 32) + 7) / 8;
    for (unsigned i = 0; i < ib; i++) *p++ = (uint8_t) (((uint64_t) index) >> (8 * (ib - 1 - i)));
    *p++ = (uint8_t) (counter >> 8);
    *p++ = (uint8_t) counter;
    for (uint32_t i = 0; i < WC_CHAINS; i++) {
        wc_sk(k, height, index, i, p);
        wc_chain(k, height, index, i, 0, idx[i], p);
        p += 16;
    }
    /* authentication path */
    if (k->shape == SHRINCS_SHAPE_BALANCED) {
        uint8_t root[16];
        treehash(k, k->depth, bx_leaf, bx_node, 0, index, p, root);
        p += 16 * p_depth;
    } else {
        unsigned d = k->depth;
        if (ctr < d) {
            /* leaf L_{c+1}: auth[0] = S_{c+1}, auth[l] = L_{c+1-l} */
            ux_spine(k, ctr + 1, p);
        } else {
            /* last leaf: auth[0] = L_d, auth[l] = L_{d-l} */
            wc_pk(k, (uint8_t) (SHRINCS_FXMSS_HEIGHT - d), 1, p);
        }
        for (unsigned l = 1; l < p_depth; l++) {
            wc_pk(k, (uint8_t) (SHRINCS_FXMSS_HEIGHT - (p_depth - l)), 1, p + 16 * l);
        }
        p += 16 * p_depth;
    }
    return (size_t) (p - out);
}
