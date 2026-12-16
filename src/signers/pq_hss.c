/* HSS (RFC 8554 / RFC 9858 / NIST SP 800-208), the parameter set of the ZKNOX
 * Keycard applet keycard-hss 0.1.0 and of ledger-hss: two levels of
 * LMS_SHA256_M24_H5 / LMOTS_SHA256_N24_W2, SHA-256/192, 1024 signatures,
 * 52-byte public key, 5212-byte signature. Core: src/crypto/hss (ledger-hss).
 *
 * Key: random, as in ledger-hss and on the Keycard: I and SEED of each tree and
 * C of each signature come from the TRNG. It is NOT derived from the seed
 * phrase (Simon's decision, audit thread): a derived stateful key comes back
 * after a restore or an app update without its counter, and one reused leaf
 * lets anyone forge signatures. The key is therefore not tied to a path: the
 * path of the APDUs is accepted and ignored (HS_F_DEVICE_KEY). In a TEST_INS
 * build, KEYGEN can make a test key whose secrets are
 * SHA-256(seed || u8(label) || u16(index)) of a host seed (ledger-hss test key).
 *
 * State: in the SDK App Storage (src/storage), which survives app updates;
 * missing or corrupted storage reads as EMPTY, never as a reset counter.
 * The counter q is spent (written q + 1) BEFORE the one-time signature is
 * computed: a power cut can burn an index, never reuse one (keycard-hss
 * ADR-006). The C of a tree signature is written before its chains.
 *
 * Building a tree takes ~13k SHA-256: KEYGEN and every 32nd signature leave the
 * key in a building state that the host completes with PQ_STEP.
 */
#include <stddef.h>
#include <string.h>

#include "os.h"
#include "cx.h"

#include "signer.h"
#include "pq_signers.h"
#include "globals.h"
#include "hs_storage.h"

#ifdef HS_HAVE_HSS

#include "hss_core.h"

#define ST_EMPTY     0
#define ST_KEYGEN    1
#define ST_READY     2
#define ST_RENEW     3
#define ST_EXHAUSTED 4

#define PH_TOP_LEAVES      0
#define PH_BOTTOM_SECRETS  1
#define PH_BOTTOM_LEAVES   2
#define PH_TREE_SIG_HEADER 3
#define PH_TREE_SIG_CHAINS 4

#define RND_TOP_I       0
#define RND_TOP_SEED    1
#define RND_BOTTOM_I    2
#define RND_BOTTOM_SEED 3
#define RND_TREE_SIG_C  4
#define RND_SIG_C       5

/* KEYGEN parameters (optional first byte; a test key adds a 32-byte seed) */
#define KG_KEEP    0x00 /* load the key, create one if there is none */
#define KG_TEST    0x01 /* HAVE_TEST_INS: test key from a 32-byte host seed */
#define KG_REPLACE 0xA5 /* replace the key with a new random one (on-device approval) */

#define LEAVES_PER_STEP 4
#define HSS_SIG_LEN     (HSS_TS_LEN + 4 + 4 + HSS_N + HSS_P * HSS_N + 4 + 5 * HSS_N) /* 5212 */

#define OFF(field) (HS_ST_OFF(hss) + offsetof(hss_store_t, field))
#define FSIZE(field) sizeof(((hss_store_t *) 0)->field)

/* Storage access. A failed read zeroes the destination: state EMPTY. */
#define RD(field, dst)        hs_storage_read(OFF(field), (dst), FSIZE(field))
#define WR(field, src)        hs_storage_write(OFF(field), (src), FSIZE(field))
#define RD_AT(field, o, d, n) hs_storage_read(OFF(field) + (o), (d), (n))

/* Leaves of the tree under construction accumulate in the shared output
 * buffer across PQ_STEP APDUs; any other use of that buffer bumps its
 * generation and the phase restarts from its first leaf (deterministic). */
static struct {
    bool active;
    uint8_t leaf;
    uint32_t out_gen;
} g_job;

static hss_counter_t ctr(void) {
    hss_counter_t c;
    if (!RD(ctr, &c) || c.state > ST_EXHAUSTED || c.q > HSS_MAX_Q) {
        memset(&c, 0, sizeof(c));  // ST_EMPTY
    }
    return c;
}

/* keeps the epoch of the current key (new_key() sets a new one) */
static bool set_ctr_e(uint16_t q, uint8_t state, uint8_t phase, uint32_t epoch) {
    hss_counter_t c = {.q = q, .state = state, .phase = phase, .epoch = epoch};
    hss_counter_t back;
    return WR(ctr, &c) && RD(ctr, &back) && memcmp(&back, &c, sizeof(c)) == 0;
}

static bool set_ctr(uint16_t q, uint8_t state, uint8_t phase) {
    return set_ctr_e(q, state, phase, ctr().epoch);
}

/* The stored counter is not behind the NVM mirror (R1). */
static bool mirror_ok(hss_counter_t c) {
    return hs_mirror_ok(HS_MIRROR_HSS, c.epoch, c.q);
}

static void rnd(uint8_t label, uint16_t index, uint8_t *out, size_t len) {
#ifdef HAVE_TEST_INS
    uint8_t tk = 0;
    RD(test_key, &tk);
    if (tk == 1) {
        uint8_t b[35];
        uint8_t h[32];
        RD(test_seed, b);
        b[32] = label;
        hss_u16(b + 33, index);
        cx_hash_sha256(b, sizeof(b), h, 32);
        memcpy(out, h, len);
        explicit_bzero(b, sizeof(b));
        explicit_bzero(h, sizeof(h));
        return;
    }
#endif
    (void) label;
    (void) index;
    cx_rng_no_throw(out, len);
}

static uint16_t job_total(uint8_t state) {
    return state == ST_KEYGEN ? 2 * HSS_LEAVES : state == ST_RENEW ? HSS_LEAVES : 0;
}

/* Leaves done (of job_total). */
static uint16_t job_done(hss_counter_t c) {
    if (c.state != ST_KEYGEN && c.state != ST_RENEW) return 0;
    uint16_t total = job_total(c.state), done;
    uint16_t leaves = (g_job.active && g_job.out_gen == G_out.gen) ? g_job.leaf : 0;
    if (c.phase == PH_TOP_LEAVES) {
        done = leaves;
    } else if (c.phase == PH_BOTTOM_LEAVES) {
        done = leaves + (c.state == ST_KEYGEN ? HSS_LEAVES : 0);
    } else if (c.phase == PH_BOTTOM_SECRETS) {
        done = c.state == ST_KEYGEN ? HSS_LEAVES : 0;
    } else {
        done = total;
    }
    return done >= total ? total - 1 : done;
}

/* ------------------------------------------------------------------ the job */

static bool job_leaves(hss_counter_t c, uint16_t max_leaves, uint8_t *buf) {
    bool top = c.phase == PH_TOP_LEAVES;
    hss_tree_sec_t t;
    bool ok = top ? RD(top, &t) : RD(bot, &t);
    if (!ok) return false;
    if (!g_job.active || g_job.out_gen != G_out.gen) {
        hs_out_claim(OUT_SCRATCH, HS_PQ_HSS);
        g_job.active = true;
        g_job.leaf = 0;
        g_job.out_gen = G_out.gen;
    }
    while (max_leaves-- > 0 && g_job.leaf < HSS_LEAVES) {
        hss_leaf(&t, g_job.leaf, buf + (HSS_LEAVES - 1 + g_job.leaf) * HSS_N);
        g_job.leaf++;
    }
    if (g_job.leaf < HSS_LEAVES) {
        explicit_bzero(&t, sizeof(t));
        return true;
    }
    hss_interior(t.I, buf);
    explicit_bzero(&t, sizeof(t));
    ok = top ? hs_storage_write(OFF(top_nodes), buf, HSS_NODES_LEN)
             : hs_storage_write(OFF(bot_nodes), buf, HSS_NODES_LEN);
    g_job.active = false;
    return ok && set_ctr(c.q, c.state, top ? PH_BOTTOM_SECRETS : PH_TREE_SIG_HEADER);
}

/* I and SEED of the bottom tree serving q .. q + 31. */
static bool job_bottom_secrets(hss_counter_t c) {
    uint16_t t = c.q >> 5;
    hss_tree_sec_t s;
    rnd(RND_BOTTOM_I, t, s.I, 16);
    rnd(RND_BOTTOM_SEED, t, s.seed, HSS_N);
    bool ok = WR(bot, &s);
    explicit_bzero(&s, sizeof(s));
    g_job.active = false;
    return ok && set_ctr(c.q, c.state, PH_BOTTOM_LEAVES);
}

/* Header of the tree signature, with its C: written before any chain. */
static bool job_tree_sig_header(hss_counter_t c) {
    uint16_t t = c.q >> 5;
    uint8_t h[TS_Y];
    memset(h, 0, sizeof(h));
    hss_u32(h, 1);
    hss_u32(h + TS_Q, t);
    hss_u32(h + TS_OTS, HSS_OTS_TYPE);
    rnd(RND_TREE_SIG_C, t, h + TS_C, HSS_N);
    return hs_storage_write(OFF(tsig), h, sizeof(h)) && set_ctr(c.q, c.state, PH_TREE_SIG_CHAINS);
}

/* Leaf t of the top tree signs the public key of bottom tree t. */
static bool job_tree_sig_chains(hss_counter_t c, uint8_t *buf) {
    uint16_t t = c.q >> 5;
    hss_tree_sec_t top;
    uint8_t qc[HSS_N + 2];
    bool ok = true;
    hs_out_claim(OUT_SCRATCH, HS_PQ_HSS);
    ok &= RD(top, &top);
    ok &= RD_AT(tsig, 0, buf, TS_Y);
    ok &= RD_AT(bot_nodes, 0, buf + TS_PUB + 24, HSS_N);  // root of the bottom tree
    hss_u32(buf + TS_PUB, HSS_LMS_TYPE);
    hss_u32(buf + TS_PUB + 4, HSS_OTS_TYPE);
    ok &= RD_AT(bot, offsetof(hss_tree_sec_t, I), buf + TS_PUB + 8, 16);
    if (!ok) {
        explicit_bzero(&top, sizeof(top));
        return false;
    }
    hss_msg_digits(top.I, t, buf + TS_C, buf + TS_PUB, 48, qc);
    for (uint16_t i = 0; i < HSS_P; i++) {
        uint8_t *y = buf + TS_Y + i * HSS_N;
        hss_ots_secret(&top, t, i, y);
        hss_chain(top.I, t, i, y, 0, hss_digit(qc, i));
    }
    explicit_bzero(&top, sizeof(top));
    uint32_t r = HSS_LEAVES + t;
    hss_u32(buf + TS_LMS, HSS_LMS_TYPE);
    for (int k = 0; k < 5; k++) {
        ok &= RD_AT(top_nodes, ((r ^ 1) - 1) * HSS_N, buf + TS_PATH + k * HSS_N, HSS_N);
        r >>= 1;
    }
    return ok && hs_storage_write(OFF(tsig), buf, HSS_TS_LEN) &&
           set_ctr(c.q, ST_READY, PH_TOP_LEAVES);
}

static bool public_key(uint8_t *pk) {
    hss_u32(pk, 2);
    hss_u32(pk + 4, HSS_LMS_TYPE);
    hss_u32(pk + 8, HSS_OTS_TYPE);
    return RD_AT(top, offsetof(hss_tree_sec_t, I), pk + 12, 16) && RD_AT(top_nodes, 0, pk + 28, HSS_N);
}

/* A new key: the previous one (if any) is invalidated before anything else. */
static bool new_key(const uint8_t *test_seed) {
    hss_tree_sec_t s;
    uint8_t tk = test_seed != NULL ? 1 : 0;
    uint8_t seed[32];
    uint32_t epoch = hs_new_epoch();
    if (!set_ctr_e(0, ST_EMPTY, PH_TOP_LEAVES, 0)) return false;
    // mirror first, then the storage: a cut leaves the mirror ahead (retire)
    if (!hs_mirror_set(HS_MIRROR_HSS, epoch, 0)) return false;
    memset(seed, 0, sizeof(seed));
    if (test_seed != NULL) memcpy(seed, test_seed, 32);
    bool ok = WR(test_seed, seed) && WR(test_key, &tk);
    explicit_bzero(seed, sizeof(seed));
    rnd(RND_TOP_I, 0, s.I, 16);
    rnd(RND_TOP_SEED, 0, s.seed, HSS_N);
    ok = ok && WR(top, &s);
    explicit_bzero(&s, sizeof(s));
    g_job.active = false;
    return ok && set_ctr_e(0, ST_KEYGEN, PH_TOP_LEAVES, epoch);
}

/* -------------------------------------------------------------- interface */

static hs_status_t hss_keygen_check(const hs_path_t *path,
                                    const uint8_t *params,
                                    size_t params_len,
                                    hs_keygen_req_t *req) {
    (void) path;  // device key: not derived from a path
    uint8_t mode = params_len == 0 ? KG_KEEP : params[0];
    hss_counter_t c = ctr();
    memset(req, 0, sizeof(*req));
    req->capacity = HSS_MAX_Q;
    switch (mode) {
        case KG_KEEP:
            if (params_len > 1) return HS_ERR_PARAM;
            return HS_OK;  // load, or create a fresh random key: nothing is lost
        case KG_REPLACE:
            if (params_len != 1) return HS_ERR_PARAM;
            break;
#ifdef HAVE_TEST_INS
        case KG_TEST:
            if (params_len != 33) return HS_ERR_PARAM;
            break;
#endif
        default:
            return HS_ERR_PARAM;
    }
    memcpy(req->params, params, params_len);
    req->params_len = (uint8_t) params_len;
    if (c.state == ST_EMPTY) {
        req->confirmed = true;  // nothing to destroy: no approval needed
        return HS_OK;
    }
    req->replace = true;
    return HS_ERR_CONFIRM;  // the current key and its counter would be destroyed
}

static hs_status_t hss_keygen(const hs_path_t *path, const hs_keygen_req_t *req, uint8_t *pk) {
    (void) path;
    hss_counter_t c = ctr();
    uint8_t mode = (req != NULL && req->params_len > 0) ? req->params[0] : KG_KEEP;

    if (mode == KG_KEEP) {
        if (c.state == ST_EMPTY) {
            return new_key(NULL) ? HS_PENDING : HS_ERR_STATE;
        }
        if (c.state == ST_KEYGEN) return HS_PENDING;
        return public_key(pk) ? HS_OK : HS_ERR_STATE;
    }
    // replacing a key needs the user's approval, unless there is none
    if (c.state != ST_EMPTY && !req->confirmed) return HS_ERR_CONFIRM;
#ifdef HAVE_TEST_INS
    if (mode == KG_TEST) {
        if (req->params_len != 33) return HS_ERR_PARAM;
        return new_key(req->params + 1) ? HS_PENDING : HS_ERR_STATE;
    }
#endif
    if (mode != KG_REPLACE) return HS_ERR_PARAM;
    return new_key(NULL) ? HS_PENDING : HS_ERR_STATE;
}

static hs_status_t hss_step(uint8_t budget, uint8_t *buf, hs_key_info_t *progress) {
    hss_counter_t c = ctr();
    bool ok;
    memset(progress, 0, sizeof(*progress));
    if (c.state != ST_KEYGEN && c.state != ST_RENEW) {
        return HS_ERR_STATE;
    }
    uint16_t leaves = budget == 0 ? LEAVES_PER_STEP : budget;
    switch (c.phase) {
        case PH_TOP_LEAVES:
        case PH_BOTTOM_LEAVES:
            ok = job_leaves(c, leaves, buf);
            break;
        case PH_BOTTOM_SECRETS:
            ok = job_bottom_secrets(c);
            break;
        case PH_TREE_SIG_HEADER:
            ok = job_tree_sig_header(c);
            break;
        default:
            ok = job_tree_sig_chains(c, buf);
            break;
    }
    if (!ok) return HS_ERR_STATE;
    hss_counter_t n = ctr();
    progress->total = job_total(c.state);
    progress->next = n.q;
    progress->capacity = HSS_MAX_Q;
    if (n.state == ST_READY) {
        progress->key_state = HS_KEY_READY;
        progress->done = progress->total;
        return public_key(buf) ? HS_OK : HS_ERR_STATE;
    }
    progress->key_state = HS_KEY_BUILDING;
    progress->done = job_done(n);
    return HS_PENDING;
}

static hs_status_t hss_info(const hs_path_t *path, hs_key_info_t *info) {
    (void) path;
    hss_counter_t c = ctr();
    memset(info, 0, sizeof(*info));
    info->capacity = HSS_MAX_Q;
    info->next = c.q;
    info->exhausted = c.state == ST_EXHAUSTED;
    if (c.state == ST_EMPTY) {
        info->key_state = HS_KEY_NONE;
    } else if (c.state == ST_KEYGEN || c.state == ST_RENEW) {
        info->key_state = HS_KEY_BUILDING;
        info->done = job_done(c);
        info->total = job_total(c.state);
    } else {
        info->key_state = HS_KEY_READY;
    }
    return HS_OK;
}

static hs_status_t hss_prepare(const hs_path_t *path, uint8_t opts, hs_ticket_t *t) {
    (void) path;
    hss_counter_t c = ctr();
    if (opts != 0) return HS_ERR_PARAM;
    if (c.state == ST_EMPTY) return HS_ERR_NO_KEY;
    if (c.state == ST_EXHAUSTED) return HS_ERR_EXHAUSTED;
    // the stateful keys must have been checked against this install (R2)
    if (!hs_stateful_ready()) return HS_ERR_STATE;
    if (!mirror_ok(c)) {
        // an older App Storage under this install: q may be stale
        set_ctr(c.q, ST_EXHAUSTED, c.phase);
        return HS_ERR_EXHAUSTED;
    }
    if (c.state != ST_READY) return HS_ERR_STATE;  // being built or renewed: PQ_STEP first
    memset(t, 0, sizeof(*t));
    t->index = c.q;
    t->capacity = HSS_MAX_Q;
    return HS_OK;
}

static hs_status_t hss_sign(const hs_path_t *path,
                            const hs_ticket_t *t,
                            const uint8_t hash[32],
                            uint8_t *sig,
                            size_t *sig_len) {
    (void) path;
    uint8_t qc[HSS_N + 2];
    uint8_t c_rand[HSS_N];
    hss_counter_t c = ctr();
    *sig_len = 0;
    if (c.state != ST_READY || c.q != t->index || c.q >= HSS_MAX_Q || !mirror_ok(c) ||
        !hs_stateful_ready()) {
        return HS_ERR_STATE;  // not the approved leaf any more
    }
    uint16_t q = c.q;

    // 1. the index is spent, before any chain value exists: NVM mirror
    // first, then the App Storage
    uint16_t next = q + 1;
    bool ok;
    if (!hs_mirror_set(HS_MIRROR_HSS, c.epoch, next)) return HS_ERR_STATE;
    if ((next & 31) == 0) {
        ok = set_ctr(next, next == HSS_MAX_Q ? ST_EXHAUSTED : ST_RENEW, PH_BOTTOM_SECRETS);
    } else {
        ok = set_ctr(next, ST_READY, PH_TOP_LEAVES);
    }
    if (!ok) return HS_ERR_STATE;
    g_job.active = false;

    // 2. HSS signature = Nspk || tree signature || bottom public key || LMS signature of hash
    hss_tree_sec_t bot;
    uint32_t leaf = q & 31;
    uint8_t *p = sig;
    ok = RD_AT(tsig, 0, p, HSS_TS_LEN) && RD(bot, &bot);
    if (!ok) {
        explicit_bzero(&bot, sizeof(bot));
        return HS_ERR_STATE;
    }
    p += HSS_TS_LEN;
    rnd(RND_SIG_C, q, c_rand, sizeof(c_rand));
    hss_msg_digits(bot.I, leaf, c_rand, hash, 32, qc);
    hss_u32(p, leaf);
    hss_u32(p + 4, HSS_OTS_TYPE);
    memcpy(p + 8, c_rand, HSS_N);
    p += 8 + HSS_N;
    for (uint16_t i = 0; i < HSS_P; i++) {
        hss_ots_secret(&bot, leaf, i, p);
        hss_chain(bot.I, leaf, i, p, 0, hss_digit(qc, i));
        p += HSS_N;
    }
    explicit_bzero(&bot, sizeof(bot));
    hss_u32(p, HSS_LMS_TYPE);
    p += 4;
    uint32_t r = HSS_LEAVES + leaf;
    for (int k = 0; k < 5; k++) {
        ok &= RD_AT(bot_nodes, ((r ^ 1) - 1) * HSS_N, p, HSS_N);
        p += HSS_N;
        r >>= 1;
    }
    *sig_len = (size_t) (p - sig);
    return (ok && *sig_len == HSS_SIG_LEN) ? HS_OK : HS_ERR_CRYPTO;
}

/* After an update or restore the stored q may be behind the leaves this key
 * really spent: the key never signs again (B00B). KEYGEN A5 replaces it. */
static bool hss_retire(bool all) {
    hss_counter_t c = ctr();
    if (c.state == ST_EMPTY || c.state == ST_EXHAUSTED) return true;
    if (!all && mirror_ok(c)) return true;
    return set_ctr(c.q, ST_EXHAUSTED, c.phase);
}

const hs_pq_signer_t HS_SIGNER_HSS = {
    .id = HS_PQ_HSS,
    .flags = HS_F_STATEFUL | HS_F_NVM_KEY | HS_F_DEVICE_KEY,
    .name = "HSS",
    .pk_len = HSS_PK_LEN,
    .sig_max_len = HSS_SIG_LEN,
    .keygen_check = hss_keygen_check,
    .keygen = hss_keygen,
    .step = hss_step,
    .info = hss_info,
    .prepare = hss_prepare,
    .sign = hss_sign,
    .retire = hss_retire,
};

#endif
