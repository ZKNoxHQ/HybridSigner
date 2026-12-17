/* SHRINCS (draft BIP-363, shrincs-bip v0.2.0 as verified by ZKNoxHQ/ethshrincs),
 * core of ledger-shrincs (src/crypto/shrincs), and ETHSHRINCS (id 0x31): the
 * same scheme with Keccak-256 in place of SHA-256 (ZKNOX_ethshrincs.sol).
 *
 * ETHSHRINCS keys use the same paths, slots and rules; a slot records its hash
 * (shrincs_slot_t.alg, 0 for every slot written before ETHSHRINCS) and is only
 * found by its own scheme. Its seed uses the label "ZKNOX-ETHSHRINCS", so the
 * two schemes never share a seed, even on the same path.
 *
 * Key: (k, c) = SLIP-0010 ed25519-mode node (private key, chain code) of the
 * hardened path with the HMAC key "SHRINCS seed", then
 *   seed48 = SHA-256("ZKNOX-SHRINCS" || 0x00 || k || c) || SHA-256("ZKNOX-SHRINCS" || 0x01 || k || c)[0:16]
 * (ledger-shrincs derivation; the standalone app uses m/44'/9005'/0'/0'/slot').
 *
 * State: HS_SHRINCS_SLOTS keys, each bound to its path, with the next stateful
 * counter in the App Storage (src/storage, survives app updates), written and
 * read back BEFORE a stateful signature is computed. A slot is never
 * re-created, so its counter never goes back.
 *
 * KEYGEN parameters: shape (1) || depth (1) || start (4, BE). start is the
 * first stateful counter; 0xFFFFFFFF opens the key stateless-only. The key is
 * derived, so it can be restored on another device (or after a lost storage)
 * without its counter: the host must give a start past every stateful
 * signature the key ever made, or 0xFFFFFFFF. Every new slot is approved on
 * screen, with its start.
 *
 * Signature: stateful (WOTS+C / unbalanced XMSS, 548 + 16 * level bytes) while
 * leaves remain, stateless (SLH-DSA "small", 5777 bytes) when they are
 * exhausted or when the sign options ask for it (HS_SIGN_OPT_STATELESS).
 */
#include <string.h>

#include "os.h"
#include "cx.h"

#include "signer.h"
#include "pq_signers.h"

#ifdef HS_HAVE_SHRINCS

#include "shrincs.h"
#include "sh_sha256.h"
#include "hs_storage.h"

#define SLOT_MAGIC      0xA5
#define START_STATELESS 0xFFFFFFFFu

/* A failed read is an empty slot. */
#define SLOT_OFF(i) (HS_ST_OFF(shrincs) + (size_t) (i) * sizeof(shrincs_slot_t))

static bool slot_read(size_t i, shrincs_slot_t *s) {
    if (i >= HS_SHRINCS_SLOTS || !hs_storage_read(SLOT_OFF(i), s, sizeof(*s)) ||
        s->magic != SLOT_MAGIC || s->path_len == 0 || s->path_len > MAX_BIP32_PATH) {
        memset(s, 0, sizeof(*s));
        return false;
    }
    return true;
}

static bool slot_bound(const shrincs_slot_t *s, const hs_path_t *path) {
    if (s->magic != SLOT_MAGIC || s->path_len != path->len) {
        return false;
    }
    for (size_t j = 0; j < path->len; j++) {
        if (s->path[j] != (path->path[j] | 0x80000000u)) {
            return false;
        }
    }
    return true;
}

/* Index of the slot of path for hash alg (copied to *s), or -1. */
static int find_slot(uint8_t alg, const hs_path_t *path, shrincs_slot_t *s) {
    for (size_t i = 0; i < HS_SHRINCS_SLOTS; i++) {
        if (slot_read(i, s) && s->alg == alg && slot_bound(s, path)) return (int) i;
    }
    memset(s, 0, sizeof(*s));
    return -1;
}

static int free_slot(void) {
    shrincs_slot_t s;
    for (size_t i = 0; i < HS_SHRINCS_SLOTS; i++) {
        if (!slot_read(i, &s)) return (int) i;
    }
    return -1;
}

static bool derive_seed48(uint8_t alg, const hs_path_t *path, uint8_t seed48[48]) {
    static const uint8_t label_sha[] = "ZKNOX-SHRINCS";
    static const uint8_t label_kec[] = "ZKNOX-ETHSHRINCS";
    const uint8_t *label = alg == SH_ALG_KECCAK ? label_kec : label_sha;
    size_t label_len = alg == SH_ALG_KECCAK ? sizeof(label_kec) - 1 : sizeof(label_sha) - 1;
    uint8_t node[64]; /* k || c */
    uint8_t h[32];
    if (hs_slip10_node(path, "SHRINCS seed", node, node + 32) != 0) {
        explicit_bzero(node, sizeof(node));
        return false;
    }
    for (uint8_t i = 0; i < 2; i++) {
        sh_sha256_t s;
        sh_sha256_init(&s);
        sh_sha256_update(&s, label, label_len);
        sh_sha256_update(&s, &i, 1);
        sh_sha256_update(&s, node, 64);
        sh_sha256_final(&s, h);
        memcpy(seed48 + 32 * i, h, i == 0 ? 32 : 16);
        explicit_bzero(&s, sizeof(s));
    }
    explicit_bzero(node, sizeof(node));
    explicit_bzero(h, sizeof(h));
    return true;
}

static bool load_key(uint8_t alg, const hs_path_t *path, uint8_t shape, uint8_t depth, shrincs_key_t *k) {
    uint8_t seed[48];
    bool ok = derive_seed48(alg, path, seed) && shrincs_key_init_alg(k, seed, shape, depth, alg);
    explicit_bzero(seed, sizeof(seed));
    return ok;
}

static bool valid_structure(uint8_t shape, uint8_t depth) {
    if (shape == SHRINCS_SHAPE_UNBALANCED) return depth >= 1 && depth <= SHRINCS_UXMSS_MAX_DEPTH;
    if (shape == SHRINCS_SHAPE_BALANCED) return depth >= 1 && depth <= SHRINCS_BXMSS_MAX_DEPTH;
    return false;
}

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16) | ((uint32_t) p[2] << 8) | p[3];
}

/* -------------------------------------------------------------- interface */

static hs_status_t sh_keygen_check(uint8_t alg,
                                   const hs_path_t *path,
                                   const uint8_t *params,
                                   size_t params_len,
                                   hs_keygen_req_t *req) {
    shrincs_slot_t s;
    if (params_len != 6) return HS_ERR_PARAM;
    uint8_t shape = params[0], depth = params[1];
    uint32_t start = read_be32(params + 2);
    if (!valid_structure(shape, depth)) return HS_ERR_PARAM;
    uint32_t cap = shrincs_sf_capacity(shape, depth);
    if (start != START_STATELESS && start > cap) return HS_ERR_PARAM;
    if (find_slot(alg, path, &s) >= 0) {
        // idempotent for the same tree; never re-created
        return (s.shape == shape && s.depth == depth) ? HS_OK : HS_ERR_FULL;
    }
    if (free_slot() < 0) return HS_ERR_FULL;
    memset(req, 0, sizeof(*req));
    req->start = start;
    req->capacity = cap;
    memcpy(req->params, params, 6);
    req->params_len = 6;
    return HS_ERR_CONFIRM;
}

static hs_status_t sh_keygen(uint8_t alg, const hs_path_t *path, const hs_keygen_req_t *req, uint8_t *pk) {
    shrincs_slot_t cur;
    int i = find_slot(alg, path, &cur);
    if (i >= 0) {
        memcpy(pk, cur.pk, SHRINCS_PK_SIZE);
        return HS_OK;
    }
    // a new slot: only after the user approved req on screen
    if (req == NULL || !req->confirmed || req->params_len != 6) return HS_ERR_CONFIRM;
    uint8_t shape = req->params[0], depth = req->params[1];
    uint32_t start = read_be32(req->params + 2);
    if (!valid_structure(shape, depth)) return HS_ERR_PARAM;
    uint32_t cap = shrincs_sf_capacity(shape, depth);
    if (start != START_STATELESS && start > cap) return HS_ERR_PARAM;
    i = free_slot();
    if (i < 0) return HS_ERR_FULL;

    shrincs_key_t k;
    if (!load_key(alg, path, shape, depth, &k)) {
        explicit_bzero(&k, sizeof(k));
        return HS_ERR_CRYPTO;
    }
    shrincs_compute_sl_root(&k);  // ~287k hashes
    shrincs_compute_sf_root(&k);
    shrincs_public_key(&k, pk);
    explicit_bzero(&k, sizeof(k));

    shrincs_slot_t slot;
    memset(&slot, 0, sizeof(slot));
    slot.magic = SLOT_MAGIC;
    slot.shape = shape;
    slot.depth = depth;
    slot.alg = alg;
    if (start == START_STATELESS) {
        slot.exhausted = 1;
        slot.next_ctr = cap;
    } else {
        slot.next_ctr = start;
        slot.exhausted = start >= cap;
    }
    slot.epoch = hs_new_epoch();
    memcpy(slot.pk, pk, SHRINCS_PK_SIZE);
    slot.path_len = path->len;
    for (size_t j = 0; j < path->len; j++) slot.path[j] = path->path[j] | 0x80000000u;
    // mirror first, then the slot
    if (!hs_mirror_set(HS_MIRROR_SHRINCS(i), slot.epoch, slot.next_ctr) ||
        !hs_storage_write(SLOT_OFF(i), &slot, sizeof(slot))) {
        return HS_ERR_STATE;
    }
    return HS_OK;
}

static hs_status_t sh_info(uint8_t alg, const hs_path_t *path, hs_key_info_t *info) {
    shrincs_slot_t s;
    memset(info, 0, sizeof(*info));
    if (find_slot(alg, path, &s) < 0) {
        info->key_state = HS_KEY_NONE;
        return HS_OK;
    }
    info->key_state = HS_KEY_READY;
    info->next = s.next_ctr;
    info->capacity = shrincs_sf_capacity(s.shape, s.depth);
    info->exhausted = s.exhausted || s.next_ctr >= info->capacity;
    return HS_OK;
}

static hs_status_t sh_prepare(uint8_t alg, const hs_path_t *path, uint8_t opts, hs_ticket_t *t) {
    shrincs_slot_t s;
    if ((opts & ~HS_SIGN_OPT_STATELESS) != 0) return HS_ERR_PARAM;
    int i = find_slot(alg, path, &s);
    if (i < 0) return HS_ERR_NO_KEY;
    uint32_t cap = shrincs_sf_capacity(s.shape, s.depth);
    if (!s.exhausted && !hs_mirror_ok(HS_MIRROR_SHRINCS(i), s.epoch, s.next_ctr)) {
        // an older App Storage under this install: next_ctr may be stale
        s.exhausted = 1;
        if (!hs_storage_write(SLOT_OFF(i), &s, sizeof(s))) return HS_ERR_STATE;
    }
    memset(t, 0, sizeof(*t));
    t->stateless = ((opts & HS_SIGN_OPT_STATELESS) || s.exhausted || s.next_ctr >= cap) ? 1 : 0;
    // stateful only once the keys were checked against this install (R2)
    if (!t->stateless && !hs_stateful_ready()) return HS_ERR_STATE;
    t->index = s.next_ctr;
    t->capacity = cap;
    return HS_OK;
}

static hs_status_t sh_sign(uint8_t alg,
                           const hs_path_t *path,
                           const hs_ticket_t *t,
                           const uint8_t hash[32],
                           uint8_t *sig,
                           size_t *sig_len) {
    shrincs_slot_t s;
    *sig_len = 0;
    int i = find_slot(alg, path, &s);
    if (i < 0) return HS_ERR_NO_KEY;
    uint8_t shape = s.shape, depth = s.depth;
    uint32_t cap = shrincs_sf_capacity(shape, depth);
    uint32_t ctr = 0;
    if (!t->stateless) {
        ctr = s.next_ctr;
        // the approved counter must still be the next one
        if (ctr != t->index || s.exhausted || ctr >= cap ||
            !hs_mirror_ok(HS_MIRROR_SHRINCS(i), s.epoch, ctr) || !hs_stateful_ready()) {
            return HS_ERR_STATE;
        }
        // burn the leaf: NVM mirror, then the storage, read back
        shrincs_slot_t back;
        s.next_ctr = ctr + 1;
        s.exhausted = s.next_ctr >= cap ? 1 : 0;
        if (!hs_mirror_set(HS_MIRROR_SHRINCS(i), s.epoch, s.next_ctr) ||
            !hs_storage_write(SLOT_OFF(i), &s, sizeof(s)) || !slot_read((size_t) i, &back) ||
            back.next_ctr != ctr + 1) {
            return HS_ERR_STATE;
        }
    }
    shrincs_key_t k;
    if (!load_key(alg, path, shape, depth, &k)) {
        explicit_bzero(&k, sizeof(k));
        return HS_ERR_CRYPTO;
    }
    // the stored key must be the key of this device seed and path
    if (memcmp(s.pk, k.pk_seed, 16) != 0) {
        explicit_bzero(&k, sizeof(k));
        return HS_ERR_NO_KEY;
    }
    // roots from the stored public key (saves ~287k hashes per signature)
    memcpy(k.sl_root, s.pk + 16, 16);
    memcpy(k.sf_root, s.pk + 32, 16);
    size_t n = t->stateless ? shrincs_sign_sl(&k, hash, 32, NULL, 0, NULL, sig)
                            : shrincs_sign_sf(&k, ctr, hash, 32, NULL, 0, sig);
    explicit_bzero(&k, sizeof(k));
    if (n == 0 || n > SHRINCS_SL_SIG_SIZE) return HS_ERR_CRYPTO;
    *sig_len = n;
    return HS_OK;
}

/* After an update or restore next_ctr may be behind the leaves really spent:
 * every slot becomes stateless-only (it keeps signing, with the SLH-DSA path). */
static bool sh_retire(uint8_t alg, bool all) {
    bool ok = true;
    for (size_t i = 0; i < HS_SHRINCS_SLOTS; i++) {
        shrincs_slot_t s, back;
        if (!slot_read(i, &s) || s.alg != alg || s.exhausted) continue;
        if (!all && hs_mirror_ok(HS_MIRROR_SHRINCS(i), s.epoch, s.next_ctr)) continue;
        s.exhausted = 1;
        ok &= hs_storage_write(SLOT_OFF(i), &s, sizeof(s)) && slot_read(i, &back) && back.exhausted == 1;
    }
    return ok;
}

/* One body for both schemes, the hash as first argument. */
#define SH_WRAP(tag, alg)                                                                                         \
    static hs_status_t tag##_keygen_check(const hs_path_t *p, const uint8_t *pr, size_t n, hs_keygen_req_t *r) { \
        return sh_keygen_check(alg, p, pr, n, r);                                                                \
    }                                                                                                            \
    static hs_status_t tag##_keygen(const hs_path_t *p, const hs_keygen_req_t *r, uint8_t *pk) {                 \
        return sh_keygen(alg, p, r, pk);                                                                         \
    }                                                                                                            \
    static hs_status_t tag##_info(const hs_path_t *p, hs_key_info_t *i) {                                        \
        return sh_info(alg, p, i);                                                                               \
    }                                                                                                            \
    static hs_status_t tag##_prepare(const hs_path_t *p, uint8_t o, hs_ticket_t *t) {                            \
        return sh_prepare(alg, p, o, t);                                                                         \
    }                                                                                                            \
    static hs_status_t tag##_sign(const hs_path_t *p, const hs_ticket_t *t, const uint8_t h[32], uint8_t *sig,   \
                                  size_t *len) {                                                                 \
        return sh_sign(alg, p, t, h, sig, len);                                                                  \
    }                                                                                                            \
    static bool tag##_retire(bool all) {                                                                         \
        return sh_retire(alg, all);                                                                              \
    }

SH_WRAP(sha, SH_ALG_SHA256)
SH_WRAP(kec, SH_ALG_KECCAK)

const hs_pq_signer_t HS_SIGNER_SHRINCS = {
    .id = HS_PQ_SHRINCS,
    .flags = HS_F_STATEFUL | HS_F_NVM_KEY | HS_F_STATELESS_MODE,
    .name = "SHRINCS",
    .pk_len = SHRINCS_PK_SIZE,
    .sig_max_len = SHRINCS_SL_SIG_SIZE,
    .keygen_check = sha_keygen_check,
    .keygen = sha_keygen,
    .step = NULL,
    .info = sha_info,
    .prepare = sha_prepare,
    .sign = sha_sign,
    .retire = sha_retire,
};

const hs_pq_signer_t HS_SIGNER_ETHSHRINCS = {
    .id = HS_PQ_ETHSHRINCS,
    .flags = HS_F_STATEFUL | HS_F_NVM_KEY | HS_F_STATELESS_MODE,
    .name = "ETHSHRINCS",
    .pk_len = SHRINCS_PK_SIZE,
    .sig_max_len = SHRINCS_SL_SIG_SIZE,
    .keygen_check = kec_keygen_check,
    .keygen = kec_keygen,
    .step = NULL,
    .info = kec_info,
    .prepare = kec_prepare,
    .sign = kec_sign,
    .retire = kec_retire,
};

#endif
