/* Falcon-512 / Falcon-1024 (Falcon round 3, as verified on-chain by ZKNOX),
 * on the low-RAM c-fn-dsa-alt core of ZKNOX-HW-FALCON (src/crypto/falcon).
 *
 * Key: seed = SLIP-0010 ed25519-mode private key of the hardened path with the
 * HMAC key "Falcon-512 seed" / "Falcon-1024 seed" (ZKNOX-HW-FALCON derivation;
 * the standalone app uses the fixed path m/44'/9004'/0'/0'/0'), then
 * fndsa_keygen_seeded(seed). Key generation takes seconds, so the raw key
 * (f, g, F, h) is cached in NVM, one record per degree, bound to the path and
 * to key_id = SHAKE256("falcon-key-id" || seed). KEYGEN for another path
 * replaces the record (the key is a function of the path: nothing is lost).
 *
 * Wire formats (same as ZKNOX-HW-FALCON):
 *   public key = h, n coefficients, uint16 little-endian (2n bytes)
 *   signature  = nonce (40) || s2, n coefficients, int16 little-endian (40 + 2n bytes)
 * The signed message is the 32-byte hash; the signing seed comes from the TRNG.
 */
#include <string.h>

#include "os.h"
#include "cx.h"

#include "signer.h"
#include "pq_signers.h"

#if defined(HS_HAVE_FALCON512) || defined(HS_HAVE_FALCON1024)

#include "fndsa.h"
#include "fndsa_inner.h"
#include "falcon_lowram_nvm.h"

typedef struct {
    uint8_t path_len;
    uint8_t pad[3];
    uint32_t path[MAX_BIP32_PATH];
} falcon_binding_t;

#ifdef HS_HAVE_FALCON512
typedef struct {
    falcon_binding_t bind;
    falcon_lr_key512_t key;
} falcon_rec512_t;
const falcon_rec512_t N_falcon512_real = {0};
#endif
#ifdef HS_HAVE_FALCON1024
typedef struct {
    falcon_binding_t bind;
    falcon_lr_key1024_t key;
} falcon_rec1024_t;
const falcon_rec1024_t N_falcon1024_real = {0};
#endif

/* Degree-independent view of a record (pointers into NVM). */
typedef struct {
    const falcon_binding_t *bind;
    const uint8_t *key_id;
    const int8_t *fgF; /* f | g | F, 3n bytes */
    const uint16_t *h;
    const uint8_t *fmt;
    const uint8_t *ready;
} rec_view_t;

static bool rec_view(unsigned logn, rec_view_t *v) {
#ifdef HS_HAVE_FALCON512
    if (logn == 9) {
        const falcon_rec512_t *r = (const falcon_rec512_t *) PIC(&N_falcon512_real);
        v->bind = &r->bind;
        v->key_id = r->key.key_id;
        v->fgF = r->key.f;
        v->h = r->key.h;
        v->fmt = &r->key.fmt;
        v->ready = &r->key.ready;
        return true;
    }
#endif
#ifdef HS_HAVE_FALCON1024
    if (logn == 10) {
        const falcon_rec1024_t *r = (const falcon_rec1024_t *) PIC(&N_falcon1024_real);
        v->bind = &r->bind;
        v->key_id = r->key.key_id;
        v->fgF = r->key.f;
        v->h = r->key.h;
        v->fmt = &r->key.fmt;
        v->ready = &r->key.ready;
        return true;
    }
#endif
    return false;
}

static bool rec_ready(const rec_view_t *v) {
    return FALCON_LR_NVM_U8(*v->ready) == 1 && FALCON_LR_NVM_U8(*v->fmt) == FALCON_LR_NVM_FMT;
}

static bool rec_bound_to(const rec_view_t *v, const hs_path_t *path) {
    const volatile falcon_binding_t *b = (const volatile falcon_binding_t *) v->bind;
    if (b->path_len != path->len) {
        return false;
    }
    for (size_t i = 0; i < path->len; i++) {
        // compared hardened, as derived
        if ((b->path[i] | 0x80000000u) != (path->path[i] | 0x80000000u)) {
            return false;
        }
    }
    return true;
}

static int derive_seed(unsigned logn, const hs_path_t *path, uint8_t seed[32]) {
    return hs_slip10_node(path, logn == 9 ? "Falcon-512 seed" : "Falcon-1024 seed", seed, NULL);
}

/* Temporary areas, on the stack of the APDU handler (see signer.h). */
#define KEYGEN_TMP(logn) (22u * (1u << (logn)) + 31u)
#define SIGN_TMP(logn)   (20u * (1u << (logn)) + 31u)
#ifdef HS_HAVE_FALCON1024
#define FALCON_MAX_LOGN 10
#else
#define FALCON_MAX_LOGN 9
#endif
#define FALCON_ALIGN32(p)     ((uint8_t *) (((uintptr_t) (p) + 31) & ~(uintptr_t) 31))

/* Keygen into the NVM record. scratch: the shared output buffer, >= sk + vk. */
static hs_status_t falcon_build(unsigned logn,
                                const hs_path_t *path,
                                const uint8_t seed[32],
                                const uint8_t id[32],
                                uint8_t *area,
                                uint8_t *scratch) {
    rec_view_t v;
    size_t n = (size_t) 1 << logn;
    size_t sk_len = FNDSA_SIGN_KEY_SIZE(logn), vk_len = FNDSA_VRFY_KEY_SIZE(logn);
    uint8_t zero = 0, one = 1, fmt = FALCON_LR_NVM_FMT;

    if (!rec_view(logn, &v) || sk_len + vk_len > HS_OUT_MAX) {
        return HS_ERR_PARAM;
    }
    uint8_t *sk = scratch, *vk = scratch + sk_len;
    // invalidate first: a cut keygen leaves no half-written key marked ready
    nvm_write((void *) v.ready, &zero, 1);
    if (!fndsa_keygen_seeded_temp(logn, seed, 32, sk, vk, area, KEYGEN_TMP(logn))) {
        explicit_bzero(scratch, sk_len + vk_len);
        return HS_ERR_CRYPTO;
    }
    // decode to raw f | g | F | h at the start of the (now free) temporary area
    int8_t *f = (int8_t *) area, *g = f + n, *F = g + n;
    uint16_t *h = (uint16_t *) (area + 3 * n);
    unsigned nbits = fg_nbits(logn);
    size_t flen = (nbits << logn) >> 3;
    trim_i8_decode(logn, sk + 1, f, nbits);
    trim_i8_decode(logn, sk + 1 + flen, g, nbits);
    memcpy(F, sk + 1 + 2 * flen, n);
    mqpoly_decode(logn, vk + 1, h);  // FN-DSA public key: NTT form
    mqpoly_ext_to_int(logn, h);
    mqpoly_ntt_to_int(logn, h);
    mqpoly_int_to_ext(logn, h);  // Falcon public key: coefficients
    explicit_bzero(scratch, sk_len + vk_len);

    falcon_binding_t b;
    memset(&b, 0, sizeof(b));
    b.path_len = path->len;
    for (size_t i = 0; i < path->len; i++) {
        b.path[i] = path->path[i] | 0x80000000u;
    }
    nvm_write((void *) v.bind, &b, sizeof(b));
    nvm_write((void *) v.key_id, (void *) id, 32);
    nvm_write((void *) v.fgF, f, 3 * n);
    nvm_write((void *) v.h, h, 2 * n);
    nvm_write((void *) v.fmt, &fmt, 1);
    nvm_write((void *) v.ready, &one, 1);
    explicit_bzero(area, 5 * n);
    return HS_OK;
}

static hs_status_t falcon_keygen(unsigned logn, const hs_path_t *path, uint8_t *pk) {
    rec_view_t v;
    uint8_t seed[32], id[32];
    hs_status_t st = HS_OK;

    if (!rec_view(logn, &v)) {
        return HS_ERR_PARAM;
    }
    if (derive_seed(logn, path, seed) != 0) {
        return HS_ERR_CRYPTO;
    }
    falcon_lr_key_id(id, seed);
    if (!(rec_ready(&v) && rec_bound_to(&v, path) && falcon_lr_ct_eq32(v.key_id, id))) {
        // the deepest frame of the app: Falcon-1024 keygen, ~22.6 KB
        uint64_t area[(KEYGEN_TMP(FALCON_MAX_LOGN) + 31) / 8 + 1];
        st = falcon_build(logn, path, seed, id, FALCON_ALIGN32(area), pk);
        explicit_bzero(area, sizeof(area));
    }
    explicit_bzero(seed, sizeof(seed));
    if (st == HS_OK) {
        memcpy(pk, (const void *) v.h, (size_t) 2 << logn);
    }
    return st;
}

static hs_status_t falcon_info(unsigned logn, const hs_path_t *path, hs_key_info_t *info) {
    rec_view_t v;
    memset(info, 0, sizeof(*info));
    info->capacity = 0xFFFFFFFFu;
    if (!rec_view(logn, &v)) {
        return HS_ERR_PARAM;
    }
    info->key_state = (rec_ready(&v) && rec_bound_to(&v, path)) ? HS_KEY_READY : HS_KEY_NONE;
    return HS_OK;
}

static hs_status_t falcon_prepare(unsigned logn, const hs_path_t *path, uint8_t opts, hs_ticket_t *t) {
    rec_view_t v;
    if (opts != 0) {
        return HS_ERR_PARAM;
    }
    memset(t, 0, sizeof(*t));
    if (!rec_view(logn, &v)) {
        return HS_ERR_PARAM;
    }
    // the key is cached by KEYGEN, which the host runs once per path
    return (rec_ready(&v) && rec_bound_to(&v, path)) ? HS_OK : HS_ERR_NO_KEY;
}

static hs_status_t falcon_sign(unsigned logn,
                               const hs_path_t *path,
                               const uint8_t hash[32],
                               uint8_t *sig,
                               size_t *sig_len) {
    rec_view_t v;
    uint8_t seed[32], id[32], rnd[40];
    size_t n = (size_t) 1 << logn;
    hs_status_t st = HS_ERR_CRYPTO;

    *sig_len = 0;
    if (!rec_view(logn, &v)) {
        return HS_ERR_PARAM;
    }
    if (!(rec_ready(&v) && rec_bound_to(&v, path))) {
        return HS_ERR_NO_KEY;
    }
    // the stored key must be the key of this mnemonic and path
    if (derive_seed(logn, path, seed) != 0) {
        return HS_ERR_CRYPTO;
    }
    falcon_lr_key_id(id, seed);
    explicit_bzero(seed, sizeof(seed));
    if (!falcon_lr_ct_eq32(v.key_id, id)) {
        return HS_ERR_NO_KEY;
    }
    cx_rng_no_throw(rnd, sizeof(rnd));
    {
        uint64_t area[(SIGN_TMP(FALCON_MAX_LOGN) + 31) / 8 + 1];
        // out = header (1) || nonce (40) || s2 (2n); written to sig, header dropped below
        size_t r = fndsa_falcon_sign_seeded_temp(logn, v.fgF, hash, 32, rnd, sizeof(rnd), sig,
                                                 41 + 2 * n, FALCON_ALIGN32(area), SIGN_TMP(logn));
        explicit_bzero(area, sizeof(area));
        if (r == 41 + 2 * n) {
            memmove(sig, sig + 1, 40 + 2 * n);
            *sig_len = 40 + 2 * n;
            st = HS_OK;
        }
    }
    explicit_bzero(rnd, sizeof(rnd));
    return st;
}

#define FALCON_SIGNER(NAME, LOGN, ID, LABEL)                                                      \
    static hs_status_t NAME##_keygen(const hs_path_t *path, const hs_keygen_req_t *req,          \
                                     uint8_t *pk) {                                               \
        (void) req;                                                                               \
        return falcon_keygen(LOGN, path, pk);                                                     \
    }                                                                                             \
    static hs_status_t NAME##_info(const hs_path_t *path, hs_key_info_t *info) {                  \
        return falcon_info(LOGN, path, info);                                                     \
    }                                                                                             \
    static hs_status_t NAME##_prepare(const hs_path_t *path, uint8_t opts, hs_ticket_t *t) {      \
        return falcon_prepare(LOGN, path, opts, t);                                               \
    }                                                                                             \
    static hs_status_t NAME##_sign(const hs_path_t *path, const hs_ticket_t *t,                   \
                                   const uint8_t hash[32], uint8_t *sig, size_t *sig_len) {       \
        (void) t;                                                                                 \
        return falcon_sign(LOGN, path, hash, sig, sig_len);                                       \
    }                                                                                             \
    const hs_pq_signer_t HS_SIGNER_##NAME = {                                                     \
        .id = ID,                                                                                 \
        .flags = HS_F_NVM_KEY,                                                                    \
        .name = LABEL,                                                                            \
        .pk_len = 2u << (LOGN),                                                                   \
        .sig_max_len = 40u + (2u << (LOGN)),                                                      \
        .keygen_check = NULL,                                                                     \
        .keygen = NAME##_keygen,                                                                  \
        .step = NULL,                                                                             \
        .info = NAME##_info,                                                                      \
        .prepare = NAME##_prepare,                                                                \
        .sign = NAME##_sign,                                                                      \
    };

#ifdef HS_HAVE_FALCON512
FALCON_SIGNER(FALCON512, 9, HS_PQ_FALCON512, "Falcon-512")
#endif
#ifdef HS_HAVE_FALCON1024
FALCON_SIGNER(FALCON1024, 10, HS_PQ_FALCON1024, "Falcon-1024")
#endif

#endif
