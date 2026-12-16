/* ML-DSA-44 / 65 / 87 (FIPS 204), on the SDK lib_cxng implementation.
 *
 * Key: ecml-signer derivation. seed = SLIP-0010 ed25519-mode private key of the
 * hardened path, HMAC key "ML-DSA-xx seed"; keypair = ML-DSA.KeyGen_internal(seed).
 * Nothing is stored: the key is re-derived for every keygen and signature and
 * the secret key only lives on the stack of the call.
 *
 * Signature: pure ML-DSA (FIPS 204 Alg. 2, hedged by the SDK), empty context,
 * over the 32-byte hash, as ecml-signer. */
#include <string.h>

#include "os.h"
#include "cx.h"
#include "lcx_mldsa.h"
#include "cx_mldsa_internal.h"

#include "signer.h"
#include "pq_signers.h"

#if defined(HS_HAVE_MLDSA44) || defined(HS_HAVE_MLDSA65) || defined(HS_HAVE_MLDSA87)

#ifdef HS_HAVE_MLDSA87
#define MLDSA_SK_MAX MLDSA87_SECRETKEYBYTES
#else
#define MLDSA_SK_MAX MLDSA65_SECRETKEYBYTES
#endif

static const char *label_of(MLDSA_param_t p) {
    switch (p) {
        case MLDSA_44:
            return "ML-DSA-44 seed";
        case MLDSA_65:
            return "ML-DSA-65 seed";
#ifdef HAVE_MLDSA_87
        case MLDSA_87:
            return "ML-DSA-87 seed";
#endif
        default:
            return NULL;
    }
}

/* Derives the key pair of path (sk: MLDSA_SK_MAX bytes). */
static hs_status_t mldsa_keypair(const hs_path_t *path, MLDSA_param_t p, uint8_t *pk, uint8_t *sk) {
    uint8_t seed[32];
    hs_status_t st = HS_ERR_CRYPTO;

    const char *label = label_of(p);
    if (label == NULL) {
        return HS_ERR_PARAM;
    }
    if (hs_slip10_node(path, label, seed, NULL) == 0 &&
        MLDSA_internal_keygen(pk, MLDSA_PARAM[p].pk_bytes, sk, MLDSA_PARAM[p].sk_bytes, seed, p) ==
            CX_OK) {
        st = HS_OK;
    }
    explicit_bzero(seed, sizeof(seed));
    return st;
}

static hs_status_t mldsa_public(const hs_path_t *path, MLDSA_param_t p, uint8_t *pk) {
    uint8_t sk[MLDSA_SK_MAX];
    hs_status_t st = mldsa_keypair(path, p, pk, sk);
    explicit_bzero(sk, sizeof(sk));
    return st;
}

static hs_status_t mldsa_sign(MLDSA_param_t p,
                              const hs_path_t *path,
                              const uint8_t hash[32],
                              uint8_t *sig,
                              size_t *sig_len) {
    uint8_t sk[MLDSA_SK_MAX];
    hs_status_t st;
    size_t len = 0;

    // The public key is recomputed into the signature buffer (it is larger than
    // pk for every set: 2420 > 1312, 3309 > 1952, 4627 > 2592) and overwritten
    // by the signature right after.
    st = mldsa_keypair(path, p, sig, sk);
    if (st == HS_OK) {
        if (MLDSA_sign(sig, MLDSA_PARAM[p].sig_bytes, &len, hash, 32, NULL, 0, sk,
                       MLDSA_PARAM[p].sk_bytes, p) != CX_OK ||
            len != MLDSA_PARAM[p].sig_bytes) {
            st = HS_ERR_CRYPTO;
        }
    }
    explicit_bzero(sk, sizeof(sk));
    *sig_len = (st == HS_OK) ? len : 0;
    return st;
}

static hs_status_t stateless_info(const hs_path_t *path, hs_key_info_t *info) {
    (void) path;
    memset(info, 0, sizeof(*info));
    info->key_state = HS_KEY_READY;  // derived on demand: always available
    info->capacity = 0xFFFFFFFFu;
    return HS_OK;
}

static hs_status_t stateless_prepare(const hs_path_t *path, uint8_t opts, hs_ticket_t *t) {
    (void) path;
    if (opts != 0) {
        return HS_ERR_PARAM;
    }
    memset(t, 0, sizeof(*t));
    return HS_OK;
}

#define MLDSA_SIGNER(NAME, P, ID, LABEL, PK, SIG)                                              \
    static hs_status_t NAME##_keygen(const hs_path_t *path, const hs_keygen_req_t *req,       \
                                     uint8_t *pk) {                                            \
        (void) req;                                                                            \
        return mldsa_public(path, P, pk);                                               \
    }                                                                                          \
    static hs_status_t NAME##_sign(const hs_path_t *path, const hs_ticket_t *t,                \
                                   const uint8_t hash[32], uint8_t *sig, size_t *sig_len) {    \
        (void) t;                                                                              \
        return mldsa_sign(P, path, hash, sig, sig_len);                                        \
    }                                                                                          \
    const hs_pq_signer_t HS_SIGNER_##NAME = {                                                  \
        .id = ID,                                                                              \
        .flags = 0,                                                                            \
        .name = LABEL,                                                                         \
        .pk_len = PK,                                                                          \
        .sig_max_len = SIG,                                                                    \
        .keygen_check = NULL,                                                                  \
        .keygen = NAME##_keygen,                                                               \
        .step = NULL,                                                                          \
        .info = stateless_info,                                                                \
        .prepare = stateless_prepare,                                                          \
        .sign = NAME##_sign,                                                                   \
    };

#ifdef HS_HAVE_MLDSA44
MLDSA_SIGNER(MLDSA44, MLDSA_44, HS_PQ_MLDSA44, "ML-DSA-44", MLDSA44_PUBLICKEYBYTES, MLDSA44_SIGBYTES)
#endif
#ifdef HS_HAVE_MLDSA65
MLDSA_SIGNER(MLDSA65, MLDSA_65, HS_PQ_MLDSA65, "ML-DSA-65", MLDSA65_PUBLICKEYBYTES, MLDSA65_SIGBYTES)
#endif
#ifdef HS_HAVE_MLDSA87
MLDSA_SIGNER(MLDSA87, MLDSA_87, HS_PQ_MLDSA87, "ML-DSA-87", MLDSA87_PUBLICKEYBYTES, MLDSA87_SIGBYTES)
#endif

#endif
