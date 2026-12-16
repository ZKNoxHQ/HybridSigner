/* Classical (elliptic-curve) signers. To add a curve: one entry below and the
 * curve name in CURVE_APP_LOAD_PARAMS (Makefile). The OS BIP32 derivation and
 * the RFC 6979 ECDSA of the SDK do the rest. */
#include <string.h>

#include "os.h"
#include "cx.h"
#include "crypto_helpers.h"

#include "signer.h"

static const hs_ec_signer_t EC_SIGNERS[] = {
    {.id = HS_EC_SECP256K1, .name = "ECDSA secp256k1", .curve = CX_CURVE_256K1},
};

const hs_ec_signer_t *hs_ec_find(uint8_t id) {
    for (size_t i = 0; i < sizeof(EC_SIGNERS) / sizeof(EC_SIGNERS[0]); i++) {
        const hs_ec_signer_t *s = (const hs_ec_signer_t *) PIC(&EC_SIGNERS[i]);
        if (s->id == id) {
            return s;
        }
    }
    return NULL;
}

int hs_ec_get_pubkey(const hs_ec_signer_t *s,
                     const hs_path_t *path,
                     uint8_t pubkey[65],
                     uint8_t chain_code[32]) {
    if (s == NULL || path->len == 0 || path->len > MAX_BIP32_PATH) {
        return -1;
    }
    cx_err_t err = bip32_derive_get_pubkey_256((cx_curve_t) s->curve,
                                               path->path,
                                               path->len,
                                               pubkey,
                                               chain_code,
                                               CX_SHA512);
    return err == CX_OK ? 0 : -1;
}

int hs_ec_sign_hash(const hs_ec_signer_t *s,
                    const hs_path_t *path,
                    const uint8_t hash[32],
                    uint8_t *der,
                    size_t *der_len,
                    uint8_t *v) {
    uint32_t info = 0;
    if (s == NULL || path->len == 0 || path->len > MAX_BIP32_PATH) {
        return -1;
    }
    cx_err_t err = bip32_derive_ecdsa_sign_hash_256((cx_curve_t) s->curve,
                                                    path->path,
                                                    path->len,
                                                    CX_RND_RFC6979 | CX_LAST,
                                                    CX_SHA256,
                                                    hash,
                                                    32,
                                                    der,
                                                    der_len,
                                                    &info);
    if (err != CX_OK) {
        return -1;
    }
    *v = (uint8_t) (info & CX_ECCINFO_PARITY_ODD);
    return 0;
}
