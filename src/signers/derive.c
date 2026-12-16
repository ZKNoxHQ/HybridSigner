#include <string.h>

#include "os.h"
#include "cx.h"

#include "signer.h"

int hs_slip10_node(const hs_path_t *path, const char *label, uint8_t key[32], uint8_t chain[32]) {
    uint32_t hardened[MAX_BIP32_PATH];
    uint8_t raw[64];  // the syscall writes up to 64 bytes; SLIP-10 k = raw[0:32]
    uint8_t cc[32];
    int ret = -1;

    if (path == NULL || label == NULL || path->len == 0 || path->len > MAX_BIP32_PATH) {
        return -1;
    }
    // SLIP-0010 in ed25519 mode only defines hardened children: force the bit,
    // as ecml-signer does for the ML-DSA seed, so that one host path serves the
    // ECDSA half (raw path) and the PQ half (hardened path) of a hybrid signature.
    for (size_t i = 0; i < path->len; i++) {
        hardened[i] = path->path[i] | 0x80000000u;
    }
    if (os_derive_bip32_with_seed_no_throw(HDW_ED25519_SLIP10,
                                           CX_CURVE_Ed25519,
                                           hardened,
                                           path->len,
                                           raw,
                                           cc,
                                           (unsigned char *) label,
                                           strlen(label)) == CX_OK) {
        memcpy(key, raw, 32);
        if (chain != NULL) {
            memcpy(chain, cc, 32);
        }
        ret = 0;
    }
    explicit_bzero(raw, sizeof(raw));
    explicit_bzero(cc, sizeof(cc));
    explicit_bzero(hardened, sizeof(hardened));
    return ret;
}
