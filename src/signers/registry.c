/* The PQ signers of this build, in wire-id order. To add a scheme: write
 * pq_<scheme>.c exporting an hs_pq_signer_t, give it an id in signer.h and a
 * line here. */
#include "os.h"

#include "signer.h"
#include "pq_signers.h"
#include "globals.h"

static const hs_pq_signer_t *const PQ_SIGNERS[] = {
#ifdef HS_HAVE_MLDSA44
    &HS_SIGNER_MLDSA44,
#endif
#ifdef HS_HAVE_MLDSA65
    &HS_SIGNER_MLDSA65,
#endif
#ifdef HS_HAVE_MLDSA87
    &HS_SIGNER_MLDSA87,
#endif
#ifdef HS_HAVE_FALCON512
    &HS_SIGNER_FALCON512,
#endif
#ifdef HS_HAVE_FALCON1024
    &HS_SIGNER_FALCON1024,
#endif
#ifdef HS_HAVE_HSS
    &HS_SIGNER_HSS,
#endif
#ifdef HS_HAVE_SHRINCS
    &HS_SIGNER_SHRINCS,
    &HS_SIGNER_ETHSHRINCS,
#endif
};

size_t hs_pq_count(void) {
    return sizeof(PQ_SIGNERS) / sizeof(PQ_SIGNERS[0]);
}

const hs_pq_signer_t *hs_pq_at(size_t i) {
    if (i >= hs_pq_count()) {
        return NULL;
    }
    // PIC twice: the table entry is a link-time address, so is the struct it points to
    const hs_pq_signer_t *const *tab = (const hs_pq_signer_t *const *) PIC(PQ_SIGNERS);
    return (const hs_pq_signer_t *) PIC(tab[i]);
}

bool hs_pq_retire_all(bool all) {
    bool ok = true;
    for (size_t i = 0; i < hs_pq_count(); i++) {
        const hs_pq_signer_t *s = hs_pq_at(i);
        if (s->retire != NULL) {
            ok &= HS_FN(s, retire)(all);
        }
    }
    return ok;
}

bool hs_stateful_ready(void) {
    if (N_storage.stateful_marker == HS_NVM_MARKER) return true;
    // retire first, marker last: a cut in between retires again
    if (!hs_pq_retire_all(true)) return false;
    uint8_t marker = HS_NVM_MARKER;
    nvm_write((void *) &N_storage.stateful_marker, &marker, sizeof(marker));
    return N_storage.stateful_marker == HS_NVM_MARKER;
}

const hs_pq_signer_t *hs_pq_find(uint8_t id) {
    for (size_t i = 0; i < hs_pq_count(); i++) {
        const hs_pq_signer_t *s = hs_pq_at(i);
        if (s->id == id) {
            return s;
        }
    }
    return NULL;
}
