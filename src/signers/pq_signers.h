#pragma once

/* Which PQ signers this build carries (HS_HAVE_*, set per device in the
 * Makefile) and the sizes that follow from it. */

#include "signer.h"

#ifndef HS_SHRINCS_SLOTS
#define HS_SHRINCS_SLOTS 4
#endif

/* Largest public key or signature of the enabled signers: the size of the
 * shared output buffer G_out. Falcon also uses it as keygen scratch (encoded
 * sk + vk: 2305 + 1793 bytes for Falcon-1024). */
#if defined(HS_HAVE_SHRINCS)
#define HS_OUT_MAX 5777 /* SHRINCS stateless signature */
#elif defined(HS_HAVE_HSS)
#define HS_OUT_MAX 5212 /* HSS signature */
#elif defined(HS_HAVE_MLDSA87)
#define HS_OUT_MAX 4627 /* ML-DSA-87 signature */
#elif defined(HS_HAVE_FALCON1024)
#define HS_OUT_MAX 4098 /* Falcon-1024 keygen scratch */
#else
#define HS_OUT_MAX 3309 /* ML-DSA-65 signature */
#endif

extern const hs_pq_signer_t HS_SIGNER_MLDSA44;
extern const hs_pq_signer_t HS_SIGNER_MLDSA65;
extern const hs_pq_signer_t HS_SIGNER_MLDSA87;
extern const hs_pq_signer_t HS_SIGNER_FALCON512;
extern const hs_pq_signer_t HS_SIGNER_FALCON1024;
extern const hs_pq_signer_t HS_SIGNER_HSS;
extern const hs_pq_signer_t HS_SIGNER_SHRINCS;
extern const hs_pq_signer_t HS_SIGNER_ETHSHRINCS; /* with HS_HAVE_SHRINCS */
