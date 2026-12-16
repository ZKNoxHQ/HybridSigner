#include <string.h>

#include "os.h"
#include "app_storage.h"
#include "cx.h"

#include "hs_storage.h"

#if defined(HS_HAVE_HSS) || defined(HS_HAVE_SHRINCS)

typedef struct {
    hs_mirror_t m[HS_MIRRORS];
} hs_mirrors_t;

const hs_mirrors_t N_mirrors_real;
#define N_mirrors (*(volatile hs_mirrors_t *) PIC(&N_mirrors_real))

hs_mirror_t hs_mirror_get(size_t which) {
    hs_mirror_t m = {0, 0};
    if (which < HS_MIRRORS) {
        m.epoch = N_mirrors.m[which].epoch;
        m.ctr = N_mirrors.m[which].ctr;
    }
    return m;
}

bool hs_mirror_set(size_t which, uint32_t epoch, uint32_t ctr) {
    if (which >= HS_MIRRORS) return false;
    hs_mirror_t m = {epoch, ctr};
    nvm_write((void *) &N_mirrors.m[which], &m, sizeof(m));
    hs_mirror_t back = hs_mirror_get(which);
    return back.epoch == epoch && back.ctr == ctr;
}

bool hs_mirror_ok(size_t which, uint32_t epoch, uint32_t ctr) {
    hs_mirror_t m = hs_mirror_get(which);
    return epoch != 0 && m.epoch == epoch && ctr >= m.ctr;
}

uint32_t hs_new_epoch(void) {
    uint32_t e;
    do {
        e = cx_rng_u32();
    } while (e == 0);
    return e;
}

_Static_assert(sizeof(hs_storage_t) <= APP_STORAGE_SIZE, "APP_STORAGE_SIZE too small");

static bool layout_ok(void) {
    uint32_t hdr[2];
    return app_storage_get_size() >= sizeof(hs_storage_t) &&
           app_storage_read(hdr, sizeof(hdr), 0) == (int32_t) sizeof(hdr) &&
           hdr[0] == HS_STORAGE_MAGIC && hdr[1] == HS_STORAGE_VERSION;
}

bool hs_storage_init(void) {
    if (layout_ok()) {
        return false;
    }
    if (app_storage_get_size() < sizeof(hs_storage_t)) {
        // After a CRC failure the SDK resets the header (size 0) but keeps the
        // data. Writing the last word brings the size back to the full layout
        // and recomputes the CRC; if our header is there, the data was ours.
        uint32_t tail = 0;
        app_storage_write(&tail, sizeof(tail), offsetof(hs_storage_t, tail));
        if (layout_ok()) {
            return true;
        }
    }
    // fresh install, device reset or unknown layout: every stateful key
    // starts EMPTY
    app_storage_reset();
    uint8_t zero[64];
    memset(zero, 0, sizeof(zero));
    for (size_t off = sizeof(uint32_t) * 2; off < sizeof(hs_storage_t); off += sizeof(zero)) {
        size_t n = sizeof(hs_storage_t) - off;
        app_storage_write(zero, n < sizeof(zero) ? n : sizeof(zero), off);
    }
    // the header last: a cut initialisation is redone at the next start
    uint32_t hdr[2] = {HS_STORAGE_MAGIC, HS_STORAGE_VERSION};
    app_storage_write(hdr, sizeof(hdr), 0);
    return false;
}

bool hs_storage_read(size_t off, void *dst, size_t len) {
    if (!layout_ok() || len == 0 || off + len > sizeof(hs_storage_t)) {
        memset(dst, 0, len);
        return false;
    }
    return app_storage_read(dst, len, off) == (int32_t) len;
}

bool hs_storage_write(size_t off, const void *src, size_t len) {
    if (!layout_ok() || len == 0 || off + len > sizeof(hs_storage_t)) {
        return false;
    }
    return app_storage_write(src, len, off) == (int32_t) len;
}

#else

bool hs_storage_init(void) {
    return false;
}

#endif
