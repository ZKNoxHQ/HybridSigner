#include <string.h>
#include "sh_keccak.h"

static const uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};
static const uint8_t ROT[25] = {0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14};

#define ROL(x, n) ((n) ? (((x) << (n)) | ((x) >> (64 - (n)))) : (x))

static void keccak_f(uint64_t a[25]) {
    uint64_t b[25], c[5], d;
    for (int r = 0; r < 24; r++) {
        for (int x = 0; x < 5; x++) c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        for (int x = 0; x < 5; x++) {
            d = c[(x + 4) % 5] ^ ROL(c[(x + 1) % 5], 1);
            for (int y = 0; y < 25; y += 5) a[y + x] ^= d;
        }
        /* rho and pi: B[y, 2x + 3y] = rot(A[x, y]) */
        for (int x = 0; x < 5; x++)
            for (int y = 0; y < 5; y++) b[y + 5 * ((2 * x + 3 * y) % 5)] = ROL(a[x + 5 * y], ROT[x + 5 * y]);
        for (int y = 0; y < 25; y += 5)
            for (int x = 0; x < 5; x++) a[y + x] = b[y + x] ^ (~b[y + (x + 1) % 5] & b[y + (x + 2) % 5]);
        a[0] ^= RC[r];
    }
    memset(b, 0, sizeof(b));
}

static void xor_byte(sh_keccak_t *s, uint32_t i, uint8_t v) {
    s->a[i >> 3] ^= (uint64_t) v << (8 * (i & 7));
}

void sh_keccak_init(sh_keccak_t *s) {
    memset(s, 0, sizeof(*s));
}

void sh_keccak_update(sh_keccak_t *s, const uint8_t *d, size_t n) {
    while (n--) {
        xor_byte(s, s->pos++, *d++);
        if (s->pos == SH_KECCAK_RATE) {
            keccak_f(s->a);
            s->pos = 0;
        }
    }
}

void sh_keccak_final(sh_keccak_t *s, uint8_t out[32]) {
    xor_byte(s, s->pos, 0x01);
    xor_byte(s, SH_KECCAK_RATE - 1, 0x80);
    keccak_f(s->a);
    for (int i = 0; i < 32; i++) out[i] = (uint8_t) (s->a[i >> 3] >> (8 * (i & 7)));
    memset(s, 0, sizeof(*s));
}
