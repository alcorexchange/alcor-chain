/*
 * Fixed-size Falcon-1024 signatures.
 *
 * PQClean crypto_sign_signature returns the compressed form, which can be as
 * long as 1462 bytes. The form this chain accepts is exactly 1280 bytes:
 * header 0x3A, a 40-byte nonce, then the compressed s-vector zero-padded.
 * Signing retries until that encoding fits. Verification rejects every other
 * length, so a shorter encoding of the same signature is not a second valid form.
 *
 * The arithmetic is PQClean's integer NTT and its integer emulation of
 * IEEE-754 (fpr.c). No native floating point.
 */

#include "api.h"
#include "inner.h"
#include "randombytes.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define FALCON1024_LOGN 10
#define FALCON1024_N 1024
#define FALCON1024_NONCE 40
#define FALCON1024_PADDED 1280
#define FALCON1024_VALUE (FALCON1024_PADDED - 1 - FALCON1024_NONCE)
#define FALCON1024_SIGN_ATTEMPTS 32

int falcon1024_keypair(uint8_t pk[1793], uint8_t sk[2305]) {
    return PQCLEAN_FALCON1024_CLEAN_crypto_sign_keypair(pk, sk);
}

int falcon1024_make_public(uint8_t pk[1793], const uint8_t sk[2305]) {
    int8_t f[FALCON1024_N], g[FALCON1024_N];
    uint16_t h[FALCON1024_N];
    uint16_t tmp[FALCON1024_N];
    size_t u, v;

    if (sk[0] != 0x50 + FALCON1024_LOGN) {
        return -1;
    }
    u = 1;
    v = PQCLEAN_FALCON1024_CLEAN_trim_i8_decode(
            f, FALCON1024_LOGN, PQCLEAN_FALCON1024_CLEAN_max_fg_bits[FALCON1024_LOGN],
            sk + u, 2305 - u);
    if (v == 0) {
        return -1;
    }
    u += v;
    v = PQCLEAN_FALCON1024_CLEAN_trim_i8_decode(
            g, FALCON1024_LOGN, PQCLEAN_FALCON1024_CLEAN_max_fg_bits[FALCON1024_LOGN],
            sk + u, 2305 - u);
    if (v == 0) {
        return -1;
    }
    if (!PQCLEAN_FALCON1024_CLEAN_compute_public(h, f, g, FALCON1024_LOGN, (uint8_t *)tmp)) {
        return -1;
    }
    pk[0] = 0x00 + FALCON1024_LOGN;
    v = PQCLEAN_FALCON1024_CLEAN_modq_encode(pk + 1, 1792, h, FALCON1024_LOGN);
    if (v != 1792) {
        return -1;
    }
    return 0;
}

int falcon1024_sign_padded(uint8_t sig[1280], const uint8_t *m, size_t mlen, const uint8_t sk[2305]) {
    int8_t f[FALCON1024_N], g[FALCON1024_N], F[FALCON1024_N], G[FALCON1024_N];
    int16_t s2[FALCON1024_N];
    uint16_t hm[FALCON1024_N];
    uint8_t nonce[FALCON1024_NONCE];
    uint8_t value[FALCON1024_VALUE];
    uint8_t seed[48];
    uint8_t *raw, *tmp;
    inner_shake256_context sc;
    size_t u, v;
    unsigned attempt;
    int rc = -1;

    if (sk[0] != 0x50 + FALCON1024_LOGN) {
        return -1;
    }
    u = 1;
    v = PQCLEAN_FALCON1024_CLEAN_trim_i8_decode(
            f, FALCON1024_LOGN, PQCLEAN_FALCON1024_CLEAN_max_fg_bits[FALCON1024_LOGN],
            sk + u, 2305 - u);
    if (v == 0) {
        return -1;
    }
    u += v;
    v = PQCLEAN_FALCON1024_CLEAN_trim_i8_decode(
            g, FALCON1024_LOGN, PQCLEAN_FALCON1024_CLEAN_max_fg_bits[FALCON1024_LOGN],
            sk + u, 2305 - u);
    if (v == 0) {
        return -1;
    }
    u += v;
    v = PQCLEAN_FALCON1024_CLEAN_trim_i8_decode(
            F, FALCON1024_LOGN, PQCLEAN_FALCON1024_CLEAN_max_FG_bits[FALCON1024_LOGN],
            sk + u, 2305 - u);
    if (v == 0) {
        return -1;
    }
    u += v;
    if (u != 2305) {
        return -1;
    }

    /* sign_dyn wants 72 * 2^logn bytes, 64-bit aligned. */
    raw = malloc((72 * FALCON1024_N) + 63);
    if (!raw) {
        return -1;
    }
    tmp = (uint8_t *)(((uintptr_t)raw + 63) & ~(uintptr_t)63);

    if (!PQCLEAN_FALCON1024_CLEAN_complete_private(G, f, g, F, FALCON1024_LOGN, tmp)) {
        goto out;
    }

    for (attempt = 0; attempt < FALCON1024_SIGN_ATTEMPTS; ++attempt) {
        size_t n;
        randombytes(nonce, sizeof nonce);
        inner_shake256_init(&sc);
        inner_shake256_inject(&sc, nonce, sizeof nonce);
        inner_shake256_inject(&sc, m, mlen);
        inner_shake256_flip(&sc);
        PQCLEAN_FALCON1024_CLEAN_hash_to_point_ct(&sc, hm, FALCON1024_LOGN, tmp);
        inner_shake256_ctx_release(&sc);

        randombytes(seed, sizeof seed);
        inner_shake256_init(&sc);
        inner_shake256_inject(&sc, seed, sizeof seed);
        inner_shake256_flip(&sc);
        PQCLEAN_FALCON1024_CLEAN_sign_dyn(s2, &sc, f, g, F, G, hm, FALCON1024_LOGN, tmp);
        inner_shake256_ctx_release(&sc);

        n = PQCLEAN_FALCON1024_CLEAN_comp_encode(value, sizeof value, s2, FALCON1024_LOGN);
        if (n == 0 || n > sizeof value) {
            continue;
        }
        memset(sig, 0, FALCON1024_PADDED);
        sig[0] = 0x30 + FALCON1024_LOGN;
        memcpy(sig + 1, nonce, sizeof nonce);
        memcpy(sig + 1 + FALCON1024_NONCE, value, n);
        rc = 0;
        break;
    }

out:
    free(raw);
    return rc;
}

int falcon1024_verify_padded(const uint8_t sig[1280], const uint8_t *m, size_t mlen, const uint8_t pk[1793]) {
    if (sig[0] != 0x30 + FALCON1024_LOGN || pk[0] != 0x00 + FALCON1024_LOGN) {
        return -1;
    }
    return PQCLEAN_FALCON1024_CLEAN_crypto_sign_verify(sig, FALCON1024_PADDED, m, mlen, pk);
}
