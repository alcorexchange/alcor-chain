/*
 * Fixed-size Falcon-512 signatures.
 *
 * PQClean crypto_sign_signature returns the compressed form, which can be as
 * long as 752 bytes. The form this chain accepts is exactly 666 bytes: header
 * 0x39, a 40-byte nonce, then the compressed s-vector zero-padded. Signing
 * retries until that encoding fits. Verification rejects every other length,
 * so a shorter encoding of the same signature is not a second valid form.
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

#define FALCON512_LOGN 9
#define FALCON512_NONCE 40
#define FALCON512_PADDED 666
#define FALCON512_VALUE (FALCON512_PADDED - 1 - FALCON512_NONCE)
#define FALCON512_SIGN_ATTEMPTS 32

int falcon512_keypair(uint8_t pk[897], uint8_t sk[1281]) {
    return PQCLEAN_FALCON512_CLEAN_crypto_sign_keypair(pk, sk);
}

int falcon512_make_public(uint8_t pk[897], const uint8_t sk[1281]) {
    int8_t f[512], g[512];
    uint16_t h[512];
    uint16_t tmp[512];
    size_t u, v;

    if (sk[0] != 0x50 + FALCON512_LOGN) {
        return -1;
    }
    u = 1;
    v = PQCLEAN_FALCON512_CLEAN_trim_i8_decode(
            f, FALCON512_LOGN, PQCLEAN_FALCON512_CLEAN_max_fg_bits[FALCON512_LOGN],
            sk + u, 1281 - u);
    if (v == 0) {
        return -1;
    }
    u += v;
    v = PQCLEAN_FALCON512_CLEAN_trim_i8_decode(
            g, FALCON512_LOGN, PQCLEAN_FALCON512_CLEAN_max_fg_bits[FALCON512_LOGN],
            sk + u, 1281 - u);
    if (v == 0) {
        return -1;
    }
    if (!PQCLEAN_FALCON512_CLEAN_compute_public(h, f, g, FALCON512_LOGN, (uint8_t *)tmp)) {
        return -1;
    }
    pk[0] = 0x00 + FALCON512_LOGN;
    v = PQCLEAN_FALCON512_CLEAN_modq_encode(pk + 1, 896, h, FALCON512_LOGN);
    if (v != 896) {
        return -1;
    }
    return 0;
}

int falcon512_sign_padded(uint8_t sig[666], const uint8_t *m, size_t mlen, const uint8_t sk[1281]) {
    int8_t f[512], g[512], F[512], G[512];
    int16_t s2[512];
    uint16_t hm[512];
    uint8_t nonce[FALCON512_NONCE];
    uint8_t value[FALCON512_VALUE];
    uint8_t seed[48];
    uint8_t *raw, *tmp;
    inner_shake256_context sc;
    size_t u, v;
    unsigned attempt;
    int rc = -1;

    if (sk[0] != 0x50 + FALCON512_LOGN) {
        return -1;
    }
    u = 1;
    v = PQCLEAN_FALCON512_CLEAN_trim_i8_decode(
            f, FALCON512_LOGN, PQCLEAN_FALCON512_CLEAN_max_fg_bits[FALCON512_LOGN],
            sk + u, 1281 - u);
    if (v == 0) {
        return -1;
    }
    u += v;
    v = PQCLEAN_FALCON512_CLEAN_trim_i8_decode(
            g, FALCON512_LOGN, PQCLEAN_FALCON512_CLEAN_max_fg_bits[FALCON512_LOGN],
            sk + u, 1281 - u);
    if (v == 0) {
        return -1;
    }
    u += v;
    v = PQCLEAN_FALCON512_CLEAN_trim_i8_decode(
            F, FALCON512_LOGN, PQCLEAN_FALCON512_CLEAN_max_FG_bits[FALCON512_LOGN],
            sk + u, 1281 - u);
    if (v == 0) {
        return -1;
    }
    u += v;
    if (u != 1281) {
        return -1;
    }

    /* sign_dyn wants 72 * 2^logn bytes, 64-bit aligned. */
    raw = malloc((72 * 512) + 63);
    if (!raw) {
        return -1;
    }
    tmp = (uint8_t *)(((uintptr_t)raw + 63) & ~(uintptr_t)63);

    if (!PQCLEAN_FALCON512_CLEAN_complete_private(G, f, g, F, FALCON512_LOGN, tmp)) {
        goto out;
    }

    for (attempt = 0; attempt < FALCON512_SIGN_ATTEMPTS; ++attempt) {
        size_t n;
        randombytes(nonce, sizeof nonce);
        inner_shake256_init(&sc);
        inner_shake256_inject(&sc, nonce, sizeof nonce);
        inner_shake256_inject(&sc, m, mlen);
        inner_shake256_flip(&sc);
        PQCLEAN_FALCON512_CLEAN_hash_to_point_ct(&sc, hm, FALCON512_LOGN, tmp);
        inner_shake256_ctx_release(&sc);

        randombytes(seed, sizeof seed);
        inner_shake256_init(&sc);
        inner_shake256_inject(&sc, seed, sizeof seed);
        inner_shake256_flip(&sc);
        PQCLEAN_FALCON512_CLEAN_sign_dyn(s2, &sc, f, g, F, G, hm, FALCON512_LOGN, tmp);
        inner_shake256_ctx_release(&sc);

        n = PQCLEAN_FALCON512_CLEAN_comp_encode(value, sizeof value, s2, FALCON512_LOGN);
        if (n == 0 || n > sizeof value) {
            continue;
        }
        memset(sig, 0, FALCON512_PADDED);
        sig[0] = 0x30 + FALCON512_LOGN;
        memcpy(sig + 1, nonce, sizeof nonce);
        memcpy(sig + 1 + FALCON512_NONCE, value, n);
        rc = 0;
        break;
    }

out:
    free(raw);
    return rc;
}

int falcon512_verify_padded(const uint8_t sig[666], const uint8_t *m, size_t mlen, const uint8_t pk[897]) {
    if (sig[0] != 0x30 + FALCON512_LOGN || pk[0] != 0x00 + FALCON512_LOGN) {
        return -1;
    }
    return PQCLEAN_FALCON512_CLEAN_crypto_sign_verify(sig, FALCON512_PADDED, m, mlen, pk);
}
