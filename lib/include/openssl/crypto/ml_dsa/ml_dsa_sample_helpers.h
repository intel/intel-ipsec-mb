/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 * Copyright (c) 2026, Intel Corporation.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/*
 * Shared scalar rejection-sampling helpers used by ml_dsa_sample.c (base path)
 * and the x4-SHAKE instantiation files (AVX-512VL / AVX2).
 *
 * Prerequisites: ml_dsa_local.h and internal/sha3.h must already be visible.
 */

#ifndef ML_DSA_SAMPLE_HELPERS_H
#define ML_DSA_SAMPLE_HELPERS_H

#define SHAKE128_BLOCKSIZE SHA3_BLOCKSIZE(128)
#define SHAKE256_BLOCKSIZE SHA3_BLOCKSIZE(256)

/*
 * Constant-time n % 5.
 * 0xFFFF / 5 = 0x3333; +2 gives an over-estimate of 1/5, divided by 0x10000.
 */
#define MOD5(n) ((n) - 5 * (0x3335 * (n) >> 16))

#if SHAKE128_BLOCKSIZE % 3 != 0
#error "rej_ntt_poly() requires SHAKE128_BLOCKSIZE to be a multiple of 3"
#endif

typedef int(COEFF_FROM_NIBBLE_FUNC)(uint32_t nibble, uint32_t *out);

/* AVX2 ExpandMask decoding, reading exactly 576 / 640 bytes */
IMB_DLL_LOCAL void
ml_dsa_poly_unpack_mask_18_avx2(POLY *out, const uint8_t *in);
IMB_DLL_LOCAL void
ml_dsa_poly_unpack_mask_20_avx2(POLY *out, const uint8_t *in);

/*
 * AVX2 ExpandA rejection sampling of one SHAKE128 block. Returns the number
 * of accepted coefficients written to out, at most capacity.
 */
IMB_DLL_LOCAL uint32_t
ml_dsa_rej_ntt_block_avx2(uint32_t *out, const uint32_t capacity, const uint8_t *in);

/* See FIPS 204, Algorithm 14, CoeffFromThreeBytes() */
static ossl_inline int
coeff_from_three_bytes(const uint8_t *s, uint32_t *out)
{
        *out = (uint32_t) s[0] | ((uint32_t) s[1] << 8) | (((uint32_t) s[2] & 0x7f) << 16);
        return *out < ML_DSA_Q;
}

/* See FIPS 204, Algorithm 15, CoeffFromHalfByte() where eta = 4 */
static ossl_inline int
coeff_from_nibble_4(uint32_t nibble, uint32_t *out)
{
        if (value_barrier_32(nibble < 9)) {
                *out = mod_sub(4, nibble);
                return 1;
        }
        return 0;
}

/* See FIPS 204, Algorithm 15, CoeffFromHalfByte() where eta = 2 */
static ossl_inline int
coeff_from_nibble_2(uint32_t nibble, uint32_t *out)
{
        if (value_barrier_32(nibble < 15)) {
                *out = mod_sub(2, MOD5(nibble));
                return 1;
        }
        return 0;
}

/*
 * Branch-free CoeffFromHalfByte() building blocks for the multi-buffer
 * sampler. The coefficient is always computed and the caller always stores it,
 * advancing the output index by the 0/1 acceptance flag. Both the acceptance
 * flag and the sign mask go through value_barrier_32() so that the compiler
 * cannot reason about their value ranges and re-introduce data-dependent
 * branches (e.g. clang turns an inlined reduce_once() into jumps).
 */
static ossl_inline uint32_t
nibble_accept(const int eta, const uint32_t nibble)
{
        const uint32_t bound = (eta == ML_DSA_ETA_4) ? 9 : 15;

        return value_barrier_32((nibble - bound) >> 31); /* nibble < bound */
}

static ossl_inline uint32_t
nibble_to_coeff(const int eta, const uint32_t nibble)
{
        const uint32_t v = (eta == ML_DSA_ETA_4) ? 4 - nibble : 2 - MOD5(nibble);

        /* v is in -11..4 (eta = 4) or -2..2 (eta = 2); add q if negative */
        return v + (value_barrier_32(0u - (v >> 31)) & ML_DSA_Q);
}

/*
 * Rejection-samples coefficients from one block of SHAKE256 output into
 * coeffs[idx..255]. Returns the updated number of sampled coefficients.
 * Callers should pass a compile-time constant eta so that the per-nibble
 * code is specialized once inlined.
 */
static ossl_inline uint32_t
rej_bounded_block(const int eta, uint32_t *coeffs, uint32_t idx, const uint8_t *in,
                  const size_t len)
{
        for (size_t i = 0; i < len && idx < ML_DSA_NUM_POLY_COEFFICIENTS; i++) {
                const uint32_t z0 = in[i] & 0x0F;
                const uint32_t z1 = in[i] >> 4;

                coeffs[idx] = nibble_to_coeff(eta, z0);
                idx += nibble_accept(eta, z0);
                if (idx >= ML_DSA_NUM_POLY_COEFFICIENTS)
                        break;
                coeffs[idx] = nibble_to_coeff(eta, z1);
                idx += nibble_accept(eta, z1);
        }
        return idx;
}

#endif /* ML_DSA_SAMPLE_HELPERS_H */
