/*******************************************************************************
  Copyright (c) 2026, Intel Corporation

  SPDX-License-Identifier: BSD-3-Clause
*******************************************************************************/

/**
 * Copyright 2019-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/**
 * Compatibility shim for "internal/sha3.h" used by the vendored ML-DSA
 * (FIPS 204) sources.  Provides the full KECCAK1600_CTX context (matching
 * OpenSSL's struct keccak_st), the PROV_SHA3_METHOD vtable, and all
 * ossl_sha3_* / SHA3_absorb / SHA3_squeeze declarations.  The x4 parallel
 * SHAKE API for AVX512VL is also declared here.
 *
 * The macros, struct keccak_st layout, and function declarations in this
 * file are copied near-verbatim from OpenSSL's "internal/sha3.h" and
 * therefore carry the OpenSSL copyright/license notice above alongside the
 * Intel one.
 */

#ifndef IMB_ML_DSA_COMPAT_INTERNAL_SHA3_H
#define IMB_ML_DSA_COMPAT_INTERNAL_SHA3_H

#include <stddef.h>
#include <stdint.h>

#define KECCAK1600_WIDTH             1600
#define SHA3_MDSIZE(bitlen)          ((bitlen) / 8)
#define SHA3_BLOCKSIZE(bitlen)       ((KECCAK1600_WIDTH - (bitlen) * 2) / 8)
#define CSHAKE_KECCAK_MDSIZE(bitlen) (2 * ((bitlen) / 8))

/* XOF state machine values (must match OpenSSL's sha3.c) */
#define XOF_STATE_INIT    0
#define XOF_STATE_ABSORB  1
#define XOF_STATE_FINAL   2
#define XOF_STATE_SQUEEZE 3

typedef struct keccak_st KECCAK1600_CTX;

/* Keccak block absorb/squeeze, with the SHA3_absorb()/SHA3_squeeze() interface */
typedef size_t(sha3_absorb_fn)(uint64_t A[5][5], const unsigned char *inp, size_t len, size_t r);
typedef void(sha3_squeeze_fn)(uint64_t A[5][5], unsigned char *out, size_t len, size_t r, int next);

typedef struct prov_sha3_meth_st {
        sha3_absorb_fn *absorb;
        sha3_squeeze_fn *squeeze;
} PROV_SHA3_METHOD;

/* Single-buffer Keccak-1600 context (matches OpenSSL struct keccak_st) */
struct keccak_st {
        uint64_t A[5][5];
        unsigned char buf[KECCAK1600_WIDTH / 8 - 32]; /* 168 bytes, covers SHAKE-128 rate */
        size_t block_size;                            /* cached rate in bytes */
        size_t md_size;                               /* output length */
        size_t bufsz;                                 /* buffered bytes */
        unsigned char pad;                            /* domain-separation suffix */
        PROV_SHA3_METHOD meth;                        /* platform-specific dispatch */
        int xof_state;                                /* XOF_STATE_* */
};

/* Low-level permutation absorb/squeeze (provided by keccak1600-x86_64 asm) */
size_t
SHA3_absorb(uint64_t A[5][5], const unsigned char *inp, size_t len, size_t r);
void
SHA3_squeeze(uint64_t A[5][5], unsigned char *out, size_t len, size_t r, int next);

/*
 * AVX-512 replacements of SHA3_absorb() and SHA3_squeeze() (sha3_avx512.asm).
 * SHA3_absorb_avx512() handles r = 72, 136 and 168 (SHA3-512, SHA3-256,
 * SHAKE128 and SHAKE256) and passes any other rate on to SHA3_absorb().
 */
size_t
SHA3_absorb_avx512(uint64_t A[5][5], const unsigned char *inp, size_t len, size_t r);
void
SHA3_squeeze_avx512(uint64_t A[5][5], unsigned char *out, size_t len, size_t r, int next);

/* Single-buffer SHA3/SHAKE API (provided by sha3_ossl.c) */
void
ossl_sha3_reset(KECCAK1600_CTX *ctx);
int
ossl_sha3_init(KECCAK1600_CTX *ctx, unsigned char pad, size_t bitlen);
int
ossl_keccak_init(KECCAK1600_CTX *ctx, unsigned char pad, size_t bitlen, size_t mdlen);
int
ossl_sha3_absorb(KECCAK1600_CTX *ctx, const unsigned char *in, size_t len);
int
ossl_sha3_final(KECCAK1600_CTX *ctx, unsigned char *out, size_t outlen);
int
ossl_sha3_squeeze(KECCAK1600_CTX *ctx, unsigned char *out, size_t outlen);

/* Keccak implementations of the single-buffer API: generic x86_64 and AVX-512 */
extern const PROV_SHA3_METHOD ossl_sha3_default_meth;
extern const PROV_SHA3_METHOD ossl_sha3_avx512_meth;

/* Multi-buffer (x4) Keccak-f[1600] context and API */

/*
 * Context for 4-way parallel SHAKE operations.
 * Layout is identical for both the AVX2 and AVX-512VL variants:
 *   A[w*4+lane]  (w=0..24, lane=0..3) - interleaved Keccak-f[1600] state
 *   A[100]       - working byte position within the current rate block
 */
typedef struct {
        uint64_t A[(25 * 4) + 1];
        size_t rate;        /* Rate in bytes: 168 (SHAKE-128) or 136 (SHAKE-256) */
        unsigned finalized; /* Has finalize been called? 0=no, 1=yes */
} KECCAK1600_X4_CTX;

/*
 * Per-lane arguments of one SHA3_keccak_x4_step_avx512vl() call. The field
 * offsets are hard-coded in sha3_x4_avx512.asm.
 */
typedef struct {
        const uint8_t *in[4]; /* block to absorb, only the in_mask words are read */
        uint8_t *out[4];      /* 168 bytes (21 words) written after the permutation */
        uint32_t in_mask[4];  /* bit w (w < 21): XOR word w of in[lane] into the lane */
        uint32_t reset_mask;  /* bit lane: zero the lane before absorbing */
} KECCAK1600_X4_STEP;

/*
 * One step of the four interleaved states A[w*4+lane] (w=0..24), in place
 * (AVX-512VL): reset lanes, absorb, apply Keccak-f[1600] and extract. Each
 * lane may run a different SHA3/SHAKE function: padding and rate are left to
 * the caller.
 */
void
SHA3_keccak_x4_step_avx512vl(uint64_t *A, const KECCAK1600_X4_STEP *step);

/* SHAKE-128 x4 incremental API */
void
ossl_sha3_shake128_x4_inc_init_avx512vl(KECCAK1600_X4_CTX *ctx);

void
ossl_sha3_shake128_x4_inc_absorb_avx512vl(KECCAK1600_X4_CTX *ctx, const void *in0, const void *in1,
                                          const void *in2, const void *in3, size_t inlen);

void
ossl_sha3_shake128_x4_inc_cleanup_avx512vl(KECCAK1600_X4_CTX *ctx);

void
ossl_sha3_shake128_x4_inc_squeeze_avx512vl(void *out0, void *out1, void *out2, void *out3,
                                           size_t outlen, KECCAK1600_X4_CTX *ctx);

/* SHAKE-256 x4 incremental API */
void
ossl_sha3_shake256_x4_inc_init_avx512vl(KECCAK1600_X4_CTX *ctx);

void
ossl_sha3_shake256_x4_inc_absorb_avx512vl(KECCAK1600_X4_CTX *ctx, const void *in0, const void *in1,
                                          const void *in2, const void *in3, size_t inlen);

void
ossl_sha3_shake256_x4_inc_cleanup_avx512vl(KECCAK1600_X4_CTX *ctx);

void
ossl_sha3_shake256_x4_inc_squeeze_avx512vl(void *out0, void *out1, void *out2, void *out3,
                                           size_t outlen, KECCAK1600_X4_CTX *ctx);

/* Single-call SHAKE x4 APIs (wrapper functions) */
void
ossl_sha3_shake128_x4_avx512vl(void *out0, void *out1, void *out2, void *out3, size_t outlen,
                               const void *in0, const void *in1, const void *in2, const void *in3,
                               size_t inlen);

void
ossl_sha3_shake256_x4_avx512vl(void *out0, void *out1, void *out2, void *out3, size_t outlen,
                               const void *in0, const void *in1, const void *in2, const void *in3,
                               size_t inlen);

/* ---- AVX2 x4 SHAKE API (C implementation over keccak_f1600_x4_avx2) ---- */

/* SHAKE-128 x4 incremental API - AVX2 */
void
ossl_sha3_shake128_x4_inc_init_avx2(KECCAK1600_X4_CTX *ctx);

void
ossl_sha3_shake128_x4_inc_absorb_avx2(KECCAK1600_X4_CTX *ctx, const void *in0, const void *in1,
                                      const void *in2, const void *in3, size_t inlen);

void
ossl_sha3_shake128_x4_inc_cleanup_avx2(KECCAK1600_X4_CTX *ctx);

void
ossl_sha3_shake128_x4_inc_squeeze_avx2(void *out0, void *out1, void *out2, void *out3,
                                       size_t outlen, KECCAK1600_X4_CTX *ctx);

/* SHAKE-256 x4 incremental API - AVX2 */
void
ossl_sha3_shake256_x4_inc_init_avx2(KECCAK1600_X4_CTX *ctx);

void
ossl_sha3_shake256_x4_inc_absorb_avx2(KECCAK1600_X4_CTX *ctx, const void *in0, const void *in1,
                                      const void *in2, const void *in3, size_t inlen);

void
ossl_sha3_shake256_x4_inc_cleanup_avx2(KECCAK1600_X4_CTX *ctx);

void
ossl_sha3_shake256_x4_inc_squeeze_avx2(void *out0, void *out1, void *out2, void *out3,
                                       size_t outlen, KECCAK1600_X4_CTX *ctx);

/* Single-call SHAKE x4 APIs - AVX2 */
void
ossl_sha3_shake128_x4_avx2(void *out0, void *out1, void *out2, void *out3, size_t outlen,
                           const void *in0, const void *in1, const void *in2, const void *in3,
                           size_t inlen);

void
ossl_sha3_shake256_x4_avx2(void *out0, void *out1, void *out2, void *out3, size_t outlen,
                           const void *in0, const void *in1, const void *in2, const void *in3,
                           size_t inlen);

#endif /* IMB_ML_DSA_COMPAT_INTERNAL_SHA3_H */
