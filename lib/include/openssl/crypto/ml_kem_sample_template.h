/*******************************************************************************
  Copyright (c) 2026, Intel Corporation

  SPDX-License-Identifier: BSD-3-Clause
*******************************************************************************/

/*
 * Generic x4-SHAKE ML-KEM sampling template.
 *
 * NOT a self-contained header - include it at the bottom of an
 * arch-specific .c file after defining:
 *
 *   ML_KEM_X4_CTX                       x4 Keccak context type
 *
 *   ML_KEM_SHA3_SHAKE128_X4_INC_INIT    \
 *   ML_KEM_SHA3_SHAKE128_X4_INC_ABSORB   \
 *   ML_KEM_SHA3_SHAKE128_X4_INC_SQUEEZE  / x4 SHAKE-128 incremental API
 *   ML_KEM_SHA3_SHAKE128_X4_INC_CLEANUP /
 *
 *   ML_KEM_SHA3_SHAKE256_X4             one-shot x4 SHAKE-256
 *
 *   ML_KEM_SAMPLE_NTT_X4                static helper name (unique within the TU)
 *
 *   ML_KEM_MATRIX_EXPAND               \ static sampling function names
 *   ML_KEM_GENCBD                      /
 *
 *   ML_KEM_SAMPLE_INIT_FN               exported ossl_ml_kem_sample_init_* name
 *
 * and optionally, both or neither of:
 *
 *   ML_KEM_KECCAK_X4_STEP              \ x4 Keccak step (SHA3_keccak_x4_step_*)
 *   ML_KEM_PUBKEY_EXPAND               / and the static fused H(ek) and matrix
 *                                        expansion name; without them
 *                                        pubkey_expand is NULL
 *
 * See ml_kem_sample_hw_x86_64_avx512.c and ml_kem_sample_hw_x86_64_avx2.c
 * for example instantiations. Both use the AVX2 rejection sampling and
 * SamplePolyCBD kernels.
 */

#define ML_KEM_X4_LANES              4
#define ML_KEM_SHAKE128_X4_BLOCKSIZE SHA3_BLOCKSIZE(128)
#define ML_KEM_SHAKE_X4_DONE_MASK    ((1u << ML_KEM_X4_LANES) - 1)

/*
 * SampleNTT of up to four polynomials at once: the four SHAKE128 streams are
 * squeezed in parallel with the x4 Keccak and each of the first count lanes
 * is consumed by the AVX2 rejection sampler until its polynomial is complete.
 */
static void
ML_KEM_SAMPLE_NTT_X4(struct ossl_ml_kem_scalar_st *out[ML_KEM_X4_LANES],
                     const uint8_t *seeds[ML_KEM_X4_LANES], const unsigned count)
{
        ML_KEM_X4_CTX ctx;
        uint8_t blocks[ML_KEM_X4_LANES][ML_KEM_SHAKE128_X4_BLOCKSIZE];
        uint32_t n[ML_KEM_X4_LANES] = { 0, 0, 0, 0 };
        unsigned done = ML_KEM_SHAKE_X4_DONE_MASK & ~((1u << count) - 1), lane;

        ML_KEM_SHA3_SHAKE128_X4_INC_INIT(&ctx);
        ML_KEM_SHA3_SHAKE128_X4_INC_ABSORB(&ctx, seeds[0], seeds[1], seeds[2], seeds[3],
                                           ML_KEM_RANDOM_BYTES + 2);

        while (done != ML_KEM_SHAKE_X4_DONE_MASK) {
                ML_KEM_SHA3_SHAKE128_X4_INC_SQUEEZE(blocks[0], blocks[1], blocks[2], blocks[3],
                                                    sizeof(blocks[0]), &ctx);

                for (lane = 0; lane < ML_KEM_X4_LANES; lane++) {
                        if (done & (1u << lane))
                                continue;

                        n[lane] += ml_kem_rej_uniform_block_avx2(
                                out[lane]->c + n[lane], ML_KEM_DEGREE - n[lane], blocks[lane]);

                        if (n[lane] >= ML_KEM_DEGREE)
                                done |= 1u << lane;
                }
        }

        ML_KEM_SHA3_SHAKE128_X4_INC_CLEANUP(&ctx);
}

/*
 * Expands the public matrix from key->rho, four polynomials at a time.
 * Matrix entry k is sampled from rho || k / rank || k % rank, matching the
 * scalar expansion order.
 */
static int
ML_KEM_MATRIX_EXPAND(const IMB_ML_KEM *self, EVP_MD_CTX *mdctx, ML_KEM_KEY *key)
{
        uint8_t input[ML_KEM_X4_LANES][ML_KEM_RANDOM_BYTES + 2];
        const uint8_t *seeds[ML_KEM_X4_LANES];
        struct ossl_ml_kem_scalar_st *outs[ML_KEM_X4_LANES];
        const unsigned rank = (unsigned) key->vinfo->rank;
        const unsigned total = rank * rank;
        unsigned k, b, count;

        (void) self;
        (void) mdctx;

        for (b = 0; b < ML_KEM_X4_LANES; b++) {
                memcpy(input[b], key->rho, ML_KEM_RANDOM_BYTES);
                seeds[b] = input[b];
                outs[b] = key->m;
        }

        for (k = 0; k < total; k += count) {
                count = total - k < ML_KEM_X4_LANES ? total - k : ML_KEM_X4_LANES;

                for (b = 0; b < count; b++) {
                        input[b][ML_KEM_RANDOM_BYTES] = (uint8_t) ((k + b) / rank);
                        input[b][ML_KEM_RANDOM_BYTES + 1] = (uint8_t) ((k + b) % rank);
                        outs[b] = key->m + k + b;
                }

                ML_KEM_SAMPLE_NTT_X4(outs, seeds, count);
        }

        return 1;
}

/*
 * Samples out[i] with SamplePolyCBD from PRF(seed, i), using eta1 for the
 * first n1 polynomials and eta2 for the rest, four PRF calls at a time.
 */
static int
ML_KEM_GENCBD(const IMB_ML_KEM *self, struct ossl_ml_kem_scalar_st *const out[], const int n,
              const int n1, const int eta1, const int eta2, const uint8_t *seed, EVP_MD_CTX *mdctx,
              const ML_KEM_KEY *key)
{
        uint8_t input[ML_KEM_X4_LANES][ML_KEM_RANDOM_BYTES + 1];
        uint8_t randbuf[ML_KEM_X4_LANES][6 * ML_KEM_DEGREE / 8]; /* 64 * max(eta) slots */
        int i, b, count, eta;

        (void) self;
        (void) mdctx;
        (void) key;

        for (b = 0; b < ML_KEM_X4_LANES; b++)
                memcpy(input[b], seed, ML_KEM_RANDOM_BYTES);

        for (i = 0; i < n; i += count) {
                count = n - i < ML_KEM_X4_LANES ? n - i : ML_KEM_X4_LANES;

                for (b = 0; b < count; b++)
                        input[b][ML_KEM_RANDOM_BYTES] = (uint8_t) (i + b);

                /*
                 * A shorter SHAKE256 output is a prefix of a longer one, so the
                 * largest eta in the batch covers a batch spanning both
                 */
                eta = i < n1 ? eta1 : eta2;
                if (i + count > n1 && eta2 > eta)
                        eta = eta2;
                ML_KEM_SHA3_SHAKE256_X4(randbuf[0], randbuf[1], randbuf[2], randbuf[3], 64 * eta,
                                        input[0], input[1], input[2], input[3], sizeof(input[0]));

                for (b = 0; b < count; b++) {
                        if ((i + b < n1 ? eta1 : eta2) == 3)
                                ml_kem_poly_cbd3_avx2(out[i + b], randbuf[b]);
                        else
                                ml_kem_poly_cbd2_avx2(out[i + b], randbuf[b]);
                }
        }

        OPENSSL_cleanse(input, sizeof(input));
        OPENSSL_cleanse(randbuf, sizeof(randbuf));
        return 1;
}

#ifdef ML_KEM_KECCAK_X4_STEP
/*
 * Fused H(ek) and matrix expansion, on lane-scheduled x4 Keccak.
 *
 * Every x4 permutation costs the same whether one or four lanes carry
 * useful work, so the SHA3-256 of ek (about pubkey_bytes / 136 serial
 * permutations) is run in one lane while the other lanes run SampleNTT of
 * the matrix entries. A lane takes the next unsampled entry as soon as its
 * current job is complete. All inputs and outputs here are public.
 */
#define ML_KEM_SHA3_256_RATE 136
#define ML_KEM_SHAKE128_RATE 168
/* KECCAK1600_X4_STEP input word masks */
#define ML_KEM_SHA3_256_WORDS ((1u << (ML_KEM_SHA3_256_RATE / 8)) - 1)
#define ML_KEM_SHAKE128_WORDS ((1u << (ML_KEM_SHAKE128_RATE / 8)) - 1)

_Static_assert(offsetof(KECCAK1600_X4_STEP, in) == 0 && offsetof(KECCAK1600_X4_STEP, out) == 32 &&
                       offsetof(KECCAK1600_X4_STEP, in_mask) == 64 &&
                       offsetof(KECCAK1600_X4_STEP, reset_mask) == 80,
               "KECCAK1600_X4_STEP layout must match sha3_x4_avx512.asm");

enum { ML_KEM_LANE_IDLE, ML_KEM_LANE_HASH, ML_KEM_LANE_SAMPLE };

static int
ML_KEM_PUBKEY_EXPAND(const IMB_ML_KEM *self, const uint8_t *ek, const size_t ek_len,
                     ML_KEM_KEY *key)
{
        uint64_t A[25 * ML_KEM_X4_LANES];
        /* padded last block of ek */
        uint8_t last[ML_KEM_SHA3_256_RATE];
        /* padded SHAKE128 block of rho || i || j, per lane */
        uint8_t seed[ML_KEM_X4_LANES][ML_KEM_SHAKE128_RATE];
        /* rate bytes of each lane after every permutation */
        uint8_t out[ML_KEM_X4_LANES][ML_KEM_SHAKE128_RATE];
        KECCAK1600_X4_STEP step;
        /* per-lane job; poly and n are only used by SAMPLE lanes */
        int kind[ML_KEM_X4_LANES] = { 0 };
        struct ossl_ml_kem_scalar_st *poly[ML_KEM_X4_LANES] = { NULL };
        uint32_t n[ML_KEM_X4_LANES] = { 0 };
        const unsigned rank = (unsigned) key->vinfo->rank;
        const unsigned total = rank * rank;
        unsigned next = 0, next_i = 0, next_j = 0;
        size_t hpos = 0;
        int hash_final = 0;

        (void) self;

        memset(A, 0, sizeof(A));
        memset(seed, 0, sizeof(seed));
        for (unsigned lane = 0; lane < ML_KEM_X4_LANES; lane++) {
                memcpy(seed[lane], key->rho, ML_KEM_RANDOM_BYTES);
                seed[lane][ML_KEM_RANDOM_BYTES + 2] = 0x1F;
                seed[lane][ML_KEM_SHAKE128_RATE - 1] = 0x80;
                step.in[lane] = seed[lane];
                step.out[lane] = out[lane];
        }
        kind[0] = ML_KEM_LANE_HASH;

        for (;;) {
                int active = 0;

                /* Assign matrix entries to free lanes and set the next input of each job */
                step.reset_mask = 0;
                for (unsigned lane = 0; lane < ML_KEM_X4_LANES; lane++) {
                        step.in_mask[lane] = 0;

                        if (kind[lane] == ML_KEM_LANE_IDLE && next < total) {
                                /* new SHAKE128 instance: reset lane, absorb rho || i || j */
                                kind[lane] = ML_KEM_LANE_SAMPLE;
                                poly[lane] = key->m + next;
                                n[lane] = 0;
                                seed[lane][ML_KEM_RANDOM_BYTES] = (uint8_t) next_i;
                                seed[lane][ML_KEM_RANDOM_BYTES + 1] = (uint8_t) next_j;
                                if (++next_j == rank) {
                                        next_j = 0;
                                        next_i++;
                                }
                                next++;
                                step.in[lane] = seed[lane];
                                step.in_mask[lane] = ML_KEM_SHAKE128_WORDS;
                                step.reset_mask |= 1u << lane;
                        } else if (kind[lane] == ML_KEM_LANE_HASH) {
                                const size_t rem = ek_len - hpos;

                                if (rem >= ML_KEM_SHA3_256_RATE) {
                                        step.in[lane] = ek + hpos;
                                        hpos += ML_KEM_SHA3_256_RATE;
                                } else {
                                        /* last block: SHA3 padding 0x06 ... 0x80 */
                                        memset(last, 0, sizeof(last));
                                        memcpy(last, ek + hpos, rem);
                                        last[rem] ^= 0x06;
                                        last[ML_KEM_SHA3_256_RATE - 1] ^= 0x80;
                                        step.in[lane] = last;
                                        hpos = ek_len;
                                        hash_final = 1;
                                }
                                step.in_mask[lane] = ML_KEM_SHA3_256_WORDS;
                        }
                        /* a SAMPLE lane already running squeezes: nothing to absorb */
                        if (kind[lane] != ML_KEM_LANE_IDLE)
                                active = 1;
                }

                if (!active)
                        break;

                ML_KEM_KECCAK_X4_STEP(A, &step);

                /* Consume the output of each lane */
                for (unsigned lane = 0; lane < ML_KEM_X4_LANES; lane++) {
                        if (kind[lane] == ML_KEM_LANE_HASH) {
                                if (hash_final) {
                                        memcpy(key->pkhash, out[lane], ML_KEM_PKHASH_BYTES);
                                        kind[lane] = ML_KEM_LANE_IDLE;
                                }
                        } else if (kind[lane] == ML_KEM_LANE_SAMPLE) {
                                n[lane] += ml_kem_rej_uniform_block_avx2(poly[lane]->c + n[lane],
                                                                         ML_KEM_DEGREE - n[lane],
                                                                         out[lane]);
                                if (n[lane] >= ML_KEM_DEGREE)
                                        kind[lane] = ML_KEM_LANE_IDLE;
                        }
                }
        }

        return 1;
}
#endif /* ML_KEM_KECCAK_X4_STEP */

void
ML_KEM_SAMPLE_INIT_FN(IMB_ML_KEM *self)
{
        self->matrix_expand = ML_KEM_MATRIX_EXPAND;
        self->gencbd = ML_KEM_GENCBD;
#ifdef ML_KEM_KECCAK_X4_STEP
        self->pubkey_expand = ML_KEM_PUBKEY_EXPAND;
#else
        self->pubkey_expand = NULL;
#endif
}
