/**********************************************************************
  Copyright(c) 2025-2026 Intel Corporation All rights reserved.

  SPDX-License-Identifier: BSD-3-Clause
**********************************************************************/

#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h> /* for memcmp() */

#include <intel-ipsec-mb.h>
#include "utils.h"
#include "aead_test.h"
#include "kat_common_aead.h"

int
zuc_nca6_test(IMB_MGR *p_mgr);

static struct aead_test *zuc_nca6_vectors;

static void
free_zuc_nca6_vectors(struct test_json_alloc_ctx *ctx)
{
        json_free_test_ctx(ctx);
        zuc_nca6_vectors = NULL;
}

static int
zuc_nca6_job_prepare(IMB_MGR *mb_mgr, IMB_JOB *job, const struct aead_test *vec, const void *ctx)
{
        (void) mb_mgr;
        (void) ctx;
        job->enc_keys = (const void *) vec->key;
        job->dec_keys = (const void *) vec->key;
        job->u.NCA.aad = (const uint8_t *) vec->aad;
        job->u.NCA.aad_len_in_bytes = vec->aadSize / 8;
        return 0;
}

static void
test_zuc_nca6_vectors(IMB_MGR *p_mgr, struct aead_test const *vector, struct test_suite_context *ts)
{
        static const struct kat_aead_job_ops encrypt_ops = {
                .prepare = zuc_nca6_job_prepare,
                .cipher_mode = IMB_CIPHER_ZUC_NCA6,
                .hash_alg = IMB_AUTH_ZUC_NCA6,
                .cipher_direction = IMB_DIR_ENCRYPT,
                .chain_order = IMB_ORDER_CIPHER_HASH,
                .key_len_in_bytes = 32,
        };
        static const struct kat_aead_job_ops decrypt_ops = {
                .prepare = zuc_nca6_job_prepare,
                .cipher_mode = IMB_CIPHER_ZUC_NCA6,
                .hash_alg = IMB_AUTH_ZUC_NCA6,
                .cipher_direction = IMB_DIR_DECRYPT,
                .chain_order = IMB_ORDER_HASH_CIPHER,
                .key_len_in_bytes = 32,
        };
        static const struct kat_aead_job_ops encrypt_in_place_ops = {
                .prepare = zuc_nca6_job_prepare,
                .cipher_mode = IMB_CIPHER_ZUC_NCA6,
                .hash_alg = IMB_AUTH_ZUC_NCA6,
                .cipher_direction = IMB_DIR_ENCRYPT,
                .chain_order = IMB_ORDER_CIPHER_HASH,
                .key_len_in_bytes = 32,
                .in_place = 1,
        };
        static const struct kat_aead_job_ops decrypt_in_place_ops = {
                .prepare = zuc_nca6_job_prepare,
                .cipher_mode = IMB_CIPHER_ZUC_NCA6,
                .hash_alg = IMB_AUTH_ZUC_NCA6,
                .cipher_direction = IMB_DIR_DECRYPT,
                .chain_order = IMB_ORDER_HASH_CIPHER,
                .key_len_in_bytes = 32,
                .in_place = 1,
        };
        const struct kat_aead_job_ops *ops[] = { &encrypt_ops, &encrypt_in_place_ops, &decrypt_ops,
                                                 &decrypt_in_place_ops };
        for (size_t i = 0; i < DIM(ops); i++) {
                if (kat_aead_test(p_mgr, &vector, 1, 1, ops[i], NULL, KAT_AEAD_SUBMIT_FLUSH)) {
                        test_suite_update(ts, 0, 1);
                        return;
                }
                test_suite_update(ts, 1, 0);
        }
        if (kat_aead_test(p_mgr, &vector, 1, 1, &encrypt_ops, &decrypt_ops, KAT_AEAD_ROUND_TRIP)) {
                test_suite_update(ts, 0, 1);
                return;
        }
        test_suite_update(ts, 1, 0);
}

static void
test_zuc_nca6_std_vectors(IMB_MGR *p_mgr, struct test_suite_context *ts, const struct aead_test *v)
{

        printf("ZUC-NCA6 (%s API) standard test vectors:\n", "Direct/JOB");
        for (; v->msg != NULL; v++) {
                if (!quiet_mode) {
#ifdef DEBUG
                        printf("Standard vector %zu  Keylen:%zu IVlen:%zu "
                               "PTLen:%zu AADlen:%zu Tlen:%zu\n",
                               v->tcId, v->keySize / 8, v->ivSize / 8, v->msgSize / 8,
                               v->aadSize / 8, v->tagSize / 8);
#else
                        printf(".");
#endif
                }

                test_zuc_nca6_vectors(p_mgr, v, ts);
        }
        if (!quiet_mode)
                printf("\n");
}

/*
 * Test mixing encrypt and decrypt jobs in a single flush:
 * submits one ENCRYPT and one DECRYPT job back-to-back, then flushes,
 * verifying both produce correct ciphertext/plaintext and tag.
 */
static void
test_zuc_nca6_mixed_flush(IMB_MGR *mb_mgr, struct test_suite_context *ts, const struct aead_test *v)
{
        const struct aead_test *vec_tab[2] = { v, v };
        static const struct kat_aead_job_ops encrypt_ops = {
                .prepare = zuc_nca6_job_prepare,
                .cipher_mode = IMB_CIPHER_ZUC_NCA6,
                .hash_alg = IMB_AUTH_ZUC_NCA6,
                .cipher_direction = IMB_DIR_ENCRYPT,
                .chain_order = IMB_ORDER_CIPHER_HASH,
                .key_len_in_bytes = 32,
        };
        static const struct kat_aead_job_ops decrypt_ops = {
                .prepare = zuc_nca6_job_prepare,
                .cipher_mode = IMB_CIPHER_ZUC_NCA6,
                .hash_alg = IMB_AUTH_ZUC_NCA6,
                .cipher_direction = IMB_DIR_DECRYPT,
                .chain_order = IMB_ORDER_HASH_CIPHER,
                .key_len_in_bytes = 32,
        };
        const struct kat_aead_job_ops *ops_tab[] = { &encrypt_ops, &decrypt_ops };

        if (kat_aead_test_submit_flush_mixed(mb_mgr, vec_tab, 2, 2, ops_tab))
                test_suite_update(ts, 0, 1);
        else
                test_suite_update(ts, 1, 0);
}

enum nca6_short_shape {
        NCA6_SHORT_BEFORE_BLOCK,
        NCA6_SHORT_AT_BLOCK,
        NCA6_SHORT_AFTER_BLOCK,
        NCA6_SHORT_SHAPE_COUNT,
};

enum nca6_tail_shape {
        NCA6_TAIL_16_BYTES,
        NCA6_TAIL_17_BYTES,
        NCA6_TAIL_SHAPE_COUNT,
};

#define NCA6_BLOCK_SIZE 64

static const struct {
        size_t min_len;
        size_t max_len;
        size_t prefix_len;
} zuc_nca6_short_shape_len[] = {
        [NCA6_SHORT_BEFORE_BLOCK] = { 1, NCA6_BLOCK_SIZE - 1, 0 },
        [NCA6_SHORT_AT_BLOCK] = { NCA6_BLOCK_SIZE, NCA6_BLOCK_SIZE, NCA6_BLOCK_SIZE },
        [NCA6_SHORT_AFTER_BLOCK] = { NCA6_BLOCK_SIZE + 1, 2 * NCA6_BLOCK_SIZE - 1,
                                     NCA6_BLOCK_SIZE },
};

static const size_t zuc_nca6_tail_len[] = { 16, 17 };

struct zuc_nca6_mixed_pair {
        const struct aead_test *short_vec;
        const struct aead_test *long_vec;
};

struct zuc_nca6_mixed_case {
        enum nca6_short_shape short_shape;
        enum nca6_tail_shape tail_shape;
        uint32_t num_jobs;
};

/* Submit a batch with one long job and validate each job against its vector. */
static void
test_zuc_nca6_mixed_case(
        IMB_MGR *mb_mgr, struct test_suite_context *ts,
        const struct zuc_nca6_mixed_pair pairs[NCA6_SHORT_SHAPE_COUNT][NCA6_TAIL_SHAPE_COUNT],
        const struct zuc_nca6_mixed_case *test_case, size_t direction, size_t in_place,
        int long_last)
{
        const struct aead_test *short_vec =
                pairs[test_case->short_shape][test_case->tail_shape].short_vec;
        const struct aead_test *long_vec =
                pairs[test_case->short_shape][test_case->tail_shape].long_vec;
        const uint32_t num_jobs = test_case->num_jobs;
        const uint32_t long_index = long_last ? num_jobs - 1 : 0;
        const struct aead_test *vec_tab[16];
        const struct kat_aead_job_ops ops = {
                .prepare = zuc_nca6_job_prepare,
                .cipher_mode = IMB_CIPHER_ZUC_NCA6,
                .hash_alg = IMB_AUTH_ZUC_NCA6,
                .cipher_direction = direction ? IMB_DIR_DECRYPT : IMB_DIR_ENCRYPT,
                .chain_order = direction ? IMB_ORDER_HASH_CIPHER : IMB_ORDER_CIPHER_HASH,
                .key_len_in_bytes = 32,
                .in_place = (int) in_place,
        };

        /* Fill with short jobs, then put the long job in the first or last lane. */
        for (uint32_t lane = 0; lane < num_jobs; lane++)
                vec_tab[lane] = short_vec;
        vec_tab[long_index] = long_vec;

        if (kat_aead_test(mb_mgr, vec_tab, num_jobs, num_jobs, &ops, NULL, KAT_AEAD_SUBMIT_FLUSH)) {
                printf("ZUC-NCA6 mixed lengths: short=%zu long=%zu jobs=%u "
                       "long_lane=%u direction=%s in_place=%zu\n",
                       short_vec->msgSize / 8, long_vec->msgSize / 8, num_jobs, long_index,
                       direction ? "decrypt" : "encrypt", in_place);
                test_suite_update(ts, 0, 1);
        } else {
                test_suite_update(ts, 1, 0);
        }
}

/* Select KAT vector pairs for each short-message shape and long-message tail;
 * fail if any required combination is unavailable.
 */
static int
select_zuc_nca6_mixed_pairs(
        const struct aead_test *vectors,
        struct zuc_nca6_mixed_pair pairs[NCA6_SHORT_SHAPE_COUNT][NCA6_TAIL_SHAPE_COUNT])
{
        for (size_t short_idx = 0; short_idx < NCA6_SHORT_SHAPE_COUNT; short_idx++) {
                const size_t min_len = zuc_nca6_short_shape_len[short_idx].min_len;
                const size_t max_len = zuc_nca6_short_shape_len[short_idx].max_len;
                const size_t prefix_len = zuc_nca6_short_shape_len[short_idx].prefix_len;
                const size_t tail_blocks = prefix_len == 0 ? 2 : 1;

                for (const struct aead_test *short_vec = vectors; short_vec->msg != NULL;
                     short_vec++) {
                        const size_t short_bytes = short_vec->msgSize / 8;

                        if (short_vec->msgSize % 8 != 0 || short_bytes < min_len ||
                            short_bytes > max_len)
                                continue;

                        for (size_t tail_idx = 0; tail_idx < NCA6_TAIL_SHAPE_COUNT; tail_idx++) {
                                const size_t tail_len = zuc_nca6_tail_len[tail_idx];

                                if (pairs[short_idx][tail_idx].short_vec != NULL)
                                        continue;

                                for (const struct aead_test *long_vec = vectors;
                                     long_vec->msg != NULL; long_vec++) {
                                        const size_t long_bytes = long_vec->msgSize / 8;
                                        size_t remaining;

                                        if (long_vec->msgSize % 8 != 0 || long_bytes <= short_bytes)
                                                continue;
                                        if (prefix_len != 0) {
                                                /* Require distinct key, IV, and prefix plaintext.
                                                 */
                                                if (short_vec->keySize != long_vec->keySize ||
                                                    memcmp(short_vec->key, long_vec->key,
                                                           short_vec->keySize / 8) == 0)
                                                        continue;
                                                if (short_vec->ivSize != long_vec->ivSize ||
                                                    memcmp(short_vec->iv, long_vec->iv,
                                                           short_vec->ivSize / 8) == 0)
                                                        continue;
                                                if (memcmp(short_vec->msg, long_vec->msg,
                                                           prefix_len) == 0)
                                                        continue;
                                        }

                                        remaining = long_bytes - prefix_len;
                                        /* Keep the long lane alive through full tail blocks. */
                                        if (remaining % NCA6_BLOCK_SIZE != tail_len ||
                                            remaining < tail_blocks * NCA6_BLOCK_SIZE + tail_len)
                                                continue;

                                        pairs[short_idx][tail_idx].short_vec = short_vec;
                                        pairs[short_idx][tail_idx].long_vec = long_vec;
                                        break;
                                }
                        }
                }
        }

        for (size_t short_idx = 0; short_idx < NCA6_SHORT_SHAPE_COUNT; short_idx++)
                for (size_t tail_idx = 0; tail_idx < NCA6_TAIL_SHAPE_COUNT; tail_idx++)
                        if (pairs[short_idx][tail_idx].short_vec == NULL) {
                                printf("ZUC-NCA6 mixed-length vectors missing: short_shape=%zu "
                                       "tail_shape=%zu\n",
                                       short_idx, tail_idx);
                                return -1;
                        }
        return 0;
}

/* Exercise mixed-length tails with partial and full batches, in both directions
 * and with in-place and out-of-place buffers.
 */
static void
test_zuc_nca6_mixed_lengths(IMB_MGR *mb_mgr, struct test_suite_context *ts,
                            const struct aead_test *vectors)
{
        struct zuc_nca6_mixed_pair pairs[NCA6_SHORT_SHAPE_COUNT][NCA6_TAIL_SHAPE_COUNT] = { 0 };
        static const struct zuc_nca6_mixed_case cases[] = {
                { NCA6_SHORT_BEFORE_BLOCK, NCA6_TAIL_16_BYTES, 2 },
                { NCA6_SHORT_BEFORE_BLOCK, NCA6_TAIL_17_BYTES, 2 },
                { NCA6_SHORT_AT_BLOCK, NCA6_TAIL_16_BYTES, 16 },
                { NCA6_SHORT_AT_BLOCK, NCA6_TAIL_17_BYTES, 16 },
                { NCA6_SHORT_AFTER_BLOCK, NCA6_TAIL_16_BYTES, 2 },
                { NCA6_SHORT_AFTER_BLOCK, NCA6_TAIL_17_BYTES, 16 },
        };

        if (select_zuc_nca6_mixed_pairs(vectors, pairs) < 0) {
                test_suite_update(ts, 0, 1);
                return;
        }

        /* Test the long job in the first and last lane for each direction and buffer mode. */
        for (size_t direction = 0; direction < 2; direction++)
                for (size_t in_place = 0; in_place < 2; in_place++)
                        for (size_t index = 0; index < DIM(cases); index++)
                                for (int long_last = 0; long_last < 2; long_last++)
                                        test_zuc_nca6_mixed_case(mb_mgr, ts, pairs, &cases[index],
                                                                 direction, in_place, long_last);
}

int
zuc_nca6_test(IMB_MGR *p_mgr)
{
        struct test_suite_context ts;
        const struct aead_test *v;
        int errors = 0;
        struct test_json_alloc_ctx *jctx = NULL;

        if (load_aead_vectors(kat_vector_dir, "zuc_nca6_test.json", &zuc_nca6_vectors, &jctx) < 0)
                return 1;

        test_suite_start(&ts, "ZUC-NCA6");
        test_zuc_nca6_std_vectors(p_mgr, &ts, zuc_nca6_vectors);

        for (v = zuc_nca6_vectors; v->msg != NULL; v++)
                if (v->msgSize > 0 && v->aadSize > 0)
                        test_zuc_nca6_mixed_flush(p_mgr, &ts, v);
        test_zuc_nca6_mixed_lengths(p_mgr, &ts, zuc_nca6_vectors);

        errors += test_suite_end(&ts);

        free_zuc_nca6_vectors(jctx);
        return errors;
}
