/**********************************************************************
  Copyright(c) 2023-2026 Intel Corporation All rights reserved.

  SPDX-License-Identifier: BSD-3-Clause
**********************************************************************/

#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h> /* for memcmp() */

#include <intel-ipsec-mb.h>
#include "utils.h"
#include "mac_test.h"
#include "wycheproof_test.h"
#include "kat_common_hash.h"

int
gmac_test(struct IMB_MGR *mb_mgr);

static struct mac_test *gmac_vectors;

static void
free_gmac_vectors(struct test_json_alloc_ctx *ctx)
{
        json_free_test_ctx(ctx);
        gmac_vectors = NULL;
}

static int
check_data(const uint8_t *test, const uint8_t *expected, uint64_t len, const char *data_name)
{
        int mismatch;
        int is_error = 0;

        if (len == 0)
                return is_error;

        if (test == NULL || expected == NULL || data_name == NULL)
                return 1;

        mismatch = memcmp(test, expected, len);
        if (mismatch) {
                uint64_t a;

                is_error = 1;
                printf("  expected results don't match %s \t\t", data_name);
                for (a = 0; a < len; a++) {
                        if (test[a] != expected[a]) {
                                printf(" '%x' != '%x' at %llx of %llx\n", test[a], expected[a],
                                       (unsigned long long) a, (unsigned long long) len);
                                break;
                        }
                }
        }
        return is_error;
}

struct gmac_job_ctx {
        struct gcm_key_data *key;
        uint8_t *raw_key;
        uint8_t *iv;
};

static int
gmac_job_prepare(struct IMB_MGR *mb_mgr, struct IMB_JOB *job, const struct mac_test *vec, void *ctx)
{
        struct gmac_job_ctx *gmac = calloc(1, sizeof(*gmac));
        const size_t key_len = vec->keySize / 8;

        (void) ctx;
        if (gmac == NULL)
                return -1;

        job->user_data = gmac;
        gmac->key = test_aligned_alloc(16, sizeof(*gmac->key));
        gmac->raw_key = test_aligned_alloc(16, key_len);
        gmac->iv = test_aligned_alloc(16, vec->ivSize / 8);
        if (gmac->key == NULL || gmac->raw_key == NULL || gmac->iv == NULL)
                return -1;

        memcpy(gmac->raw_key, vec->key, key_len);
        memcpy(gmac->iv, vec->iv, vec->ivSize / 8);
        if (key_len == IMB_KEY_128_BYTES) {
                IMB_AES128_GCM_PRE(mb_mgr, gmac->raw_key, gmac->key);
                job->hash_alg = IMB_AUTH_AES_GMAC_128;
        } else if (key_len == IMB_KEY_192_BYTES) {
                IMB_AES192_GCM_PRE(mb_mgr, gmac->raw_key, gmac->key);
                job->hash_alg = IMB_AUTH_AES_GMAC_192;
        } else {
                IMB_AES256_GCM_PRE(mb_mgr, gmac->raw_key, gmac->key);
                job->hash_alg = IMB_AUTH_AES_GMAC_256;
        }

        job->u.GMAC._key = gmac->key;
        job->u.GMAC._iv = gmac->iv;
        job->u.GMAC.iv_len_in_bytes = vec->ivSize / 8;
        return 0;
}

static void
gmac_job_cleanup(struct IMB_JOB *job, void *ctx)
{
        struct gmac_job_ctx *gmac = job->user_data;

        (void) ctx;
        if (gmac != NULL) {
                test_aligned_free(gmac->key);
                test_aligned_free(gmac->raw_key);
                test_aligned_free(gmac->iv);
                free(gmac);
        }
        job->user_data = NULL;
}

#define MAX_SEG_SIZE 64
static void
gmac_test_vector(IMB_MGR *mb_mgr, const struct mac_test *vector, const uint64_t seg_size,
                 const unsigned job_api, struct test_suite_context *ts128,
                 struct test_suite_context *ts192, struct test_suite_context *ts256)
{
        struct gcm_key_data key;
        struct gcm_context_data ctx;
        const uint8_t *iv = (const void *) vector->iv;
        const uint64_t iv_len = vector->ivSize / 8;
        const uint64_t nb_segs = ((vector->msgSize / 8) / seg_size);
        const uint64_t last_partial_seg = ((vector->msgSize / 8) % seg_size);
        uint8_t T_test[16];
        struct test_suite_context *ts = ts128;

        if ((vector->keySize / 8) == IMB_KEY_192_BYTES)
                ts = ts192;

        if ((vector->keySize / 8) == IMB_KEY_256_BYTES)
                ts = ts256;

        memset(&key, 0, sizeof(struct gcm_key_data));
        if (job_api) {
                /*
                 * library tag verification is run with job and burst API,
                 * with a mismatch in the first, middle and last tag byte
                 */
                for (enum test_verify_mode v = TEST_VERIFY_NONE; v <= TEST_VERIFY_FAIL_LAST; v++) {
                        const struct kat_hash_job_ops ops = {
                                .prepare = gmac_job_prepare,
                                .cleanup = gmac_job_cleanup,
                                .hash_alg = IMB_AUTH_AES_GMAC_128,
                                .verify = v,
                        };

                        if (kat_hash_test_submit_flush(mb_mgr, &vector, 1, 1, &ops) ||
                            (v != TEST_VERIFY_NONE &&
                             kat_hash_test_burst(mb_mgr, &vector, 1, 1, &ops))) {
                                test_suite_update(ts, 0, 1);
                                return;
                        }
                        test_suite_update(ts, 1, 0);
                }
                return;
        } else {
                uint8_t in_seg[MAX_SEG_SIZE];
                uint32_t i;

                if (vector->msg == NULL) {
                        test_suite_update(ts, 0, 1);
                        return;
                }

                const uint8_t *in_ptr = (const void *) vector->msg;
                switch (vector->keySize / 8) {
                case IMB_KEY_128_BYTES:
                        IMB_AES128_GCM_PRE(mb_mgr, vector->key, &key);
                        IMB_AES128_GMAC_INIT(mb_mgr, &key, &ctx, iv, iv_len);
                        for (i = 0; i < nb_segs; i++) {
                                memcpy(in_seg, in_ptr, seg_size);
                                IMB_AES128_GMAC_UPDATE(mb_mgr, &key, &ctx, in_seg, seg_size);
                                in_ptr += seg_size;
                        }

                        if (last_partial_seg != 0) {
                                memcpy(in_seg, in_ptr, last_partial_seg);
                                IMB_AES128_GMAC_UPDATE(mb_mgr, &key, &ctx, in_seg,
                                                       last_partial_seg);
                        }

                        IMB_AES128_GMAC_FINALIZE(mb_mgr, &key, &ctx, T_test, vector->tagSize / 8);
                        break;
                case IMB_KEY_192_BYTES:
                        IMB_AES192_GCM_PRE(mb_mgr, vector->key, &key);
                        IMB_AES192_GMAC_INIT(mb_mgr, &key, &ctx, iv, iv_len);
                        for (i = 0; i < nb_segs; i++) {
                                memcpy(in_seg, in_ptr, seg_size);
                                IMB_AES192_GMAC_UPDATE(mb_mgr, &key, &ctx, in_seg, seg_size);
                                in_ptr += seg_size;
                        }

                        if (last_partial_seg != 0) {
                                memcpy(in_seg, in_ptr, last_partial_seg);
                                IMB_AES192_GMAC_UPDATE(mb_mgr, &key, &ctx, in_seg,
                                                       last_partial_seg);
                        }

                        IMB_AES192_GMAC_FINALIZE(mb_mgr, &key, &ctx, T_test, vector->tagSize / 8);
                        break;
                case IMB_KEY_256_BYTES:
                default:
                        IMB_AES256_GCM_PRE(mb_mgr, vector->key, &key);
                        IMB_AES256_GMAC_INIT(mb_mgr, &key, &ctx, iv, iv_len);
                        for (i = 0; i < nb_segs; i++) {
                                memcpy(in_seg, in_ptr, seg_size);
                                IMB_AES256_GMAC_UPDATE(mb_mgr, &key, &ctx, in_seg, seg_size);
                                in_ptr += seg_size;
                        }

                        if (last_partial_seg != 0) {
                                memcpy(in_seg, in_ptr, last_partial_seg);
                                IMB_AES256_GMAC_UPDATE(mb_mgr, &key, &ctx, in_seg,
                                                       last_partial_seg);
                        }

                        IMB_AES256_GMAC_FINALIZE(mb_mgr, &key, &ctx, T_test, vector->tagSize / 8);
                        break;
                }
        }

        if (check_data(T_test, (const void *) vector->tag, vector->tagSize / 8,
                       "generated tag (T)"))
                test_suite_update(ts, 0, 1);
        else
                test_suite_update(ts, 1, 0);
}

/**
 * @brief Submits a copy of a job through the job or burst API
 *
 * @param [in]  mb_mgr pointer to multi-buffer manager
 * @param [in]  tmpl   job to copy
 * @param [in]  burst  use IMB_SUBMIT_BURST() if set, IMB_SUBMIT_JOB() otherwise
 * @param [out] err    errno of the call that processed the job
 *
 * @return completed job or NULL
 */
static IMB_JOB *
gmac_submit_one_job(IMB_MGR *mb_mgr, const IMB_JOB *tmpl, const int burst, int *err)
{
        IMB_JOB *job = NULL;

        while (IMB_FLUSH_JOB(mb_mgr) != NULL)
                ;
        if (burst) {
                IMB_JOB *jobs[1];

                if (IMB_GET_NEXT_BURST(mb_mgr, 1, jobs) != 1)
                        return NULL;
                *jobs[0] = *tmpl;
                imb_set_session(mb_mgr, jobs[0]);
                if (IMB_SUBMIT_BURST(mb_mgr, 1, jobs) == 1) {
                        *err = imb_get_errno(mb_mgr);
                        return jobs[0];
                }
                *err = imb_get_errno(mb_mgr);
                if (IMB_FLUSH_BURST(mb_mgr, 1, jobs) == 1)
                        job = jobs[0];
        } else {
                job = IMB_GET_NEXT_JOB(mb_mgr);
                *job = *tmpl;
                job = IMB_SUBMIT_JOB(mb_mgr);
                *err = imb_get_errno(mb_mgr);
                if (job == NULL)
                        job = IMB_FLUSH_JOB(mb_mgr);
        }
        return job;
}

/**
 * @brief Tests AES-GMAC tag verification chained with AES-CTR
 *
 * A reference job without verification provides the tag and cipher output.
 * On mismatch the cipher output must be cleared with IMB_ORDER_CIPHER_HASH
 * and the cipher must not run with IMB_ORDER_HASH_CIPHER.
 *
 * @param [in]     mb_mgr pointer to multi-buffer manager
 * @param [in,out] ts     test suite context
 */
static void
gmac_verify_chain_test(IMB_MGR *mb_mgr, struct test_suite_context *ts)
{
        DECLARE_ALIGNED(uint32_t enc_keys[15 * 4], 16);
        DECLARE_ALIGNED(uint32_t dec_keys[15 * 4], 16);
        struct gcm_key_data gmac_key;
        uint8_t key[IMB_KEY_128_BYTES], gmac_iv[12], ctr_iv[16];
        uint8_t msg[64], buf[sizeof(msg)], init[sizeof(msg)];
        uint8_t ref_out[sizeof(msg)], ref_tag[16], tag[16];

        for (size_t i = 0; i < sizeof(key); i++)
                key[i] = (uint8_t) (i + 1);
        memset(gmac_iv, 0x3c, sizeof(gmac_iv));
        memset(ctr_iv, 0x5a, sizeof(ctr_iv));
        for (size_t i = 0; i < sizeof(msg); i++)
                msg[i] = (uint8_t) (i * 7);
        IMB_AES_KEYEXP_128(mb_mgr, key, enc_keys, dec_keys);
        IMB_AES128_GCM_PRE(mb_mgr, key, &gmac_key);

        for (int burst = 0; burst <= 1; burst++)
                for (IMB_CHAIN_ORDER order = IMB_ORDER_CIPHER_HASH; order <= IMB_ORDER_HASH_CIPHER;
                     order++)
                        for (int in_place = 0; in_place <= 1; in_place++) {
                                IMB_JOB tmpl, *job;
                                int err = 0, pass = 1;

                                memset(&tmpl, 0, sizeof(tmpl));
                                tmpl.cipher_mode = IMB_CIPHER_CNTR;
                                tmpl.cipher_direction = IMB_DIR_ENCRYPT;
                                tmpl.chain_order = order;
                                tmpl.enc_keys = enc_keys;
                                tmpl.dec_keys = dec_keys;
                                tmpl.key_len_in_bytes = IMB_KEY_128_BYTES;
                                tmpl.iv = ctr_iv;
                                tmpl.iv_len_in_bytes = sizeof(ctr_iv);
                                tmpl.src = in_place ? buf : msg;
                                tmpl.dst = buf;
                                tmpl.msg_len_to_cipher_in_bytes = sizeof(msg);
                                tmpl.msg_len_to_hash_in_bytes = sizeof(msg);
                                tmpl.hash_alg = IMB_AUTH_AES_GMAC_128;
                                tmpl.u.GMAC._key = &gmac_key;
                                tmpl.u.GMAC._iv = gmac_iv;
                                tmpl.u.GMAC.iv_len_in_bytes = sizeof(gmac_iv);
                                tmpl.auth_tag_output = tag;
                                tmpl.auth_tag_output_len_in_bytes = sizeof(tag);

                                if (in_place)
                                        memcpy(init, msg, sizeof(init));
                                else
                                        memset(init, 0xa5, sizeof(init));

                                memcpy(buf, init, sizeof(buf));
                                job = gmac_submit_one_job(mb_mgr, &tmpl, burst, &err);
                                if (job == NULL || job->status != IMB_STATUS_COMPLETED) {
                                        test_suite_update(ts, 0, 1);
                                        continue;
                                }
                                memcpy(ref_tag, tag, sizeof(ref_tag));
                                memcpy(ref_out, buf, sizeof(ref_out));

                                for (enum test_verify_mode v = TEST_VERIFY_PASS;
                                     v <= TEST_VERIFY_FAIL_LAST && pass; v++) {
                                        IMB_JOB vjob = tmpl;

                                        memcpy(buf, init, sizeof(buf));
                                        test_verify_job_setup(&vjob, ref_tag, sizeof(ref_tag), v);
                                        job = gmac_submit_one_job(mb_mgr, &vjob, burst, &err);
                                        if (job == NULL ||
                                            test_verify_job_check(job, ref_tag, sizeof(ref_tag), v,
                                                                  order == IMB_ORDER_CIPHER_HASH,
                                                                  err) < 0)
                                                pass = 0;
                                        else if (v == TEST_VERIFY_PASS)
                                                pass = memcmp(buf, ref_out, sizeof(buf)) == 0;
                                        else if (order == IMB_ORDER_HASH_CIPHER)
                                                pass = memcmp(buf, init, sizeof(buf)) == 0;
                                }
                                if (!pass)
                                        printf("GMAC verify chain test: burst %d, order %d, "
                                               "in-place %d\n",
                                               burst, (int) order, in_place);
                                test_suite_update(ts, pass, !pass);
                        }
}

int
gmac_test(IMB_MGR *mb_mgr)
{
        struct test_suite_context ts128, ts192, ts256;
        struct test_json_alloc_ctx *jctx = NULL;
        int errors = 0;

        if (load_mac_vectors(kat_vector_dir, "gmac_test.json", &gmac_vectors, &jctx) < 0 ||
            gmac_vectors == NULL)
                return 1;

        test_suite_start(&ts128, "AES-GMAC-128");
        test_suite_start(&ts192, "AES-GMAC-192");
        test_suite_start(&ts256, "AES-GMAC-256");

        printf("GMAC test vectors:\n");
        const struct mac_test *vec = gmac_vectors;
        while (vec->msg != NULL) {
                uint64_t seg_size;

                /* Using direct API, which allows SGL */
                for (seg_size = 1; seg_size <= MAX_SEG_SIZE; seg_size++)
                        gmac_test_vector(mb_mgr, vec, seg_size, 0, &ts128, &ts192, &ts256);

                /* Using job API */
                gmac_test_vector(mb_mgr, vec, (vec->msgSize / 8), 1, &ts128, &ts192, &ts256);
                vec++;
        }
        gmac_verify_chain_test(mb_mgr, &ts128);
        errors += test_suite_end(&ts128);
        errors += test_suite_end(&ts192);
        errors += test_suite_end(&ts256);

        free_gmac_vectors(jctx);
        errors += wycheproof_gmac_test(mb_mgr);

        return errors;
}
