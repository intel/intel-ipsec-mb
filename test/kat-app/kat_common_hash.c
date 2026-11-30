/****************************************************************************
 Copyright (c) 2026, Intel Corporation

 SPDX-License-Identifier: BSD-3-Clause
*****************************************************************************/

#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "utils.h"
#include "kat_common_hash.h"

#define KAT_MAX_BURST_SIZE IMB_MAX_BURST_SIZE

static int
kat_hash_validate_vec_tab(const struct mac_test *const *vec_tab, const uint32_t vec_tab_num)
{
        if (vec_tab == NULL || vec_tab_num == 0) {
                printf("Invalid vec table configuration\n");
                return -1;
        }

        for (uint32_t i = 0; i < vec_tab_num; i++) {
                if (vec_tab[i] == NULL) {
                        printf("Invalid vec table configuration\n");
                        return -1;
                }
        }

        return 0;
}

static const struct mac_test *
kat_hash_get_vec(const struct mac_test *const *vec_tab, const uint32_t vec_tab_num,
                 const uint32_t vec_idx)
{
        if (vec_tab_num == 1)
                return vec_tab[0];

        return vec_tab[vec_idx % vec_tab_num];
}

/*
 * Initialize fields common to hash-only KAT jobs.
 * Algorithm-specific fields are caller-owned.
 */
static void
kat_hash_job_init(struct IMB_JOB *job, const void *src, const size_t msg_len, const size_t tag_len)
{
        job->enc_keys = NULL;
        job->dec_keys = NULL;
        job->cipher_direction = IMB_DIR_ENCRYPT;
        job->chain_order = IMB_ORDER_HASH_CIPHER;
        job->dst = NULL;
        job->key_len_in_bytes = 0;
        job->auth_tag_output_len_in_bytes = tag_len;
        job->iv = NULL;
        job->iv_len_in_bytes = 0;
        job->src = src;
        job->cipher_start_src_offset_in_bytes = 0;
        job->msg_len_to_cipher_in_bytes = 0;
        job->hash_start_src_offset_in_bytes = 0;
        job->msg_len_to_hash_in_bytes = msg_len;
        job->cipher_mode = IMB_CIPHER_NULL;
        job->user_data = NULL;
        job->user_data2 = NULL;
}

/**
 * @brief Returns the verification mode of a job
 *
 * @param [in] ops     hash job operations
 * @param [in] job_idx job index within the batch
 *
 * @return verification mode for the job
 */
static enum test_verify_mode
kat_hash_job_verify_mode(const struct kat_hash_job_ops *ops, const uint32_t job_idx)
{
        if (ops->verify != TEST_VERIFY_MIXED)
                return ops->verify;

        return (job_idx & 1) ? TEST_VERIFY_FAIL_LAST : TEST_VERIFY_PASS;
}

static int
kat_hash_job_check(const struct IMB_JOB *job, const struct mac_test *vec,
                   const struct kat_hash_job_ops *ops, const int err)
{
        const size_t tag_size = vec->tagSize / 8;
        const enum test_verify_mode mode =
                kat_hash_job_verify_mode(ops, (uint32_t) (uintptr_t) job->user_data2);

        if (mode != TEST_VERIFY_NONE) {
                /* errno of a mixed batch is checked once the whole batch is returned */
                const int exp_err = (mode == TEST_VERIFY_PASS) ? 0 : IMB_ERR_JOB_AUTH_VERIFY_FAILED;

                return test_verify_job_check(job, vec->tag, tag_size, mode, 0,
                                             (ops->verify == TEST_VERIFY_MIXED) ? exp_err : err);
        }

        if (job->status != IMB_STATUS_COMPLETED)
                return -1;

        if (memcmp(vec->tag, job->auth_tag_output, tag_size)) {
                hexdump(stderr, "Received", job->auth_tag_output, tag_size);
                hexdump(stderr, "Expected", vec->tag, tag_size);
                return -1;
        }

        return 0;
}

static void
kat_hash_job_cleanup(struct IMB_JOB *job, const struct kat_hash_job_ops *ops)
{
        if (ops->cleanup != NULL)
                ops->cleanup(job, ops->ctx);
        free(job->auth_tag_output);
        job->auth_tag_output = NULL;
}

static int
kat_job_prepare_hash(struct IMB_MGR *mb_mgr, struct IMB_JOB *job, const struct mac_test *vec,
                     const uint32_t job_idx, const struct kat_hash_job_ops *ops)
{
        const size_t tag_size = vec->tagSize / 8;
        const size_t tag_alloc_size =
                ops->tag_alloc_size > tag_size ? ops->tag_alloc_size : tag_size;

        /* Common ownership: this helper allocates the tag buffer and always frees it. */
        job->auth_tag_output = malloc(tag_alloc_size);
        if (job->auth_tag_output == NULL)
                return -1;

        kat_hash_job_init(job, (const void *) vec->msg, vec->msgSize / 8, tag_size);
        job->hash_alg = ops->hash_alg;
        job->user_data2 = (void *) (uintptr_t) job_idx;

        if (ops->prepare != NULL && ops->prepare(mb_mgr, job, vec, ops->ctx) < 0) {
                kat_hash_job_cleanup(job, ops);
                return -1;
        }
        test_verify_job_setup(job, vec->tag, tag_size, kat_hash_job_verify_mode(ops, job_idx));

        return 0;
}

static int
kat_job_process_hash(struct IMB_JOB *job, const struct mac_test *const *vec_tab,
                     const uint32_t vec_tab_num, const struct kat_hash_job_ops *ops, const int err)
{
        const uint32_t vec_idx = (uint32_t) (uintptr_t) job->user_data2;
        const struct mac_test *vec = kat_hash_get_vec(vec_tab, vec_tab_num, vec_idx);
        const int ret = kat_hash_job_check(job, vec, ops, err);

        /* Returned jobs are consumed here regardless of pass/fail status. */
        kat_hash_job_cleanup(job, ops);
        return ret;
}

/**
 * @brief Returns the errno of the last call, or the previous one if it is 0
 *
 * A tag mismatch is reported by the call that completed the job,
 * which can come before the call that returns the job.
 *
 * @param [in] mb_mgr   pointer to multi-buffer manager
 * @param [in] last_err errno kept from previous calls
 *
 * @return errno of the last call if non-zero, \a last_err otherwise
 */
static int
kat_hash_last_errno(struct IMB_MGR *mb_mgr, const int last_err)
{
        const int err = imb_get_errno(mb_mgr);

        return (err != 0) ? err : last_err;
}

/**
 * @brief Checks the errno of a batch with mixed verification modes
 *
 * @param [in] ops      hash job operations
 * @param [in] num_jobs number of jobs in the batch
 * @param [in] err      last non-zero errno of the batch
 *
 * @return 0 on success or -1 on failure
 */
static int
kat_hash_mixed_errno_check(const struct kat_hash_job_ops *ops, const uint32_t num_jobs,
                           const int err)
{
        const int exp_err = (num_jobs > 1) ? IMB_ERR_JOB_AUTH_VERIFY_FAILED : 0;

        if (ops->verify != TEST_VERIFY_MIXED || err == exp_err)
                return 0;

        printf("Mixed verify batch errno %d, expected %d\n", err, exp_err);
        return -1;
}

int
kat_hash_test_submit_flush(struct IMB_MGR *mb_mgr, const struct mac_test *const *vec_tab,
                           const uint32_t vec_tab_num, const uint32_t num_jobs,
                           const struct kat_hash_job_ops *ops)
{
        struct IMB_JOB *job;
        uint32_t jobs_rx = 0;
        int ret = -1, err = 0;

        if (ops == NULL) {
                printf("Invalid hash job operations\n");
                return -1;
        }

        if (num_jobs == 0) {
                printf("Invalid number of jobs: 0\n");
                return -1;
        }

        if (kat_hash_validate_vec_tab(vec_tab, vec_tab_num) < 0)
                return -1;

        while (IMB_FLUSH_JOB(mb_mgr) != NULL)
                ;

        for (uint32_t i = 0; i < num_jobs; i++) {
                const struct mac_test *vec = kat_hash_get_vec(vec_tab, vec_tab_num, i);

                job = IMB_GET_NEXT_JOB(mb_mgr);
                if (job == NULL) {
                        printf("Failed to get job\n");
                        goto end;
                }
                if (kat_job_prepare_hash(mb_mgr, job, vec, i, ops) < 0)
                        goto end;

                job = IMB_SUBMIT_JOB(mb_mgr);
                err = kat_hash_last_errno(mb_mgr, err);
                if (job != NULL) {
                        jobs_rx++;
                        if (kat_job_process_hash(job, vec_tab, vec_tab_num, ops, err) < 0)
                                goto end;
                }
        }

        while ((job = IMB_FLUSH_JOB(mb_mgr)) != NULL) {
                err = kat_hash_last_errno(mb_mgr, err);
                jobs_rx++;
                if (kat_job_process_hash(job, vec_tab, vec_tab_num, ops, err) < 0)
                        goto end;
        }

        if (jobs_rx != num_jobs) {
                printf("Expected %u jobs, received %u\n", num_jobs, jobs_rx);
                goto end;
        }
        if (kat_hash_mixed_errno_check(ops, num_jobs, err) < 0)
                goto end;
        ret = 0;

end:
        while ((job = IMB_FLUSH_JOB(mb_mgr)) != NULL)
                kat_hash_job_cleanup(job, ops);
        return ret;
}

int
kat_hash_test_burst(struct IMB_MGR *mb_mgr, const struct mac_test *const *vec_tab,
                    const uint32_t vec_tab_num, const uint32_t num_jobs,
                    const struct kat_hash_job_ops *ops)
{
        struct IMB_JOB *job, *jobs[KAT_MAX_BURST_SIZE] = { NULL };
        struct IMB_JOB *prepared[KAT_MAX_BURST_SIZE] = { NULL };
        uint32_t jobs_rx = 0, completed_jobs = 0, prepared_jobs = 0;
        int ret = -1, err = 0;

        if (ops == NULL) {
                printf("Invalid hash job operations\n");
                return -1;
        }

        if (num_jobs == 0 || num_jobs > KAT_MAX_BURST_SIZE) {
                printf("Invalid number of burst jobs: %u\n", num_jobs);
                return -1;
        }

        if (kat_hash_validate_vec_tab(vec_tab, vec_tab_num) < 0)
                return -1;

        while (IMB_GET_NEXT_BURST(mb_mgr, num_jobs, jobs) < num_jobs)
                IMB_FLUSH_BURST(mb_mgr, num_jobs, jobs);

        for (uint32_t i = 0; i < num_jobs; i++) {
                const struct mac_test *vec = kat_hash_get_vec(vec_tab, vec_tab_num, i);

                if (kat_job_prepare_hash(mb_mgr, jobs[i], vec, i, ops) < 0)
                        goto end;
                /* jobs[] gets overwritten by later flush calls; keep our own record. */
                prepared[prepared_jobs++] = jobs[i];
                imb_set_session(mb_mgr, jobs[i]);
        }

        completed_jobs = IMB_SUBMIT_BURST(mb_mgr, num_jobs, jobs);
        err = imb_get_errno(mb_mgr);
        if (ops->verify == TEST_VERIFY_NONE && err != 0) {
                printf("submit_burst error %d : '%s'\n", imb_get_errno(mb_mgr),
                       imb_get_strerror(imb_get_errno(mb_mgr)));
                goto end;
        }

        while (jobs_rx < num_jobs) {
                for (uint32_t i = 0; i < completed_jobs; i++) {
                        job = jobs[i];
                        if (kat_job_process_hash(job, vec_tab, vec_tab_num, ops, err) < 0)
                                goto end;
                        jobs_rx++;
                }

                if (jobs_rx == num_jobs)
                        break;

                completed_jobs = IMB_FLUSH_BURST(mb_mgr, num_jobs - jobs_rx, jobs);
                err = kat_hash_last_errno(mb_mgr, err);
                if (completed_jobs == 0) {
                        printf("Expected %u jobs, received %u\n", num_jobs, jobs_rx);
                        goto end;
                }
        }
        /* Every prepared job was already cleaned up above via kat_job_process_hash(). */
        return kat_hash_mixed_errno_check(ops, num_jobs, err);

end:
        /* Force outstanding jobs to completion before releasing their buffers. */
        while (IMB_FLUSH_BURST(mb_mgr, num_jobs, jobs) != 0)
                ;
        for (uint32_t i = 0; i < prepared_jobs; i++) {
                if (prepared[i]->auth_tag_output != NULL)
                        kat_hash_job_cleanup(prepared[i], ops);
        }
        return ret;
}

int
kat_hash_test_hash_burst(struct IMB_MGR *mb_mgr, const struct mac_test *const *vec_tab,
                         const uint32_t vec_tab_num, const uint32_t num_jobs,
                         const struct kat_hash_job_ops *ops)
{
        struct IMB_JOB jobs[KAT_MAX_BURST_SIZE] = { 0 };
        uint32_t completed_jobs = 0, prepared_jobs = 0;
        int ret = -1;

        if (ops == NULL) {
                printf("Invalid hash job operations\n");
                return -1;
        }

        if (num_jobs == 0 || num_jobs > KAT_MAX_BURST_SIZE) {
                printf("Invalid number of burst jobs: %u\n", num_jobs);
                return -1;
        }

        if (kat_hash_validate_vec_tab(vec_tab, vec_tab_num) < 0)
                return -1;

        for (uint32_t i = 0; i < num_jobs; i++) {
                const struct mac_test *vec = kat_hash_get_vec(vec_tab, vec_tab_num, i);

                if (kat_job_prepare_hash(mb_mgr, &jobs[i], vec, i, ops) < 0)
                        goto end;
                prepared_jobs++;
        }

        completed_jobs = IMB_SUBMIT_HASH_BURST(mb_mgr, jobs, num_jobs, ops->hash_alg);
        if (completed_jobs != num_jobs) {
                const int err = imb_get_errno(mb_mgr);

                printf("submit_hash_burst returned %u/%u jobs, error %d : '%s'\n", completed_jobs,
                       num_jobs, err, imb_get_strerror(err));
                goto end;
        }

        for (uint32_t i = 0; i < num_jobs; i++)
                if (kat_job_process_hash(&jobs[i], vec_tab, vec_tab_num, ops,
                                         imb_get_errno(mb_mgr)) < 0)
                        goto end;
        ret = 0;

end:
        for (uint32_t i = 0; i < prepared_jobs; i++) {
                if (jobs[i].auth_tag_output != NULL)
                        kat_hash_job_cleanup(&jobs[i], ops);
        }
        return ret;
}

/**
 * @brief Submits a copy of a job through the job or burst API
 *
 * @param [in]  mb_mgr pointer to multi-buffer manager
 * @param [in]  tmpl   job to copy
 * @param [in]  burst  use IMB_SUBMIT_BURST() if set, IMB_SUBMIT_JOB() otherwise
 * @param [out] err    errno of the call that completed the job
 *
 * @return completed job or NULL
 */
static IMB_JOB *
kat_hash_submit_one_job(IMB_MGR *mb_mgr, const IMB_JOB *tmpl, const int burst, int *err)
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
        *err = kat_hash_last_errno(mb_mgr, *err);
        return job;
}

void
kat_hash_verify_chain_test(IMB_MGR *mb_mgr, const IMB_JOB *hash_tmpl, const char *name,
                           struct test_suite_context *ts)
{
        DECLARE_ALIGNED(uint32_t enc_keys[15 * 4], 16);
        DECLARE_ALIGNED(uint32_t dec_keys[15 * 4], 16);
        uint8_t key[IMB_KEY_128_BYTES], ctr_iv[16];
        uint8_t msg[64], buf[sizeof(msg)], init[sizeof(msg)];
        uint8_t ref_out[sizeof(msg)], ref_tag[16], tag[16];
        const size_t tag_len = hash_tmpl->auth_tag_output_len_in_bytes;

        if (tag_len > sizeof(tag)) {
                test_suite_update(ts, 0, 1);
                return;
        }
        for (size_t i = 0; i < sizeof(key); i++)
                key[i] = (uint8_t) (i + 0x11);
        memset(ctr_iv, 0x5a, sizeof(ctr_iv));
        for (size_t i = 0; i < sizeof(msg); i++)
                msg[i] = (uint8_t) (i * 7);
        IMB_AES_KEYEXP_128(mb_mgr, key, enc_keys, dec_keys);

        for (int burst = 0; burst <= 1; burst++)
                for (IMB_CHAIN_ORDER order = IMB_ORDER_CIPHER_HASH; order <= IMB_ORDER_HASH_CIPHER;
                     order++)
                        for (int in_place = 0; in_place <= 1; in_place++) {
                                IMB_JOB tmpl = *hash_tmpl, *job;
                                int err = 0, pass = 1;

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
                                tmpl.cipher_start_src_offset_in_bytes = 0;
                                tmpl.msg_len_to_cipher_in_bytes = sizeof(msg);
                                tmpl.hash_start_src_offset_in_bytes = 0;
                                tmpl.msg_len_to_hash_in_bytes = sizeof(msg);
                                tmpl.auth_tag_output = tag;

                                if (in_place)
                                        memcpy(init, msg, sizeof(init));
                                else
                                        memset(init, 0xa5, sizeof(init));

                                memcpy(buf, init, sizeof(buf));
                                job = kat_hash_submit_one_job(mb_mgr, &tmpl, burst, &err);
                                if (job == NULL || job->status != IMB_STATUS_COMPLETED) {
                                        test_suite_update(ts, 0, 1);
                                        continue;
                                }
                                memcpy(ref_tag, tag, tag_len);
                                memcpy(ref_out, buf, sizeof(ref_out));

                                for (enum test_verify_mode v = TEST_VERIFY_PASS;
                                     v <= TEST_VERIFY_FAIL_LAST && pass; v++) {
                                        IMB_JOB vjob = tmpl;

                                        memcpy(buf, init, sizeof(buf));
                                        test_verify_job_setup(&vjob, ref_tag, tag_len, v);
                                        job = kat_hash_submit_one_job(mb_mgr, &vjob, burst, &err);
                                        if (job == NULL ||
                                            test_verify_job_check(job, ref_tag, tag_len, v,
                                                                  order == IMB_ORDER_CIPHER_HASH,
                                                                  err) < 0)
                                                pass = 0;
                                        else if (v == TEST_VERIFY_PASS)
                                                pass = memcmp(buf, ref_out, sizeof(buf)) == 0;
                                        else if (order == IMB_ORDER_HASH_CIPHER)
                                                pass = memcmp(buf, init, sizeof(buf)) == 0;
                                }
                                if (!pass)
                                        printf("%s verify chain test: burst %d, order %d, "
                                               "in-place %d\n",
                                               name, burst, (int) order, in_place);
                                test_suite_update(ts, pass, !pass);
                        }
}
