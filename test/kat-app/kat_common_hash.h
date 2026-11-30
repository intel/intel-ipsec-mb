/****************************************************************************
 Copyright (c) 2026, Intel Corporation

 SPDX-License-Identifier: BSD-3-Clause
*****************************************************************************/

#ifndef KAT_COMMON_HASH_H
#define KAT_COMMON_HASH_H

#include <stddef.h>
#include <stdint.h>

#include <intel-ipsec-mb.h>
#include "mac_test.h"
#include "utils.h"

/**
 * @brief Set algorithm-specific job fields.
 *
 * @return 0 on success or -1 on failure.
 */
typedef int (*kat_job_prepare_hash_fn)(struct IMB_MGR *mb_mgr, struct IMB_JOB *job,
                                       const struct mac_test *vec, void *ctx);

/**
 * @brief Release algorithm-specific per-job resources.
 */
typedef void (*kat_job_cleanup_hash_fn)(struct IMB_JOB *job, void *ctx);

/**
 * @brief Hash test callback bundle.
 */
struct kat_hash_job_ops {
        /* Optional preparation for algorithm-specific fields. */
        kat_job_prepare_hash_fn prepare;
        /* Optional cleanup for per-job resources allocated by prepare(). */
        kat_job_cleanup_hash_fn cleanup;
        void *ctx;
        /* Algorithm assigned to each prepared job. */
        IMB_HASH_ALG hash_alg;
        /* Optional allocation size for the authentication tag buffer. */
        size_t tag_alloc_size;
        /* Library tag verification mode. */
        enum test_verify_mode verify;
};

/**
 * @brief Exercise submit/flush APIs with caller-supplied algorithm preparation.
 *
 * @return 0 if all num_jobs completed and matched their expected tag, -1 otherwise.
 */
int
kat_hash_test_submit_flush(struct IMB_MGR *mb_mgr, const struct mac_test *const *vec_tab,
                           const uint32_t vec_tab_num, const uint32_t num_jobs,
                           const struct kat_hash_job_ops *ops);

/**
 * @brief Exercise burst submit/flush APIs with caller-supplied algorithm preparation.
 *
 * @return 0 if all num_jobs completed and matched their expected tag, -1 otherwise.
 */
int
kat_hash_test_burst(struct IMB_MGR *mb_mgr, const struct mac_test *const *vec_tab,
                    const uint32_t vec_tab_num, const uint32_t num_jobs,
                    const struct kat_hash_job_ops *ops);

/**
 * @brief Exercise the hash-only burst API with caller-supplied algorithm preparation.
 *
 * ops->hash_alg selects the algorithm passed to the hash-only burst API.
 *
 * @return 0 if all num_jobs completed and matched their expected tag, -1 otherwise.
 */
int
kat_hash_test_hash_burst(struct IMB_MGR *mb_mgr, const struct mac_test *const *vec_tab,
                         const uint32_t vec_tab_num, const uint32_t num_jobs,
                         const struct kat_hash_job_ops *ops);

/**
 * @brief Tests library tag verification of a hash chained with AES-CTR
 *
 * A reference job without verification provides the tag and cipher output.
 * On mismatch the cipher output must be cleared with IMB_ORDER_CIPHER_HASH
 * and the cipher must not run with IMB_ORDER_HASH_CIPHER.
 * Runs through the job and burst APIs, in-place and out-of-place.
 *
 * @param [in]     mb_mgr    pointer to multi-buffer manager
 * @param [in]     hash_tmpl job with the hash algorithm (without verification),
 *                           its key fields and auth_tag_output_len_in_bytes set
 * @param [in]     name      algorithm name printed on failure
 * @param [in,out] ts        test suite context
 */
void
kat_hash_verify_chain_test(struct IMB_MGR *mb_mgr, const struct IMB_JOB *hash_tmpl,
                           const char *name, struct test_suite_context *ts);

#endif /* KAT_COMMON_HASH_H */
