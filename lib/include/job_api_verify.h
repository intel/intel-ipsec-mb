/*******************************************************************************
  Copyright (c) 2026, Intel Corporation

  SPDX-License-Identifier: BSD-3-Clause
*******************************************************************************/

#ifndef JOB_API_VERIFY_H
#define JOB_API_VERIFY_H

#include <string.h>

#include "intel-ipsec-mb.h"
#include "include/clear_regs_mem.h"
#include "include/error.h"
#include "include/job_api_ct.h"

/* a mismatch must still complete the job, see RESUBMIT_JOB() */
_Static_assert(IMB_STATUS_ERROR >= IMB_STATUS_COMPLETED,
               "IMB_STATUS_ERROR must not be below IMB_STATUS_COMPLETED");

/**
 * @brief Handles an authentication tag mismatch of a job
 *
 * Sets the job status to IMB_STATUS_ERROR, clears the cipher output
 * (if requested) and sets errno to IMB_ERR_JOB_AUTH_VERIFY_FAILED.
 *
 * @param [in]     state     pointer to multi-buffer manager
 * @param [in,out] job       pointer to job
 * @param [in]     clear_dst non-zero to clear the cipher output
 */
__forceinline void
imb_job_tag_mismatch(IMB_MGR *state, IMB_JOB *job, const int clear_dst)
{
        job->status = IMB_STATUS_ERROR;

        /*
         * Never release plain text of a message that failed verification.
         * For in-place jobs the cipher text is already overwritten and
         * dst holds the unauthenticated plain text, so it is cleared too.
         */
        if (clear_dst)
                clear_mem(job->dst, job->msg_len_to_cipher_in_bytes);

        imb_set_errno(state, IMB_ERR_JOB_AUTH_VERIFY_FAILED);
}

/**
 * @brief Verifies the computed authentication tag of a job
 *
 * Compares the computed tag against the expected tag at auth_tag_input
 * in constant time. On match IMB_STATUS_COMPLETED_AUTH is added to the
 * job status. On mismatch the job status is set to IMB_STATUS_ERROR,
 * the cipher output is cleared (if requested) and errno is set to
 * IMB_ERR_JOB_AUTH_VERIFY_FAILED. The errno is set on the call that
 * processes the job, which may precede the call that returns it.
 *
 * @param [in]     state     pointer to multi-buffer manager
 * @param [in,out] job       pointer to job
 * @param [in]     computed  pointer to computed tag
 *                           (auth_tag_input_len_in_bytes long)
 * @param [in]     clear_dst non-zero to clear the cipher output on mismatch
 */
__forceinline void
imb_job_tag_verify(IMB_MGR *state, IMB_JOB *job, const uint8_t *computed, const int clear_dst)
{
        const uint8_t *expected = job->auth_tag_input;
        const uint64_t len = job->auth_tag_input_len_in_bytes;
        /* an empty tag never verifies */
        uint64_t diff = (len == 0);
        uint64_t i = 0;

        for (; (i + sizeof(uint64_t)) <= len; i += sizeof(uint64_t)) {
                uint64_t e, c;

                memcpy(&e, &expected[i], sizeof(e));
                memcpy(&c, &computed[i], sizeof(c));
                diff |= e ^ c;
        }
        for (; i < len; i++)
                diff |= (uint64_t) (expected[i] ^ computed[i]);

        /*
         * Only the comparison above has to be constant time.
         * The verification result is public and it can be branched on.
         */
        imb_ct_declassify(&diff, sizeof(diff));

        if (diff == 0) {
                job->status = (IMB_STATUS) (job->status | IMB_STATUS_COMPLETED_AUTH);
                return;
        }

        imb_job_tag_mismatch(state, job, clear_dst);
}

/**
 * @brief Completes a job returned by a verify out-of-order manager
 *
 * The manager compares the tags and sets the job status. On mismatch
 * the cipher output is cleared if the cipher already ran
 * (IMB_ORDER_CIPHER_HASH) and errno is set to IMB_ERR_JOB_AUTH_VERIFY_FAILED.
 *
 * @param [in]     state pointer to multi-buffer manager
 * @param [in,out] job   pointer to completed job or NULL
 *
 * @return job
 */
__forceinline IMB_JOB *
imb_job_verify_ooo_complete(IMB_MGR *state, IMB_JOB *job)
{
        if (job == NULL)
                return NULL;

        /* the verification result is public and it can be branched on */
        imb_ct_declassify(&job->status, sizeof(job->status));

        if (job->status == IMB_STATUS_ERROR)
                imb_job_tag_mismatch(state, job,
                                     job->cipher_mode != IMB_CIPHER_NULL &&
                                             job->chain_order == IMB_ORDER_CIPHER_HASH);
        return job;
}

#endif /* JOB_API_VERIFY_H */
