/*******************************************************************************
  Copyright (c) 2022-2026, Intel Corporation

  SPDX-License-Identifier: BSD-3-Clause
*******************************************************************************/

#ifndef MB_MGR_JOB_API_H
#define MB_MGR_JOB_API_H

/*
 * This contains the bulk of the mb_mgr code, with #define's to build
 * an SSE, AVX2, AVX512 or AVX10 version (see mb_mgr_sse.c, mb_mgr_avx2.c, etc.)
 *
 * get_next_job() returns a job object. This must be filled in and returned
 * via submit_job() before get_next_job() is called again.
 *
 * submit_job() and flush_job() returns a job object. This job object ceases
 * to be usable at the next call to get_next_job()
 */

#include <stdint.h>

#include "include/clear_regs_mem.h"
#include "include/des.h"
#include "include/sm4_gcm.h"
#include "intel-ipsec-mb.h"
#include "mb_mgr.h"
#include "include/error.h"
#include "include/job_api_ct.h"
#include "include/job_api_verify.h"
#include "include/job_api_gcm.h"
#include "include/job_api_kasumi.h"
#include "include/job_api_sha3.h"
#include "include/mb_mgr_job_check.h" /* is_job_invalid() */

#define CRC(func, state, job)                                                                      \
        *((uint32_t *) job->auth_tag_output) = state->func(                                        \
                job->src + job->hash_start_src_offset_in_bytes, job->msg_len_to_hash_in_bytes)

/* ========================================================================= */
/* AES-CBC */
/* ========================================================================= */

__forceinline IMB_JOB *
SUBMIT_JOB_AES_CBC_128_DEC(IMB_JOB *job)
{
        AES_CBC_DEC_128(job->src + job->cipher_start_src_offset_in_bytes, job->iv, job->dec_keys,
                        job->dst, job->msg_len_to_cipher_in_bytes & (~15));
        job->status |= IMB_STATUS_COMPLETED_CIPHER;
        return job;
}

__forceinline IMB_JOB *
SUBMIT_JOB_AES_CBC_192_DEC(IMB_JOB *job)
{
        AES_CBC_DEC_192(job->src + job->cipher_start_src_offset_in_bytes, job->iv, job->dec_keys,
                        job->dst, job->msg_len_to_cipher_in_bytes & (~15));
        job->status |= IMB_STATUS_COMPLETED_CIPHER;
        return job;
}

__forceinline IMB_JOB *
SUBMIT_JOB_AES_CBC_256_DEC(IMB_JOB *job)
{
        AES_CBC_DEC_256(job->src + job->cipher_start_src_offset_in_bytes, job->iv, job->dec_keys,
                        job->dst, job->msg_len_to_cipher_in_bytes & (~15));
        job->status |= IMB_STATUS_COMPLETED_CIPHER;
        return job;
}

/* ========================================================================= */
/* AES-ECB */
/* ========================================================================= */

__forceinline IMB_JOB *
SUBMIT_JOB_AES_ECB_128_ENC(IMB_JOB *job)
{
        AES_ECB_ENC_128(job->src + job->cipher_start_src_offset_in_bytes, job->enc_keys, job->dst,
                        job->msg_len_to_cipher_in_bytes & (~15));
        job->status |= IMB_STATUS_COMPLETED_CIPHER;
        return job;
}

__forceinline IMB_JOB *
SUBMIT_JOB_AES_ECB_192_ENC(IMB_JOB *job)
{
        AES_ECB_ENC_192(job->src + job->cipher_start_src_offset_in_bytes, job->enc_keys, job->dst,
                        job->msg_len_to_cipher_in_bytes & (~15));
        job->status |= IMB_STATUS_COMPLETED_CIPHER;
        return job;
}

__forceinline IMB_JOB *
SUBMIT_JOB_AES_ECB_256_ENC(IMB_JOB *job)
{
        AES_ECB_ENC_256(job->src + job->cipher_start_src_offset_in_bytes, job->enc_keys, job->dst,
                        job->msg_len_to_cipher_in_bytes & (~15));
        job->status |= IMB_STATUS_COMPLETED_CIPHER;
        return job;
}

__forceinline IMB_JOB *
SUBMIT_JOB_AES_ECB_128_DEC(IMB_JOB *job)
{
        AES_ECB_DEC_128(job->src + job->cipher_start_src_offset_in_bytes, job->dec_keys, job->dst,
                        job->msg_len_to_cipher_in_bytes & (~15));
        job->status |= IMB_STATUS_COMPLETED_CIPHER;
        return job;
}

__forceinline IMB_JOB *
SUBMIT_JOB_AES_ECB_192_DEC(IMB_JOB *job)
{
        AES_ECB_DEC_192(job->src + job->cipher_start_src_offset_in_bytes, job->dec_keys, job->dst,
                        job->msg_len_to_cipher_in_bytes & (~15));
        job->status |= IMB_STATUS_COMPLETED_CIPHER;
        return job;
}

__forceinline IMB_JOB *
SUBMIT_JOB_AES_ECB_256_DEC(IMB_JOB *job)
{
        AES_ECB_DEC_256(job->src + job->cipher_start_src_offset_in_bytes, job->dec_keys, job->dst,
                        job->msg_len_to_cipher_in_bytes & (~15));
        job->status |= IMB_STATUS_COMPLETED_CIPHER;
        return job;
}

/* ========================================================================= */
/* DOCSIS - it has to be below AES DEC */
/* ========================================================================= */

#include "include/job_api_docsis.h"

/* ========================================================================= */
/* AES-GCM */
/* ========================================================================= */
/**
 * @brief AES-GCM decrypt with authentication tag verification
 *
 * The expected tag at auth_tag_input is compared against the computed tag
 * and it is not overwritten.
 *
 * @param [in]     state  pointer to multi-buffer manager
 * @param [in,out] job    pointer to job
 * @param [in]     key_sz key size in bytes
 *
 * @return pointer to completed job
 */
static IMB_JOB *
submit_job_aes_gcm_dec_verify(IMB_MGR *state, IMB_JOB *job, const uint64_t key_sz)
{
        DECLARE_ALIGNED(uint8_t tag[IMB_AES_BLOCK_SIZE], 16) = { 0 };
        const uint8_t *expected = job->auth_tag_input;

        job->auth_tag_output = tag;
        if (16 == key_sz)
                job = AES_GCM_DEC_IV_128(state, job);
        else if (24 == key_sz)
                job = AES_GCM_DEC_IV_192(state, job);
        else
                job = AES_GCM_DEC_IV_256(state, job);
        job->auth_tag_input = expected;

        imb_job_tag_verify(state, job, tag, 1);
#ifdef SAFE_DATA
        /* on mismatch this is a valid tag for the received cipher text */
        clear_mem(tag, sizeof(tag));
#endif
        return job;
}

/**
 * @brief AES-GMAC with authentication tag verification
 *
 * The expected tag at auth_tag_input is compared against the computed tag
 * and it is not overwritten. On mismatch the cipher output is cleared if the
 * cipher already ran (IMB_ORDER_CIPHER_HASH).
 *
 * @param [in]     state    pointer to multi-buffer manager
 * @param [in,out] job      pointer to job
 * @param [in]     key_size key size in bytes
 */
__forceinline void
process_gmac_verify(IMB_MGR *state, IMB_JOB *job, const IMB_KEY_SIZE_BYTES key_size)
{
        DECLARE_ALIGNED(uint8_t tag[IMB_AES_BLOCK_SIZE], 16) = { 0 };
        const uint8_t *expected = job->auth_tag_input;

        job->auth_tag_output = tag;
        process_gmac(state, job, key_size);
        job->auth_tag_input = expected;

        imb_job_tag_verify(state, job, tag,
                           job->cipher_mode != IMB_CIPHER_NULL &&
                                   job->chain_order == IMB_ORDER_CIPHER_HASH);
#ifdef SAFE_DATA
        clear_mem(tag, sizeof(tag));
#endif
}

__forceinline IMB_JOB *
SUBMIT_JOB_AES_GCM_DEC(IMB_MGR *state, IMB_JOB *job, const uint64_t key_sz)
{
        if (16 == key_sz)
                return AES_GCM_DEC_IV_128(state, job);
        else if (24 == key_sz)
                return AES_GCM_DEC_IV_192(state, job);
        else
                return AES_GCM_DEC_IV_256(state, job);
}

__forceinline IMB_JOB *
SUBMIT_JOB_AES_GCM_ENC(IMB_MGR *state, IMB_JOB *job, const uint64_t key_sz)
{
        if (16 == key_sz)
                return AES_GCM_ENC_IV_128(state, job);
        else if (24 == key_sz)
                return AES_GCM_ENC_IV_192(state, job);
        else
                return AES_GCM_ENC_IV_256(state, job);
}

/* ========================================================================= */
/* SM4-GCM */
/* ========================================================================= */
__forceinline IMB_JOB *
SUBMIT_JOB_SM4_GCM_DEC(IMB_MGR *state, IMB_JOB *job)
{
        sm4_gcm(state, (const struct gcm_key_data *) job->dec_keys, job->dst,
                job->src + job->cipher_start_src_offset_in_bytes, job->msg_len_to_cipher_in_bytes,
                job->iv, job->u.GCM.aad, job->u.GCM.aad_len_in_bytes, job->auth_tag_output,
                job->auth_tag_output_len_in_bytes, IMB_DIR_DECRYPT);

        job->status |= IMB_STATUS_COMPLETED;

        return job;
}

__forceinline IMB_JOB *
SUBMIT_JOB_SM4_GCM_ENC(IMB_MGR *state, IMB_JOB *job)
{
        sm4_gcm(state, (const struct gcm_key_data *) job->enc_keys, job->dst,
                job->src + job->cipher_start_src_offset_in_bytes, job->msg_len_to_cipher_in_bytes,
                job->iv, job->u.GCM.aad, job->u.GCM.aad_len_in_bytes, job->auth_tag_output,
                job->auth_tag_output_len_in_bytes, IMB_DIR_ENCRYPT);

        job->status |= IMB_STATUS_COMPLETED;

        return job;
}

/* ========================================================================= */
/* AES-CTR */
/* ========================================================================= */
__forceinline IMB_JOB *
SUBMIT_JOB_AES_CTR(IMB_JOB *job, const uint64_t key_sz)
{
        if (IMB_KEY_128_BYTES == key_sz) {
#ifdef SUBMIT_JOB_AES_CTR_128
                SUBMIT_JOB_AES_CTR_128(job);
#else
                AES_CTR_128(job->src + job->cipher_start_src_offset_in_bytes, job->iv,
                            job->enc_keys, job->dst, job->msg_len_to_cipher_in_bytes,
                            job->iv_len_in_bytes);
#endif
        } else if (IMB_KEY_192_BYTES == key_sz) {
#ifdef SUBMIT_JOB_AES_CTR_192
                SUBMIT_JOB_AES_CTR_192(job);
#else
                AES_CTR_192(job->src + job->cipher_start_src_offset_in_bytes, job->iv,
                            job->enc_keys, job->dst, job->msg_len_to_cipher_in_bytes,
                            job->iv_len_in_bytes);
#endif
        } else /* assume 256-bit key */ {
#ifdef SUBMIT_JOB_AES_CTR_256
                SUBMIT_JOB_AES_CTR_256(job);
#else
                AES_CTR_256(job->src + job->cipher_start_src_offset_in_bytes, job->iv,
                            job->enc_keys, job->dst, job->msg_len_to_cipher_in_bytes,
                            job->iv_len_in_bytes);
#endif
        }

        job->status |= IMB_STATUS_COMPLETED_CIPHER;
        return job;
}

/* ========================================================================= */
/* SM4 */
/* ========================================================================= */
__forceinline IMB_JOB *
SUBMIT_JOB_SM4_ECB_ENC(IMB_JOB *job)
{
        SM4_ECB(job->src + job->cipher_start_src_offset_in_bytes, job->dst,
                job->msg_len_to_cipher_in_bytes & (~15), job->enc_keys);
        job->status |= IMB_STATUS_COMPLETED_CIPHER;
        return job;
}

__forceinline IMB_JOB *
SUBMIT_JOB_SM4_ECB_DEC(IMB_JOB *job)
{
        SM4_ECB(job->src + job->cipher_start_src_offset_in_bytes, job->dst,
                job->msg_len_to_cipher_in_bytes & (~15), job->dec_keys);
        job->status |= IMB_STATUS_COMPLETED_CIPHER;
        return job;
}

__forceinline IMB_JOB *
SUBMIT_JOB_SM4_CBC_ENC(IMB_JOB *job)
{
        SM4_CBC_ENC(job->src + job->cipher_start_src_offset_in_bytes, job->dst,
                    job->msg_len_to_cipher_in_bytes & (~15), job->enc_keys, job->iv);
        job->status |= IMB_STATUS_COMPLETED_CIPHER;
        return job;
}

__forceinline IMB_JOB *
SUBMIT_JOB_SM4_CBC_DEC(IMB_JOB *job)
{
        SM4_CBC_DEC(job->src + job->cipher_start_src_offset_in_bytes, job->dst,
                    job->msg_len_to_cipher_in_bytes & (~15), job->dec_keys, job->iv);
        job->status |= IMB_STATUS_COMPLETED_CIPHER;
        return job;
}

__forceinline IMB_JOB *
SUBMIT_JOB_SM4_CTR(IMB_JOB *job)
{
        SM4_CTR(job->src + job->cipher_start_src_offset_in_bytes, job->dst,
                job->msg_len_to_cipher_in_bytes, job->enc_keys, job->iv, job->iv_len_in_bytes);
        job->status |= IMB_STATUS_COMPLETED_CIPHER;
        return job;
}

__forceinline IMB_JOB *
SUBMIT_JOB_SNOW5G_NEA4(IMB_MGR *state, IMB_JOB *job)
{
#ifdef SUBMIT_JOB_SNOW5G_NEA4_X2
        MB_MGR_SNOW5G_OOO *snow5g_ooo = state->snow5g_ooo;
        return SUBMIT_JOB_SNOW5G_NEA4_X2(snow5g_ooo, job);
#else
        (void) state; /* suppress unused parameter warning */
        SUBMIT_JOB_SNOW5G(job);
        job->status |= IMB_STATUS_COMPLETED_CIPHER;
        return job;
#endif
}
/* ========================================================================= */
/* AES-CFB DEC */
/* ========================================================================= */
__forceinline IMB_JOB *
SUBMIT_JOB_AES_CFB_DEC(IMB_JOB *job, const uint64_t key_sz)
{
        if (IMB_KEY_128_BYTES == key_sz) {
#ifdef SUBMIT_JOB_AES_CFB_128_DEC
                SUBMIT_JOB_AES_CFB_128_DEC(job);
#else
                AES_CFB_128_DEC(job->dst, job->src + job->cipher_start_src_offset_in_bytes, job->iv,
                                job->dec_keys, job->msg_len_to_cipher_in_bytes);
#endif
        } else if (IMB_KEY_192_BYTES == key_sz) {
#ifdef SUBMIT_JOB_AES_CFB_192_DEC
                SUBMIT_JOB_AES_CFB_192_DEC(job);
#else
                AES_CFB_192_DEC(job->dst, job->src + job->cipher_start_src_offset_in_bytes, job->iv,
                                job->dec_keys, job->msg_len_to_cipher_in_bytes);
#endif
        } else /* assume 256-bit key */ {
#ifdef SUBMIT_JOB_AES_CFB_256_DEC
                SUBMIT_JOB_AES_CFB_256_DEC(job);
#else
                AES_CFB_256_DEC(job->dst, job->src + job->cipher_start_src_offset_in_bytes, job->iv,
                                job->dec_keys, job->msg_len_to_cipher_in_bytes);
#endif
        }

        job->status |= IMB_STATUS_COMPLETED_CIPHER;
        return job;
}

#include "include/job_api_wireless_nxa.h"

/* ========================================================================= */
/* Cipher submit & flush functions */
/* ========================================================================= */
__forceinline IMB_JOB *
SUBMIT_JOB_CIPHER_ENC(IMB_MGR *state, IMB_JOB *job, const IMB_CIPHER_MODE cipher_mode,
                      const uint64_t key_sz)
{
        if (IMB_CIPHER_GCM == cipher_mode) {
                return SUBMIT_JOB_AES_GCM_ENC(state, job, key_sz);
        } else if (IMB_CIPHER_GCM_SGL == cipher_mode) {
                return submit_gcm_sgl_enc(state, job, key_sz);
        } else if (IMB_CIPHER_SM4_GCM == cipher_mode) {
                return SUBMIT_JOB_SM4_GCM_ENC(state, job);
        } else if (IMB_CIPHER_CBC == cipher_mode) {
                if (16 == key_sz) {
                        MB_MGR_AES_OOO *aes128_ooo = state->aes128_ooo;

                        return SUBMIT_JOB_AES_CBC_128_ENC(aes128_ooo, job);
                } else if (24 == key_sz) {
                        MB_MGR_AES_OOO *aes192_ooo = state->aes192_ooo;

                        return SUBMIT_JOB_AES_CBC_192_ENC(aes192_ooo, job);
                } else { /* assume 32 */
                        MB_MGR_AES_OOO *aes256_ooo = state->aes256_ooo;

                        return SUBMIT_JOB_AES_CBC_256_ENC(aes256_ooo, job);
                }
        } else if (IMB_CIPHER_CNTR == cipher_mode) {
                return SUBMIT_JOB_AES_CTR(job, key_sz);
        } else if (IMB_CIPHER_AES_NEA5 == cipher_mode) {
                return submit_job_aes_nea5(job);
        } else if (IMB_CIPHER_ECB == cipher_mode) {
                if (16 == key_sz) {
                        return SUBMIT_JOB_AES_ECB_128_ENC(job);
                } else if (24 == key_sz) {
                        return SUBMIT_JOB_AES_ECB_192_ENC(job);
                } else { /* assume 32 */
                        return SUBMIT_JOB_AES_ECB_256_ENC(job);
                }
        } else if (IMB_CIPHER_DOCSIS_SEC_BPI == cipher_mode) {
                return submit_docsis_enc_job(state, job, key_sz);
        } else if (IMB_CIPHER_PON_AES_CNTR == cipher_mode) {
                if (job->msg_len_to_cipher_in_bytes == 0)
                        return SUBMIT_JOB_PON_ENC_NO_CTR(job);
                else
                        return SUBMIT_JOB_PON_ENC(job);
        } else if (IMB_CIPHER_DES == cipher_mode) {
#ifdef SUBMIT_JOB_DES_CBC_ENC
                MB_MGR_DES_OOO *des_enc_ooo = state->des_enc_ooo;

                return SUBMIT_JOB_DES_CBC_ENC(des_enc_ooo, job);
#else
                return DES_CBC_ENC(job);
#endif /* SUBMIT_JOB_DES_CBC_ENC */
        } else if (IMB_CIPHER_CHACHA20 == cipher_mode) {
                return SUBMIT_JOB_CHACHA20_ENC_DEC(job);
        } else if (IMB_CIPHER_CHACHA20_POLY1305 == cipher_mode) {
                return SUBMIT_JOB_CHACHA20_POLY1305(state, job);
        } else if (IMB_CIPHER_CHACHA20_POLY1305_SGL == cipher_mode) {
                return SUBMIT_JOB_CHACHA20_POLY1305_SGL(state, job);
        } else if (IMB_CIPHER_DOCSIS_DES == cipher_mode) {
#ifdef SUBMIT_JOB_DOCSIS_DES_ENC
                MB_MGR_DES_OOO *docsis_des_enc_ooo = state->docsis_des_enc_ooo;

                return SUBMIT_JOB_DOCSIS_DES_ENC(docsis_des_enc_ooo, job);
#else
                return DOCSIS_DES_ENC(job);
#endif /* SUBMIT_JOB_DOCSIS_DES_ENC */
        } else if (IMB_CIPHER_DES3 == cipher_mode) {
#ifdef SUBMIT_JOB_3DES_CBC_ENC
                MB_MGR_DES_OOO *des3_enc_ooo = state->des3_enc_ooo;

                return SUBMIT_JOB_3DES_CBC_ENC(des3_enc_ooo, job);
#else
                return DES3_CBC_ENC(job);
#endif
        } else if (IMB_CIPHER_CCM == cipher_mode) {
                if (16 == key_sz) {
                        return AES_CNTR_CCM_128(job);
                } else { /* assume 32 */
                        return AES_CNTR_CCM_256(job);
                }
        } else if (IMB_CIPHER_ZUC_EEA3 == cipher_mode) {
                MB_MGR_ZUC_OOO *zuc_eea3_ooo = state->zuc_eea3_ooo;

                return SUBMIT_JOB_ZUC_EEA3(zuc_eea3_ooo, job);
        } else if (IMB_CIPHER_ZUC_NEA6 == cipher_mode) {
                MB_MGR_ZUC_OOO *zuc_nea6_ooo = state->zuc_nea6_ooo;

                return SUBMIT_JOB_ZUC_NEA6(zuc_nea6_ooo, job);
        } else if (IMB_CIPHER_SNOW3G_UEA2 == cipher_mode) {
                return SUBMIT_JOB_SNOW3G_UEA2(state, job);
        } else if (IMB_CIPHER_KASUMI_UEA1 == cipher_mode) {
                return submit_kasumi_uea1_job(state, job);
        } else if (IMB_CIPHER_SNOW5G_NEA4 == cipher_mode) {
                return SUBMIT_JOB_SNOW5G_NEA4(state, job);
        } else if (IMB_CIPHER_SM4_ECB == cipher_mode) {
                return SUBMIT_JOB_SM4_ECB_ENC(job);
        } else if (IMB_CIPHER_SM4_CBC == cipher_mode) {
                return SUBMIT_JOB_SM4_CBC_ENC(job);
        } else if (IMB_CIPHER_SM4_CNTR == cipher_mode) {
                return SUBMIT_JOB_SM4_CTR(job);
        } else if (IMB_CIPHER_CFB == cipher_mode) {
                if (IMB_KEY_128_BYTES == key_sz) {
#ifdef SUBMIT_JOB_AES_CFB_128_ENC
                        MB_MGR_AES_OOO *aes_cfb_128_ooo = state->aes_cfb_128_ooo;
                        return SUBMIT_JOB_AES_CFB_128_ENC(aes_cfb_128_ooo, job);
#else
                        AES_CFB_128_ENC(job->dst, job->src + job->cipher_start_src_offset_in_bytes,
                                        job->iv, job->enc_keys, job->msg_len_to_cipher_in_bytes);
                        job->status |= IMB_STATUS_COMPLETED_CIPHER;
                        return job;
#endif
                } else if (IMB_KEY_192_BYTES == key_sz) {
#ifdef SUBMIT_JOB_AES_CFB_192_ENC
                        MB_MGR_AES_OOO *aes_cfb_192_ooo = state->aes_cfb_192_ooo;
                        return SUBMIT_JOB_AES_CFB_192_ENC(aes_cfb_192_ooo, job);
#else
                        AES_CFB_192_ENC(job->dst, job->src + job->cipher_start_src_offset_in_bytes,
                                        job->iv, job->enc_keys, job->msg_len_to_cipher_in_bytes);
                        job->status |= IMB_STATUS_COMPLETED_CIPHER;
                        return job;
#endif
                } else {
#ifdef SUBMIT_JOB_AES_CFB_256_ENC
                        MB_MGR_AES_OOO *aes_cfb_256_ooo = state->aes_cfb_256_ooo;
                        return SUBMIT_JOB_AES_CFB_256_ENC(aes_cfb_256_ooo, job);
#else
                        AES_CFB_256_ENC(job->dst, job->src + job->cipher_start_src_offset_in_bytes,
                                        job->iv, job->enc_keys, job->msg_len_to_cipher_in_bytes);
                        job->status |= IMB_STATUS_COMPLETED_CIPHER;
                        return job;
#endif
                }

        } else if (IMB_CIPHER_AES_NCA5 == cipher_mode) {
                return submit_aes_nca5_job(job, IMB_DIR_ENCRYPT);
        } else if (IMB_CIPHER_ZUC_NCA6 == cipher_mode) {
                MB_MGR_ZUC_OOO *zuc_nca6_ooo = state->zuc_nca6_enc_ooo;
                return SUBMIT_JOB_ZUC_NCA6(zuc_nca6_ooo, job, IMB_DIR_ENCRYPT);
        } else if (IMB_CIPHER_SNOW5G_NCA4 == cipher_mode) {
#ifdef SUBMIT_JOB_SNOW5G_NCA4_ENC_X2
                MB_MGR_SNOW5G_OOO *snow5g_nca4_ooo = state->snow5g_nca4_enc_ooo;
                return SUBMIT_JOB_SNOW5G_NCA4_ENC_X2(snow5g_nca4_ooo, job);
#else
                return submit_snow5g_nca4_job(job, IMB_DIR_ENCRYPT);
#endif
        } else { /* assume IMB_CIPHER_NULL */
                job->status |= IMB_STATUS_COMPLETED_CIPHER;
                return job;
        }
}

__forceinline IMB_JOB *
FLUSH_JOB_CIPHER_ENC(IMB_MGR *state, IMB_JOB *job, const IMB_CIPHER_MODE cipher_mode,
                     const uint64_t key_sz)
{
        if (IMB_CIPHER_CBC == cipher_mode) {
                if (16 == key_sz) {
                        MB_MGR_AES_OOO *aes128_ooo = state->aes128_ooo;

                        return FLUSH_JOB_AES_CBC_128_ENC(aes128_ooo);
                } else if (24 == key_sz) {
                        MB_MGR_AES_OOO *aes192_ooo = state->aes192_ooo;

                        return FLUSH_JOB_AES_CBC_192_ENC(aes192_ooo);
                } else { /* assume 32 */
                        MB_MGR_AES_OOO *aes256_ooo = state->aes256_ooo;

                        return FLUSH_JOB_AES_CBC_256_ENC(aes256_ooo);
                }
        } else if (IMB_CIPHER_DOCSIS_SEC_BPI == cipher_mode) {
                return flush_docsis_enc_job(state, job, key_sz);
#ifdef FLUSH_JOB_DES_CBC_ENC
        } else if (IMB_CIPHER_DES == cipher_mode) {
                MB_MGR_DES_OOO *des_enc_ooo = state->des_enc_ooo;

                return FLUSH_JOB_DES_CBC_ENC(des_enc_ooo);
#endif /* FLUSH_JOB_DES_CBC_ENC */
#ifdef FLUSH_JOB_3DES_CBC_ENC
        } else if (IMB_CIPHER_DES3 == cipher_mode) {
                MB_MGR_DES_OOO *des3_enc_ooo = state->des3_enc_ooo;

                return FLUSH_JOB_3DES_CBC_ENC(des3_enc_ooo);
#endif /* FLUSH_JOB_3DES_CBC_ENC */
#ifdef FLUSH_JOB_DOCSIS_DES_ENC
        } else if (IMB_CIPHER_DOCSIS_DES == cipher_mode) {
                MB_MGR_DES_OOO *docsis_des_enc_ooo = state->docsis_des_enc_ooo;

                return FLUSH_JOB_DOCSIS_DES_ENC(docsis_des_enc_ooo);
#endif /* FLUSH_JOB_DOCSIS_DES_ENC */
        } else if (IMB_CIPHER_ZUC_EEA3 == cipher_mode) {
                MB_MGR_ZUC_OOO *zuc_eea3_ooo = state->zuc_eea3_ooo;

                return FLUSH_JOB_ZUC_EEA3(zuc_eea3_ooo);
        } else if (IMB_CIPHER_ZUC_NEA6 == cipher_mode) {
                MB_MGR_ZUC_OOO *zuc_nea6_ooo = state->zuc_nea6_ooo;

                return FLUSH_JOB_ZUC_NEA6(zuc_nea6_ooo);
        } else if (IMB_CIPHER_ZUC_NCA6 == cipher_mode) {
                MB_MGR_ZUC_OOO *zuc_nca6_ooo = state->zuc_nca6_enc_ooo;
                return FLUSH_JOB_ZUC_NCA6(zuc_nca6_ooo, IMB_DIR_ENCRYPT);
#ifdef FLUSH_JOB_SNOW5G_NEA4_X2
        } else if (IMB_CIPHER_SNOW5G_NEA4 == cipher_mode) {
                MB_MGR_SNOW5G_OOO *snow5g_ooo = state->snow5g_ooo;
                return FLUSH_JOB_SNOW5G_NEA4_X2(snow5g_ooo);
#endif
#ifdef FLUSH_JOB_SNOW5G_NCA4_ENC_X2
        } else if (IMB_CIPHER_SNOW5G_NCA4 == cipher_mode) {
                MB_MGR_SNOW5G_OOO *snow5g_nca4_ooo = state->snow5g_nca4_enc_ooo;
                return FLUSH_JOB_SNOW5G_NCA4_ENC_X2(snow5g_nca4_ooo);
#endif
#ifdef FLUSH_JOB_SNOW3G_UEA2
        } else if (IMB_CIPHER_SNOW3G_UEA2 == cipher_mode) {
                return FLUSH_JOB_SNOW3G_UEA2(state);
#endif
        } else if (IMB_CIPHER_CFB == cipher_mode) {
                if (16 == key_sz) {
#ifdef FLUSH_JOB_AES_CFB_128_ENC
                        MB_MGR_AES_OOO *aes_cfb_128_ooo = state->aes_cfb_128_ooo;
                        return FLUSH_JOB_AES_CFB_128_ENC(aes_cfb_128_ooo);
#else
                        return NULL;
#endif
                } else if (24 == key_sz) {
#ifdef FLUSH_JOB_AES_CFB_192_ENC
                        MB_MGR_AES_OOO *aes_cfb_192_ooo = state->aes_cfb_192_ooo;
                        return FLUSH_JOB_AES_CFB_192_ENC(aes_cfb_192_ooo);
#else
                        return NULL;
#endif
                } else {
#ifdef FLUSH_JOB_AES_CFB_256_ENC
                        MB_MGR_AES_OOO *aes_cfb_256_ooo = state->aes_cfb_256_ooo;
                        return FLUSH_JOB_AES_CFB_256_ENC(aes_cfb_256_ooo);
#else
                        return NULL;
#endif
                }
        } else {
                /**
                 * assume IMB_CIPHER_CNTR, IMB_CIPHER_ECB,
                 * IMB_CIPHER_CCM, IMB_CIPHER_NULL or IMB_CIPHER_GCM
                 */
                return NULL;
        }
}

__forceinline IMB_JOB *
SUBMIT_JOB_CIPHER_DEC(IMB_MGR *state, IMB_JOB *job, const IMB_CIPHER_MODE cipher_mode,
                      const uint64_t key_sz)
{
        if (IMB_CIPHER_GCM == cipher_mode) {
                return SUBMIT_JOB_AES_GCM_DEC(state, job, key_sz);
        } else if (IMB_CIPHER_GCM_SGL == cipher_mode) {
                return submit_gcm_sgl_dec(state, job, key_sz);
        } else if (IMB_CIPHER_SM4_GCM == cipher_mode) {
                return SUBMIT_JOB_SM4_GCM_DEC(state, job);
        } else if (IMB_CIPHER_CBC == cipher_mode) {
                if (16 == key_sz) {
                        return SUBMIT_JOB_AES_CBC_128_DEC(job);
                } else if (24 == key_sz) {
                        return SUBMIT_JOB_AES_CBC_192_DEC(job);
                } else { /* assume 32 */
                        return SUBMIT_JOB_AES_CBC_256_DEC(job);
                }
        } else if (IMB_CIPHER_CNTR == cipher_mode) {
                return SUBMIT_JOB_AES_CTR(job, key_sz);
        } else if (IMB_CIPHER_AES_NEA5 == cipher_mode) {
                return submit_job_aes_nea5(job);
        } else if (IMB_CIPHER_ECB == cipher_mode) {
                if (16 == key_sz) {
                        return SUBMIT_JOB_AES_ECB_128_DEC(job);
                } else if (24 == key_sz) {
                        return SUBMIT_JOB_AES_ECB_192_DEC(job);
                } else { /* assume 32 */
                        return SUBMIT_JOB_AES_ECB_256_DEC(job);
                }
        } else if (IMB_CIPHER_DOCSIS_SEC_BPI == cipher_mode) {
                return submit_docsis_dec_job(state, job, key_sz);
        } else if (IMB_CIPHER_PON_AES_CNTR == cipher_mode) {
                if (job->msg_len_to_cipher_in_bytes == 0)
                        return SUBMIT_JOB_PON_DEC_NO_CTR(job);
                else
                        return SUBMIT_JOB_PON_DEC(job);
        } else if (IMB_CIPHER_DES == cipher_mode) {
#ifdef SUBMIT_JOB_DES_CBC_DEC
                MB_MGR_DES_OOO *des_dec_ooo = state->des_dec_ooo;

                return SUBMIT_JOB_DES_CBC_DEC(des_dec_ooo, job);
#else
                (void) state;
                return DES_CBC_DEC(job);
#endif /* SUBMIT_JOB_DES_CBC_DEC */
        } else if (IMB_CIPHER_CHACHA20 == cipher_mode) {
                return SUBMIT_JOB_CHACHA20_ENC_DEC(job);
        } else if (IMB_CIPHER_CHACHA20_POLY1305 == cipher_mode) {
                return SUBMIT_JOB_CHACHA20_POLY1305(state, job);
        } else if (IMB_CIPHER_CHACHA20_POLY1305_SGL == cipher_mode) {
                return SUBMIT_JOB_CHACHA20_POLY1305_SGL(state, job);
        } else if (IMB_CIPHER_DOCSIS_DES == cipher_mode) {
#ifdef SUBMIT_JOB_DOCSIS_DES_DEC
                MB_MGR_DES_OOO *docsis_des_dec_ooo = state->docsis_des_dec_ooo;

                return SUBMIT_JOB_DOCSIS_DES_DEC(docsis_des_dec_ooo, job);
#else
                return DOCSIS_DES_DEC(job);
#endif /* SUBMIT_JOB_DOCSIS_DES_DEC */
        } else if (IMB_CIPHER_DES3 == cipher_mode) {
#ifdef SUBMIT_JOB_3DES_CBC_DEC
                MB_MGR_DES_OOO *des3_dec_ooo = state->des3_dec_ooo;

                return SUBMIT_JOB_3DES_CBC_DEC(des3_dec_ooo, job);
#else
                return DES3_CBC_DEC(job);
#endif
        } else if (IMB_CIPHER_CCM == cipher_mode) {
                if (16 == key_sz) {
                        return AES_CNTR_CCM_128(job);
                } else { /* assume 32 */
                        return AES_CNTR_CCM_256(job);
                }
        } else if (IMB_CIPHER_ZUC_EEA3 == cipher_mode) {
                MB_MGR_ZUC_OOO *zuc_eea3_ooo = state->zuc_eea3_ooo;

                return SUBMIT_JOB_ZUC_EEA3(zuc_eea3_ooo, job);
        } else if (IMB_CIPHER_ZUC_NEA6 == cipher_mode) {
                MB_MGR_ZUC_OOO *zuc_nea6_ooo = state->zuc_nea6_ooo;

                return SUBMIT_JOB_ZUC_NEA6(zuc_nea6_ooo, job);
        } else if (IMB_CIPHER_SNOW3G_UEA2 == cipher_mode) {
                return SUBMIT_JOB_SNOW3G_UEA2(state, job);
        } else if (IMB_CIPHER_KASUMI_UEA1 == cipher_mode) {
                return submit_kasumi_uea1_job(state, job);
        } else if (IMB_CIPHER_SNOW5G_NEA4 == cipher_mode) {
                return SUBMIT_JOB_SNOW5G_NEA4(state, job);
        } else if (IMB_CIPHER_SM4_ECB == cipher_mode) {
                return SUBMIT_JOB_SM4_ECB_DEC(job);
        } else if (IMB_CIPHER_SM4_CBC == cipher_mode) {
                return SUBMIT_JOB_SM4_CBC_DEC(job);
        } else if (IMB_CIPHER_SM4_CNTR == cipher_mode) {
                return SUBMIT_JOB_SM4_CTR(job);
        } else if (IMB_CIPHER_CFB == cipher_mode) {
                return SUBMIT_JOB_AES_CFB_DEC(job, key_sz);
        } else if (IMB_CIPHER_AES_NCA5 == cipher_mode) {
                return submit_aes_nca5_job(job, IMB_DIR_DECRYPT);
        } else if (IMB_CIPHER_ZUC_NCA6 == cipher_mode) {
                MB_MGR_ZUC_OOO *zuc_nca6_ooo = state->zuc_nca6_dec_ooo;
                return SUBMIT_JOB_ZUC_NCA6(zuc_nca6_ooo, job, IMB_DIR_DECRYPT);
        } else if (IMB_CIPHER_SNOW5G_NCA4 == cipher_mode) {
#ifdef SUBMIT_JOB_SNOW5G_NCA4_DEC_X2
                MB_MGR_SNOW5G_OOO *snow5g_nca4_ooo = state->snow5g_nca4_dec_ooo;
                return SUBMIT_JOB_SNOW5G_NCA4_DEC_X2(snow5g_nca4_ooo, job);
#else
                return submit_snow5g_nca4_job(job, IMB_DIR_DECRYPT);
#endif
        } else {
                /* assume IMB_CIPHER_NULL */
                job->status |= IMB_STATUS_COMPLETED_CIPHER;
                return job;
        }
}

__forceinline IMB_JOB *
FLUSH_JOB_CIPHER_DEC(IMB_MGR *state, IMB_JOB *job, const IMB_CIPHER_MODE cipher_mode,
                     const uint64_t key_sz)
{
        (void) job;
        (void) key_sz;

#ifdef FLUSH_JOB_SNOW3G_UEA2
        if (IMB_CIPHER_SNOW3G_UEA2 == cipher_mode)
                return FLUSH_JOB_SNOW3G_UEA2(state);
#endif

#ifdef FLUSH_JOB_DES_CBC_DEC
        if (IMB_CIPHER_DES == cipher_mode) {
                MB_MGR_DES_OOO *des_dec_ooo = state->des_dec_ooo;

                return FLUSH_JOB_DES_CBC_DEC(des_dec_ooo);
        }
#endif /* FLUSH_JOB_DES_CBC_DEC */

#ifdef FLUSH_JOB_3DES_CBC_DEC
        if (IMB_CIPHER_DES3 == cipher_mode) {
                MB_MGR_DES_OOO *des3_dec_ooo = state->des3_dec_ooo;

                return FLUSH_JOB_3DES_CBC_DEC(des3_dec_ooo);
        }
#endif /* FLUSH_JOB_3DES_CBC_DEC */

#ifdef FLUSH_JOB_DOCSIS_DES_DEC

        if (IMB_CIPHER_DOCSIS_DES == cipher_mode) {
                MB_MGR_DES_OOO *docsis_des_dec_ooo = state->docsis_des_dec_ooo;

                return FLUSH_JOB_DOCSIS_DES_DEC(docsis_des_dec_ooo);
        }
#endif /* FLUSH_JOB_DOCSIS_DES_DEC */

        if (IMB_CIPHER_ZUC_EEA3 == cipher_mode) {
                MB_MGR_ZUC_OOO *zuc_eea3_ooo = state->zuc_eea3_ooo;

                return FLUSH_JOB_ZUC_EEA3(zuc_eea3_ooo);
        }

        if (IMB_CIPHER_ZUC_NEA6 == cipher_mode) {
                MB_MGR_ZUC_OOO *zuc_nea6_ooo = state->zuc_nea6_ooo;

                return FLUSH_JOB_ZUC_NEA6(zuc_nea6_ooo);
        }

        if (IMB_CIPHER_ZUC_NCA6 == cipher_mode) {
                MB_MGR_ZUC_OOO *zuc_nca6_ooo = state->zuc_nca6_dec_ooo;

                return FLUSH_JOB_ZUC_NCA6(zuc_nca6_ooo, IMB_DIR_DECRYPT);
        }

#ifdef FLUSH_JOB_SNOW5G_NEA4_X2
        if (IMB_CIPHER_SNOW5G_NEA4 == cipher_mode) {
                MB_MGR_SNOW5G_OOO *snow5g_ooo = state->snow5g_ooo;
                return FLUSH_JOB_SNOW5G_NEA4_X2(snow5g_ooo);
        }
#endif
#ifdef FLUSH_JOB_SNOW5G_NCA4_DEC_X2
        if (IMB_CIPHER_SNOW5G_NCA4 == cipher_mode) {
                MB_MGR_SNOW5G_OOO *snow5g_nca4_ooo = state->snow5g_nca4_dec_ooo;
                return FLUSH_JOB_SNOW5G_NCA4_DEC_X2(snow5g_nca4_ooo);
        }
#endif
        return NULL;
}

/* ========================================================================= */
/* Generate specialized submit cipher functions and create a table */
/* ========================================================================= */

/* ========================= */
/* ======== DECRYPT ======== */
/* ========================= */

/* AES-CBC */
static IMB_JOB *
submit_cipher_dec_aes_cbc_128(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_CBC, IMB_KEY_128_BYTES);
}

static IMB_JOB *
submit_cipher_dec_aes_cbc_192(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_CBC, IMB_KEY_192_BYTES);
}

static IMB_JOB *
submit_cipher_dec_aes_cbc_256(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_CBC, IMB_KEY_256_BYTES);
}

/* AES-CTR */
static IMB_JOB *
submit_cipher_dec_aes_ctr_128(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_CNTR, IMB_KEY_128_BYTES);
}

static IMB_JOB *
submit_cipher_dec_aes_ctr_192(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_CNTR, IMB_KEY_192_BYTES);
}

static IMB_JOB *
submit_cipher_dec_aes_ctr_256(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_CNTR, IMB_KEY_256_BYTES);
}

/* NULL */
static IMB_JOB *
submit_cipher_dec_null(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_NULL, IMB_KEY_128_BYTES);
}

/* AES DOCSIS */
static IMB_JOB *
submit_cipher_dec_aes_docsis_128(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_DOCSIS_SEC_BPI, IMB_KEY_128_BYTES);
}

static IMB_JOB *
submit_cipher_dec_aes_docsis_256(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_DOCSIS_SEC_BPI, IMB_KEY_256_BYTES);
}

/* AES-GCM */
#define submit_cipher_dec_aes_gcm_128 AES_GCM_DEC_IV_128
#define submit_cipher_dec_aes_gcm_192 AES_GCM_DEC_IV_192
#define submit_cipher_dec_aes_gcm_256 AES_GCM_DEC_IV_256

/* AES-GCM decrypt with tag verification, used for both directions */
static IMB_JOB *
submit_cipher_aes_gcm_verify_128(IMB_MGR *state, IMB_JOB *job)
{
        return submit_job_aes_gcm_dec_verify(state, job, IMB_KEY_128_BYTES);
}

static IMB_JOB *
submit_cipher_aes_gcm_verify_192(IMB_MGR *state, IMB_JOB *job)
{
        return submit_job_aes_gcm_dec_verify(state, job, IMB_KEY_192_BYTES);
}

static IMB_JOB *
submit_cipher_aes_gcm_verify_256(IMB_MGR *state, IMB_JOB *job)
{
        return submit_job_aes_gcm_dec_verify(state, job, IMB_KEY_256_BYTES);
}

/* DES */
static IMB_JOB *
submit_cipher_dec_des_cbc_64(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_DES, IMB_KEY_64_BYTES);
}

/* DES DOCSIS */
static IMB_JOB *
submit_cipher_dec_des_docsis_64(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_DOCSIS_DES, IMB_KEY_64_BYTES);
}

/* AES-CCM */
static IMB_JOB *
submit_cipher_dec_aes_ccm_128(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_CCM, IMB_KEY_128_BYTES);
}

static IMB_JOB *
submit_cipher_dec_aes_ccm_256(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_CCM, IMB_KEY_256_BYTES);
}

/* 3DES */
static IMB_JOB *
submit_cipher_dec_des3_cbc_192(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_DES3, IMB_KEY_192_BYTES);
}

/* PON AES-CTR */
static IMB_JOB *
submit_cipher_dec_aes_ctr_pon_128(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_PON_AES_CNTR, IMB_KEY_128_BYTES);
}

/* AES-ECB */
static IMB_JOB *
submit_cipher_dec_aes_ecb_128(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_ECB, IMB_KEY_128_BYTES);
}

static IMB_JOB *
submit_cipher_dec_aes_ecb_192(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_ECB, IMB_KEY_192_BYTES);
}

static IMB_JOB *
submit_cipher_dec_aes_ecb_256(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_ECB, IMB_KEY_256_BYTES);
}

/* ZUC EEA3 */
static IMB_JOB *
submit_cipher_dec_zuc_eea3_128(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_ZUC_EEA3, IMB_KEY_128_BYTES);
}

/* ZUC NEA6 */
static IMB_JOB *
submit_cipher_dec_zuc_nea6(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_ZUC_NEA6, IMB_KEY_256_BYTES);
}

/* SNOW3G UEA2 */
static IMB_JOB *
submit_cipher_dec_snow3g_uea2(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_SNOW3G_UEA2, IMB_KEY_128_BYTES);
}

/* KASUMI F8 UEA1 */
static IMB_JOB *
submit_cipher_dec_kasumi_uea1(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_KASUMI_UEA1, IMB_KEY_128_BYTES);
}

/* CHACHA20 */
static IMB_JOB *
submit_cipher_dec_chacha20(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_CHACHA20, IMB_KEY_256_BYTES);
}

/* CHACHA20-POLY1305 */
static IMB_JOB *
submit_cipher_dec_chacha20_poly1305(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_CHACHA20_POLY1305, IMB_KEY_256_BYTES);
}

/* CHACHA20-POLY1305 SGL */
static IMB_JOB *
submit_cipher_dec_chacha20_poly1305_sgl(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_CHACHA20_POLY1305_SGL,
                                     IMB_KEY_256_BYTES);
}

/* SNOW5G */
static IMB_JOB *
submit_cipher_dec_snow5g(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_SNOW5G_NEA4, IMB_KEY_256_BYTES);
}

/* AES-GCM SGL */
static IMB_JOB *
submit_cipher_dec_aes_gcm_128_sgl(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_GCM_SGL, IMB_KEY_128_BYTES);
}

static IMB_JOB *
submit_cipher_dec_aes_gcm_192_sgl(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_GCM_SGL, IMB_KEY_192_BYTES);
}

static IMB_JOB *
submit_cipher_dec_aes_gcm_256_sgl(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_GCM_SGL, IMB_KEY_256_BYTES);
}

/* SM4-ECB */
static IMB_JOB *
submit_cipher_dec_sm4_ecb(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_SM4_ECB, IMB_KEY_128_BYTES);
}

/* SM4-CBC */
static IMB_JOB *
submit_cipher_dec_sm4_cbc(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_SM4_CBC, IMB_KEY_128_BYTES);
}

/* SM4-CTR */
static IMB_JOB *
submit_cipher_dec_sm4_ctr(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_SM4_CNTR, IMB_KEY_128_BYTES);
}

/* SM4-GCM */
static IMB_JOB *
submit_cipher_dec_sm4_gcm(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_SM4_GCM, IMB_KEY_128_BYTES);
}

/* AES-CFB 128 */
static IMB_JOB *
submit_cipher_dec_cfb_128(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_CFB, IMB_KEY_128_BYTES);
}

/* AES-CFB 192 */
static IMB_JOB *
submit_cipher_dec_cfb_192(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_CFB, IMB_KEY_192_BYTES);
}

/* AES-CFB 256 */
static IMB_JOB *
submit_cipher_dec_cfb_256(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_CFB, IMB_KEY_256_BYTES);
}

/* AES-NEA5 */
static IMB_JOB *
submit_cipher_dec_aes_nea5(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_AES_NEA5, IMB_KEY_256_BYTES);
}

/* AES-NCA5 */
static IMB_JOB *
submit_cipher_dec_aes_nca5(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_AES_NCA5, IMB_KEY_256_BYTES);
}

/* ZUC-NCA6 */
static IMB_JOB *
submit_cipher_dec_zuc_nca6(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_ZUC_NCA6, IMB_KEY_256_BYTES);
}

/* SNOW5G-NCA4 */
static IMB_JOB *
submit_cipher_dec_snow5g_nca4(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_DEC(state, job, IMB_CIPHER_SNOW5G_NCA4, IMB_KEY_256_BYTES);
}

/* ========================= */
/* ======== ENCRYPT ======== */
/* ========================= */

/* AES-CBC */
static IMB_JOB *
submit_cipher_enc_aes_cbc_128(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_CBC, IMB_KEY_128_BYTES);
}

static IMB_JOB *
submit_cipher_enc_aes_cbc_192(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_CBC, IMB_KEY_192_BYTES);
}

static IMB_JOB *
submit_cipher_enc_aes_cbc_256(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_CBC, IMB_KEY_256_BYTES);
}

/* AES-CTR */
static IMB_JOB *
submit_cipher_enc_aes_ctr_128(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_CNTR, IMB_KEY_128_BYTES);
}

static IMB_JOB *
submit_cipher_enc_aes_ctr_192(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_CNTR, IMB_KEY_192_BYTES);
}

static IMB_JOB *
submit_cipher_enc_aes_ctr_256(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_CNTR, IMB_KEY_256_BYTES);
}

/* NULL */
static IMB_JOB *
submit_cipher_enc_null(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_NULL, IMB_KEY_128_BYTES);
}

/* AES DOCSIS */
static IMB_JOB *
submit_cipher_enc_aes_docsis_128(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_DOCSIS_SEC_BPI, IMB_KEY_128_BYTES);
}

static IMB_JOB *
submit_cipher_enc_aes_docsis_256(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_DOCSIS_SEC_BPI, IMB_KEY_256_BYTES);
}

/* AES-GCM */
#define submit_cipher_enc_aes_gcm_128 AES_GCM_ENC_IV_128
#define submit_cipher_enc_aes_gcm_192 AES_GCM_ENC_IV_192
#define submit_cipher_enc_aes_gcm_256 AES_GCM_ENC_IV_256

/* DES */
static IMB_JOB *
submit_cipher_enc_des_cbc_64(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_DES, IMB_KEY_64_BYTES);
}

/* DES DOCSIS */
static IMB_JOB *
submit_cipher_enc_des_docsis_64(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_DOCSIS_DES, IMB_KEY_64_BYTES);
}

/* AES-CCM */
static IMB_JOB *
submit_cipher_enc_aes_ccm_128(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_CCM, IMB_KEY_128_BYTES);
}

static IMB_JOB *
submit_cipher_enc_aes_ccm_256(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_CCM, IMB_KEY_256_BYTES);
}

/* 3DES */
static IMB_JOB *
submit_cipher_enc_des3_cbc_192(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_DES3, IMB_KEY_192_BYTES);
}

/* PON AES-CTR */
static IMB_JOB *
submit_cipher_enc_aes_ctr_pon_128(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_PON_AES_CNTR, IMB_KEY_128_BYTES);
}

/* AES-ECB */
static IMB_JOB *
submit_cipher_enc_aes_ecb_128(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_ECB, IMB_KEY_128_BYTES);
}

static IMB_JOB *
submit_cipher_enc_aes_ecb_192(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_ECB, IMB_KEY_192_BYTES);
}

static IMB_JOB *
submit_cipher_enc_aes_ecb_256(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_ECB, IMB_KEY_256_BYTES);
}

/* ZUC EEA3 */
static IMB_JOB *
submit_cipher_enc_zuc_eea3_128(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_ZUC_EEA3, IMB_KEY_128_BYTES);
}

/* ZUC NEA6 */
static IMB_JOB *
submit_cipher_enc_zuc_nea6(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_ZUC_NEA6, IMB_KEY_256_BYTES);
}

/* SNOW3G UEA2 */
static IMB_JOB *
submit_cipher_enc_snow3g_uea2(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_SNOW3G_UEA2, IMB_KEY_128_BYTES);
}

/* KASUMI F8 UEA1 */
static IMB_JOB *
submit_cipher_enc_kasumi_uea1(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_KASUMI_UEA1, IMB_KEY_128_BYTES);
}

/* CHACHA20 */
static IMB_JOB *
submit_cipher_enc_chacha20(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_CHACHA20, IMB_KEY_256_BYTES);
}

/* CHACHA20-POLY1305 */
static IMB_JOB *
submit_cipher_enc_chacha20_poly1305(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_CHACHA20_POLY1305, IMB_KEY_256_BYTES);
}

/* CHACHA20-POLY1305 SGL */
static IMB_JOB *
submit_cipher_enc_chacha20_poly1305_sgl(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_CHACHA20_POLY1305_SGL,
                                     IMB_KEY_256_BYTES);
}

/* SNOW5G */
static IMB_JOB *
submit_cipher_enc_snow5g(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_SNOW5G_NEA4, IMB_KEY_256_BYTES);
}

/* AES-GCM SGL */
static IMB_JOB *
submit_cipher_enc_aes_gcm_128_sgl(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_GCM_SGL, IMB_KEY_128_BYTES);
}

static IMB_JOB *
submit_cipher_enc_aes_gcm_192_sgl(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_GCM_SGL, IMB_KEY_192_BYTES);
}

static IMB_JOB *
submit_cipher_enc_aes_gcm_256_sgl(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_GCM_SGL, IMB_KEY_256_BYTES);
}

/* SM4-ECB */
static IMB_JOB *
submit_cipher_enc_sm4_ecb(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_SM4_ECB, IMB_KEY_128_BYTES);
}

/* SM4-CBC */
static IMB_JOB *
submit_cipher_enc_sm4_cbc(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_SM4_CBC, IMB_KEY_128_BYTES);
}

/* SM4-CTR */
static IMB_JOB *
submit_cipher_enc_sm4_ctr(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_SM4_CNTR, IMB_KEY_128_BYTES);
}

/* SM4-GCM */
static IMB_JOB *
submit_cipher_enc_sm4_gcm(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_SM4_GCM, IMB_KEY_128_BYTES);
}

/* AES-CFB */
static IMB_JOB *
submit_cipher_enc_cfb_128(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_CFB, IMB_KEY_128_BYTES);
}

/* AES-CFB */
static IMB_JOB *
submit_cipher_enc_cfb_192(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_CFB, IMB_KEY_192_BYTES);
}
/* AES-CFB */
static IMB_JOB *
submit_cipher_enc_cfb_256(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_CFB, IMB_KEY_256_BYTES);
}

/* AES-NEA5 */
static IMB_JOB *
submit_cipher_enc_aes_nea5(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_AES_NEA5, IMB_KEY_256_BYTES);
}

/* AES-NCA5 */
static IMB_JOB *
submit_cipher_enc_aes_nca5(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_AES_NCA5, IMB_KEY_256_BYTES);
}

/* ZUC-NCA6 */
static IMB_JOB *
submit_cipher_enc_zuc_nca6(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_ZUC_NCA6, IMB_KEY_256_BYTES);
}

/* SNOW5G-NCA4 */
static IMB_JOB *
submit_cipher_enc_snow5g_nca4(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_CIPHER_ENC(state, job, IMB_CIPHER_SNOW5G_NCA4, IMB_KEY_256_BYTES);
}

/*
 * Four entries per algorithm (different key sizes),
 * algorithms in the same order IMB_CIPHER_MODE
 *     index 0 - key size from 0 to 64-bits
 *     index 1 - key size from 65 to 128-bits
 *     index 2 - key size from 129 to 192-bits
 *     index 3 - key size from 193 to 256-bits
 */
typedef IMB_JOB *(*submit_flush_fn_t)(IMB_MGR *, IMB_JOB *);

#define ENCRYPT_DECRYPT_GAP 32

static const submit_flush_fn_t tab_submit_cipher[] = {
        /* ========================= */
        /* === DECRYPT DIRECTION === */
        /* ========================= */

        /* [0] keep empty - enums start from value 1 */
        NULL,
        NULL,
        NULL,
        NULL,
        /* [1] AES-CBC */
        submit_cipher_dec_null,
        submit_cipher_dec_aes_cbc_128,
        submit_cipher_dec_aes_cbc_192,
        submit_cipher_dec_aes_cbc_256,
        /* [2] AES-CTR */
        submit_cipher_dec_null,
        submit_cipher_dec_aes_ctr_128,
        submit_cipher_dec_aes_ctr_192,
        submit_cipher_dec_aes_ctr_256,
        /* [3] NULL */
        submit_cipher_dec_null,
        submit_cipher_dec_null,
        submit_cipher_dec_null,
        submit_cipher_dec_null,
        /* [4] DOCSIS SEC BPI */
        submit_cipher_dec_null,
        submit_cipher_dec_aes_docsis_128,
        submit_cipher_dec_null,
        submit_cipher_dec_aes_docsis_256,
        /* [5] AES-GCM */
        submit_cipher_dec_null,
        submit_cipher_dec_aes_gcm_128,
        submit_cipher_dec_aes_gcm_192,
        submit_cipher_dec_aes_gcm_256,
        /* [6] DES */
        submit_cipher_dec_des_cbc_64,
        submit_cipher_dec_des_cbc_64,
        submit_cipher_dec_des_cbc_64,
        submit_cipher_dec_des_cbc_64,
        /* [7] DOCSIS DES */
        submit_cipher_dec_des_docsis_64,
        submit_cipher_dec_des_docsis_64,
        submit_cipher_dec_des_docsis_64,
        submit_cipher_dec_des_docsis_64,
        /* [8] AES-CCM */
        submit_cipher_dec_null,
        submit_cipher_dec_aes_ccm_128,
        submit_cipher_dec_null,
        submit_cipher_dec_aes_ccm_256,
        /* [9] 3DES */
        submit_cipher_dec_des3_cbc_192,
        submit_cipher_dec_des3_cbc_192,
        submit_cipher_dec_des3_cbc_192,
        submit_cipher_dec_des3_cbc_192,
        /* [10] PON AES-CTR */
        submit_cipher_dec_aes_ctr_pon_128,
        submit_cipher_dec_aes_ctr_pon_128,
        submit_cipher_dec_aes_ctr_pon_128,
        submit_cipher_dec_aes_ctr_pon_128,
        /* [11] AES-ECB */
        submit_cipher_dec_null,
        submit_cipher_dec_aes_ecb_128,
        submit_cipher_dec_aes_ecb_192,
        submit_cipher_dec_aes_ecb_256,
        /* [12] ZUC EEA3 */
        submit_cipher_dec_null,
        submit_cipher_dec_zuc_eea3_128,
        submit_cipher_dec_null,
        submit_cipher_dec_null,
        /* [13] SNOW3G UEA2 */
        submit_cipher_dec_snow3g_uea2,
        submit_cipher_dec_snow3g_uea2,
        submit_cipher_dec_snow3g_uea2,
        submit_cipher_dec_snow3g_uea2,
        /* [14] KASUMI F8 UEA1 */
        submit_cipher_dec_kasumi_uea1,
        submit_cipher_dec_kasumi_uea1,
        submit_cipher_dec_kasumi_uea1,
        submit_cipher_dec_kasumi_uea1,
        /* [15] CHACHA20 */
        submit_cipher_dec_chacha20,
        submit_cipher_dec_chacha20,
        submit_cipher_dec_chacha20,
        submit_cipher_dec_chacha20,
        /* [16] CHACHA20-POLY1305 */
        submit_cipher_dec_chacha20_poly1305,
        submit_cipher_dec_chacha20_poly1305,
        submit_cipher_dec_chacha20_poly1305,
        submit_cipher_dec_chacha20_poly1305,
        /* [17] CHACHA20-POLY1305 SGL */
        submit_cipher_dec_chacha20_poly1305_sgl,
        submit_cipher_dec_chacha20_poly1305_sgl,
        submit_cipher_dec_chacha20_poly1305_sgl,
        submit_cipher_dec_chacha20_poly1305_sgl,
        /* [18] AES-GCM SGL */
        submit_cipher_dec_null,
        submit_cipher_dec_aes_gcm_128_sgl,
        submit_cipher_dec_aes_gcm_192_sgl,
        submit_cipher_dec_aes_gcm_256_sgl,
        /* [19] SM4-ECB */
        submit_cipher_dec_null,
        submit_cipher_dec_sm4_ecb,
        submit_cipher_dec_null,
        submit_cipher_dec_null,
        /* [20] SM4-CBC */
        submit_cipher_dec_null,
        submit_cipher_dec_sm4_cbc,
        submit_cipher_dec_null,
        submit_cipher_dec_null,
        /* [21] AES-CFB */
        submit_cipher_dec_null,
        submit_cipher_dec_cfb_128,
        submit_cipher_dec_cfb_192,
        submit_cipher_dec_cfb_256,
        /* [22] SM4-CTR */
        submit_cipher_dec_null,
        submit_cipher_dec_sm4_ctr,
        submit_cipher_dec_null,
        submit_cipher_dec_null,
        /* [23] SM4-GCM */
        submit_cipher_dec_null,
        submit_cipher_dec_sm4_gcm,
        submit_cipher_dec_null,
        submit_cipher_dec_null,
        /* [24] ZUC NEA6 */
        submit_cipher_dec_null,
        submit_cipher_dec_null,
        submit_cipher_dec_null,
        submit_cipher_dec_zuc_nea6,
        /* [25] SNOW5G NEA4 */
        submit_cipher_dec_snow5g,
        submit_cipher_dec_snow5g,
        submit_cipher_dec_snow5g,
        submit_cipher_dec_snow5g,
        /* [26] AES NEA5 */
        submit_cipher_dec_null,
        submit_cipher_dec_null,
        submit_cipher_dec_null,
        submit_cipher_dec_aes_nea5,
        /* [27] AES NCA5 */
        submit_cipher_dec_null,
        submit_cipher_dec_null,
        submit_cipher_dec_null,
        submit_cipher_dec_aes_nca5,
        /* [28] ZUC NCA6 */
        submit_cipher_dec_null,
        submit_cipher_dec_null,
        submit_cipher_dec_null,
        submit_cipher_dec_zuc_nca6,
        /* [29] SNOW5G NCA4 */
        submit_cipher_dec_null,
        submit_cipher_dec_null,
        submit_cipher_dec_null,
        submit_cipher_dec_snow5g_nca4,
        /* [30] AES-GCM VERIFY */
        submit_cipher_dec_null,
        submit_cipher_aes_gcm_verify_128,
        submit_cipher_aes_gcm_verify_192,
        submit_cipher_aes_gcm_verify_256,
        /* add new cipher decrypt here */
        /* [31] unused - padding up to ENCRYPT_DECRYPT_GAP */
        NULL,
        NULL,
        NULL,
        NULL,

        /* ========================= */
        /* === ENCRYPT DIRECTION === */
        /* ========================= */

        /* [0] keep empty - enums start from value 1 */
        NULL,
        NULL,
        NULL,
        NULL,
        /* [1] AES-CBC */
        submit_cipher_enc_null,
        submit_cipher_enc_aes_cbc_128,
        submit_cipher_enc_aes_cbc_192,
        submit_cipher_enc_aes_cbc_256,
        /* [2] AES-CTR */
        submit_cipher_enc_null,
        submit_cipher_enc_aes_ctr_128,
        submit_cipher_enc_aes_ctr_192,
        submit_cipher_enc_aes_ctr_256,
        /* [3] NULL */
        submit_cipher_enc_null,
        submit_cipher_enc_null,
        submit_cipher_enc_null,
        submit_cipher_enc_null,
        /* [4] DOCSIS SEC BPI */
        submit_cipher_enc_null,
        submit_cipher_enc_aes_docsis_128,
        submit_cipher_enc_null,
        submit_cipher_enc_aes_docsis_256,
        /* [5] AES-GCM */
        submit_cipher_enc_null,
        submit_cipher_enc_aes_gcm_128,
        submit_cipher_enc_aes_gcm_192,
        submit_cipher_enc_aes_gcm_256,
        /* [6] DES */
        submit_cipher_enc_des_cbc_64,
        submit_cipher_enc_des_cbc_64,
        submit_cipher_enc_des_cbc_64,
        submit_cipher_enc_des_cbc_64,
        /* [7] DOCSIS DES */
        submit_cipher_enc_des_docsis_64,
        submit_cipher_enc_des_docsis_64,
        submit_cipher_enc_des_docsis_64,
        submit_cipher_enc_des_docsis_64,
        /* [8] AES-CCM */
        submit_cipher_enc_null,
        submit_cipher_enc_aes_ccm_128,
        submit_cipher_enc_null,
        submit_cipher_enc_aes_ccm_256,
        /* [9] 3DES */
        submit_cipher_enc_des3_cbc_192,
        submit_cipher_enc_des3_cbc_192,
        submit_cipher_enc_des3_cbc_192,
        submit_cipher_enc_des3_cbc_192,
        /* [10] PON AES-CTR */
        submit_cipher_enc_aes_ctr_pon_128,
        submit_cipher_enc_aes_ctr_pon_128,
        submit_cipher_enc_aes_ctr_pon_128,
        submit_cipher_enc_aes_ctr_pon_128,
        /* [11] AES-ECB */
        submit_cipher_enc_null,
        submit_cipher_enc_aes_ecb_128,
        submit_cipher_enc_aes_ecb_192,
        submit_cipher_enc_aes_ecb_256,
        /* [12] ZUC EEA3 */
        submit_cipher_enc_null,
        submit_cipher_enc_zuc_eea3_128,
        submit_cipher_enc_null,
        submit_cipher_enc_null,
        /* [13] SNOW3G UEA2 */
        submit_cipher_enc_snow3g_uea2,
        submit_cipher_enc_snow3g_uea2,
        submit_cipher_enc_snow3g_uea2,
        submit_cipher_enc_snow3g_uea2,
        /* [14] KASUMI F8 UEA1 */
        submit_cipher_enc_kasumi_uea1,
        submit_cipher_enc_kasumi_uea1,
        submit_cipher_enc_kasumi_uea1,
        submit_cipher_enc_kasumi_uea1,
        /* [15] CHACHA20 */
        submit_cipher_enc_chacha20,
        submit_cipher_enc_chacha20,
        submit_cipher_enc_chacha20,
        submit_cipher_enc_chacha20,
        /* [16] CHACHA20-POLY1305 */
        submit_cipher_enc_chacha20_poly1305,
        submit_cipher_enc_chacha20_poly1305,
        submit_cipher_enc_chacha20_poly1305,
        submit_cipher_enc_chacha20_poly1305,
        /* [17] CHACHA20-POLY1305 SGL */
        submit_cipher_enc_chacha20_poly1305_sgl,
        submit_cipher_enc_chacha20_poly1305_sgl,
        submit_cipher_enc_chacha20_poly1305_sgl,
        submit_cipher_enc_chacha20_poly1305_sgl,
        /* [18] AES-GCM SGL */
        submit_cipher_enc_null,
        submit_cipher_enc_aes_gcm_128_sgl,
        submit_cipher_enc_aes_gcm_192_sgl,
        submit_cipher_enc_aes_gcm_256_sgl,
        /* [19] SM4-ECB */
        submit_cipher_enc_null,
        submit_cipher_enc_sm4_ecb,
        submit_cipher_enc_null,
        submit_cipher_enc_null,
        /* [20] SM4-CBC */
        submit_cipher_enc_null,
        submit_cipher_enc_sm4_cbc,
        submit_cipher_enc_null,
        submit_cipher_enc_null,
        /* [21] AES-CFB */
        submit_cipher_enc_null,
        submit_cipher_enc_cfb_128,
        submit_cipher_enc_cfb_192,
        submit_cipher_enc_cfb_256,
        /* [22] SM4-CTR */
        submit_cipher_enc_null,
        submit_cipher_enc_sm4_ctr,
        submit_cipher_enc_null,
        submit_cipher_enc_null,
        /* [23] SM4-GCM */
        submit_cipher_dec_null,
        submit_cipher_enc_sm4_gcm,
        submit_cipher_dec_null,
        submit_cipher_dec_null,
        /* [24] ZUC NEA6 */
        submit_cipher_enc_null,
        submit_cipher_enc_null,
        submit_cipher_enc_null,
        submit_cipher_enc_zuc_nea6,
        /* [25] SNOW5G NEA4 */
        submit_cipher_enc_snow5g,
        submit_cipher_enc_snow5g,
        submit_cipher_enc_snow5g,
        submit_cipher_enc_snow5g,
        /* [26] AES NEA5 */
        submit_cipher_enc_null,
        submit_cipher_enc_null,
        submit_cipher_enc_null,
        submit_cipher_enc_aes_nea5,
        /* [27] AES NCA5 */
        submit_cipher_enc_null,
        submit_cipher_enc_null,
        submit_cipher_enc_null,
        submit_cipher_enc_aes_nca5,
        /* [28] ZUC NCA6 */
        submit_cipher_enc_null,
        submit_cipher_enc_null,
        submit_cipher_enc_null,
        submit_cipher_enc_zuc_nca6,
        /* [29] SNOW5G NCA4 */
        submit_cipher_enc_null,
        submit_cipher_enc_null,
        submit_cipher_enc_null,
        submit_cipher_enc_snow5g_nca4,
        /* [30] AES-GCM VERIFY */
        submit_cipher_enc_null,
        submit_cipher_aes_gcm_verify_128,
        submit_cipher_aes_gcm_verify_192,
        submit_cipher_aes_gcm_verify_256,
        /* add new cipher encrypt here */
        /* [31] unused - padding up to ENCRYPT_DECRYPT_GAP */
        NULL,
        NULL,
        NULL,
        NULL,

};

/* ========================================================================= */
/* Generate specialized flush cipher functions and create a table */
/* ========================================================================= */

/* ========================= */
/* ======== DECRYPT ======== */
/* ========================= */

/* AES-CBC */
static IMB_JOB *
flush_cipher_dec_aes_cbc_128(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_CBC, IMB_KEY_128_BYTES);
}

static IMB_JOB *
flush_cipher_dec_aes_cbc_192(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_CBC, IMB_KEY_192_BYTES);
}

static IMB_JOB *
flush_cipher_dec_aes_cbc_256(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_CBC, IMB_KEY_256_BYTES);
}

/* AES-CTR */
static IMB_JOB *
flush_cipher_dec_aes_ctr_128(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_CNTR, IMB_KEY_128_BYTES);
}

static IMB_JOB *
flush_cipher_dec_aes_ctr_192(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_CNTR, IMB_KEY_192_BYTES);
}

static IMB_JOB *
flush_cipher_dec_aes_ctr_256(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_CNTR, IMB_KEY_256_BYTES);
}

/* NULL */
static IMB_JOB *
flush_cipher_dec_null(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_NULL, IMB_KEY_128_BYTES);
}

/* AES DOCSIS */
static IMB_JOB *
flush_cipher_dec_aes_docsis_128(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_DOCSIS_SEC_BPI, IMB_KEY_128_BYTES);
}

static IMB_JOB *
flush_cipher_dec_aes_docsis_256(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_DOCSIS_SEC_BPI, IMB_KEY_256_BYTES);
}

/* AES-GCM */
static IMB_JOB *
flush_cipher_dec_aes_gcm_128(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_GCM, IMB_KEY_128_BYTES);
}

static IMB_JOB *
flush_cipher_dec_aes_gcm_192(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_GCM, IMB_KEY_192_BYTES);
}

static IMB_JOB *
flush_cipher_dec_aes_gcm_256(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_GCM, IMB_KEY_256_BYTES);
}

/* DES */
static IMB_JOB *
flush_cipher_dec_des_cbc_64(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_DES, IMB_KEY_64_BYTES);
}

/* DES DOCSIS */
static IMB_JOB *
flush_cipher_dec_des_docsis_64(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_DOCSIS_DES, IMB_KEY_64_BYTES);
}

/* AES-CCM */
static IMB_JOB *
flush_cipher_dec_aes_ccm_128(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_CCM, IMB_KEY_128_BYTES);
}

static IMB_JOB *
flush_cipher_dec_aes_ccm_256(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_CCM, IMB_KEY_256_BYTES);
}

/* 3DES */
static IMB_JOB *
flush_cipher_dec_des3_cbc_192(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_DES3, IMB_KEY_192_BYTES);
}

/* PON AES-CTR */
static IMB_JOB *
flush_cipher_dec_aes_ctr_pon_128(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_PON_AES_CNTR, IMB_KEY_128_BYTES);
}

/* AES-ECB */
static IMB_JOB *
flush_cipher_dec_aes_ecb_128(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_ECB, IMB_KEY_128_BYTES);
}

static IMB_JOB *
flush_cipher_dec_aes_ecb_192(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_ECB, IMB_KEY_192_BYTES);
}

static IMB_JOB *
flush_cipher_dec_aes_ecb_256(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_ECB, IMB_KEY_256_BYTES);
}

/* ZUC EEA3 */
static IMB_JOB *
flush_cipher_dec_zuc_eea3_128(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_ZUC_EEA3, IMB_KEY_128_BYTES);
}

/* ZUC NEA6 */
static IMB_JOB *
flush_cipher_dec_zuc_nea6(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_ZUC_NEA6, IMB_KEY_256_BYTES);
}

/* SNOW3G UEA2 */
static IMB_JOB *
flush_cipher_dec_snow3g_uea2(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_SNOW3G_UEA2, IMB_KEY_128_BYTES);
}

/* KASUMI F8 UEA1 */
static IMB_JOB *
flush_cipher_dec_kasumi_uea1(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_KASUMI_UEA1, IMB_KEY_128_BYTES);
}

/* CHACHA20 */
static IMB_JOB *
flush_cipher_dec_chacha20(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_CHACHA20, IMB_KEY_256_BYTES);
}

/* CHACHA20-POLY1305 */
static IMB_JOB *
flush_cipher_dec_chacha20_poly1305(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_CHACHA20_POLY1305, IMB_KEY_256_BYTES);
}

/* CHACHA20-POLY1305 SGL */
static IMB_JOB *
flush_cipher_dec_chacha20_poly1305_sgl(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_CHACHA20_POLY1305_SGL,
                                    IMB_KEY_256_BYTES);
}

/* SNOW5G */
static IMB_JOB *
flush_cipher_dec_snow5g(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_SNOW5G_NEA4, IMB_KEY_256_BYTES);
}

/* AES-GCM SGL */
static IMB_JOB *
flush_cipher_dec_aes_gcm_128_sgl(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_GCM_SGL, IMB_KEY_128_BYTES);
}

static IMB_JOB *
flush_cipher_dec_aes_gcm_192_sgl(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_GCM_SGL, IMB_KEY_192_BYTES);
}

static IMB_JOB *
flush_cipher_dec_aes_gcm_256_sgl(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_GCM_SGL, IMB_KEY_256_BYTES);
}

/* SM4-ECB */
static IMB_JOB *
flush_cipher_dec_sm4_ecb(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_SM4_ECB, IMB_KEY_128_BYTES);
}

/* SM4-CBC */
static IMB_JOB *
flush_cipher_dec_sm4_cbc(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_SM4_CBC, IMB_KEY_128_BYTES);
}

/* SM4-CTR */
static IMB_JOB *
flush_cipher_dec_sm4_ctr(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_SM4_CNTR, IMB_KEY_128_BYTES);
}

/* SM4-GCM */
static IMB_JOB *
flush_cipher_dec_sm4_gcm(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_SM4_GCM, IMB_KEY_128_BYTES);
}

/* AES-CBC */
static IMB_JOB *
flush_cipher_dec_cfb_128(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_CFB, IMB_KEY_128_BYTES);
}
static IMB_JOB *
flush_cipher_dec_cfb_192(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_CFB, IMB_KEY_192_BYTES);
}
static IMB_JOB *
flush_cipher_dec_cfb_256(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_CFB, IMB_KEY_256_BYTES);
}

/* AES-NEA5 */
static IMB_JOB *
flush_cipher_dec_aes_nea5(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_AES_NEA5, IMB_KEY_256_BYTES);
}

/* AES-NCA5 */
static IMB_JOB *
flush_cipher_dec_aes_nca5(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_AES_NCA5, IMB_KEY_256_BYTES);
}

/* ZUC-NCA6 */
static IMB_JOB *
flush_cipher_dec_zuc_nca6(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_ZUC_NCA6, IMB_KEY_256_BYTES);
}

/* SNOW5G NCA4 */
static IMB_JOB *
flush_cipher_dec_snow5g_nca4(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_DEC(state, job, IMB_CIPHER_SNOW5G_NCA4, IMB_KEY_256_BYTES);
}

/* ========================= */
/* ======== ENCRYPT ======== */
/* ========================= */

/* AES-CBC */
static IMB_JOB *
flush_cipher_enc_aes_cbc_128(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_CBC, IMB_KEY_128_BYTES);
}

static IMB_JOB *
flush_cipher_enc_aes_cbc_192(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_CBC, IMB_KEY_192_BYTES);
}

static IMB_JOB *
flush_cipher_enc_aes_cbc_256(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_CBC, IMB_KEY_256_BYTES);
}

/* AES-CTR */
static IMB_JOB *
flush_cipher_enc_aes_ctr_128(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_CNTR, IMB_KEY_128_BYTES);
}

static IMB_JOB *
flush_cipher_enc_aes_ctr_192(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_CNTR, IMB_KEY_192_BYTES);
}

static IMB_JOB *
flush_cipher_enc_aes_ctr_256(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_CNTR, IMB_KEY_256_BYTES);
}

/* NULL */
static IMB_JOB *
flush_cipher_enc_null(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_NULL, IMB_KEY_128_BYTES);
}

/* AES DOCSIS */
static IMB_JOB *
flush_cipher_enc_aes_docsis_128(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_DOCSIS_SEC_BPI, IMB_KEY_128_BYTES);
}

static IMB_JOB *
flush_cipher_enc_aes_docsis_256(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_DOCSIS_SEC_BPI, IMB_KEY_256_BYTES);
}

/* AES-GCM */
static IMB_JOB *
flush_cipher_enc_aes_gcm_128(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_GCM, IMB_KEY_128_BYTES);
}

static IMB_JOB *
flush_cipher_enc_aes_gcm_192(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_GCM, IMB_KEY_192_BYTES);
}

static IMB_JOB *
flush_cipher_enc_aes_gcm_256(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_GCM, IMB_KEY_256_BYTES);
}

/* DES */
static IMB_JOB *
flush_cipher_enc_des_cbc_64(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_DES, IMB_KEY_64_BYTES);
}

/* DES DOCSIS */
static IMB_JOB *
flush_cipher_enc_des_docsis_64(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_DOCSIS_DES, IMB_KEY_64_BYTES);
}

/* AES-CCM */
static IMB_JOB *
flush_cipher_enc_aes_ccm_128(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_CCM, IMB_KEY_128_BYTES);
}

static IMB_JOB *
flush_cipher_enc_aes_ccm_256(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_CCM, IMB_KEY_256_BYTES);
}

/* 3DES */
static IMB_JOB *
flush_cipher_enc_des3_cbc_192(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_DES3, IMB_KEY_192_BYTES);
}

/* PON AES-CTR */
static IMB_JOB *
flush_cipher_enc_aes_ctr_pon_128(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_PON_AES_CNTR, IMB_KEY_128_BYTES);
}

/* AES-ECB */
static IMB_JOB *
flush_cipher_enc_aes_ecb_128(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_ECB, IMB_KEY_128_BYTES);
}

static IMB_JOB *
flush_cipher_enc_aes_ecb_192(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_ECB, IMB_KEY_192_BYTES);
}

static IMB_JOB *
flush_cipher_enc_aes_ecb_256(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_ECB, IMB_KEY_256_BYTES);
}

/* ZUC EEA3 */
static IMB_JOB *
flush_cipher_enc_zuc_eea3_128(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_ZUC_EEA3, IMB_KEY_128_BYTES);
}

/* ZUC NEA6 */
static IMB_JOB *
flush_cipher_enc_zuc_nea6(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_ZUC_NEA6, IMB_KEY_256_BYTES);
}

/* SNOW3G UEA2 */
static IMB_JOB *
flush_cipher_enc_snow3g_uea2(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_SNOW3G_UEA2, IMB_KEY_128_BYTES);
}

/* KASUMI F8 UEA1 */
static IMB_JOB *
flush_cipher_enc_kasumi_uea1(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_KASUMI_UEA1, IMB_KEY_128_BYTES);
}

/* CHACHA20 */
static IMB_JOB *
flush_cipher_enc_chacha20(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_CHACHA20, IMB_KEY_256_BYTES);
}

/* CHACHA20-POLY1305 */
static IMB_JOB *
flush_cipher_enc_chacha20_poly1305(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_CHACHA20_POLY1305, IMB_KEY_256_BYTES);
}

/* CHACHA20-POLY1305 SGL */
static IMB_JOB *
flush_cipher_enc_chacha20_poly1305_sgl(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_CHACHA20_POLY1305_SGL,
                                    IMB_KEY_256_BYTES);
}

/* SNOW5G */
static IMB_JOB *
flush_cipher_enc_snow5g(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_SNOW5G_NEA4, IMB_KEY_256_BYTES);
}

/* AES-GCM SGL */
static IMB_JOB *
flush_cipher_enc_aes_gcm_128_sgl(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_GCM_SGL, IMB_KEY_128_BYTES);
}

static IMB_JOB *
flush_cipher_enc_aes_gcm_192_sgl(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_GCM_SGL, IMB_KEY_192_BYTES);
}

static IMB_JOB *
flush_cipher_enc_aes_gcm_256_sgl(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_GCM_SGL, IMB_KEY_256_BYTES);
}

/* SM4-ECB */
static IMB_JOB *
flush_cipher_enc_sm4_ecb(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_SM4_ECB, IMB_KEY_128_BYTES);
}

/* SM4-CBC */
static IMB_JOB *
flush_cipher_enc_sm4_cbc(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_SM4_CBC, IMB_KEY_128_BYTES);
}

/* SM4-CTR */
static IMB_JOB *
flush_cipher_enc_sm4_ctr(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_SM4_CNTR, IMB_KEY_128_BYTES);
}

/* SM4-GCM */
static IMB_JOB *
flush_cipher_enc_sm4_gcm(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_SM4_GCM, IMB_KEY_128_BYTES);
}

/* AES-CFB */
static IMB_JOB *
flush_cipher_enc_cfb_128(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_CFB, IMB_KEY_128_BYTES);
}
static IMB_JOB *
flush_cipher_enc_cfb_192(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_CFB, IMB_KEY_192_BYTES);
}
static IMB_JOB *
flush_cipher_enc_cfb_256(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_CFB, IMB_KEY_256_BYTES);
}

/* AES-NEA5 */
static IMB_JOB *
flush_cipher_enc_aes_nea5(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_AES_NEA5, IMB_KEY_256_BYTES);
}

/* AES-NCA5 */
static IMB_JOB *
flush_cipher_enc_aes_nca5(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_AES_NCA5, IMB_KEY_256_BYTES);
}

/* ZUC-NCA6 */
static IMB_JOB *
flush_cipher_enc_zuc_nca6(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_ZUC_NCA6, IMB_KEY_256_BYTES);
}

/* SNOW5G NCA4 */
static IMB_JOB *
flush_cipher_enc_snow5g_nca4(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_CIPHER_ENC(state, job, IMB_CIPHER_SNOW5G_NCA4, IMB_KEY_256_BYTES);
}

/*
 * Four entries per algorithm (different key sizes),
 * algorithms in the same order IMB_CIPHER_MODE
 *     index 0 - key size from 0 to 64-bits
 *     index 1 - key size from 65 to 128-bits
 *     index 2 - key size from 129 to 192-bits
 *     index 3 - key size from 193 to 256-bits
 */
static const submit_flush_fn_t tab_flush_cipher[] = {
        /* ========================= */
        /* === DECRYPT DIRECTION === */
        /* ========================= */
        /* [0] keep empty - enums start from value 1 */
        NULL,
        NULL,
        NULL,
        NULL,
        /* [1] AES-CBC */
        flush_cipher_dec_null,
        flush_cipher_dec_aes_cbc_128,
        flush_cipher_dec_aes_cbc_192,
        flush_cipher_dec_aes_cbc_256,
        /* [2] AES-CTR */
        flush_cipher_dec_null,
        flush_cipher_dec_aes_ctr_128,
        flush_cipher_dec_aes_ctr_192,
        flush_cipher_dec_aes_ctr_256,
        /* [3] NULL */
        flush_cipher_dec_null,
        flush_cipher_dec_null,
        flush_cipher_dec_null,
        flush_cipher_dec_null,
        /* [4] DOCSIS SEC BPI */
        flush_cipher_dec_null,
        flush_cipher_dec_aes_docsis_128,
        flush_cipher_dec_null,
        flush_cipher_dec_aes_docsis_256,
        /* [5] AES-GCM */
        flush_cipher_dec_null,
        flush_cipher_dec_aes_gcm_128,
        flush_cipher_dec_aes_gcm_192,
        flush_cipher_dec_aes_gcm_256,
        /* [6] DES */
        flush_cipher_dec_des_cbc_64,
        flush_cipher_dec_des_cbc_64,
        flush_cipher_dec_des_cbc_64,
        flush_cipher_dec_des_cbc_64,
        /* [7] DOCSIS DES */
        flush_cipher_dec_des_docsis_64,
        flush_cipher_dec_des_docsis_64,
        flush_cipher_dec_des_docsis_64,
        flush_cipher_dec_des_docsis_64,
        /* [8] AES-CCM */
        flush_cipher_dec_null,
        flush_cipher_dec_aes_ccm_128,
        flush_cipher_dec_null,
        flush_cipher_dec_aes_ccm_256,
        /* [9] 3DES */
        flush_cipher_dec_des3_cbc_192,
        flush_cipher_dec_des3_cbc_192,
        flush_cipher_dec_des3_cbc_192,
        flush_cipher_dec_des3_cbc_192,
        /* [10] PON AES-CTR */
        flush_cipher_dec_aes_ctr_pon_128,
        flush_cipher_dec_aes_ctr_pon_128,
        flush_cipher_dec_aes_ctr_pon_128,
        flush_cipher_dec_aes_ctr_pon_128,
        /* [11] AES-ECB */
        flush_cipher_dec_null,
        flush_cipher_dec_aes_ecb_128,
        flush_cipher_dec_aes_ecb_192,
        flush_cipher_dec_aes_ecb_256,
        /* [12] ZUC EEA3 */
        flush_cipher_dec_null,
        flush_cipher_dec_zuc_eea3_128,
        flush_cipher_dec_null,
        flush_cipher_dec_null,
        /* [13] SNOW3G UEA2 */
        flush_cipher_dec_snow3g_uea2,
        flush_cipher_dec_snow3g_uea2,
        flush_cipher_dec_snow3g_uea2,
        flush_cipher_dec_snow3g_uea2,
        /* [14] KASUMI F8 UEA1 */
        flush_cipher_dec_kasumi_uea1,
        flush_cipher_dec_kasumi_uea1,
        flush_cipher_dec_kasumi_uea1,
        flush_cipher_dec_kasumi_uea1,
        /* [15] CHACHA20 */
        flush_cipher_dec_chacha20,
        flush_cipher_dec_chacha20,
        flush_cipher_dec_chacha20,
        flush_cipher_dec_chacha20,
        /* [16] CHACHA20-POLY1305 */
        flush_cipher_dec_chacha20_poly1305,
        flush_cipher_dec_chacha20_poly1305,
        flush_cipher_dec_chacha20_poly1305,
        flush_cipher_dec_chacha20_poly1305,
        /* [17] CHACHA20-POLY1305 SGL */
        flush_cipher_dec_chacha20_poly1305_sgl,
        flush_cipher_dec_chacha20_poly1305_sgl,
        flush_cipher_dec_chacha20_poly1305_sgl,
        flush_cipher_dec_chacha20_poly1305_sgl,
        /* [18] AES-GCM SGL */
        flush_cipher_dec_null,
        flush_cipher_dec_aes_gcm_128_sgl,
        flush_cipher_dec_aes_gcm_192_sgl,
        flush_cipher_dec_aes_gcm_256_sgl,
        /* [19] SM4-ECB */
        flush_cipher_dec_null,
        flush_cipher_dec_sm4_ecb,
        flush_cipher_dec_null,
        flush_cipher_dec_null,
        /* [20] SM4-CBC */
        flush_cipher_dec_null,
        flush_cipher_dec_sm4_cbc,
        flush_cipher_dec_null,
        flush_cipher_dec_null,
        /* [21] AES-CFB */
        flush_cipher_dec_null,
        flush_cipher_dec_cfb_128,
        flush_cipher_dec_cfb_192,
        flush_cipher_dec_cfb_256,
        /* [22] SM4-CTR */
        flush_cipher_dec_null,
        flush_cipher_dec_sm4_ctr,
        flush_cipher_dec_null,
        flush_cipher_dec_null,
        /* [23] SM4-GCM */
        flush_cipher_dec_null,
        flush_cipher_dec_sm4_gcm,
        flush_cipher_dec_null,
        flush_cipher_dec_null,
        /* [24] ZUC NEA6 */
        flush_cipher_dec_null,
        flush_cipher_dec_null,
        flush_cipher_dec_null,
        flush_cipher_dec_zuc_nea6,
        /* [25] SNOW5G NEA4 */
        flush_cipher_dec_snow5g,
        flush_cipher_dec_snow5g,
        flush_cipher_dec_snow5g,
        flush_cipher_dec_snow5g,
        /* [26] AES NEA5 */
        flush_cipher_dec_null,
        flush_cipher_dec_null,
        flush_cipher_dec_null,
        flush_cipher_dec_aes_nea5,
        /* [27] AES NCA5 */
        flush_cipher_dec_null,
        flush_cipher_dec_null,
        flush_cipher_dec_null,
        flush_cipher_dec_aes_nca5,
        /* [28] ZUC NCA6 */
        flush_cipher_dec_null,
        flush_cipher_dec_null,
        flush_cipher_dec_null,
        flush_cipher_dec_zuc_nca6,
        /* [29] SNOW5G NCA4 */
        flush_cipher_dec_null,
        flush_cipher_dec_null,
        flush_cipher_dec_null,
        flush_cipher_dec_snow5g_nca4,
        /* [30] AES-GCM VERIFY */
        flush_cipher_dec_null,
        flush_cipher_dec_aes_gcm_128,
        flush_cipher_dec_aes_gcm_192,
        flush_cipher_dec_aes_gcm_256,
        /* add new cipher decrypt here */
        /* [31] unused - padding up to ENCRYPT_DECRYPT_GAP */
        NULL,
        NULL,
        NULL,
        NULL,
        /* ========================= */
        /* === ENCRYPT DIRECTION === */
        /* ========================= */

        /* [0] keep empty - enums start from value 1 */
        NULL,
        NULL,
        NULL,
        NULL,
        /* [1] AES-CBC */
        flush_cipher_enc_null,
        flush_cipher_enc_aes_cbc_128,
        flush_cipher_enc_aes_cbc_192,
        flush_cipher_enc_aes_cbc_256,
        /* [2] AES-CTR */
        flush_cipher_enc_null,
        flush_cipher_enc_aes_ctr_128,
        flush_cipher_enc_aes_ctr_192,
        flush_cipher_enc_aes_ctr_256,
        /* [3] NULL */
        flush_cipher_enc_null,
        flush_cipher_enc_null,
        flush_cipher_enc_null,
        flush_cipher_enc_null,
        /* [4] DOCSIS SEC BPI */
        flush_cipher_enc_null,
        flush_cipher_enc_aes_docsis_128,
        flush_cipher_enc_null,
        flush_cipher_enc_aes_docsis_256,
        /* [5] AES-GCM */
        flush_cipher_enc_null,
        flush_cipher_enc_aes_gcm_128,
        flush_cipher_enc_aes_gcm_192,
        flush_cipher_enc_aes_gcm_256,
        /* [6] DES */
        flush_cipher_enc_des_cbc_64,
        flush_cipher_enc_des_cbc_64,
        flush_cipher_enc_des_cbc_64,
        flush_cipher_enc_des_cbc_64,
        /* [7] DOCSIS DES */
        flush_cipher_enc_des_docsis_64,
        flush_cipher_enc_des_docsis_64,
        flush_cipher_enc_des_docsis_64,
        flush_cipher_enc_des_docsis_64,
        /* [8] AES-CCM */
        flush_cipher_enc_null,
        flush_cipher_enc_aes_ccm_128,
        flush_cipher_enc_null,
        flush_cipher_enc_aes_ccm_256,
        /* [9] 3DES */
        flush_cipher_enc_des3_cbc_192,
        flush_cipher_enc_des3_cbc_192,
        flush_cipher_enc_des3_cbc_192,
        flush_cipher_enc_des3_cbc_192,
        /* [10] PON AES-CTR */
        flush_cipher_enc_aes_ctr_pon_128,
        flush_cipher_enc_aes_ctr_pon_128,
        flush_cipher_enc_aes_ctr_pon_128,
        flush_cipher_enc_aes_ctr_pon_128,
        /* [11] AES-ECB */
        flush_cipher_enc_null,
        flush_cipher_enc_aes_ecb_128,
        flush_cipher_enc_aes_ecb_192,
        flush_cipher_enc_aes_ecb_256,
        /* [12] ZUC EEA3 */
        flush_cipher_enc_null,
        flush_cipher_enc_zuc_eea3_128,
        flush_cipher_enc_null,
        flush_cipher_enc_null,
        /* [13] SNOW3G UEA2 */
        flush_cipher_enc_snow3g_uea2,
        flush_cipher_enc_snow3g_uea2,
        flush_cipher_enc_snow3g_uea2,
        flush_cipher_enc_snow3g_uea2,
        /* [14] KASUMI F8 UEA1 */
        flush_cipher_enc_kasumi_uea1,
        flush_cipher_enc_kasumi_uea1,
        flush_cipher_enc_kasumi_uea1,
        flush_cipher_enc_kasumi_uea1,
        /* [15] CHACHA20 */
        flush_cipher_enc_chacha20,
        flush_cipher_enc_chacha20,
        flush_cipher_enc_chacha20,
        flush_cipher_enc_chacha20,
        /* [16] CHACHA20-POLY1305 */
        flush_cipher_enc_chacha20_poly1305,
        flush_cipher_enc_chacha20_poly1305,
        flush_cipher_enc_chacha20_poly1305,
        flush_cipher_enc_chacha20_poly1305,
        /* [17] CHACHA20-POLY1305 SGL */
        flush_cipher_enc_chacha20_poly1305_sgl,
        flush_cipher_enc_chacha20_poly1305_sgl,
        flush_cipher_enc_chacha20_poly1305_sgl,
        flush_cipher_enc_chacha20_poly1305_sgl,
        /* [18] AES-GCM SGL */
        flush_cipher_enc_null,
        flush_cipher_enc_aes_gcm_128_sgl,
        flush_cipher_enc_aes_gcm_192_sgl,
        flush_cipher_enc_aes_gcm_256_sgl,
        /* [19] SM4-ECB */
        flush_cipher_enc_null,
        flush_cipher_enc_sm4_ecb,
        flush_cipher_enc_null,
        flush_cipher_enc_null,
        /* [20] SM4-CBC */
        flush_cipher_enc_null,
        flush_cipher_enc_sm4_cbc,
        flush_cipher_enc_null,
        flush_cipher_enc_null,
        /* [21] AES-CFB */
        flush_cipher_enc_null,
        flush_cipher_enc_cfb_128,
        flush_cipher_enc_cfb_192,
        flush_cipher_enc_cfb_256,
        /* [22] SM4-CTR */
        flush_cipher_enc_null,
        flush_cipher_enc_sm4_ctr,
        flush_cipher_enc_null,
        flush_cipher_enc_null,
        /* [23] SM4-GCM */
        flush_cipher_enc_null,
        flush_cipher_enc_sm4_gcm,
        flush_cipher_enc_null,
        flush_cipher_enc_null,
        /* [24] ZUC NEA6 */
        flush_cipher_enc_null,
        flush_cipher_enc_null,
        flush_cipher_enc_null,
        flush_cipher_enc_zuc_nea6,
        /* [25] SNOW5G */
        flush_cipher_enc_snow5g,
        flush_cipher_enc_snow5g,
        flush_cipher_enc_snow5g,
        flush_cipher_enc_snow5g,
        /* [26] AES NEA5 */
        flush_cipher_enc_null,
        flush_cipher_enc_null,
        flush_cipher_enc_null,
        flush_cipher_enc_aes_nea5,
        /* [27] AES NCA5 */
        flush_cipher_enc_null,
        flush_cipher_enc_null,
        flush_cipher_enc_null,
        flush_cipher_enc_aes_nca5,
        /* [28] ZUC NCA6 */
        flush_cipher_enc_null,
        flush_cipher_enc_null,
        flush_cipher_enc_null,
        flush_cipher_enc_zuc_nca6,
        /* [29] SNOW5G NCA4 */
        flush_cipher_enc_null,
        flush_cipher_enc_null,
        flush_cipher_enc_null,
        flush_cipher_enc_snow5g_nca4,
        /* [30] AES-GCM VERIFY */
        flush_cipher_enc_null,
        flush_cipher_enc_aes_gcm_128,
        flush_cipher_enc_aes_gcm_192,
        flush_cipher_enc_aes_gcm_256,
        /* add new cipher encrypt here */
        /* [31] unused - padding up to ENCRYPT_DECRYPT_GAP */
        NULL,
        NULL,
        NULL,
        NULL,
};

/* ========================================================================= */
/* Hash submit & flush functions */
/* ========================================================================= */

__forceinline IMB_JOB *
SUBMIT_JOB_HASH_EX(IMB_MGR *state, IMB_JOB *job, const IMB_HASH_ALG hash_alg)
{
        MB_MGR_HMAC_SHA_1_OOO *hmac_sha_1_ooo = state->hmac_sha_1_ooo;
        MB_MGR_HMAC_SHA_256_OOO *hmac_sha_224_ooo = state->hmac_sha_224_ooo;
        MB_MGR_HMAC_SHA_256_OOO *hmac_sha_256_ooo = state->hmac_sha_256_ooo;
        MB_MGR_HMAC_SHA_512_OOO *hmac_sha_384_ooo = state->hmac_sha_384_ooo;
        MB_MGR_HMAC_SHA_512_OOO *hmac_sha_512_ooo = state->hmac_sha_512_ooo;
        MB_MGR_HMAC_MD5_OOO *hmac_md5_ooo = state->hmac_md5_ooo;
        MB_MGR_AES_XCBC_OOO *aes_xcbc_ooo = state->aes_xcbc_ooo;
        MB_MGR_CCM_OOO *aes_ccm_ooo = state->aes_ccm_ooo;
        MB_MGR_CCM_OOO *aes256_ccm_ooo = state->aes256_ccm_ooo;
        MB_MGR_CMAC_OOO *aes_cmac_ooo = state->aes_cmac_ooo;
        MB_MGR_CMAC_OOO *aes256_cmac_ooo = state->aes256_cmac_ooo;
        MB_MGR_ZUC_OOO *zuc_eia3_ooo = state->zuc_eia3_ooo;
        MB_MGR_ZUC_OOO *zuc_nia6_ooo = state->zuc_nia6_ooo;
        MB_MGR_SHA_1_OOO *sha_1_ooo = state->sha_1_ooo;
        MB_MGR_SHA_256_OOO *sha_224_ooo = state->sha_224_ooo;
        MB_MGR_SHA_256_OOO *sha_256_ooo = state->sha_256_ooo;
        MB_MGR_SHA_512_OOO *sha_384_ooo = state->sha_384_ooo;
        MB_MGR_SHA_512_OOO *sha_512_ooo = state->sha_512_ooo;
#ifdef SUBMIT_JOB_SHA3
        MB_MGR_SHA3_OOO *sha3_ooo = state->sha3_ooo;
#endif
        MB_MGR_SNOW3G_OOO *snow3g_uia2_ooo = state->snow3g_uia2_ooo;
#ifdef SUBMIT_JOB_SNOW5G_NIA4_X2
        MB_MGR_SNOW5G_OOO *snow5g_nia4_ooo = state->snow5g_nia4_ooo;
#endif

        switch (hash_alg) {
        case IMB_AUTH_HMAC_SHA_1:
                return SUBMIT_JOB_HMAC(hmac_sha_1_ooo, job);
        case IMB_AUTH_HMAC_SHA_224:
                return SUBMIT_JOB_HMAC_SHA_224(hmac_sha_224_ooo, job);
        case IMB_AUTH_HMAC_SHA_256:
                return SUBMIT_JOB_HMAC_SHA_256(hmac_sha_256_ooo, job);
        case IMB_AUTH_HMAC_SHA_384:
                return SUBMIT_JOB_HMAC_SHA_384(hmac_sha_384_ooo, job);
        case IMB_AUTH_HMAC_SHA_512:
                return SUBMIT_JOB_HMAC_SHA_512(hmac_sha_512_ooo, job);
        case IMB_AUTH_HMAC_SM3:
                return SUBMIT_JOB_HMAC_SM3(job);
        case IMB_AUTH_AES_XCBC:
                return SUBMIT_JOB_AES_XCBC(aes_xcbc_ooo, job);
        case IMB_AUTH_MD5:
                return SUBMIT_JOB_HMAC_MD5(hmac_md5_ooo, job);
        case IMB_AUTH_AES_CCM:
                if (job->key_len_in_bytes == IMB_KEY_128_BYTES) {
                        return SUBMIT_JOB_AES128_CCM_AUTH(aes_ccm_ooo, job);
                } else { /* assume 32 */
                        return SUBMIT_JOB_AES256_CCM_AUTH(aes256_ccm_ooo, job);
                }
        case IMB_AUTH_AES_CCM_VERIFY:
                if (job->key_len_in_bytes == IMB_KEY_128_BYTES)
                        return imb_job_verify_ooo_complete(
                                state,
                                SUBMIT_JOB_AES128_CCM_VERIFY(state->aes_ccm_verify_ooo, job));
                return imb_job_verify_ooo_complete(
                        state, SUBMIT_JOB_AES256_CCM_VERIFY(state->aes256_ccm_verify_ooo, job));
        case IMB_AUTH_AES_CMAC:
                return SUBMIT_JOB_AES128_CMAC_AUTH(aes_cmac_ooo, job);
        case IMB_AUTH_AES_CMAC_256:
                return SUBMIT_JOB_AES256_CMAC_AUTH(aes256_cmac_ooo, job);
        case IMB_AUTH_AES_CMAC_VERIFY:
                return imb_job_verify_ooo_complete(
                        state, SUBMIT_JOB_AES128_CMAC_VERIFY(state->aes_cmac_verify_ooo, job));
        case IMB_AUTH_AES_CMAC_256_VERIFY:
                return imb_job_verify_ooo_complete(
                        state, SUBMIT_JOB_AES256_CMAC_VERIFY(state->aes256_cmac_verify_ooo, job));
        case IMB_AUTH_SHA_1:
                return SUBMIT_JOB_SHA1(sha_1_ooo, job);
        case IMB_AUTH_SHA_224:
                return SUBMIT_JOB_SHA224(sha_224_ooo, job);
        case IMB_AUTH_SHA_256:
                return SUBMIT_JOB_SHA256(sha_256_ooo, job);
        case IMB_AUTH_SHA_384:
                return SUBMIT_JOB_SHA384(sha_384_ooo, job);
        case IMB_AUTH_SHA_512:
                return SUBMIT_JOB_SHA512(sha_512_ooo, job);
        case IMB_AUTH_ZUC_EIA3:
                return SUBMIT_JOB_ZUC_EIA3(zuc_eia3_ooo, job);
        case IMB_AUTH_ZUC_NIA6:
                return SUBMIT_JOB_ZUC_NIA6(zuc_nia6_ooo, job);
        case IMB_AUTH_SNOW3G_UIA2:
                return SUBMIT_JOB_SNOW3G_UIA2(snow3g_uia2_ooo, job);
        case IMB_AUTH_KASUMI_UIA1:
                CALL_KASUMI_F9_1_BUFFER(state, (const kasumi_key_sched_t *) job->u.KASUMI_UIA1._key,
                                        job->src + job->hash_start_src_offset_in_bytes,
                                        (const uint32_t) job->msg_len_to_hash_in_bytes,
                                        job->auth_tag_output);
                job->status |= IMB_STATUS_COMPLETED_AUTH;
                return job;
        case IMB_AUTH_AES_GMAC_128:
                process_gmac(state, job, IMB_KEY_128_BYTES);
                job->status |= IMB_STATUS_COMPLETED_AUTH;
                return job;
        case IMB_AUTH_AES_GMAC_128_VERIFY:
                process_gmac_verify(state, job, IMB_KEY_128_BYTES);
                return job;
        case IMB_AUTH_AES_GMAC_192:
                process_gmac(state, job, IMB_KEY_192_BYTES);
                job->status |= IMB_STATUS_COMPLETED_AUTH;
                return job;
        case IMB_AUTH_AES_GMAC_192_VERIFY:
                process_gmac_verify(state, job, IMB_KEY_192_BYTES);
                return job;
        case IMB_AUTH_AES_GMAC_256:
                process_gmac(state, job, IMB_KEY_256_BYTES);
                job->status |= IMB_STATUS_COMPLETED_AUTH;
                return job;
        case IMB_AUTH_AES_GMAC_256_VERIFY:
                process_gmac_verify(state, job, IMB_KEY_256_BYTES);
                return job;
        case IMB_AUTH_POLY1305:
                POLY1305_MAC(job);
                job->status |= IMB_STATUS_COMPLETED_AUTH;
                return job;
        case IMB_AUTH_CRC32_ETHERNET_FCS:
                CRC(crc32_ethernet_fcs, state, job);
                job->status |= IMB_STATUS_COMPLETED_AUTH;
                return job;
        case IMB_AUTH_CRC32_SCTP:
                CRC(crc32_sctp, state, job);
                job->status |= IMB_STATUS_COMPLETED_AUTH;
                return job;
        case IMB_AUTH_CRC32_WIMAX_OFDMA_DATA:
                CRC(crc32_wimax_ofdma_data, state, job);
                job->status |= IMB_STATUS_COMPLETED_AUTH;
                return job;
        case IMB_AUTH_CRC24_LTE_A:
                CRC(crc24_lte_a, state, job);
                job->status |= IMB_STATUS_COMPLETED_AUTH;
                return job;
        case IMB_AUTH_CRC24_LTE_B:
                CRC(crc24_lte_b, state, job);
                job->status |= IMB_STATUS_COMPLETED_AUTH;
                return job;
        case IMB_AUTH_CRC16_X25:
                CRC(crc16_x25, state, job);
                job->status |= IMB_STATUS_COMPLETED_AUTH;
                return job;
        case IMB_AUTH_CRC16_FP_DATA:
                CRC(crc16_fp_data, state, job);
                job->status |= IMB_STATUS_COMPLETED_AUTH;
                return job;
        case IMB_AUTH_CRC11_FP_HEADER:
                CRC(crc11_fp_header, state, job);
                job->status |= IMB_STATUS_COMPLETED_AUTH;
                return job;
        case IMB_AUTH_CRC10_IUUP_DATA:
                CRC(crc10_iuup_data, state, job);
                job->status |= IMB_STATUS_COMPLETED_AUTH;
                return job;
        case IMB_AUTH_CRC8_WIMAX_OFDMA_HCS:
                CRC(crc8_wimax_ofdma_hcs, state, job);
                job->status |= IMB_STATUS_COMPLETED_AUTH;
                return job;
        case IMB_AUTH_CRC7_FP_HEADER:
                CRC(crc7_fp_header, state, job);
                job->status |= IMB_STATUS_COMPLETED_AUTH;
                return job;
        case IMB_AUTH_CRC6_IUUP_HEADER:
                CRC(crc6_iuup_header, state, job);
                job->status |= IMB_STATUS_COMPLETED_AUTH;
                return job;
        case IMB_AUTH_GHASH:
                return process_ghash(state, job);
        case IMB_AUTH_SM3:
                return SUBMIT_JOB_SM3(job);
        case IMB_AUTH_SHA3_224:
        case IMB_AUTH_SHA3_256:
        case IMB_AUTH_SHA3_384:
        case IMB_AUTH_SHA3_512:
        case IMB_AUTH_SHAKE128:
        case IMB_AUTH_SHAKE256:
#ifdef SUBMIT_JOB_SHA3
                /* the sponge rate and padding follow from job->hash_alg */
                return SUBMIT_JOB_SHA3(sha3_ooo, job);
#else
                return submit_job_sha3(state, job, job->hash_alg);
#endif
        case IMB_AUTH_HMAC_SHA3_224:
#ifdef SUBMIT_JOB_HMAC_SHA3_224
                return SUBMIT_JOB_HMAC_SHA3_224(job);
#else
                return submit_job_hmac_sha3(state, job, IMB_AUTH_HMAC_SHA3_224);
#endif
        case IMB_AUTH_HMAC_SHA3_256:
#ifdef SUBMIT_JOB_HMAC_SHA3_256
                return SUBMIT_JOB_HMAC_SHA3_256(job);
#else
                return submit_job_hmac_sha3(state, job, IMB_AUTH_HMAC_SHA3_256);
#endif
        case IMB_AUTH_HMAC_SHA3_384:
#ifdef SUBMIT_JOB_HMAC_SHA3_384
                return SUBMIT_JOB_HMAC_SHA3_384(job);
#else
                return submit_job_hmac_sha3(state, job, IMB_AUTH_HMAC_SHA3_384);
#endif
        case IMB_AUTH_HMAC_SHA3_512:
#ifdef SUBMIT_JOB_HMAC_SHA3_512
                return SUBMIT_JOB_HMAC_SHA3_512(job);
#else
                return submit_job_hmac_sha3(state, job, IMB_AUTH_HMAC_SHA3_512);
#endif
        case IMB_AUTH_AES_NIA5:
                return submit_aes_nia5_job(job);
        case IMB_AUTH_SNOW5G_NIA4:
#ifdef SUBMIT_JOB_SNOW5G_NIA4_X2
                return SUBMIT_JOB_SNOW5G_NIA4_X2(snow5g_nia4_ooo, job);
#else
                return submit_snow5g_nia4_job(job);
#endif
        default:
                /**
                 * assume IMB_AUTH_GCM, IMB_AUTH_SM4_GCM, IMB_AUTH_PON_CRC_BIP or IMB_AUTH_NULL
                 */
                job->status |= IMB_STATUS_COMPLETED_AUTH;
                return job;
        }
}

__forceinline IMB_JOB *
FLUSH_JOB_HASH_EX(IMB_MGR *state, IMB_JOB *job, const IMB_HASH_ALG hash_alg)
{
        MB_MGR_HMAC_SHA_1_OOO *hmac_sha_1_ooo = state->hmac_sha_1_ooo;
        MB_MGR_HMAC_SHA_256_OOO *hmac_sha_224_ooo = state->hmac_sha_224_ooo;
        MB_MGR_HMAC_SHA_256_OOO *hmac_sha_256_ooo = state->hmac_sha_256_ooo;
        MB_MGR_HMAC_SHA_512_OOO *hmac_sha_384_ooo = state->hmac_sha_384_ooo;
        MB_MGR_HMAC_SHA_512_OOO *hmac_sha_512_ooo = state->hmac_sha_512_ooo;
        MB_MGR_HMAC_MD5_OOO *hmac_md5_ooo = state->hmac_md5_ooo;
        MB_MGR_AES_XCBC_OOO *aes_xcbc_ooo = state->aes_xcbc_ooo;
        MB_MGR_CCM_OOO *aes_ccm_ooo = state->aes_ccm_ooo;
        MB_MGR_CCM_OOO *aes256_ccm_ooo = state->aes256_ccm_ooo;
        MB_MGR_CMAC_OOO *aes_cmac_ooo = state->aes_cmac_ooo;
        MB_MGR_CMAC_OOO *aes256_cmac_ooo = state->aes256_cmac_ooo;
        MB_MGR_ZUC_OOO *zuc_eia3_ooo = state->zuc_eia3_ooo;
        MB_MGR_ZUC_OOO *zuc_nia6_ooo = state->zuc_nia6_ooo;
        MB_MGR_SHA_1_OOO *sha_1_ooo = state->sha_1_ooo;
        MB_MGR_SHA_256_OOO *sha_224_ooo = state->sha_224_ooo;
        MB_MGR_SHA_256_OOO *sha_256_ooo = state->sha_256_ooo;
        MB_MGR_SHA_512_OOO *sha_384_ooo = state->sha_384_ooo;
        MB_MGR_SHA_512_OOO *sha_512_ooo = state->sha_512_ooo;
#ifdef FLUSH_JOB_SHA3
        MB_MGR_SHA3_OOO *sha3_ooo = state->sha3_ooo;
#endif
        MB_MGR_SNOW3G_OOO *snow3g_uia2_ooo = state->snow3g_uia2_ooo;
#ifdef FLUSH_JOB_SNOW5G_NIA4_X2
        MB_MGR_SNOW5G_OOO *snow5g_nia4_ooo = state->snow5g_nia4_ooo;
#endif

        switch (hash_alg) {
        case IMB_AUTH_HMAC_SHA_1:
                return FLUSH_JOB_HMAC(hmac_sha_1_ooo);
        case IMB_AUTH_HMAC_SHA_224:
                return FLUSH_JOB_HMAC_SHA_224(hmac_sha_224_ooo);
        case IMB_AUTH_HMAC_SHA_256:
                return FLUSH_JOB_HMAC_SHA_256(hmac_sha_256_ooo);
        case IMB_AUTH_HMAC_SHA_384:
                return FLUSH_JOB_HMAC_SHA_384(hmac_sha_384_ooo);
        case IMB_AUTH_HMAC_SHA_512:
                return FLUSH_JOB_HMAC_SHA_512(hmac_sha_512_ooo);
        case IMB_AUTH_SHA_1:
                return FLUSH_JOB_SHA1(sha_1_ooo, job);
        case IMB_AUTH_SHA_224:
                return FLUSH_JOB_SHA224(sha_224_ooo, job);
        case IMB_AUTH_SHA_256:
                return FLUSH_JOB_SHA256(sha_256_ooo, job);
        case IMB_AUTH_SHA_384:
                return FLUSH_JOB_SHA384(sha_384_ooo, job);
        case IMB_AUTH_SHA_512:
                return FLUSH_JOB_SHA512(sha_512_ooo, job);
        case IMB_AUTH_SHA3_224:
        case IMB_AUTH_SHA3_256:
        case IMB_AUTH_SHA3_384:
        case IMB_AUTH_SHA3_512:
        case IMB_AUTH_SHAKE128:
        case IMB_AUTH_SHAKE256:
#ifdef FLUSH_JOB_SHA3
                return FLUSH_JOB_SHA3(sha3_ooo, job);
#else
                /* submitted through the synchronous path, nothing to flush */
                return NULL;
#endif
        case IMB_AUTH_AES_XCBC:
                return FLUSH_JOB_AES_XCBC(aes_xcbc_ooo);
        case IMB_AUTH_MD5:
                return FLUSH_JOB_HMAC_MD5(hmac_md5_ooo);
        case IMB_AUTH_AES_CCM:
                if (job->key_len_in_bytes == IMB_KEY_128_BYTES) {
                        return FLUSH_JOB_AES128_CCM_AUTH(aes_ccm_ooo);
                } else { /* assume 32 */
                        return FLUSH_JOB_AES256_CCM_AUTH(aes256_ccm_ooo);
                }
        case IMB_AUTH_AES_CCM_VERIFY:
                if (job->key_len_in_bytes == IMB_KEY_128_BYTES)
                        return imb_job_verify_ooo_complete(
                                state, FLUSH_JOB_AES128_CCM_VERIFY(state->aes_ccm_verify_ooo));
                return imb_job_verify_ooo_complete(
                        state, FLUSH_JOB_AES256_CCM_VERIFY(state->aes256_ccm_verify_ooo));
        case IMB_AUTH_AES_CMAC:
                return FLUSH_JOB_AES128_CMAC_AUTH(aes_cmac_ooo);
        case IMB_AUTH_AES_CMAC_256:
                return FLUSH_JOB_AES256_CMAC_AUTH(aes256_cmac_ooo);
        case IMB_AUTH_AES_CMAC_VERIFY:
                return imb_job_verify_ooo_complete(
                        state, FLUSH_JOB_AES128_CMAC_VERIFY(state->aes_cmac_verify_ooo));
        case IMB_AUTH_AES_CMAC_256_VERIFY:
                return imb_job_verify_ooo_complete(
                        state, FLUSH_JOB_AES256_CMAC_VERIFY(state->aes256_cmac_verify_ooo));
        case IMB_AUTH_ZUC_EIA3:
                return FLUSH_JOB_ZUC_EIA3(zuc_eia3_ooo);
        case IMB_AUTH_ZUC_NIA6:
                return FLUSH_JOB_ZUC_NIA6(zuc_nia6_ooo);
        case IMB_AUTH_SNOW3G_UIA2:
                return FLUSH_JOB_SNOW3G_UIA2(snow3g_uia2_ooo);
#ifdef FLUSH_JOB_SNOW5G_NIA4_X2
        case IMB_AUTH_SNOW5G_NIA4:
                return FLUSH_JOB_SNOW5G_NIA4_X2(snow5g_nia4_ooo);
#endif
        case IMB_AUTH_HMAC_SHA3_224:
        case IMB_AUTH_HMAC_SHA3_256:
        case IMB_AUTH_HMAC_SHA3_384:
        case IMB_AUTH_HMAC_SHA3_512:
        default:
                if (!(job->status & IMB_STATUS_COMPLETED_AUTH)) {
                        job->status |= IMB_STATUS_COMPLETED_AUTH;
                        return job;
                }
                /* if HMAC or SHA3/SHAKE is complete then return NULL */
                return NULL;
        }
}

/* ========================================================================= */
/* Generate specialized hash submit functions and create a table */
/* ========================================================================= */

static IMB_JOB *
submit_hash_hmac_sha1(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_HMAC_SHA_1);
}

static IMB_JOB *
submit_hash_hmac_sha224(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_HMAC_SHA_224);
}

static IMB_JOB *
submit_hash_hmac_sha256(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_HMAC_SHA_256);
}

static IMB_JOB *
submit_hash_hmac_sha384(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_HMAC_SHA_384);
}

static IMB_JOB *
submit_hash_hmac_sha512(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_HMAC_SHA_512);
}

static IMB_JOB *
submit_hash_aes_xcbc(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_AES_XCBC);
}

static IMB_JOB *
submit_hash_hmac_md5(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_MD5);
}

static IMB_JOB *
submit_hash_null(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_NULL);
}

static IMB_JOB *
submit_hash_aes_gmac(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_AES_GMAC);
}

static IMB_JOB *
submit_hash_aes_ccm(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_AES_CCM);
}

static IMB_JOB *
submit_hash_aes_cmac(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_AES_CMAC);
}

static IMB_JOB *
submit_hash_sha1(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_SHA_1);
}

static IMB_JOB *
submit_hash_sha224(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_SHA_224);
}

static IMB_JOB *
submit_hash_sha256(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_SHA_256);
}

static IMB_JOB *
submit_hash_sha384(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_SHA_384);
}

static IMB_JOB *
submit_hash_sha512(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_SHA_512);
}

static IMB_JOB *
submit_hash_pon_crc_bip(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_PON_CRC_BIP);
}

static IMB_JOB *
submit_hash_zuc_eia3(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_ZUC_EIA3);
}

static IMB_JOB *
submit_hash_docsis_crc32(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_DOCSIS_CRC32);
}

static IMB_JOB *
submit_hash_snow3g_uia2(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_SNOW3G_UIA2);
}

static IMB_JOB *
submit_hash_kasumi_uia1(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_KASUMI_UIA1);
}

static IMB_JOB *
submit_hash_aes_gmac_128(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_AES_GMAC_128);
}

static IMB_JOB *
submit_hash_aes_gmac_192(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_AES_GMAC_192);
}

static IMB_JOB *
submit_hash_aes_gmac_256(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_AES_GMAC_256);
}

static IMB_JOB *
submit_hash_aes_cmac_256(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_AES_CMAC_256);
}

static IMB_JOB *
submit_hash_poly1305(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_POLY1305);
}

static IMB_JOB *
submit_hash_chacha20_poly1305(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_CHACHA20_POLY1305);
}

static IMB_JOB *
submit_hash_chacha20_poly1305_sgl(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_CHACHA20_POLY1305_SGL);
}

static IMB_JOB *
submit_hash_gcm_sgl(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_GCM_SGL);
}

static IMB_JOB *
submit_hash_crc32_ethernet_fcs(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_CRC32_ETHERNET_FCS);
}

static IMB_JOB *
submit_hash_crc32_sctp(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_CRC32_SCTP);
}

static IMB_JOB *
submit_hash_crc32_wimax_ofdma(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_CRC32_WIMAX_OFDMA_DATA);
}

static IMB_JOB *
submit_hash_crc24_lte_a(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_CRC24_LTE_A);
}

static IMB_JOB *
submit_hash_crc24_lte_b(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_CRC24_LTE_B);
}

static IMB_JOB *
submit_hash_crc16_x25(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_CRC16_X25);
}

static IMB_JOB *
submit_hash_crc16_fp_data(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_CRC16_FP_DATA);
}

static IMB_JOB *
submit_hash_crc11_fp_header(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_CRC11_FP_HEADER);
}

static IMB_JOB *
submit_hash_crc10_iuup_data(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_CRC10_IUUP_DATA);
}

static IMB_JOB *
submit_hash_crc8_wimax_odma(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_CRC8_WIMAX_OFDMA_HCS);
}

static IMB_JOB *
submit_hash_crc7_fp_header(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_CRC7_FP_HEADER);
}

static IMB_JOB *
submit_hash_crc6_iuup_header(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_CRC6_IUUP_HEADER);
}

static IMB_JOB *
submit_hash_ghash(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_GHASH);
}

static IMB_JOB *
submit_hash_sm3(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_SM3);
}

static IMB_JOB *
submit_hash_hmac_sm3(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_HMAC_SM3);
}

static IMB_JOB *
submit_hash_sm4_gcm(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_SM4_GCM);
}

static IMB_JOB *
submit_hash_sha3_224(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_SHA3_224);
}

static IMB_JOB *
submit_hash_sha3_256(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_SHA3_256);
}

static IMB_JOB *
submit_hash_sha3_384(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_SHA3_384);
}

static IMB_JOB *
submit_hash_sha3_512(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_SHA3_512);
}

static IMB_JOB *
submit_hash_shake128(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_SHAKE128);
}

static IMB_JOB *
submit_hash_shake256(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_SHAKE256);
}

static IMB_JOB *
submit_hash_aes_nia5(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_AES_NIA5);
}

static IMB_JOB *
submit_hash_aes_nca5(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_AES_NCA5);
}

static IMB_JOB *
submit_hash_zuc_nia6(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_ZUC_NIA6);
}

static IMB_JOB *
submit_hash_zuc_nca6(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_ZUC_NCA6);
}

static IMB_JOB *
submit_hash_snow5g_nia4(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_SNOW5G_NIA4);
}

static IMB_JOB *
submit_hash_snow5g_nca4(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_SNOW5G_NCA4);
}

static IMB_JOB *
submit_hash_hmac_sha3_224(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_HMAC_SHA3_224);
}

static IMB_JOB *
submit_hash_hmac_sha3_256(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_HMAC_SHA3_256);
}

static IMB_JOB *
submit_hash_hmac_sha3_384(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_HMAC_SHA3_384);
}

static IMB_JOB *
submit_hash_hmac_sha3_512(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_HMAC_SHA3_512);
}

static IMB_JOB *
submit_hash_aes_gmac_128_verify(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_AES_GMAC_128_VERIFY);
}

static IMB_JOB *
submit_hash_aes_gmac_192_verify(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_AES_GMAC_192_VERIFY);
}

static IMB_JOB *
submit_hash_aes_gmac_256_verify(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_AES_GMAC_256_VERIFY);
}

static IMB_JOB *
submit_hash_aes_cmac_verify(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_AES_CMAC_VERIFY);
}

static IMB_JOB *
submit_hash_aes_cmac_256_verify(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_AES_CMAC_256_VERIFY);
}

static IMB_JOB *
submit_hash_aes_ccm_verify(IMB_MGR *state, IMB_JOB *job)
{
        return SUBMIT_JOB_HASH_EX(state, job, IMB_AUTH_AES_CCM_VERIFY);
}

static const submit_flush_fn_t tab_submit_hash[] = {
        /* [0] invalid entry */
        NULL,
        /* [1] HMAC-SHA1 */
        submit_hash_hmac_sha1,
        /* [2] HMAC-SHA224 */
        submit_hash_hmac_sha224,
        /* [3] HMAC-SHA256 */
        submit_hash_hmac_sha256,
        /* [4] HMAC-SHA384 */
        submit_hash_hmac_sha384,
        /* [5] HMAC-SHA512 */
        submit_hash_hmac_sha512,
        /* [6] AES-XCBC */
        submit_hash_aes_xcbc,
        /* [7] HMAC-MD5 */
        submit_hash_hmac_md5,
        /* [8] NULL */
        submit_hash_null,
        /* [9] AES-GMAC */
        submit_hash_aes_gmac,
        /* [10] AES-CCM */
        submit_hash_aes_ccm,
        /* [11] AES-CMAC */
        submit_hash_aes_cmac,
        /* [12] SHA1 */
        submit_hash_sha1,
        /* [13] SHA224 */
        submit_hash_sha224,
        /* [14] SHA256 */
        submit_hash_sha256,
        /* [15] SHA384 */
        submit_hash_sha384,
        /* [16] SHA512 */
        submit_hash_sha512,
        /* [17] PON CRC BIP */
        submit_hash_pon_crc_bip,
        /* [18] ZUC EIA3 */
        submit_hash_zuc_eia3,
        /* [19] DOCSIS CRC32 */
        submit_hash_docsis_crc32,
        /* [20] SNOW3G UIA2 */
        submit_hash_snow3g_uia2,
        /* [21] KASUMI UIA1 */
        submit_hash_kasumi_uia1,
        /* [22] AES-GMAC-128 */
        submit_hash_aes_gmac_128,
        /* [23] AES-GMAC-192 */
        submit_hash_aes_gmac_192,
        /* [24] AES-GMAC-256 */
        submit_hash_aes_gmac_256,
        /* [25] AES-CMAC-256 */
        submit_hash_aes_cmac_256,
        /* [26] POLY1305 */
        submit_hash_poly1305,
        /* [27] CHACHA20-POLY1305 */
        submit_hash_chacha20_poly1305,
        /* [28] CHACHA20-POLY1305 SGL */
        submit_hash_chacha20_poly1305_sgl,
        /* [29] GCM SGL */
        submit_hash_gcm_sgl,
        /* [30] CRC32 ETHERNET FCS */
        submit_hash_crc32_ethernet_fcs,
        /* [31] CRC32 SCTP */
        submit_hash_crc32_sctp,
        /* [32] CRC32 WIMAX OFDMA DATA */
        submit_hash_crc32_wimax_ofdma,
        /* [33] CRC24 LTE A */
        submit_hash_crc24_lte_a,
        /* [34] CRC24 LTE B */
        submit_hash_crc24_lte_b,
        /* [35] CRC16 X25 */
        submit_hash_crc16_x25,
        /* [36] CRC16 FP DATA */
        submit_hash_crc16_fp_data,
        /* [37] CRC11 FP HEADER */
        submit_hash_crc11_fp_header,
        /* [38] CRC10 IUUP DATA */
        submit_hash_crc10_iuup_data,
        /* [39] CRC8 WIMAX OFDMA HCS */
        submit_hash_crc8_wimax_odma,
        /* [40] CRC7 FP HEADER */
        submit_hash_crc7_fp_header,
        /* [41] CRC6 IUUP HEADER */
        submit_hash_crc6_iuup_header,
        /* [42] GHASH */
        submit_hash_ghash,
        /* [43] SM3 */
        submit_hash_sm3,
        /* [44] HMAC-SM3 */
        submit_hash_hmac_sm3,
        /* [45] SM4-GCM */
        submit_hash_sm4_gcm,
        /* [46] SHA3-224 */
        submit_hash_sha3_224,
        /* [47] SHA3-256 */
        submit_hash_sha3_256,
        /* [48] SHA3-384 */
        submit_hash_sha3_384,
        /* [49] SHA3-512 */
        submit_hash_sha3_512,
        /* [50] SHAKE128 */
        submit_hash_shake128,
        /* [51] SHAKE256 */
        submit_hash_shake256,
        /* [52] AES-NIA5 */
        submit_hash_aes_nia5,
        /* [53] AES-NCA5 */
        submit_hash_aes_nca5,
        /* [54] ZUC-NIA6 */
        submit_hash_zuc_nia6,
        /* [55] ZUC-NCA6 */
        submit_hash_zuc_nca6,
        /* [56] SNOW5G NIA4 */
        submit_hash_snow5g_nia4,
        /* [57] SNOW5G NCA4 */
        submit_hash_snow5g_nca4,
        /* [58] HMAC-SHA3-224 */
        submit_hash_hmac_sha3_224,
        /* [59] HMAC-SHA3-256 */
        submit_hash_hmac_sha3_256,
        /* [60] HMAC-SHA3-384 */
        submit_hash_hmac_sha3_384,
        /* [61] HMAC-SHA3-512 */
        submit_hash_hmac_sha3_512,
        /* [62] AES-GMAC-128 VERIFY */
        submit_hash_aes_gmac_128_verify,
        /* [63] AES-GMAC-192 VERIFY */
        submit_hash_aes_gmac_192_verify,
        /* [64] AES-GMAC-256 VERIFY */
        submit_hash_aes_gmac_256_verify,
        /* [65] AES-CMAC VERIFY */
        submit_hash_aes_cmac_verify,
        /* [66] AES-CMAC-256 VERIFY */
        submit_hash_aes_cmac_256_verify,
        /* [67] AES-CCM VERIFY */
        submit_hash_aes_ccm_verify,
};

/* ========================================================================= */
/* Generate specialized hash flush functions and create a table */
/* ========================================================================= */

static IMB_JOB *
flush_hash_hmac_sha1(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_HMAC_SHA_1);
}

static IMB_JOB *
flush_hash_hmac_sha224(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_HMAC_SHA_224);
}

static IMB_JOB *
flush_hash_hmac_sha256(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_HMAC_SHA_256);
}

static IMB_JOB *
flush_hash_hmac_sha384(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_HMAC_SHA_384);
}

static IMB_JOB *
flush_hash_hmac_sha512(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_HMAC_SHA_512);
}

static IMB_JOB *
flush_hash_aes_xcbc(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_AES_XCBC);
}

static IMB_JOB *
flush_hash_hmac_md5(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_MD5);
}

static IMB_JOB *
flush_hash_null(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_NULL);
}

static IMB_JOB *
flush_hash_aes_gmac(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_AES_GMAC);
}

static IMB_JOB *
flush_hash_aes_ccm(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_AES_CCM);
}

static IMB_JOB *
flush_hash_aes_cmac(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_AES_CMAC);
}

static IMB_JOB *
flush_hash_sha1(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_SHA_1);
}

static IMB_JOB *
flush_hash_sha224(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_SHA_224);
}

static IMB_JOB *
flush_hash_sha256(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_SHA_256);
}

static IMB_JOB *
flush_hash_sha384(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_SHA_384);
}

static IMB_JOB *
flush_hash_sha512(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_SHA_512);
}

static IMB_JOB *
flush_hash_pon_crc_bip(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_PON_CRC_BIP);
}

static IMB_JOB *
flush_hash_zuc_eia3(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_ZUC_EIA3);
}

static IMB_JOB *
flush_hash_docsis_crc32(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_DOCSIS_CRC32);
}

static IMB_JOB *
flush_hash_snow3g_uia2(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_SNOW3G_UIA2);
}

static IMB_JOB *
flush_hash_kasumi_uia1(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_KASUMI_UIA1);
}

static IMB_JOB *
flush_hash_aes_gmac_128(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_AES_GMAC_128);
}

static IMB_JOB *
flush_hash_aes_gmac_192(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_AES_GMAC_192);
}

static IMB_JOB *
flush_hash_aes_gmac_256(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_AES_GMAC_256);
}

static IMB_JOB *
flush_hash_aes_cmac_256(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_AES_CMAC_256);
}

static IMB_JOB *
flush_hash_poly1305(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_POLY1305);
}

static IMB_JOB *
flush_hash_chacha20_poly1305(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_CHACHA20_POLY1305);
}

static IMB_JOB *
flush_hash_chacha20_poly1305_sgl(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_CHACHA20_POLY1305_SGL);
}

static IMB_JOB *
flush_hash_gcm_sgl(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_GCM_SGL);
}

static IMB_JOB *
flush_hash_crc32_ethernet_fcs(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_CRC32_ETHERNET_FCS);
}

static IMB_JOB *
flush_hash_crc32_sctp(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_CRC32_SCTP);
}

static IMB_JOB *
flush_hash_crc32_wimax_ofdma(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_CRC32_WIMAX_OFDMA_DATA);
}

static IMB_JOB *
flush_hash_crc24_lte_a(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_CRC24_LTE_A);
}

static IMB_JOB *
flush_hash_crc24_lte_b(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_CRC24_LTE_B);
}

static IMB_JOB *
flush_hash_crc16_x25(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_CRC16_X25);
}

static IMB_JOB *
flush_hash_crc16_fp_data(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_CRC16_FP_DATA);
}

static IMB_JOB *
flush_hash_crc11_fp_header(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_CRC11_FP_HEADER);
}

static IMB_JOB *
flush_hash_crc10_iuup_data(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_CRC10_IUUP_DATA);
}

static IMB_JOB *
flush_hash_crc8_wimax_odma(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_CRC8_WIMAX_OFDMA_HCS);
}

static IMB_JOB *
flush_hash_crc7_fp_header(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_CRC7_FP_HEADER);
}

static IMB_JOB *
flush_hash_crc6_iuup_header(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_CRC6_IUUP_HEADER);
}

static IMB_JOB *
flush_hash_ghash(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_GHASH);
}

static IMB_JOB *
flush_hash_sm3(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_SM3);
}

static IMB_JOB *
flush_hash_hmac_sm3(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_HMAC_SM3);
}

static IMB_JOB *
flush_hash_sm4_gcm(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_SM4_GCM);
}

static IMB_JOB *
flush_hash_sha3_224(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_SHA3_224);
}

static IMB_JOB *
flush_hash_sha3_256(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_SHA3_256);
}

static IMB_JOB *
flush_hash_sha3_384(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_SHA3_384);
}

static IMB_JOB *
flush_hash_sha3_512(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_SHA3_512);
}

static IMB_JOB *
flush_hash_shake128(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_SHAKE128);
}

static IMB_JOB *
flush_hash_shake256(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_SHAKE256);
}

static IMB_JOB *
flush_hash_aes_nia5(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_AES_NIA5);
}

static IMB_JOB *
flush_hash_aes_nca5(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_AES_NCA5);
}

static IMB_JOB *
flush_hash_zuc_nia6(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_ZUC_NIA6);
}

static IMB_JOB *
flush_hash_zuc_nca6(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_ZUC_NCA6);
}

/* SNOW5G-NIA4 */
static IMB_JOB *
flush_hash_snow5g_nia4(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_SNOW5G_NIA4);
}

static IMB_JOB *
flush_hash_snow5g_nca4(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_SNOW5G_NCA4);
}

static IMB_JOB *
flush_hash_hmac_sha3_224(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_HMAC_SHA3_224);
}

static IMB_JOB *
flush_hash_hmac_sha3_256(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_HMAC_SHA3_256);
}

static IMB_JOB *
flush_hash_hmac_sha3_384(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_HMAC_SHA3_384);
}

static IMB_JOB *
flush_hash_hmac_sha3_512(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_HMAC_SHA3_512);
}

static IMB_JOB *
flush_hash_aes_cmac_verify(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_AES_CMAC_VERIFY);
}

static IMB_JOB *
flush_hash_aes_cmac_256_verify(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_AES_CMAC_256_VERIFY);
}

static IMB_JOB *
flush_hash_aes_ccm_verify(IMB_MGR *state, IMB_JOB *job)
{
        return FLUSH_JOB_HASH_EX(state, job, IMB_AUTH_AES_CCM_VERIFY);
}

static const submit_flush_fn_t tab_flush_hash[] = {
        /* [0] invalid entry */
        NULL,
        /* [1] HMAC-SHA1 */
        flush_hash_hmac_sha1,
        /* [2] HMAC-SHA224 */
        flush_hash_hmac_sha224,
        /* [3] HMAC-SHA256 */
        flush_hash_hmac_sha256,
        /* [4] HMAC-SHA384 */
        flush_hash_hmac_sha384,
        /* [5] HMAC-SHA512 */
        flush_hash_hmac_sha512,
        /* [6] AES-XCBC */
        flush_hash_aes_xcbc,
        /* [7] HMAC-MD5 */
        flush_hash_hmac_md5,
        /* [8] NULL */
        flush_hash_null,
        /* [9] AES-GMAC */
        flush_hash_aes_gmac,
        /* [10] AES-CCM */
        flush_hash_aes_ccm,
        /* [11] AES-CMAC */
        flush_hash_aes_cmac,
        /* [12] SHA1 */
        flush_hash_sha1,
        /* [13] SHA224 */
        flush_hash_sha224,
        /* [14] SHA256 */
        flush_hash_sha256,
        /* [15] SHA384 */
        flush_hash_sha384,
        /* [16] SHA512 */
        flush_hash_sha512,
        /* [17] PON CRC BIP */
        flush_hash_pon_crc_bip,
        /* [18] ZUC EIA3 */
        flush_hash_zuc_eia3,
        /* [19] DOCSIS CRC32 */
        flush_hash_docsis_crc32,
        /* [20] SNOW3G UIA2 */
        flush_hash_snow3g_uia2,
        /* [21] KASUMI UIA1 */
        flush_hash_kasumi_uia1,
        /* [22] AES-GMAC-128 */
        flush_hash_aes_gmac_128,
        /* [23] AES-GMAC-192 */
        flush_hash_aes_gmac_192,
        /* [24] AES-GMAC-256 */
        flush_hash_aes_gmac_256,
        /* [25] AES-CMAC-256 */
        flush_hash_aes_cmac_256,
        /* [26] POLY1305 */
        flush_hash_poly1305,
        /* [27] CHACHA20-POLY1305 */
        flush_hash_chacha20_poly1305,
        /* [28] CHACHA20-POLY1305 SGL */
        flush_hash_chacha20_poly1305_sgl,
        /* [29] GCM SGL */
        flush_hash_gcm_sgl,
        /* [30] CRC32 ETHERNET FCS */
        flush_hash_crc32_ethernet_fcs,
        /* [31] CRC32 SCTP */
        flush_hash_crc32_sctp,
        /* [32] CRC32 WIMAX OFDMA DATA */
        flush_hash_crc32_wimax_ofdma,
        /* [33] CRC24 LTE A */
        flush_hash_crc24_lte_a,
        /* [34] CRC24 LTE B */
        flush_hash_crc24_lte_b,
        /* [35] CRC16 X25 */
        flush_hash_crc16_x25,
        /* [36] CRC16 FP DATA */
        flush_hash_crc16_fp_data,
        /* [37] CRC11 FP HEADER */
        flush_hash_crc11_fp_header,
        /* [38] CRC10 IUUP DATA */
        flush_hash_crc10_iuup_data,
        /* [39] CRC8 WIMAX OFDMA HCS */
        flush_hash_crc8_wimax_odma,
        /* [40] CRC7 FP HEADER */
        flush_hash_crc7_fp_header,
        /* [41] CRC6 IUUP HEADER */
        flush_hash_crc6_iuup_header,
        /* [42] GHASH */
        flush_hash_ghash,
        /* [43] SM3 */
        flush_hash_sm3,
        /* [44] HMAC-SM3 */
        flush_hash_hmac_sm3,
        /* [45] SM4-GCM */
        flush_hash_sm4_gcm,
        /* [46] SHA3-224 */
        flush_hash_sha3_224,
        /* [47] SHA3-256 */
        flush_hash_sha3_256,
        /* [48] SHA3-384 */
        flush_hash_sha3_384,
        /* [49] SHA3-512 */
        flush_hash_sha3_512,
        /* [50] SHAKE128 */
        flush_hash_shake128,
        /* [51] SHAKE256 */
        flush_hash_shake256,
        /* [52] AES-NIA5 */
        flush_hash_aes_nia5,
        /* [53] AES-NCA5 */
        flush_hash_aes_nca5,
        /* [54] ZUC-NIA6 */
        flush_hash_zuc_nia6,
        /* [55] ZUC-NCA6 */
        flush_hash_zuc_nca6,
        /* [56] SNOW5G-NIA4 */
        flush_hash_snow5g_nia4,
        /* [57] SNOW5G-NCA4 */
        flush_hash_snow5g_nca4,
        /* [58] HMAC-SHA3-224 */
        flush_hash_hmac_sha3_224,
        /* [59] HMAC-SHA3-256 */
        flush_hash_hmac_sha3_256,
        /* [60] HMAC-SHA3-384 */
        flush_hash_hmac_sha3_384,
        /* [61] HMAC-SHA3-512 */
        flush_hash_hmac_sha3_512,
        /* [62] AES-GMAC-128 VERIFY */
        flush_hash_aes_gmac_128,
        /* [63] AES-GMAC-192 VERIFY */
        flush_hash_aes_gmac_192,
        /* [64] AES-GMAC-256 VERIFY */
        flush_hash_aes_gmac_256,
        /* [65] AES-CMAC VERIFY */
        flush_hash_aes_cmac_verify,
        /* [66] AES-CMAC-256 VERIFY */
        flush_hash_aes_cmac_256_verify,
        /* [67] AES-CCM VERIFY */
        flush_hash_aes_ccm_verify,
};

__forceinline IMB_JOB *
SUBMIT_JOB_HASH(IMB_MGR *state, IMB_JOB *job)
{
        return tab_submit_hash[job->hash_alg](state, job);
}

__forceinline IMB_JOB *
FLUSH_JOB_HASH(IMB_MGR *state, IMB_JOB *job)
{
        return tab_flush_hash[job->hash_alg](state, job);
}

/* ========================================================================= */
/* Job submit & flush functions */
/* ========================================================================= */

__forceinline unsigned
calc_cipher_tab_index(const IMB_JOB *job)
{
        /*
         * See include/mb_mgr_job_api.h for cipher table organization
         * - cipher_mode x 4, four key sizes per cipher mode
         * - map key_len_in_bytes into 0, 1, 2 & 3 index values
         * - encrypt_direction_bit x (ENCRYPT_DECRYPT_GAP x 4)
         */
        return (job->cipher_mode << 2) + (((job->key_len_in_bytes - 1) >> 3) & 3) +
               ((job->cipher_direction & IMB_DIR_ENCRYPT) << 7);
}

__forceinline IMB_JOB *
SUBMIT_JOB_CIPHER(IMB_MGR *state, IMB_JOB *job)
{
        const unsigned idx = calc_cipher_tab_index(job);

        IMB_ASSERT(ENCRYPT_DECRYPT_GAP >= IMB_CIPHER_NUM);

        return tab_submit_cipher[idx](state, job);
}

__forceinline IMB_JOB *
FLUSH_JOB_CIPHER(IMB_MGR *state, IMB_JOB *job)
{
        const unsigned idx = calc_cipher_tab_index(job);

        return tab_flush_cipher[idx](state, job);
}

/* submit a half-completed job, based on the status */
__forceinline IMB_JOB *
RESUBMIT_JOB(IMB_MGR *state, IMB_JOB *job)
{
        while (job != NULL && job->status < IMB_STATUS_COMPLETED) {
                if (job->status == IMB_STATUS_COMPLETED_AUTH)
                        job = SUBMIT_JOB_CIPHER(state, job);
                else /* assumed job->status = IMB_STATUS_COMPLETED_CIPHER */
                        job = SUBMIT_JOB_HASH(state, job);
        }

        return job;
}

__forceinline IMB_JOB *
submit_new_job(IMB_MGR *state, IMB_JOB *job)
{
        if (job->cipher_mode == IMB_CIPHER_GCM)
                return SUBMIT_JOB_CIPHER(state, job);

        if (job->chain_order == IMB_ORDER_CIPHER_HASH)
                job = SUBMIT_JOB_CIPHER(state, job);
        else
                job = SUBMIT_JOB_HASH(state, job);

        job = RESUBMIT_JOB(state, job);
        return job;
}

__forceinline uint32_t
complete_job(IMB_MGR *state, IMB_JOB *job)
{
        uint32_t completed_jobs = 0;

        /**
         * complete as many jobs as necessary
         * until specified 'job' has completed
         */
        if (job->chain_order == IMB_ORDER_CIPHER_HASH) {
                /* while() loop optimized for cipher_hash order */
                while (job->status < IMB_STATUS_COMPLETED) {
                        IMB_JOB *tmp = FLUSH_JOB_CIPHER(state, job);

                        if (tmp == NULL)
                                tmp = FLUSH_JOB_HASH(state, job);

                        (void) RESUBMIT_JOB(state, tmp);
                        completed_jobs++;
                }
        } else {
                /* while() loop optimized for hash_cipher order */
                while (job->status < IMB_STATUS_COMPLETED) {
                        IMB_JOB *tmp = FLUSH_JOB_HASH(state, job);

                        if (tmp == NULL)
                                tmp = FLUSH_JOB_CIPHER(state, job);

                        (void) RESUBMIT_JOB(state, tmp);
                        completed_jobs++;
                }
        }

        return completed_jobs;
}

__forceinline IMB_JOB *
submit_job_and_check(IMB_MGR *state, const int run_check)
{
        IMB_JOB *job = NULL;

        /* reset error status */
        imb_set_errno(state, 0);

        if (run_check) {
                if (state == NULL) {
                        imb_set_errno(NULL, IMB_ERR_NULL_MBMGR);
                        return NULL;
                }
        }

        job = JOBS(state, state->next_job);

        if (run_check) {
                if (is_job_invalid(state, job, job->cipher_mode, job->hash_alg,
                                   job->cipher_direction, job->key_len_in_bytes)) {
                        job->status = IMB_STATUS_INVALID_ARGS;
                } else {
                        job->status = IMB_STATUS_BEING_PROCESSED;
                        /* mark job secrets before handing over for processing */
                        imb_ct_job_classify(job);
                        job = submit_new_job(state, job);
                }
        } else {
                job->status = IMB_STATUS_BEING_PROCESSED;
                /* mark job secrets before handing over for processing */
                imb_ct_job_classify(job);
                job = submit_new_job(state, job);
        }

        if (state->earliest_job < 0) {
                /* state was previously empty */
                if (job == NULL)
                        state->earliest_job = state->next_job;
                ADV_JOBS(&state->next_job);
                goto exit;
        }

        ADV_JOBS(&state->next_job);

        if (state->earliest_job == state->next_job) {
                /* Full */
                job = JOBS(state, state->earliest_job);
                (void) complete_job(state, job);
                ADV_JOBS(&state->earliest_job);
                goto exit;
        }

        /* not full */
        job = JOBS(state, state->earliest_job);
        if (job->status < IMB_STATUS_COMPLETED) {
                job = NULL;
                goto exit;
        }

        ADV_JOBS(&state->earliest_job);
exit:
        /* release public outputs of the completed job (no-op if job is NULL) */
        imb_ct_job_declassify(job);

        return job;
}

IMB_JOB *
SUBMIT_JOB(IMB_MGR *state)
{
        return submit_job_and_check(state, 1);
}

IMB_JOB *
SUBMIT_JOB_NOCHECK(IMB_MGR *state)
{
        return submit_job_and_check(state, 0);
}

IMB_JOB *
FLUSH_JOB(IMB_MGR *state)
{
        /* reset error status */
        imb_set_errno(state, 0);

#ifdef SAFE_PARAM
        if (state == NULL) {
                imb_set_errno(NULL, IMB_ERR_NULL_MBMGR);
                return NULL;
        }
#endif
        IMB_JOB *job;

        if (state->earliest_job < 0)
                return NULL; /* empty */

        job = JOBS(state, state->earliest_job);
        (void) complete_job(state, job);

        ADV_JOBS(&state->earliest_job);

        if (state->earliest_job == state->next_job)
                state->earliest_job = -1; /* becomes empty */

        /* release public outputs of the completed job */
        imb_ct_job_declassify(job);

        return job;
}

/* ========================================================================= */
/* Async burst job submit & flush functions */
/* ========================================================================= */

__forceinline void
set_cipher_suite_id(IMB_JOB *job, uint32_t id[2])
{
        const unsigned c_idx = calc_cipher_tab_index(job);
        const unsigned h_idx = (unsigned) job->hash_alg;

        id[0] = c_idx;
        id[1] = h_idx;
}

__forceinline IMB_JOB *
CALL_SUBMIT_CIPHER(IMB_MGR *state, IMB_JOB *job)
{
        const unsigned c_idx = job->suite_id[0];

        return tab_submit_cipher[c_idx](state, job);
}

__forceinline IMB_JOB *
CALL_FLUSH_CIPHER(IMB_MGR *state, IMB_JOB *job)
{
        const unsigned c_idx = job->suite_id[0];

        return tab_flush_cipher[c_idx](state, job);
}

__forceinline IMB_JOB *
CALL_SUBMIT_HASH(IMB_MGR *state, IMB_JOB *job)
{
        const unsigned h_idx = job->suite_id[1];

        return tab_submit_hash[h_idx](state, job);
}

__forceinline IMB_JOB *
CALL_FLUSH_HASH(IMB_MGR *state, IMB_JOB *job)
{
        const unsigned h_idx = job->suite_id[1];

        return tab_flush_hash[h_idx](state, job);
}

IMB_DLL_EXPORT void
SET_SUITE_ID_FN(IMB_MGR *state, IMB_JOB *job)
{
        (void) state;
        set_cipher_suite_id(job, job->suite_id);
}

__forceinline IMB_JOB *
RESUBMIT_BURST_JOB(IMB_MGR *state, IMB_JOB *job)
{
        while (job != NULL && job->status < IMB_STATUS_COMPLETED) {
                if (job->status == IMB_STATUS_COMPLETED_AUTH)
                        job = CALL_SUBMIT_CIPHER(state, job);
                else /* assumed job->status = IMB_STATUS_COMPLETED_CIPHER */
                        job = CALL_SUBMIT_HASH(state, job);
        }

        return job;
}

__forceinline IMB_JOB *
submit_new_burst_job(IMB_MGR *state, IMB_JOB *job)
{
        if (job->cipher_mode == IMB_CIPHER_GCM)
                return CALL_SUBMIT_CIPHER(state, job);

        if (job->chain_order == IMB_ORDER_CIPHER_HASH)
                job = CALL_SUBMIT_CIPHER(state, job);
        else
                job = CALL_SUBMIT_HASH(state, job);

        job = RESUBMIT_BURST_JOB(state, job);
        return job;
}

__forceinline uint32_t
complete_burst_job(IMB_MGR *state, IMB_JOB *job)
{
        uint32_t completed_jobs = 0;

        /**
         * complete as many jobs as necessary
         * until specified 'job' has completed
         */
        if (job->chain_order == IMB_ORDER_CIPHER_HASH) {
                /* while() loop optimized for cipher_hash order */
                while (job->status < IMB_STATUS_COMPLETED) {
                        IMB_JOB *tmp = CALL_FLUSH_CIPHER(state, job);

                        if (tmp == NULL)
                                tmp = CALL_FLUSH_HASH(state, job);

                        (void) RESUBMIT_BURST_JOB(state, tmp);
                        completed_jobs++;
                }
        } else {
                /* while() loop optimized for hash_cipher order */
                while (job->status < IMB_STATUS_COMPLETED) {
                        IMB_JOB *tmp = CALL_FLUSH_HASH(state, job);

                        if (tmp == NULL)
                                tmp = CALL_FLUSH_CIPHER(state, job);

                        (void) RESUBMIT_BURST_JOB(state, tmp);
                        completed_jobs++;
                }
        }

        return completed_jobs;
}

/* ========================================================================= */
/* ========================================================================= */

uint32_t
QUEUE_SIZE(IMB_MGR *state)
{
        /* reset error status */
        imb_set_errno(state, 0);

#ifdef SAFE_PARAM
        if (state == NULL) {
                imb_set_errno(NULL, IMB_ERR_NULL_MBMGR);
                return 0;
        }
#endif
        return queue_sz(state);
}

IMB_JOB *
GET_COMPLETED_JOB(IMB_MGR *state)
{
        /* reset error status */
        imb_set_errno(state, 0);

#ifdef SAFE_PARAM
        if (state == NULL) {
                imb_set_errno(NULL, IMB_ERR_NULL_MBMGR);
                return NULL;
        }
#endif
        IMB_JOB *job;

        if (state->earliest_job < 0)
                return NULL;

        job = JOBS(state, state->earliest_job);
        if (job->status < IMB_STATUS_COMPLETED)
                return NULL;

        ADV_JOBS(&state->earliest_job);

        if (state->earliest_job == state->next_job)
                state->earliest_job = -1;

        /* release public outputs of the completed job */
        imb_ct_job_declassify(job);

        return job;
}

IMB_JOB *
GET_NEXT_JOB(IMB_MGR *state)
{
        /* reset error status */
        imb_set_errno(state, 0);

#ifdef SAFE_PARAM
        if (state == NULL) {
                imb_set_errno(NULL, IMB_ERR_NULL_MBMGR);
                return NULL;
        }
#endif

        return JOBS(state, state->next_job);
}

#endif /* MB_MGR_JOB_API_H */
