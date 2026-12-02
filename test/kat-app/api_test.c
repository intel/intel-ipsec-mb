/*****************************************************************************
 Copyright (c) 2018-2026, Intel Corporation

 SPDX-License-Identifier: BSD-3-Clause
*****************************************************************************/

#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <intel-ipsec-mb.h>
#include "gcm_ctr_vectors_test.h"
#include "utils.h"
/* FIPS 204 internal interface - exported for kat-app/acvp-app testing only */
#include <ml_dsa/ml_dsa_internal_api.h>

#ifdef _WIN32
#define __func__ __FUNCTION__
#endif

int
api_test(struct IMB_MGR *mb_mgr);

enum {
        TEST_UNEXPECTED_JOB = 1,
        TEST_INVALID_JOB,
        TEST_INVALID_BURST,
        TEST_AUTH_SRC_NULL = 100,
        TEST_AUTH_AUTH_TAG_OUTPUT_NULL,
        TEST_AUTH_TAG_OUTPUT_LEN_ZERO,
        TEST_AUTH_MSG_LEN_ZERO,
        TEST_AUTH_MSG_LEN_GT_MAX,
        TEST_AUTH_IV_LEN,
        TEST_AUTH_NULL_HMAC_OPAD,
        TEST_AUTH_NULL_HMAC_IPAD,
        TEST_AUTH_NULL_XCBC_K1_EXP,
        TEST_AUTH_NULL_XCBC_K2,
        TEST_AUTH_NULL_XCBC_K3,
        TEST_AUTH_NULL_GHASH_KEY,
        TEST_AUTH_NULL_GHASH_INIT_TAG,
        TEST_AUTH_NULL_GMAC_KEY,
        TEST_AUTH_NULL_GMAC_IV,
        TEST_AUTH_GMAC_IV_LEN,
        TEST_CIPH_SRC_NULL = 200,
        TEST_CIPH_DST_NULL,
        TEST_CIPH_IV_NULL,
        TEST_CIPH_ENC_KEY_NULL,
        TEST_CIPH_DEC_KEY_NULL,
        TEST_CIPH_MSG_LEN_ZERO,
        TEST_CIPH_MSG_LEN_GT_MAX,
        TEST_CIPH_NEXT_IV_NULL,
        TEST_CIPH_IV_LEN,
        TEST_CIPH_DIR,
        TEST_INVALID_PON_PLI = 300,
};

static void
print_progress(void)
{
        if (!quiet_mode)
                printf(".");
}

/*
 * @brief Performs JOB API behavior tests
 */
static int
test_job_api(struct IMB_MGR *mb_mgr)
{
        struct IMB_JOB *job, *job_next;
        int err;

        printf("JOB API behavior test:\n");

        /* ======== test 1 */
        job = IMB_GET_NEXT_JOB(mb_mgr);
        if (job == NULL) {
                printf("%s: test %d, unexpected job = NULL\n", __func__, TEST_UNEXPECTED_JOB);
                return 1;
        }
        print_progress();
        err = imb_get_errno(mb_mgr);
        if (err != 0) {
                printf("%s: test %d, unexpected error: %s\n", __func__, TEST_UNEXPECTED_JOB,
                       imb_get_strerror(err));
                return 1;
        }
        print_progress();

        /* ======== test 2 : invalid cipher and mac */
        memset(job, 0, sizeof(*job));
        job_next = IMB_SUBMIT_JOB(mb_mgr);
        if (job != job_next) {
                /* Invalid job should be returned straight away */
                printf("%s: test %d, unexpected job != job_next\n", __func__, TEST_INVALID_JOB);
                return 1;
        }
        print_progress();
        err = imb_get_errno(mb_mgr);
        if (err == 0) {
                printf("%s: test %d, unexpected error: %s\n", __func__, TEST_INVALID_JOB,
                       imb_get_strerror(err));
                return 1;
        }
        print_progress();

        if (job_next->status != IMB_STATUS_INVALID_ARGS) {
                /* Invalid job is returned, and status should be INVALID_ARGS */
                printf("%s: test %d, unexpected job->status != "
                       "IMB_STATUS_INVALID_ARGS\n",
                       __func__, TEST_INVALID_JOB);
                return 1;
        }
        print_progress();

        job_next = IMB_GET_NEXT_JOB(mb_mgr);
        if (job == job_next) {
                /* get next job should point to a new job slot */
                printf("%s: test %d, unexpected job == get_next_job()\n", __func__,
                       TEST_INVALID_JOB);
                return 1;
        }
        print_progress();
        err = imb_get_errno(mb_mgr);
        if (err != 0) {
                printf("%s: test %d, unexpected error: %s\n", __func__, TEST_INVALID_JOB,
                       imb_get_strerror(err));
                return 1;
        }
        print_progress();

        job = IMB_GET_COMPLETED_JOB(mb_mgr);
        if (job) {
                /* there should not be any completed jobs left */
                printf("%s: test %d, unexpected completed job\n", __func__, TEST_INVALID_JOB);
                return 1;
        }
        print_progress();
        err = imb_get_errno(mb_mgr);
        if (err != 0) {
                printf("%s: test %d, unexpected error: %s\n", __func__, TEST_INVALID_JOB,
                       imb_get_strerror(err));
                return 1;
        }
        print_progress();

        /* clean up */
        while (IMB_FLUSH_JOB(mb_mgr) != NULL)
                ;

        if (!quiet_mode)
                printf("\n");
        return 0;
}

/*
 * @brief Fills in job structure with valid settings
 */
static void
fill_in_job(struct IMB_JOB *job, const IMB_CIPHER_MODE cipher_mode,
            const IMB_CIPHER_DIRECTION cipher_direction, const IMB_HASH_ALG hash_alg,
            const IMB_CHAIN_ORDER chain_order, struct chacha20_poly1305_context_data *chacha_ctx,
            struct gcm_context_data *gcm_ctx)
{
        const uint64_t tag_len_tab[] = {
                0,  /* INVALID selection */
                12, /* IMB_AUTH_HMAC_SHA_1 */
                14, /* IMB_AUTH_HMAC_SHA_224 */
                16, /* IMB_AUTH_HMAC_SHA_256 */
                24, /* IMB_AUTH_HMAC_SHA_384 */
                32, /* IMB_AUTH_HMAC_SHA_512 */
                12, /* IMB_AUTH_AES_XCBC */
                12, /* IMB_AUTH_MD5 */
                0,  /* IMB_AUTH_NULL */
                16, /* IMB_AUTH_AES_GMAC */
                16, /* IMB_AUTH_AES_CCM */
                16, /* IMB_AUTH_AES_CMAC */
                20, /* IMB_AUTH_SHA_1 */
                28, /* IMB_AUTH_SHA_224 */
                32, /* IMB_AUTH_SHA_256 */
                48, /* IMB_AUTH_SHA_384 */
                64, /* IMB_AUTH_SHA_512 */
                8,  /* IMB_AUTH_PON_CRC_BIP */
                4,  /* IMB_AUTH_ZUC_EIA3 */
                4,  /* IMB_AUTH_DOCSIS_CRC32 */
                4,  /* IMB_AUTH_SNOW3G_UIA2 */
                4,  /* IMB_AUTH_KASUMI_UIA1 */
                16, /* IMB_AUTH_AES_GMAC_128 */
                16, /* IMB_AUTH_AES_GMAC_192 */
                16, /* IMB_AUTH_AES_GMAC_256 */
                16, /* IMB_AUTH_AES_CMAC_256 */
                16, /* IMB_AUTH_POLY1305 */
                16, /* IMB_AUTH_CHACHA20_POLY1305 */
                16, /* IMB_AUTH_CHACHA20_POLY1305_SGL */
                16, /* IMB_AUTH_AES_GCM_SGL */
                4,  /* IMB_AUTH_CRC32_ETHERNET_FCS */
                4,  /* IMB_AUTH_CRC32_SCTP */
                4,  /* IMB_AUTH_CRC32_WIMAX_OFDMA_DATA */
                4,  /* IMB_AUTH_CRC24_LTE_A */
                4,  /* IMB_AUTH_CRC24_LTE_B */
                4,  /* IMB_AUTH_CRC16_X25 */
                4,  /* IMB_AUTH_CRC16_FP_DATA */
                4,  /* IMB_AUTH_CRC11_FP_HEADER */
                4,  /* IMB_AUTH_CRC10_IUUP_DATA */
                4,  /* IMB_AUTH_CRC8_WIMAX_OFDMA_HCS */
                4,  /* IMB_AUTH_CRC7_FP_HEADER */
                4,  /* IMB_AUTH_CRC6_IUUP_HEADER */
                16, /* IMB_AUTH_GHASH */
                32, /* IMB_AUTH_SM3 */
                32, /* IMB_AUTH_HMAC_SM3 */
                16, /* IMB_AUTH_SM4_GCM */
                28, /* IMB_AUTH_SHA3_224 */
                32, /* IMB_AUTH_SHA3_256 */
                48, /* IMB_AUTH_SHA3_384 */
                64, /* IMB_AUTH_SHA3_512 */
                0,  /* IMB_AUTH_SHAKE128 - skipped */
                0,  /* IMB_AUTH_SHAKE256 - skipped */
                4,  /* IMB_AUTH_AES_NIA5 */
                4,  /* IMB_AUTH_AES_NCA5 */
                4,  /* IMB_AUTH_ZUC_NIA6 */
                4,  /* IMB_AUTH_ZUC_NCA6 */
                4,  /* IMB_AUTH_SNOW5G_NIA4 */
                4,  /* IMB_AUTH_SNOW5G_NCA4 */
                28, /* IMB_AUTH_HMAC_SHA3_224 */
                32, /* IMB_AUTH_HMAC_SHA3_256 */
                48, /* IMB_AUTH_HMAC_SHA3_384 */
                64, /* IMB_AUTH_HMAC_SHA3_512 */
                16, /* IMB_AUTH_AES_GMAC_128_VERIFY */
                16, /* IMB_AUTH_AES_GMAC_192_VERIFY */
                16, /* IMB_AUTH_AES_GMAC_256_VERIFY */
                16, /* IMB_AUTH_AES_CMAC_VERIFY */
                16, /* IMB_AUTH_AES_CMAC_256_VERIFY */
                16, /* IMB_AUTH_AES_CCM_VERIFY */
        };
        static DECLARE_ALIGNED(uint8_t dust_bin[2048], 64);
        static DECLARE_ALIGNED(uint8_t key_bin[2048], 64);
        static DECLARE_ALIGNED(uint8_t iv_bin[2048], 64);
        static void *ks_ptrs[3];
        const uint64_t msg_len_to_cipher = 32;
        const uint64_t msg_len_to_hash = 48;

        if (job == NULL)
                return;

        /*
         * Some algs use src data for checks e.g. PON PLI check
         * Fill buffer with invalid data
         */
        memset(dust_bin, 0xff, sizeof(dust_bin));
        memset(key_bin, 0xff, sizeof(key_bin));
        memset(iv_bin, 0xff, sizeof(iv_bin));

        memset(job, 0, sizeof(*job));
        job->chain_order = chain_order;
        job->hash_alg = hash_alg;
        job->cipher_mode = cipher_mode;
        job->cipher_direction = cipher_direction;
        job->src = dust_bin;
        job->dst = dust_bin;
        job->enc_keys = key_bin;
        job->dec_keys = key_bin;
        job->iv = iv_bin;
        job->msg_len_to_cipher_in_bytes = msg_len_to_cipher;

        job->auth_tag_output = dust_bin;
        job->msg_len_to_hash_in_bytes = msg_len_to_hash;
        job->auth_tag_output_len_in_bytes = tag_len_tab[job->hash_alg];

        switch (job->cipher_mode) {
        case IMB_CIPHER_SM4_CBC:
        case IMB_CIPHER_SM4_CNTR:
        case IMB_CIPHER_CBC:
                job->key_len_in_bytes = UINT64_C(16);
                job->iv_len_in_bytes = UINT64_C(16);
                break;
        case IMB_CIPHER_CNTR:
                job->key_len_in_bytes = UINT64_C(16);
                job->iv_len_in_bytes = UINT64_C(16);
                break;
        case IMB_CIPHER_NULL:
                break;
        case IMB_CIPHER_DOCSIS_SEC_BPI:
                /* it has to be set regardless of direction (AES-CFB) */
                job->key_len_in_bytes = UINT64_C(16);
                job->iv_len_in_bytes = UINT64_C(16);
                break;
        case IMB_CIPHER_GCM:
        case IMB_CIPHER_GCM_VERIFY:
                job->hash_alg = IMB_AUTH_AES_GMAC;
                job->key_len_in_bytes = UINT64_C(16);
                job->iv_len_in_bytes = UINT64_C(12);
                break;
        case IMB_CIPHER_AES_NCA5:
                job->hash_alg = IMB_AUTH_AES_NCA5;
                job->key_len_in_bytes = UINT64_C(32);
                job->iv_len_in_bytes = UINT64_C(16);
                break;
        case IMB_CIPHER_ZUC_NCA6:
                job->hash_alg = IMB_AUTH_ZUC_NCA6;
                job->key_len_in_bytes = UINT64_C(32);
                job->iv_len_in_bytes = UINT64_C(16);
                break;
        case IMB_CIPHER_SNOW5G_NCA4:
                job->hash_alg = IMB_AUTH_SNOW5G_NCA4;
                job->key_len_in_bytes = UINT64_C(32);
                job->iv_len_in_bytes = UINT64_C(16);
                break;
        case IMB_CIPHER_SM4_GCM:
                job->hash_alg = IMB_AUTH_SM4_GCM;
                job->key_len_in_bytes = UINT64_C(16);
                job->iv_len_in_bytes = UINT64_C(12);
                break;
        case IMB_CIPHER_DES:
                job->key_len_in_bytes = UINT64_C(8);
                job->iv_len_in_bytes = UINT64_C(8);
                break;
        case IMB_CIPHER_DOCSIS_DES:
                job->key_len_in_bytes = UINT64_C(8);
                job->iv_len_in_bytes = UINT64_C(8);
                break;
        case IMB_CIPHER_CCM:
                /* AES-CTR and CBC-MAC use only encryption keys */
                job->key_len_in_bytes = UINT64_C(16);
                job->iv_len_in_bytes = UINT64_C(13);
                break;
        case IMB_CIPHER_DES3:
                job->key_len_in_bytes = UINT64_C(24);
                job->iv_len_in_bytes = UINT64_C(8);
                ks_ptrs[0] = dust_bin;
                ks_ptrs[1] = dust_bin;
                ks_ptrs[2] = dust_bin;
                job->enc_keys = ks_ptrs;
                job->dec_keys = ks_ptrs;
                break;
        case IMB_CIPHER_PON_AES_CNTR:
                job->dst = dust_bin + 8;
                job->hash_alg = IMB_AUTH_PON_CRC_BIP;
                job->key_len_in_bytes = 16;
                job->iv_len_in_bytes = 16;

                /* create XGEM header template */
                const uint64_t pli = (msg_len_to_cipher << 2) & 0xffff;
                uint64_t *ptr64 = (uint64_t *) dust_bin;

                ptr64[0] = ((pli >> 8) & 0xff) | ((pli & 0xff) << 8);
                break;
        case IMB_CIPHER_ECB:
        case IMB_CIPHER_SM4_ECB:
                job->key_len_in_bytes = UINT64_C(16);
                break;
        case IMB_CIPHER_ZUC_NEA6:
                job->key_len_in_bytes = UINT64_C(32);
                job->iv_len_in_bytes = 16;
                break;
        case IMB_CIPHER_ZUC_EEA3:
                job->key_len_in_bytes = UINT64_C(16);
                job->iv_len_in_bytes = 16;
                break;
        case IMB_CIPHER_SNOW3G_UEA2:
                job->key_len_in_bytes = UINT64_C(16);
                job->iv_len_in_bytes = 16;
                break;
        case IMB_CIPHER_KASUMI_UEA1:
                job->key_len_in_bytes = UINT64_C(16);
                job->iv_len_in_bytes = 8;
                break;
        case IMB_CIPHER_CHACHA20:
                job->key_len_in_bytes = UINT64_C(32);
                job->iv_len_in_bytes = 12;
                break;
        case IMB_CIPHER_CHACHA20_POLY1305:
                job->hash_alg = IMB_AUTH_CHACHA20_POLY1305;
                job->key_len_in_bytes = UINT64_C(32);
                job->iv_len_in_bytes = 12;
                break;
        case IMB_CIPHER_CHACHA20_POLY1305_SGL:
                job->hash_alg = IMB_AUTH_CHACHA20_POLY1305_SGL;
                job->key_len_in_bytes = UINT64_C(32);
                job->iv_len_in_bytes = 12;
                job->sgl_state = IMB_SGL_UPDATE;
                break;
        case IMB_CIPHER_SNOW5G_NEA4:
        case IMB_CIPHER_AES_NEA5:
                job->hash_alg = IMB_AUTH_NULL;
                job->key_len_in_bytes = UINT64_C(32);
                job->iv_len_in_bytes = 16;
                break;
        case IMB_CIPHER_GCM_SGL:
                job->hash_alg = IMB_AUTH_GCM_SGL;
                job->key_len_in_bytes = UINT64_C(16);
                job->iv_len_in_bytes = UINT64_C(12);
                job->sgl_state = IMB_SGL_UPDATE;
                break;
        case IMB_CIPHER_CFB:
                job->key_len_in_bytes = UINT64_C(16);
                job->iv_len_in_bytes = UINT64_C(16);
                break;
        default:
                break;
        }

        switch (job->hash_alg) {
        case IMB_AUTH_HMAC_SHA_1:
        case IMB_AUTH_HMAC_SHA_224:
        case IMB_AUTH_HMAC_SHA_256:
        case IMB_AUTH_HMAC_SHA_384:
        case IMB_AUTH_HMAC_SHA_512:
        case IMB_AUTH_HMAC_SM3:
        case IMB_AUTH_HMAC_SHA3_224:
        case IMB_AUTH_HMAC_SHA3_256:
        case IMB_AUTH_HMAC_SHA3_384:
        case IMB_AUTH_HMAC_SHA3_512:
        case IMB_AUTH_MD5:
                job->u.HMAC._hashed_auth_key_xor_ipad = dust_bin;
                job->u.HMAC._hashed_auth_key_xor_opad = dust_bin;
                break;
        case IMB_AUTH_SHA_1:
        case IMB_AUTH_SHA_224:
        case IMB_AUTH_SHA_256:
        case IMB_AUTH_SHA_384:
        case IMB_AUTH_SHA_512:
        case IMB_AUTH_CRC32_ETHERNET_FCS:
        case IMB_AUTH_CRC32_SCTP:
        case IMB_AUTH_CRC32_WIMAX_OFDMA_DATA:
        case IMB_AUTH_CRC24_LTE_A:
        case IMB_AUTH_CRC24_LTE_B:
        case IMB_AUTH_CRC16_X25:
        case IMB_AUTH_CRC16_FP_DATA:
        case IMB_AUTH_CRC11_FP_HEADER:
        case IMB_AUTH_CRC10_IUUP_DATA:
        case IMB_AUTH_CRC8_WIMAX_OFDMA_HCS:
        case IMB_AUTH_CRC7_FP_HEADER:
        case IMB_AUTH_CRC6_IUUP_HEADER:
        case IMB_AUTH_NULL:
                break;
        case IMB_AUTH_AES_XCBC:
                job->u.XCBC._k1_expanded = (const uint32_t *) dust_bin;
                job->u.XCBC._k2 = dust_bin;
                job->u.XCBC._k3 = dust_bin;
                break;
        case IMB_AUTH_AES_GMAC:
                job->u.GCM.aad = dust_bin;
                job->u.GCM.aad_len_in_bytes = 16;
                /* set required cipher mode fields */
                job->cipher_mode = IMB_CIPHER_GCM;
                job->key_len_in_bytes = UINT64_C(16);
                job->iv_len_in_bytes = UINT64_C(12);
                break;
        case IMB_AUTH_AES_NCA5:
        case IMB_AUTH_ZUC_NCA6:
                job->u.NCA.aad = dust_bin;
                job->u.NCA.aad_len_in_bytes = 16;
                break;
        case IMB_AUTH_AES_CCM:
        case IMB_AUTH_AES_CCM_VERIFY:
                job->u.CCM.aad = dust_bin;
                job->u.CCM.aad_len_in_bytes = 16;
                job->hash_start_src_offset_in_bytes = job->cipher_start_src_offset_in_bytes;
                job->msg_len_to_hash_in_bytes = msg_len_to_cipher;
                /* set required cipher mode fields */
                job->cipher_mode = IMB_CIPHER_CCM;
                job->key_len_in_bytes = UINT64_C(16);
                job->iv_len_in_bytes = UINT64_C(12);
                break;
        case IMB_AUTH_AES_CMAC:
        case IMB_AUTH_AES_CMAC_256:
        case IMB_AUTH_AES_CMAC_VERIFY:
        case IMB_AUTH_AES_CMAC_256_VERIFY:
                job->u.CMAC._key_expanded = dust_bin;
                job->u.CMAC._skey1 = dust_bin;
                job->u.CMAC._skey2 = dust_bin;
                break;
        case IMB_AUTH_PON_CRC_BIP:
                job->msg_len_to_hash_in_bytes = 8;
                job->auth_tag_output_len_in_bytes = 8;
                job->hash_start_src_offset_in_bytes = 0;
                job->cipher_start_src_offset_in_bytes = 8;
                /* set required cipher mode fields */
                job->cipher_mode = IMB_CIPHER_PON_AES_CNTR;
                job->dst = dust_bin + 8;
                job->hash_alg = IMB_AUTH_PON_CRC_BIP;
                job->key_len_in_bytes = 16;
                job->iv_len_in_bytes = 16;
                break;
        case IMB_AUTH_SNOW5G_NIA4:
                job->u.NIA._key = dust_bin;
                job->u.NIA._iv = dust_bin;
                break;
        case IMB_AUTH_AES_NIA5:
                job->u.NIA._key = dust_bin;
                job->u.NIA._iv = dust_bin;
                break;
        case IMB_AUTH_ZUC_NIA6:
                job->u.NIA._key = dust_bin;
                job->u.NIA._iv = dust_bin;
                job->auth_tag_output_len_in_bytes = 4;
                break;
        case IMB_AUTH_ZUC_EIA3:
                job->u.ZUC_EIA3._key = dust_bin;
                job->u.ZUC_EIA3._iv = dust_bin;
                job->auth_tag_output_len_in_bytes = 4;
                break;
        case IMB_AUTH_DOCSIS_CRC32:
                job->auth_tag_output_len_in_bytes = 4;
                job->hash_start_src_offset_in_bytes = 32;
                job->cipher_start_src_offset_in_bytes = job->hash_start_src_offset_in_bytes + 12;
                job->msg_len_to_hash_in_bytes = 64;
                job->msg_len_to_cipher_in_bytes = job->msg_len_to_hash_in_bytes - 12 + 4;
                /* set required cipher mode fields */
                job->cipher_mode = IMB_CIPHER_DOCSIS_SEC_BPI;
                job->key_len_in_bytes = UINT64_C(16);
                job->iv_len_in_bytes = UINT64_C(16);
                break;
        case IMB_AUTH_SNOW3G_UIA2:
                job->msg_len_to_hash_in_bytes = msg_len_to_hash;
                job->u.SNOW3G_UIA2._key = dust_bin;
                job->u.SNOW3G_UIA2._iv = dust_bin;
                job->auth_tag_output_len_in_bytes = 4;
                break;
        case IMB_AUTH_KASUMI_UIA1:
                job->u.KASUMI_UIA1._key = dust_bin;
                job->auth_tag_output_len_in_bytes = 4;
                break;
        case IMB_AUTH_AES_GMAC_128:
        case IMB_AUTH_AES_GMAC_192:
        case IMB_AUTH_AES_GMAC_256:
        case IMB_AUTH_AES_GMAC_128_VERIFY:
        case IMB_AUTH_AES_GMAC_192_VERIFY:
        case IMB_AUTH_AES_GMAC_256_VERIFY:
                job->u.GMAC._key = (struct gcm_key_data *) dust_bin;
                job->u.GMAC._iv = dust_bin;
                job->u.GMAC.iv_len_in_bytes = 12;
                job->auth_tag_output_len_in_bytes = 16;
                break;
        case IMB_AUTH_GHASH:
                job->u.GHASH._key = (struct gcm_key_data *) dust_bin;
                job->u.GHASH._init_tag = dust_bin;
                job->auth_tag_output_len_in_bytes = 16;
                break;
        case IMB_AUTH_POLY1305:
                job->u.POLY1305._key = dust_bin;
                job->auth_tag_output_len_in_bytes = 16;
                break;
        case IMB_AUTH_CHACHA20_POLY1305:
                job->cipher_mode = IMB_CIPHER_CHACHA20_POLY1305;
                job->key_len_in_bytes = UINT64_C(32);
                job->iv_len_in_bytes = 12;
                job->u.CHACHA20_POLY1305.aad = dust_bin;
                job->u.CHACHA20_POLY1305.aad_len_in_bytes = 12;
                job->auth_tag_output_len_in_bytes = 16;
                break;
        case IMB_AUTH_CHACHA20_POLY1305_SGL:
                job->cipher_mode = IMB_CIPHER_CHACHA20_POLY1305_SGL;
                job->key_len_in_bytes = UINT64_C(32);
                job->iv_len_in_bytes = 12;
                job->u.CHACHA20_POLY1305.aad = dust_bin;
                job->u.CHACHA20_POLY1305.aad_len_in_bytes = 12;
                job->auth_tag_output_len_in_bytes = 16;
                job->u.CHACHA20_POLY1305.ctx = chacha_ctx;
                break;
        case IMB_AUTH_GCM_SGL:
                job->u.GCM.ctx = gcm_ctx;
                job->u.GCM.aad = dust_bin;
                job->u.GCM.aad_len_in_bytes = 16;
                /* set required cipher mode fields */
                job->cipher_mode = IMB_CIPHER_GCM_SGL;
                job->key_len_in_bytes = UINT64_C(16);
                job->iv_len_in_bytes = UINT64_C(12);
                break;
        case IMB_AUTH_SM3:
                job->auth_tag_output_len_in_bytes = IMB_SM3_DIGEST_SIZE;
                break;
        default:
                break;
        }
}

/*
 * @brief Submits \a job to \a mb_mgr and verifies it failed with
 *        invalid arguments status.
 */
static int
is_submit_invalid(struct IMB_MGR *mb_mgr, const struct IMB_JOB *job, const int test_num,
                  int expected_errnum)
{
        struct IMB_JOB *mb_job = NULL, *job_ret = NULL;
        int err;

        /* get next available job slot */
        mb_job = IMB_GET_NEXT_JOB(mb_mgr);
        if (mb_job == NULL) {
                printf("%s : test %d, hash_alg %d, chain_order %d, "
                       "cipher_dir %d, cipher_mode %d : "
                       "unexpected get_next_job() == NULL\n",
                       __func__, test_num, (int) job->hash_alg, (int) job->chain_order,
                       (int) job->cipher_direction, (int) job->cipher_mode);
                return 0;
        }
        err = imb_get_errno(mb_mgr);
        if (err != 0) {
                printf("%s : test %d, hash_alg %d, chain_order %d, "
                       "cipher_dir %d, cipher_mode %d : "
                       "unexpected error: %s\n",
                       __func__, test_num, (int) job->hash_alg, (int) job->chain_order,
                       (int) job->cipher_direction, (int) job->cipher_mode, imb_get_strerror(err));
                return 0;
        }

        /* copy template job into available slot */
        *mb_job = *job;

        /* submit the job for processing */
        job_ret = IMB_SUBMIT_JOB(mb_mgr);
        err = imb_get_errno(mb_mgr);
        if (err != expected_errnum) {
                printf("%s : test %d, hash_alg %d, chain_order %d, "
                       "cipher_dir %d, cipher_mode %d : "
                       "unexpected error: %s\n",
                       __func__, test_num, (int) job->hash_alg, (int) job->chain_order,
                       (int) job->cipher_direction, (int) job->cipher_mode, imb_get_strerror(err));
                return 0;
        }

        /*
         * Returned job can be a previously submitted job or NULL
         * (if MB_MGR was empty).
         * Let's keep asking for completed jobs until we get the submitted job.
         */
        while (job_ret != mb_job) {
                job_ret = IMB_GET_COMPLETED_JOB(mb_mgr);
                if (job_ret == NULL) {
                        printf("%s : test %d, hash_alg %d, chain_order %d, "
                               "cipher_dir %d, cipher_mode %d : "
                               "unexpected job_ret == NULL "
                               "(most likely job passed checks and got "
                               "submitted)\n",
                               __func__, test_num, (int) job->hash_alg, (int) job->chain_order,
                               (int) job->cipher_direction, (int) job->cipher_mode);
                        return 0;
                }
                err = imb_get_errno(mb_mgr);
                if (err != 0) {
                        printf("%s : test %d, hash_alg %d, chain_order %d, "
                               "cipher_dir %d, cipher_mode %d : "
                               "unexpected error: %s\n",
                               __func__, test_num, (int) job->hash_alg, (int) job->chain_order,
                               (int) job->cipher_direction, (int) job->cipher_mode,
                               imb_get_strerror(err));
                        return 0;
                }
        }

        if (job_ret->status != IMB_STATUS_INVALID_ARGS) {
                printf("%s : test %d, hash_alg %d, chain_order %d, "
                       "cipher_dir %d, cipher_mode %d : "
                       "unexpected job->status %d != IMB_STATUS_INVALID_ARGS\n",
                       __func__, test_num, (int) job_ret->hash_alg, (int) job_ret->chain_order,
                       (int) job_ret->cipher_direction, (int) job_ret->cipher_mode,
                       (int) job_ret->status);
                return 0;
        }

        return 1;
}

/*
 * @brief Submits \a job using the burst API and verifies it failed with
 *        invalid arguments status and error value
 */
static int
is_submit_burst_invalid(struct IMB_MGR *mb_mgr, const struct IMB_JOB *job, const int test_num,
                        int expected_errnum)
{
        IMB_JOB *jobs[IMB_MAX_BURST_SIZE] = { NULL };
        uint32_t i, completed_jobs, n_jobs = IMB_MAX_BURST_SIZE;
        int err;

        while (IMB_GET_NEXT_BURST(mb_mgr, n_jobs, jobs) < n_jobs)
                IMB_FLUSH_BURST(mb_mgr, n_jobs, jobs);

        /* duplicate job to test */
        for (i = 0; i < n_jobs; i++)
                *jobs[i] = *job;

        /* submit the job for processing */
        completed_jobs = IMB_SUBMIT_BURST(mb_mgr, n_jobs, jobs);
        if (completed_jobs != 0) {
                printf("%s : test %d, hash_alg %d, chain_order %d, "
                       "cipher_dir %d, cipher_mode %d : "
                       "unexpected number of completed jobs: %u\n",
                       __func__, test_num, (int) job->hash_alg, (int) job->chain_order,
                       (int) job->cipher_direction, (int) job->cipher_mode, completed_jobs);
        }

        err = imb_get_errno(mb_mgr);
        if (err != expected_errnum) {
                printf("%s : test %d, hash_alg %d, chain_order %d, "
                       "cipher_dir %d, cipher_mode %d : "
                       "unexpected error: %s\n",
                       __func__, test_num, (int) job->hash_alg, (int) job->chain_order,
                       (int) job->cipher_direction, (int) job->cipher_mode, imb_get_strerror(err));
                return 0;
        }

        if (jobs[0]->status != IMB_STATUS_INVALID_ARGS) {
                printf("%s : test %d, hash_alg %d, chain_order %d, "
                       "cipher_dir %d, cipher_mode %d : "
                       "unexpected job->status %d != IMB_STATUS_INVALID_ARGS\n",
                       __func__, test_num, (int) job->hash_alg, (int) job->chain_order,
                       (int) job->cipher_direction, (int) job->cipher_mode, (int) job->status);
                return 0;
        }

        return 1;
}

/*
 * @brief Performs BURST API behavior tests
 */
static int
test_burst_api(struct IMB_MGR *mb_mgr)
{
        struct IMB_JOB *job = NULL, *jobs[IMB_MAX_BURST_SIZE] = { NULL };
        uint32_t i, completed_jobs, n_jobs = IMB_MAX_BURST_SIZE;
        struct IMB_JOB **null_jobs = NULL;
        int err;

        printf("SUBMIT_BURST() API behavior test:\n");

        /* ======== test 1 : NULL pointer to jobs array */

        uint64_t features = 0;

        if (imb_get_features(mb_mgr, &features) != 0 || (features & IMB_FEATURE_SAFE_PARAM)) {
                completed_jobs = IMB_SUBMIT_BURST(mb_mgr, n_jobs, null_jobs);
                if (completed_jobs != 0) {
                        printf("%s: test %d, unexpected number of completed "
                               "jobs\n",
                               __func__, TEST_INVALID_BURST);
                        return 1;
                }
                print_progress();

                err = imb_get_errno(mb_mgr);
                if (err != IMB_ERR_NULL_BURST) {
                        printf("%s: test %d, unexpected error: %s\n", __func__, TEST_INVALID_BURST,
                               imb_get_strerror(err));
                        return 1;
                }
                print_progress();

                /* ======== test 2 : NULL jobs array  */

                completed_jobs = IMB_SUBMIT_BURST(mb_mgr, n_jobs, jobs);
                if (completed_jobs != 0) {
                        printf("%s: test %d, unexpected number of completed "
                               "jobs\n",
                               __func__, TEST_INVALID_BURST);
                        return 1;
                }
                print_progress();

                err = imb_get_errno(mb_mgr);
                if (err != IMB_ERR_NULL_JOB) {
                        printf("%s: test %d, unexpected error: %s\n", __func__, TEST_INVALID_BURST,
                               imb_get_strerror(err));
                        return 1;
                }
                print_progress();

                /* ========== test 3: invalid burst size */

                completed_jobs = IMB_SUBMIT_BURST(mb_mgr, IMB_MAX_BURST_SIZE + 1, jobs);
                if (completed_jobs != 0) {
                        printf("%s: test %d, unexpected number of completed "
                               "jobs\n",
                               __func__, TEST_INVALID_BURST);
                        return 1;
                }
                print_progress();

                err = imb_get_errno(mb_mgr);
                if (err != IMB_ERR_BURST_SIZE) {
                        printf("%s: test %d, unexpected error: %s\n", __func__, TEST_INVALID_BURST,
                               imb_get_strerror(err));
                        return 1;
                }
                print_progress();
        }

        /* ======== test 4 : invalid job order */

        while (IMB_GET_NEXT_BURST(mb_mgr, n_jobs, jobs) < n_jobs)
                IMB_FLUSH_BURST(mb_mgr, n_jobs, jobs);

        /* fill in valid jobs */
        for (i = 0; i < n_jobs; i++) {
                job = jobs[i];
                fill_in_job(job, IMB_CIPHER_CBC, IMB_DIR_ENCRYPT, IMB_AUTH_NULL,
                            IMB_ORDER_CIPHER_HASH, NULL, NULL);
                imb_set_session(mb_mgr, job);
        }

        /* set invalid job order */
        jobs[n_jobs / 2] = jobs[n_jobs - 1];

        completed_jobs = IMB_SUBMIT_BURST(mb_mgr, n_jobs, jobs);
        if (completed_jobs != 0) {
                printf("%s: test %d, unexpected number of completed "
                       "jobs\n",
                       __func__, TEST_INVALID_BURST);
                return 1;
        }
        print_progress();

        err = imb_get_errno(mb_mgr);
        if (err != IMB_ERR_BURST_OOO) {
                printf("%s: test %d, unexpected error: %s\n", __func__, TEST_INVALID_BURST,
                       imb_get_strerror(err));
                return 1;
        }
        print_progress();

        /* ======== test 5 : invalid job */

        while (IMB_GET_NEXT_BURST(mb_mgr, n_jobs, jobs) < n_jobs)
                IMB_FLUSH_BURST(mb_mgr, n_jobs, jobs);

        /* fill in valid jobs */
        for (i = 0; i < n_jobs; i++) {
                job = jobs[i];
                fill_in_job(job, IMB_CIPHER_CBC, IMB_DIR_ENCRYPT, IMB_AUTH_NULL,
                            IMB_ORDER_CIPHER_HASH, NULL, NULL);
                imb_set_session(mb_mgr, job);
        }

        /* set a single invalid field */
        jobs[n_jobs - 1]->enc_keys = NULL;

        /* no jobs should complete if any job is invalid */
        completed_jobs = IMB_SUBMIT_BURST(mb_mgr, n_jobs, jobs);
        if (completed_jobs != 0) {
                printf("%s: test %d, unexpected number of completed jobs\n", __func__,
                       TEST_INVALID_BURST);
                return 1;
        }
        print_progress();

        err = imb_get_errno(mb_mgr);
        if (err != IMB_ERR_JOB_NULL_KEY) {
                printf("%s: test %d, unexpected error: %s\n", __func__, TEST_INVALID_BURST,
                       imb_get_strerror(err));
                return 1;
        }
        print_progress();

        /* check invalid job returned in jobs[0] */
        if (jobs[0] != jobs[n_jobs - 1]) {
                printf("%s: test %d, unexpected error: %s\n", __func__, TEST_INVALID_BURST,
                       "invalid job not returned in burst_job[0]");
                return 1;
        }

        if (!quiet_mode)
                printf("\n");

        /* ======== test 6: full job queue wrapping around */

        struct IMB_JOB *burst_jobs[IMB_MAX_BURST_SIZE] = { NULL };
        uint32_t num_jobs = 0;

        /* ensure all jobs flushed */
        while (IMB_FLUSH_BURST(mb_mgr, IMB_MAX_BURST_SIZE, burst_jobs) != 0)
                ;

        if (IMB_QUEUE_SIZE(mb_mgr) != 0) {
                printf("%s: test %d, unexpected number of jobs in queue\n", __func__,
                       TEST_INVALID_BURST);
                return 1;
        }

        /* get first 128 jobs from job queue */
        num_jobs = IMB_GET_NEXT_BURST(mb_mgr, IMB_MAX_BURST_SIZE, burst_jobs);
        if (num_jobs != IMB_MAX_BURST_SIZE) {
                printf("%s: test %d, unexpected number of burst jobs\n", __func__,
                       TEST_INVALID_BURST);
                return 1;
        }

        /* fill in valid jobs */
        for (i = 0; i < num_jobs; i++) {
                job = burst_jobs[i];
                fill_in_job(job, IMB_CIPHER_CBC, IMB_DIR_ENCRYPT, IMB_AUTH_NULL,
                            IMB_ORDER_CIPHER_HASH, NULL, NULL);
                imb_set_session(mb_mgr, job);
        }

        /* use large buffer for first (earliest) job */
        const size_t LG_BUFFER_SIZE = 1024 * 16;
        uint8_t *large_buffer = malloc(LG_BUFFER_SIZE);

        if (large_buffer == NULL) {
                printf("Failed to allocate large buffer\n");
                return 1;
        }

        burst_jobs[0]->msg_len_to_cipher_in_bytes = LG_BUFFER_SIZE;
        burst_jobs[0]->src = large_buffer;
        burst_jobs[0]->dst = large_buffer;

        /* no jobs should complete since earliest will not be fully processed */
        completed_jobs = IMB_SUBMIT_BURST(mb_mgr, num_jobs, burst_jobs);
        if (completed_jobs != 0) {
                printf("%s: test %d, unexpected number of completed jobs\n", __func__,
                       TEST_INVALID_BURST);
                free(large_buffer);
                return 1;
        }

        /* ensure correct number of jobs in queue */
        if (IMB_QUEUE_SIZE(mb_mgr) != num_jobs) {
                printf("%s: test %d, unexpected number of jobs in queue\n", __func__,
                       TEST_INVALID_BURST);
                free(large_buffer);
                return 1;
        }

        /* get last 128 jobs from job queue */
        num_jobs = IMB_GET_NEXT_BURST(mb_mgr, IMB_MAX_BURST_SIZE, burst_jobs);
        if (num_jobs != IMB_MAX_BURST_SIZE) {
                printf("%s: test %d, unexpected number of burst jobs\n", __func__,
                       TEST_INVALID_BURST);
                free(large_buffer);
                return 1;
        }

        /* fill in valid jobs */
        for (i = 0; i < num_jobs; i++) {
                job = burst_jobs[i];
                fill_in_job(job, IMB_CIPHER_CBC, IMB_DIR_ENCRYPT, IMB_AUTH_NULL,
                            IMB_ORDER_CIPHER_HASH, NULL, NULL);
                imb_set_session(mb_mgr, job);
        }

        /* fill queue to capacity and force flushing number of jobs submitted  */
        completed_jobs = IMB_SUBMIT_BURST(mb_mgr, num_jobs, burst_jobs);
        if (completed_jobs != num_jobs) {
                printf("%s: test %d, unexpected number of completed jobs\n", __func__,
                       TEST_INVALID_BURST);
                free(large_buffer);
                return 1;
        }

        /* ensure correct number of jobs remain in queue after forced flush */
        if (IMB_QUEUE_SIZE(mb_mgr) != (IMB_MAX_JOBS - num_jobs)) {
                printf("%s: test %d, unexpected number of jobs in queue\n", __func__,
                       TEST_INVALID_BURST);
                free(large_buffer);
                return 1;
        }

        /* flush second set of burst jobs  */
        completed_jobs = IMB_FLUSH_BURST(mb_mgr, IMB_MAX_BURST_SIZE, burst_jobs);
        if (completed_jobs != IMB_MAX_BURST_SIZE) {
                printf("%s: test %d, unexpected number of completed jobs\n", __func__,
                       TEST_INVALID_BURST);
                free(large_buffer);
                return 1;
        }

        free(large_buffer);

        /* 0 jobs in queue after flush */
        if (IMB_QUEUE_SIZE(mb_mgr) != 0) {
                printf("%s: test %d, unexpected number of jobs in queue\n", __func__,
                       TEST_INVALID_BURST);
                return 1;
        }

        print_progress();

        if (imb_get_features(mb_mgr, &features) != 0 || ((features & IMB_FEATURE_SAFE_PARAM) == 0))
                return 0;

        printf("GET_NEXT_BURST() API behavior test:\n");

        /* ======== test 7 : NULL pointer to burst job array */

        completed_jobs = IMB_GET_NEXT_BURST(mb_mgr, n_jobs, null_jobs);
        if (completed_jobs != 0) {
                printf("%s: test %d, unexpected number of completed jobs\n", __func__,
                       TEST_INVALID_BURST);
                return 1;
        }
        print_progress();

        err = imb_get_errno(mb_mgr);
        if (err != IMB_ERR_NULL_BURST) {
                printf("%s: test %d, unexpected error: %s\n", __func__, TEST_INVALID_BURST,
                       imb_get_strerror(err));
                return 1;
        }
        print_progress();

        /* ======== test 8 : Invalid burst size */

        completed_jobs = IMB_GET_NEXT_BURST(mb_mgr, IMB_MAX_BURST_SIZE + 1, jobs);
        if (completed_jobs != 0) {
                printf("%s: test %d, unexpected number of completed jobs\n", __func__,
                       TEST_INVALID_BURST);
                return 1;
        }
        print_progress();

        err = imb_get_errno(mb_mgr);
        if (err != IMB_ERR_BURST_SIZE) {
                printf("%s: test %d, unexpected error: %s\n", __func__, TEST_INVALID_BURST,
                       imb_get_strerror(err));
                return 1;
        }
        print_progress();
        if (!quiet_mode)
                printf("\n");

        printf("FLUSH_BURST() API behavior test:\n");

        completed_jobs = IMB_FLUSH_BURST(mb_mgr, n_jobs, null_jobs);
        if (completed_jobs != 0) {
                printf("%s: test %d, unexpected number of completed jobs\n", __func__,
                       TEST_INVALID_BURST);
                return 1;
        }
        print_progress();

        err = imb_get_errno(mb_mgr);
        if (err != IMB_ERR_NULL_BURST) {
                printf("%s: test %d, unexpected error: %s\n", __func__, TEST_INVALID_BURST,
                       imb_get_strerror(err));
                return 1;
        }
        print_progress();

        /* ======== test 9 : invalid suite_id */

        while (IMB_GET_NEXT_BURST(mb_mgr, n_jobs, jobs) < n_jobs)
                IMB_FLUSH_BURST(mb_mgr, n_jobs, jobs);

        /* fill in valid jobs */
        for (i = 0; i < n_jobs; i++) {
                job = jobs[i];
                fill_in_job(job, IMB_CIPHER_CBC, IMB_DIR_ENCRYPT, IMB_AUTH_NULL,
                            IMB_ORDER_CIPHER_HASH, NULL, NULL);

                if (i == (n_jobs - 1))
                        memset(job->suite_id, 0, sizeof(job->suite_id)); /* bad suite_id */
                else
                        imb_set_session(mb_mgr, job);
        }

        completed_jobs = IMB_SUBMIT_BURST(mb_mgr, n_jobs, jobs);
        if (completed_jobs != 0) {
                printf("%s: test %d, unexpected number of completed "
                       "jobs\n",
                       __func__, TEST_INVALID_BURST);
                return 1;
        }
        print_progress();

        err = imb_get_errno(mb_mgr);
        if (err != IMB_ERR_BURST_SUITE_ID) {
                printf("%s: test %d, unexpected error: %s\n", __func__, TEST_INVALID_BURST,
                       imb_get_strerror(err));
                return 1;
        }
        print_progress();

        /* ======== test 10 : session_id */

        while (IMB_GET_NEXT_BURST(mb_mgr, n_jobs, jobs) < n_jobs)
                IMB_FLUSH_BURST(mb_mgr, n_jobs, jobs);

        /* fill in valid jobs */
        for (i = 0; i < n_jobs; i++) {
                job = jobs[i];
                fill_in_job(job, IMB_CIPHER_CBC, IMB_DIR_ENCRYPT, IMB_AUTH_HMAC_SHA_256,
                            IMB_ORDER_CIPHER_HASH, NULL, NULL);
                if (i > 0) {
                        /*
                         * Check if each call to session ID for the same cipher suite gives
                         * different ID.
                         */
                        imb_set_session(mb_mgr, job);
                        if (job->session_id == jobs[i - 1]->session_id) {
                                printf("%s: test %d, unexpected/duplicate session_id value\n",
                                       __func__, TEST_INVALID_BURST);
                                return 1;
                        }
                } else {
                        /* NULL MB MGR pointer */
                        imb_set_session(NULL, job);
                        err = imb_get_errno(mb_mgr);
                        if (err != IMB_ERR_NULL_MBMGR) {
                                printf("%s: test %d, unexpected error: %s\n", __func__,
                                       TEST_INVALID_BURST, imb_get_strerror(err));
                                return 1;
                        }
                        print_progress();

                        /* NULL JOB pointer */
                        imb_set_session(mb_mgr, NULL);
                        err = imb_get_errno(mb_mgr);
                        if (err != IMB_ERR_NULL_JOB) {
                                printf("%s: test %d, unexpected error: %s\n", __func__,
                                       TEST_INVALID_BURST, imb_get_strerror(err));
                                return 1;
                        }
                        print_progress();

                        /* correct call at the end */
                        imb_set_session(mb_mgr, job);
                        err = imb_get_errno(mb_mgr);
                        if (err != 0) {
                                printf("%s: test %d, unexpected error: %s\n", __func__,
                                       TEST_INVALID_BURST, imb_get_strerror(err));
                                return 1;
                        }
                }
        }

        completed_jobs = IMB_SUBMIT_BURST(mb_mgr, n_jobs, jobs);
        completed_jobs += IMB_FLUSH_BURST(mb_mgr, n_jobs, jobs);
        if (completed_jobs != n_jobs) {
                printf("%s: test %d, unexpected number of completed jobs\n", __func__,
                       TEST_INVALID_BURST);
                return 1;
        }
        print_progress();

        /* ======== end */

        if (!quiet_mode)
                printf("\n");

        return 0;
}

/*
 * @brief Checks for AEAD algorithms
 */
static int
check_aead(IMB_HASH_ALG hash, IMB_CIPHER_MODE cipher)
{
        if (hash == IMB_AUTH_CHACHA20_POLY1305 || hash == IMB_AUTH_CHACHA20_POLY1305_SGL ||
            hash == IMB_AUTH_DOCSIS_CRC32 || hash == IMB_AUTH_GCM_SGL ||
            hash == IMB_AUTH_AES_GMAC || hash == IMB_AUTH_AES_CCM ||
            hash == IMB_AUTH_AES_CCM_VERIFY || hash == IMB_AUTH_PON_CRC_BIP ||
            hash == IMB_AUTH_SM4_GCM || hash == IMB_AUTH_AES_NCA5 || hash == IMB_AUTH_ZUC_NCA6 ||
            hash == IMB_AUTH_SNOW5G_NCA4)
                return 1;

        if (cipher == IMB_CIPHER_CHACHA20_POLY1305 || cipher == IMB_CIPHER_CHACHA20_POLY1305_SGL ||
            cipher == IMB_CIPHER_DOCSIS_SEC_BPI || cipher == IMB_CIPHER_GCM_SGL ||
            cipher == IMB_CIPHER_GCM || cipher == IMB_CIPHER_GCM_VERIFY ||
            cipher == IMB_CIPHER_CCM || cipher == IMB_CIPHER_PON_AES_CNTR ||
            cipher == IMB_CIPHER_SM4_GCM || cipher == IMB_CIPHER_AES_NCA5 ||
            cipher == IMB_CIPHER_ZUC_NCA6 || cipher == IMB_CIPHER_SNOW5G_NCA4)
                return 1;
        return 0;
}

/*
 * @brief Tests invalid settings for MAC modes
 */
static int
test_job_invalid_mac_args(struct IMB_MGR *mb_mgr)
{
        IMB_HASH_ALG hash;
        IMB_CIPHER_DIRECTION dir;
        const IMB_CIPHER_MODE cipher = IMB_CIPHER_NULL;
        IMB_CHAIN_ORDER order;
        struct IMB_JOB template_job;
        struct chacha20_poly1305_context_data chacha_ctx;
        struct gcm_context_data gcm_ctx;

        printf("Invalid JOB MAC arguments test:\n");

        /* prep */
        while (IMB_FLUSH_JOB(mb_mgr) != NULL)
                ;

        /*
         * SRC = NULL test
         */
        for (order = IMB_ORDER_CIPHER_HASH; order <= IMB_ORDER_HASH_CIPHER; order++)
                for (dir = IMB_DIR_ENCRYPT; dir <= IMB_DIR_DECRYPT; dir++)
                        for (hash = IMB_AUTH_HMAC_SHA_1; hash < IMB_AUTH_NUM; hash++) {
                                if (hash == IMB_AUTH_NULL)
                                        continue;

                                /*
                                 * Skip hash algorithms belonging to AEAD
                                 * algorithms, as the test is for authentication
                                 * only algorithms
                                 */
                                if (check_aead(hash, cipher))
                                        continue;

                                fill_in_job(&template_job, cipher, dir, hash, order, &chacha_ctx,
                                            &gcm_ctx);
                                template_job.src = NULL;
                                if (!is_submit_invalid(mb_mgr, &template_job, TEST_AUTH_SRC_NULL,
                                                       IMB_ERR_JOB_NULL_SRC))
                                        return 1;

                                imb_set_session(mb_mgr, &template_job);
                                if (!is_submit_burst_invalid(mb_mgr, &template_job,
                                                             TEST_AUTH_SRC_NULL,
                                                             IMB_ERR_JOB_NULL_SRC))
                                        return 1;
                                print_progress();
                        }

        /*
         * AUTH_TAG_OUTPUT = NULL test
         */
        for (order = IMB_ORDER_CIPHER_HASH; order <= IMB_ORDER_HASH_CIPHER; order++)
                for (dir = IMB_DIR_ENCRYPT; dir <= IMB_DIR_DECRYPT; dir++)
                        for (hash = IMB_AUTH_HMAC_SHA_1; hash < IMB_AUTH_NUM; hash++) {
                                if (hash == IMB_AUTH_NULL)
                                        continue;

                                /*
                                 * Skip hash algorithms belonging to AEAD
                                 * algorithms, as the test is for authentication
                                 * only algorithms */
                                if (check_aead(hash, cipher))
                                        continue;

                                fill_in_job(&template_job, cipher, dir, hash, order, &chacha_ctx,
                                            &gcm_ctx);
                                template_job.auth_tag_output = NULL;
                                if (hash == IMB_AUTH_GCM_SGL)
                                        template_job.sgl_state = IMB_SGL_COMPLETE;
                                if (!is_submit_invalid(mb_mgr, &template_job,
                                                       TEST_AUTH_AUTH_TAG_OUTPUT_NULL,
                                                       IMB_ERR_JOB_NULL_AUTH))
                                        return 1;

                                imb_set_session(mb_mgr, &template_job);
                                if (!is_submit_burst_invalid(mb_mgr, &template_job,
                                                             TEST_AUTH_AUTH_TAG_OUTPUT_NULL,
                                                             IMB_ERR_JOB_NULL_AUTH))
                                        return 1;
                                print_progress();
                        }

        /*
         * AUTH_TAG_OUTPUT_LEN = 0 test
         */
        for (order = IMB_ORDER_CIPHER_HASH; order <= IMB_ORDER_HASH_CIPHER; order++)
                for (dir = IMB_DIR_ENCRYPT; dir <= IMB_DIR_DECRYPT; dir++)
                        for (hash = IMB_AUTH_HMAC_SHA_1; hash < IMB_AUTH_NUM; hash++) {
                                if (hash == IMB_AUTH_NULL)
                                        continue;

                                /*
                                 * Skip hash algorithms belonging to AEAD
                                 * algorithms, as the test is for authentication
                                 * only algorithms */
                                if (check_aead(hash, cipher))
                                        continue;

                                /*
                                 * Skip SHAKE algorithms since they can accept any output
                                 * length, including zero.
                                 */
                                if (hash == IMB_AUTH_SHAKE128 || hash == IMB_AUTH_SHAKE256)
                                        continue;

                                fill_in_job(&template_job, cipher, dir, hash, order, &chacha_ctx,
                                            &gcm_ctx);
                                template_job.auth_tag_output_len_in_bytes = 0;
                                if (hash == IMB_AUTH_GCM_SGL)
                                        template_job.sgl_state = IMB_SGL_COMPLETE;
                                if (!is_submit_invalid(mb_mgr, &template_job,
                                                       TEST_AUTH_TAG_OUTPUT_LEN_ZERO,
                                                       IMB_ERR_JOB_AUTH_TAG_LEN))
                                        return 1;
                                imb_set_session(mb_mgr, &template_job);
                                if (!is_submit_burst_invalid(mb_mgr, &template_job,
                                                             TEST_AUTH_TAG_OUTPUT_LEN_ZERO,
                                                             IMB_ERR_JOB_AUTH_TAG_LEN))
                                        return 1;
                                print_progress();
                        }

        /*
         * AUTH_MSG_LEN > MAX
         */
        for (order = IMB_ORDER_CIPHER_HASH; order <= IMB_ORDER_HASH_CIPHER; order++)
                for (dir = IMB_DIR_ENCRYPT; dir <= IMB_DIR_DECRYPT; dir++)
                        for (hash = IMB_AUTH_HMAC_SHA_1; hash < IMB_AUTH_NUM; hash++) {
                                /* skip algorithms with no max length limit */
                                if (hash == IMB_AUTH_NULL || hash == IMB_AUTH_PON_CRC_BIP ||
                                    hash == IMB_AUTH_AES_GMAC || hash == IMB_AUTH_AES_GMAC_128 ||
                                    hash == IMB_AUTH_AES_GMAC_192 ||
                                    hash == IMB_AUTH_AES_GMAC_256 || is_hash_verify(hash) ||
                                    hash == IMB_AUTH_CRC32_ETHERNET_FCS ||
                                    hash == IMB_AUTH_CRC32_SCTP ||
                                    hash == IMB_AUTH_CRC32_WIMAX_OFDMA_DATA ||
                                    hash == IMB_AUTH_CRC24_LTE_A || hash == IMB_AUTH_CRC24_LTE_B ||
                                    hash == IMB_AUTH_CRC16_X25 || hash == IMB_AUTH_CRC16_FP_DATA ||
                                    hash == IMB_AUTH_CRC11_FP_HEADER ||
                                    hash == IMB_AUTH_CRC10_IUUP_DATA ||
                                    hash == IMB_AUTH_CRC8_WIMAX_OFDMA_HCS ||
                                    hash == IMB_AUTH_CRC7_FP_HEADER ||
                                    hash == IMB_AUTH_CRC6_IUUP_HEADER ||
                                    hash == IMB_AUTH_POLY1305 || hash == IMB_AUTH_GHASH ||
                                    hash == IMB_AUTH_SM3 || hash == IMB_AUTH_HMAC_SM3 ||
                                    hash == IMB_AUTH_SHA3_224 || hash == IMB_AUTH_SHA3_256 ||
                                    hash == IMB_AUTH_SHA3_384 || hash == IMB_AUTH_SHA3_512 ||
                                    hash == IMB_AUTH_SHAKE128 || hash == IMB_AUTH_SHAKE256 ||
                                    hash == IMB_AUTH_HMAC_SHA3_224 ||
                                    hash == IMB_AUTH_HMAC_SHA3_256 ||
                                    hash == IMB_AUTH_HMAC_SHA3_384 ||
                                    hash == IMB_AUTH_HMAC_SHA3_512)
                                        continue;

                                /*
                                 * Skip hash algorithms belonging to AEAD
                                 * algorithms, as the test is for authentication
                                 * only algorithms */
                                if (check_aead(hash, cipher))
                                        continue;

                                fill_in_job(&template_job, cipher, dir, hash, order, &chacha_ctx,
                                            &gcm_ctx);

                                switch (hash) {
                                case IMB_AUTH_ZUC_EIA3:
                                        /* (2^32) - 32 is max */
                                        template_job.msg_len_to_hash_in_bytes = ((1ULL << 32) - 31);
                                        break;
                                case IMB_AUTH_SNOW3G_UIA2:
                                        /* max is floor((2^32 - 1) / 8); set to max + 1 */
                                        template_job.msg_len_to_hash_in_bytes = ((1ULL << 29));
                                        break;
                                case IMB_AUTH_KASUMI_UIA1:
                                        /* 20000 bits (2500 bytes) is max */
                                        template_job.msg_len_to_hash_in_bytes =
                                                (20008 / 8); /* 2501 bytes */
                                        break;
                                case IMB_AUTH_CHACHA20_POLY1305:
                                case IMB_AUTH_CHACHA20_POLY1305_SGL:
                                        /* CHACHA20 limit (2^32 - 1) x 64 */
                                        template_job.msg_len_to_hash_in_bytes =
                                                ((1ULL << 38) - 64) + 1;
                                        break;
                                case IMB_AUTH_AES_CMAC:
                                        /* MB_MAX_LEN16 ((1 << 16) - 2) bytes is max; set to max + 1
                                         */
                                        template_job.msg_len_to_hash_in_bytes = ((1ULL << 16) - 1);
                                        break;
                                case IMB_AUTH_SNOW5G_NIA4:
                                case IMB_AUTH_ZUC_NIA6:
                                case IMB_AUTH_AES_NIA5:
                                        /* (2^32 - 1 bits) is max */
                                        template_job.msg_len_to_hash_in_bytes = (1ULL << 32) / 8;
                                        break;
                                default:
                                        template_job.msg_len_to_hash_in_bytes = ((1 << 16) - 1);
                                        break;
                                }
                                if (!is_submit_invalid(mb_mgr, &template_job,
                                                       TEST_AUTH_MSG_LEN_GT_MAX,
                                                       IMB_ERR_JOB_AUTH_LEN))
                                        return 1;

                                imb_set_session(mb_mgr, &template_job);
                                if (!is_submit_burst_invalid(mb_mgr, &template_job,
                                                             TEST_AUTH_MSG_LEN_GT_MAX,
                                                             IMB_ERR_JOB_AUTH_LEN))
                                        return 1;
                                print_progress();
                        }

        /*
         * AUTH_MSG_LEN = 0
         */
        for (order = IMB_ORDER_CIPHER_HASH; order <= IMB_ORDER_HASH_CIPHER; order++)
                for (dir = IMB_DIR_ENCRYPT; dir <= IMB_DIR_DECRYPT; dir++)
                        for (hash = IMB_AUTH_HMAC_SHA_1; hash < IMB_AUTH_NUM; hash++) {

                                switch (hash) {
                                        /*
                                         * Cases below don't allow for zero length
                                         * hash messages
                                         */
                                case IMB_AUTH_KASUMI_UIA1:
                                case IMB_AUTH_AES_NIA5:
                                case IMB_AUTH_ZUC_NIA6:
                                case IMB_AUTH_SNOW5G_NIA4:
                                        fill_in_job(&template_job, cipher, dir, hash, order,
                                                    &chacha_ctx, &gcm_ctx);
                                        template_job.msg_len_to_hash_in_bytes = 0;
                                        break;
                                default:
                                        /*
                                         * Skip algos that accept 0 length
                                         * hash messages
                                         */
                                        continue;
                                }

                                /*
                                 * Skip hash algorithms belonging to AEAD
                                 * algorithms, as the test is for authentication
                                 * only algorithms */
                                if (check_aead(hash, cipher))
                                        continue;

                                if (!is_submit_invalid(mb_mgr, &template_job,
                                                       TEST_AUTH_MSG_LEN_ZERO,
                                                       IMB_ERR_JOB_AUTH_LEN))
                                        return 1;

                                imb_set_session(mb_mgr, &template_job);
                                if (!is_submit_burst_invalid(mb_mgr, &template_job,
                                                             TEST_AUTH_MSG_LEN_ZERO,
                                                             IMB_ERR_JOB_AUTH_LEN))
                                        return 1;
                                print_progress();
                        }

        /*
         * Invalid auth IV length test
         */
        for (order = IMB_ORDER_CIPHER_HASH; order <= IMB_ORDER_HASH_CIPHER; order++)
                for (dir = IMB_DIR_ENCRYPT; dir <= IMB_DIR_DECRYPT; dir++)
                        for (hash = IMB_AUTH_HMAC_SHA_1; hash < IMB_AUTH_NUM; hash++) {
                                IMB_JOB *job = &template_job;

                                fill_in_job(job, cipher, dir, hash, order, &chacha_ctx, &gcm_ctx);
                                /*
                                 * Set invalid IV lengths
                                 * for relevant algos
                                 */
                                switch (hash) {
                                        /* GMAC IVs must be not be 0 bytes */
                                case IMB_AUTH_AES_GMAC_128:
                                case IMB_AUTH_AES_GMAC_192:
                                case IMB_AUTH_AES_GMAC_256:
                                case IMB_AUTH_AES_GMAC_128_VERIFY:
                                case IMB_AUTH_AES_GMAC_192_VERIFY:
                                case IMB_AUTH_AES_GMAC_256_VERIFY:
                                        job->u.GMAC.iv_len_in_bytes = 0;
                                        break;
                                default:
                                        /*
                                         * Skip other algos
                                         */
                                        continue;
                                }
                                if (!is_submit_invalid(mb_mgr, job, TEST_AUTH_IV_LEN,
                                                       IMB_ERR_JOB_IV_LEN))
                                        return 1;

                                imb_set_session(mb_mgr, job);
                                if (!is_submit_burst_invalid(mb_mgr, job, TEST_AUTH_IV_LEN,
                                                             IMB_ERR_JOB_IV_LEN))
                                        return 1;
                                print_progress();
                        }

        /*
         * Invalid HMAC IPAD & OPAD
         */
        for (order = IMB_ORDER_CIPHER_HASH; order <= IMB_ORDER_HASH_CIPHER; order++)
                for (dir = IMB_DIR_ENCRYPT; dir <= IMB_DIR_DECRYPT; dir++)
                        for (hash = IMB_AUTH_HMAC_SHA_1; hash < IMB_AUTH_NUM; hash++) {
                                IMB_JOB *job = &template_job;
                                int skip = 1;

                                switch (hash) {
                                case IMB_AUTH_HMAC_SHA_1:
                                case IMB_AUTH_HMAC_SHA_224:
                                case IMB_AUTH_HMAC_SHA_256:
                                case IMB_AUTH_HMAC_SHA_384:
                                case IMB_AUTH_HMAC_SHA_512:
                                case IMB_AUTH_HMAC_SM3:
                                case IMB_AUTH_HMAC_SHA3_224:
                                case IMB_AUTH_HMAC_SHA3_256:
                                case IMB_AUTH_HMAC_SHA3_384:
                                case IMB_AUTH_HMAC_SHA3_512:
                                case IMB_AUTH_MD5:
                                        skip = 0;
                                        break;
                                default:
                                        break;
                                }

                                if (skip)
                                        continue;

                                fill_in_job(job, cipher, dir, hash, order, &chacha_ctx, &gcm_ctx);
                                job->u.HMAC._hashed_auth_key_xor_ipad = NULL;

                                const int err_ipad = IMB_ERR_JOB_NULL_HMAC_IPAD;

                                if (!is_submit_invalid(mb_mgr, job, TEST_AUTH_NULL_HMAC_IPAD,
                                                       err_ipad))
                                        return 1;

                                imb_set_session(mb_mgr, job);
                                if (!is_submit_burst_invalid(mb_mgr, job, TEST_AUTH_NULL_HMAC_IPAD,
                                                             err_ipad))
                                        return 1;
                                print_progress();

                                fill_in_job(job, cipher, dir, hash, order, &chacha_ctx, &gcm_ctx);
                                job->u.HMAC._hashed_auth_key_xor_opad = NULL;

                                const int err_opad = IMB_ERR_JOB_NULL_HMAC_OPAD;

                                if (!is_submit_invalid(mb_mgr, job, TEST_AUTH_NULL_HMAC_OPAD,
                                                       err_opad))
                                        return 1;

                                imb_set_session(mb_mgr, job);
                                if (!is_submit_burst_invalid(mb_mgr, job, TEST_AUTH_NULL_HMAC_OPAD,
                                                             err_opad))
                                        return 1;
                                print_progress();
                        }

        /*
         * Invalid XCBC key parameters
         */
        for (order = IMB_ORDER_CIPHER_HASH; order <= IMB_ORDER_HASH_CIPHER; order++)
                for (dir = IMB_DIR_ENCRYPT; dir <= IMB_DIR_DECRYPT; dir++) {
                        IMB_JOB *job = &template_job;

                        hash = IMB_AUTH_AES_XCBC;

                        fill_in_job(job, cipher, dir, hash, order, &chacha_ctx, &gcm_ctx);
                        job->u.XCBC._k1_expanded = NULL;
                        if (!is_submit_invalid(mb_mgr, job, TEST_AUTH_NULL_XCBC_K1_EXP,
                                               IMB_ERR_JOB_NULL_XCBC_K1_EXP))
                                return 1;

                        imb_set_session(mb_mgr, job);
                        if (!is_submit_burst_invalid(mb_mgr, job, TEST_AUTH_NULL_XCBC_K1_EXP,
                                                     IMB_ERR_JOB_NULL_XCBC_K1_EXP))
                                return 1;
                        print_progress();

                        fill_in_job(job, cipher, dir, hash, order, &chacha_ctx, &gcm_ctx);
                        job->u.XCBC._k2 = NULL;
                        if (!is_submit_invalid(mb_mgr, job, TEST_AUTH_NULL_XCBC_K2,
                                               IMB_ERR_JOB_NULL_XCBC_K2))
                                return 1;

                        imb_set_session(mb_mgr, job);
                        if (!is_submit_burst_invalid(mb_mgr, job, TEST_AUTH_NULL_XCBC_K2,
                                                     IMB_ERR_JOB_NULL_XCBC_K2))
                                return 1;
                        print_progress();

                        fill_in_job(job, cipher, dir, hash, order, &chacha_ctx, &gcm_ctx);
                        job->u.XCBC._k3 = NULL;
                        if (!is_submit_invalid(mb_mgr, job, TEST_AUTH_NULL_XCBC_K3,
                                               IMB_ERR_JOB_NULL_XCBC_K3))
                                return 1;
                        imb_set_session(mb_mgr, job);
                        if (!is_submit_burst_invalid(mb_mgr, job, TEST_AUTH_NULL_XCBC_K3,
                                                     IMB_ERR_JOB_NULL_XCBC_K3))
                                return 1;
                        print_progress();
                }

        /*
         * Invalid GHASH parameters
         */
        for (order = IMB_ORDER_CIPHER_HASH; order <= IMB_ORDER_HASH_CIPHER; order++)
                for (dir = IMB_DIR_ENCRYPT; dir <= IMB_DIR_DECRYPT; dir++) {
                        IMB_JOB *job = &template_job;

                        hash = IMB_AUTH_GHASH;

                        fill_in_job(job, cipher, dir, hash, order, &chacha_ctx, &gcm_ctx);
                        job->u.GHASH._key = NULL;
                        if (!is_submit_invalid(mb_mgr, job, TEST_AUTH_NULL_GHASH_KEY,
                                               IMB_ERR_JOB_NULL_AUTH_KEY))
                                return 1;

                        imb_set_session(mb_mgr, job);
                        if (!is_submit_burst_invalid(mb_mgr, job, TEST_AUTH_NULL_GHASH_KEY,
                                                     IMB_ERR_JOB_NULL_AUTH_KEY))
                                return 1;
                        print_progress();

                        fill_in_job(job, cipher, dir, hash, order, &chacha_ctx, &gcm_ctx);
                        job->u.GHASH._init_tag = NULL;
                        if (!is_submit_invalid(mb_mgr, job, TEST_AUTH_NULL_GHASH_INIT_TAG,
                                               IMB_ERR_JOB_NULL_GHASH_INIT_TAG))
                                return 1;

                        imb_set_session(mb_mgr, job);
                        if (!is_submit_burst_invalid(mb_mgr, job, TEST_AUTH_NULL_GHASH_INIT_TAG,
                                                     IMB_ERR_JOB_NULL_GHASH_INIT_TAG))
                                return 1;
                        print_progress();
                }

        /*
         * Invalid GMAC parameters
         */
        for (order = IMB_ORDER_CIPHER_HASH; order <= IMB_ORDER_HASH_CIPHER; order++)
                for (dir = IMB_DIR_ENCRYPT; dir <= IMB_DIR_DECRYPT; dir++) {
                        for (hash = IMB_AUTH_AES_GMAC_128; hash <= IMB_AUTH_AES_GMAC_256; hash++) {
                                IMB_JOB *job = &template_job;

                                fill_in_job(job, cipher, dir, hash, order, &chacha_ctx, &gcm_ctx);
                                job->u.GMAC._key = NULL;

                                if (!is_submit_invalid(mb_mgr, job, TEST_AUTH_NULL_GMAC_KEY,
                                                       IMB_ERR_JOB_NULL_AUTH_KEY))
                                        return 1;

                                imb_set_session(mb_mgr, job);
                                if (!is_submit_burst_invalid(mb_mgr, job, TEST_AUTH_NULL_GMAC_KEY,
                                                             IMB_ERR_JOB_NULL_AUTH_KEY))
                                        return 1;
                                print_progress();

                                fill_in_job(job, cipher, dir, hash, order, &chacha_ctx, &gcm_ctx);
                                job->u.GMAC._iv = NULL;
                                if (!is_submit_invalid(mb_mgr, job, TEST_AUTH_NULL_GMAC_IV,
                                                       IMB_ERR_JOB_NULL_IV))
                                        return 1;

                                imb_set_session(mb_mgr, job);
                                if (!is_submit_burst_invalid(mb_mgr, job, TEST_AUTH_NULL_GMAC_IV,
                                                             IMB_ERR_JOB_NULL_IV))
                                        return 1;
                                print_progress();

                                fill_in_job(job, cipher, dir, hash, order, &chacha_ctx, &gcm_ctx);
                                job->u.GMAC.iv_len_in_bytes = 0;
                                if (!is_submit_invalid(mb_mgr, job, TEST_AUTH_GMAC_IV_LEN,
                                                       IMB_ERR_JOB_IV_LEN))
                                        return 1;

                                imb_set_session(mb_mgr, job);
                                if (!is_submit_burst_invalid(mb_mgr, job, TEST_AUTH_GMAC_IV_LEN,
                                                             IMB_ERR_JOB_IV_LEN))
                                        return 1;
                                print_progress();
                        }
                }

        /* clean up */
        while (IMB_FLUSH_JOB(mb_mgr) != NULL)
                ;

        if (!quiet_mode)
                printf("\n");
        return 0;
}

/*
 * @brief Tests invalid settings for CIPHER modes
 */
static int
test_job_invalid_cipher_args(struct IMB_MGR *mb_mgr)
{
        const IMB_HASH_ALG hash = IMB_AUTH_NULL;
        IMB_CIPHER_DIRECTION dir;
        IMB_CIPHER_MODE cipher;
        IMB_CHAIN_ORDER order;
        struct IMB_JOB template_job;
        struct chacha20_poly1305_context_data chacha_ctx;
        struct gcm_context_data gcm_ctx;

        printf("Invalid JOB CIPHER arguments test:\n");

        /* prep */
        while (IMB_FLUSH_JOB(mb_mgr) != NULL)
                ;

        /*
         * SRC = NULL test
         */
        for (order = IMB_ORDER_CIPHER_HASH; order <= IMB_ORDER_HASH_CIPHER; order++)
                for (dir = IMB_DIR_ENCRYPT; dir <= IMB_DIR_DECRYPT; dir++)
                        for (cipher = IMB_CIPHER_CBC; cipher < IMB_CIPHER_NUM; cipher++) {
                                if (cipher == IMB_CIPHER_NULL)
                                        continue;

                                /*
                                 * Skip cipher algorithms belonging to AEAD
                                 * algorithms, as the test is for cipher
                                 * only algorithms */
                                if (check_aead(hash, cipher))
                                        continue;

                                fill_in_job(&template_job, cipher, dir, hash, order, &chacha_ctx,
                                            &gcm_ctx);
                                template_job.src = NULL;
                                if (!is_submit_invalid(mb_mgr, &template_job, TEST_CIPH_SRC_NULL,
                                                       IMB_ERR_JOB_NULL_SRC))
                                        return 1;

                                imb_set_session(mb_mgr, &template_job);
                                if (!is_submit_burst_invalid(mb_mgr, &template_job,
                                                             TEST_CIPH_SRC_NULL,
                                                             IMB_ERR_JOB_NULL_SRC))
                                        return 1;
                                print_progress();
                        }

        /*
         * DST = NULL test
         */
        for (order = IMB_ORDER_CIPHER_HASH; order <= IMB_ORDER_HASH_CIPHER; order++)
                for (dir = IMB_DIR_ENCRYPT; dir <= IMB_DIR_DECRYPT; dir++)
                        for (cipher = IMB_CIPHER_CBC; cipher < IMB_CIPHER_NUM; cipher++) {
                                if (cipher == IMB_CIPHER_NULL)
                                        continue;

                                /*
                                 * Skip cipher algorithms belonging to AEAD
                                 * algorithms, as the test is for cipher
                                 * only algorithms */
                                if (check_aead(hash, cipher))
                                        continue;

                                fill_in_job(&template_job, cipher, dir, hash, order, &chacha_ctx,
                                            &gcm_ctx);
                                template_job.dst = NULL;
                                if (!is_submit_invalid(mb_mgr, &template_job, TEST_CIPH_DST_NULL,
                                                       IMB_ERR_JOB_NULL_DST))
                                        return 1;

                                imb_set_session(mb_mgr, &template_job);
                                if (!is_submit_burst_invalid(mb_mgr, &template_job,
                                                             TEST_CIPH_DST_NULL,
                                                             IMB_ERR_JOB_NULL_DST))
                                        return 1;
                                print_progress();
                        }

        /*
         * IV = NULL test
         */
        for (order = IMB_ORDER_CIPHER_HASH; order <= IMB_ORDER_HASH_CIPHER; order++)
                for (dir = IMB_DIR_ENCRYPT; dir <= IMB_DIR_DECRYPT; dir++)
                        for (cipher = IMB_CIPHER_CBC; cipher < IMB_CIPHER_NUM; cipher++) {
                                if (cipher == IMB_CIPHER_NULL)
                                        continue;

                                /*
                                 * Skip cipher algorithms belonging to AEAD
                                 * algorithms, as the test is for cipher
                                 * only algorithms */
                                if (check_aead(hash, cipher))
                                        continue;

                                /* Skip AES-ECB, as it doesn't use any IV */
                                if (cipher == IMB_CIPHER_ECB || cipher == IMB_CIPHER_SM4_ECB)
                                        continue;

                                fill_in_job(&template_job, cipher, dir, hash, order, &chacha_ctx,
                                            &gcm_ctx);
                                template_job.iv = NULL;
                                if (!is_submit_invalid(mb_mgr, &template_job, TEST_CIPH_IV_NULL,
                                                       IMB_ERR_JOB_NULL_IV))
                                        return 1;

                                imb_set_session(mb_mgr, &template_job);
                                if (!is_submit_burst_invalid(mb_mgr, &template_job,
                                                             TEST_CIPH_IV_NULL,
                                                             IMB_ERR_JOB_NULL_IV))
                                        return 1;
                                print_progress();
                        }
        /*
         * CIPHER_DIR = Invalid dir
         */
        for (dir = 0; dir <= 10; dir++) {
                /* skip valid directions */
                if (dir == IMB_DIR_ENCRYPT || dir == IMB_DIR_DECRYPT)
                        continue;

                for (cipher = IMB_CIPHER_CBC; cipher < IMB_CIPHER_NUM; cipher++) {

                        if (cipher == IMB_CIPHER_NULL)
                                continue;

                        /*
                         * Skip cipher algorithms belonging to AEAD
                         * algorithms, as the test is for cipher
                         * only algorithms */
                        if (check_aead(hash, cipher))
                                continue;

                        order = IMB_ORDER_CIPHER_HASH;

                        fill_in_job(&template_job, cipher, dir, hash, order, &chacha_ctx, &gcm_ctx);

                        if (!is_submit_invalid(mb_mgr, &template_job, TEST_CIPH_DIR,
                                               IMB_ERR_JOB_CIPH_DIR))
                                return 1;

                        imb_set_session(mb_mgr, &template_job);
                        if (!is_submit_burst_invalid(mb_mgr, &template_job, TEST_CIPH_DIR,
                                                     IMB_ERR_JOB_CIPH_DIR))
                                return 1;
                        print_progress();
                }
        }

        /* ======== (encrypt test)
         * AES_ENC_KEY_EXPANDED = NULL
         * AES_DEC_KEY_EXPANDED = NULL
         */
        for (order = IMB_ORDER_CIPHER_HASH; order <= IMB_ORDER_HASH_CIPHER; order++)
                for (cipher = IMB_CIPHER_CBC; cipher < IMB_CIPHER_NUM; cipher++) {
                        fill_in_job(&template_job, cipher, IMB_DIR_ENCRYPT, hash, order,
                                    &chacha_ctx, &gcm_ctx);

                        /*
                         * Skip cipher algorithms belonging to AEAD
                         * algorithms, as the test is for cipher
                         * only algorithms */
                        if (check_aead(hash, cipher))
                                continue;

                        switch (cipher) {
                        case IMB_CIPHER_NULL:
                                break;
                        default:
                                template_job.enc_keys = NULL;
                                if (!is_submit_invalid(mb_mgr, &template_job,
                                                       TEST_CIPH_ENC_KEY_NULL,
                                                       IMB_ERR_JOB_NULL_KEY))
                                        return 1;

                                imb_set_session(mb_mgr, &template_job);
                                if (!is_submit_burst_invalid(mb_mgr, &template_job,
                                                             TEST_CIPH_ENC_KEY_NULL,
                                                             IMB_ERR_JOB_NULL_KEY))
                                        return 1;
                                break;
                        }
                        print_progress();
                }

        /* ======== (decrypt test)
         * AES_ENC_KEY_EXPANDED = NULL
         * AES_DEC_KEY_EXPANDED = NULL
         */
        for (order = IMB_ORDER_CIPHER_HASH; order <= IMB_ORDER_HASH_CIPHER; order++)
                for (cipher = IMB_CIPHER_CBC; cipher < IMB_CIPHER_NUM; cipher++) {
                        /*
                         * Skip cipher algorithms belonging to AEAD
                         * algorithms, as the test is for cipher
                         * only algorithms */
                        if (check_aead(hash, cipher))
                                continue;

                        fill_in_job(&template_job, cipher, IMB_DIR_DECRYPT, hash, order,
                                    &chacha_ctx, &gcm_ctx);
                        switch (cipher) {
                        case IMB_CIPHER_SM4_CBC:
                        case IMB_CIPHER_CBC:
                        case IMB_CIPHER_DES:
                        case IMB_CIPHER_DES3:
                        case IMB_CIPHER_DOCSIS_DES:
                        case IMB_CIPHER_SM4_ECB:
                        case IMB_CIPHER_ECB:
                                template_job.dec_keys = NULL;
                                if (!is_submit_invalid(mb_mgr, &template_job,
                                                       TEST_CIPH_DEC_KEY_NULL,
                                                       IMB_ERR_JOB_NULL_KEY))
                                        return 1;

                                imb_set_session(mb_mgr, &template_job);
                                if (!is_submit_burst_invalid(mb_mgr, &template_job,
                                                             TEST_CIPH_DEC_KEY_NULL,
                                                             IMB_ERR_JOB_NULL_KEY))
                                        return 1;
                                break;
                        case IMB_CIPHER_CNTR:
                        case IMB_CIPHER_SM4_CNTR:
                        case IMB_CIPHER_CCM:
                        case IMB_CIPHER_PON_AES_CNTR:
                        case IMB_CIPHER_ZUC_NEA6:
                        case IMB_CIPHER_ZUC_EEA3:
                        case IMB_CIPHER_SNOW3G_UEA2:
                        case IMB_CIPHER_KASUMI_UEA1:
                        case IMB_CIPHER_CHACHA20:
                                template_job.enc_keys = NULL;
                                if (!is_submit_invalid(mb_mgr, &template_job,
                                                       TEST_CIPH_DEC_KEY_NULL,
                                                       IMB_ERR_JOB_NULL_KEY))
                                        return 1;

                                imb_set_session(mb_mgr, &template_job);
                                if (!is_submit_burst_invalid(mb_mgr, &template_job,
                                                             TEST_CIPH_DEC_KEY_NULL,
                                                             IMB_ERR_JOB_NULL_KEY))
                                        return 1;
                                break;
                        case IMB_CIPHER_DOCSIS_SEC_BPI:
                                template_job.enc_keys = NULL;
                                if (!is_submit_invalid(mb_mgr, &template_job,
                                                       TEST_CIPH_DEC_KEY_NULL,
                                                       IMB_ERR_JOB_NULL_KEY))
                                        return 1;

                                imb_set_session(mb_mgr, &template_job);
                                if (!is_submit_burst_invalid(mb_mgr, &template_job,
                                                             TEST_CIPH_DEC_KEY_NULL,
                                                             IMB_ERR_JOB_NULL_KEY))
                                        return 1;
                                template_job.enc_keys = template_job.dec_keys;
                                template_job.dec_keys = NULL;
                                if (!is_submit_invalid(mb_mgr, &template_job,
                                                       TEST_CIPH_DEC_KEY_NULL,
                                                       IMB_ERR_JOB_NULL_KEY))
                                        return 1;

                                imb_set_session(mb_mgr, &template_job);
                                if (!is_submit_burst_invalid(mb_mgr, &template_job,
                                                             TEST_CIPH_DEC_KEY_NULL,
                                                             IMB_ERR_JOB_NULL_KEY))
                                        return 1;
                                break;
                        case IMB_CIPHER_NULL:
                        default:
                                break;
                        }
                        print_progress();
                }

        /* ======== (GCM family key test)
         * AEAD modes are skipped by the loops above (check_aead()), so the
         * GCM family is covered here. Encrypt direction requires enc_keys
         * and decrypt direction requires dec_keys to be set.
         */
        static const IMB_CIPHER_MODE gcm_cipher_tab[] = { IMB_CIPHER_GCM, IMB_CIPHER_GCM_SGL,
                                                          IMB_CIPHER_SM4_GCM };
        static const IMB_HASH_ALG gcm_hash_tab[] = { IMB_AUTH_AES_GMAC, IMB_AUTH_GCM_SGL,
                                                     IMB_AUTH_SM4_GCM };

        for (unsigned i = 0; i < DIM(gcm_cipher_tab); i++) {
                /* encrypt direction uses enc_keys only */
                fill_in_job(&template_job, gcm_cipher_tab[i], IMB_DIR_ENCRYPT, gcm_hash_tab[i],
                            IMB_ORDER_CIPHER_HASH, &chacha_ctx, &gcm_ctx);
                template_job.enc_keys = NULL;
                if (!is_submit_invalid(mb_mgr, &template_job, TEST_CIPH_ENC_KEY_NULL,
                                       IMB_ERR_JOB_NULL_KEY))
                        return 1;

                imb_set_session(mb_mgr, &template_job);
                if (!is_submit_burst_invalid(mb_mgr, &template_job, TEST_CIPH_ENC_KEY_NULL,
                                             IMB_ERR_JOB_NULL_KEY))
                        return 1;

                /* decrypt direction uses dec_keys only */
                fill_in_job(&template_job, gcm_cipher_tab[i], IMB_DIR_DECRYPT, gcm_hash_tab[i],
                            IMB_ORDER_HASH_CIPHER, &chacha_ctx, &gcm_ctx);
                template_job.dec_keys = NULL;
                if (!is_submit_invalid(mb_mgr, &template_job, TEST_CIPH_DEC_KEY_NULL,
                                       IMB_ERR_JOB_NULL_KEY))
                        return 1;

                imb_set_session(mb_mgr, &template_job);
                if (!is_submit_burst_invalid(mb_mgr, &template_job, TEST_CIPH_DEC_KEY_NULL,
                                             IMB_ERR_JOB_NULL_KEY))
                        return 1;

                print_progress();
        }

        /*
         * CIPHER_MSG_LEN = 0
         */
        for (order = IMB_ORDER_CIPHER_HASH; order <= IMB_ORDER_HASH_CIPHER; order++)
                for (dir = IMB_DIR_ENCRYPT; dir <= IMB_DIR_DECRYPT; dir++)
                        for (cipher = IMB_CIPHER_CBC; cipher < IMB_CIPHER_NUM; cipher++) {
                                if (cipher == IMB_CIPHER_NULL)
                                        continue;

                                /*
                                 * Skip cipher algorithms belonging to AEAD
                                 * algorithms, as the test is for cipher
                                 * only algorithms */
                                if (check_aead(hash, cipher))
                                        continue;

                                IMB_JOB *job = &template_job;

                                fill_in_job(job, cipher, dir, hash, order, &chacha_ctx, &gcm_ctx);

                                switch (cipher) {
                                        /* skip ciphers that allow msg length 0 */
                                case IMB_CIPHER_GCM:
                                case IMB_CIPHER_GCM_SGL:
                                case IMB_CIPHER_CCM:
                                case IMB_CIPHER_DOCSIS_SEC_BPI:
                                case IMB_CIPHER_CHACHA20_POLY1305:
                                case IMB_CIPHER_CHACHA20_POLY1305_SGL:
                                case IMB_CIPHER_PON_AES_CNTR:
                                case IMB_CIPHER_CBC:
                                case IMB_CIPHER_CFB:
                                        break;
                                default:
                                        job->msg_len_to_cipher_in_bytes = 0;
                                        if (!is_submit_invalid(mb_mgr, job, TEST_CIPH_MSG_LEN_ZERO,
                                                               IMB_ERR_JOB_CIPH_LEN))
                                                return 1;

                                        imb_set_session(mb_mgr, job);
                                        if (!is_submit_burst_invalid(mb_mgr, job,
                                                                     TEST_CIPH_MSG_LEN_ZERO,
                                                                     IMB_ERR_JOB_CIPH_LEN))
                                                return 1;
                                }
                                print_progress();
                        }

        /*
         * CIPHER_MSG_LEN > MAX
         */
        for (order = IMB_ORDER_CIPHER_HASH; order <= IMB_ORDER_HASH_CIPHER; order++)
                for (dir = IMB_DIR_ENCRYPT; dir <= IMB_DIR_DECRYPT; dir++)
                        for (cipher = IMB_CIPHER_CBC; cipher < IMB_CIPHER_NUM; cipher++) {
                                if (cipher == IMB_CIPHER_NULL)
                                        continue;

                                /*
                                 * Skip cipher algorithms belonging to AEAD
                                 * algorithms, as the test is for cipher
                                 * only algorithms */
                                if (check_aead(hash, cipher))
                                        continue;

                                IMB_JOB *job = &template_job;

                                fill_in_job(job, cipher, dir, hash, order, &chacha_ctx, &gcm_ctx);

                                switch (cipher) {
                                        /* skip ciphers with no max limit */
                                case IMB_CIPHER_GCM:
                                case IMB_CIPHER_SM4_GCM:
                                case IMB_CIPHER_GCM_SGL:
                                case IMB_CIPHER_CNTR:
                                case IMB_CIPHER_PON_AES_CNTR:
                                case IMB_CIPHER_NULL:
                                case IMB_CIPHER_SM4_ECB:
                                case IMB_CIPHER_SM4_CNTR:
                                case IMB_CIPHER_SM4_CBC:
                                        continue;
                                case IMB_CIPHER_CBC:
                                case IMB_CIPHER_CFB:
                                        /* decrypt has no max limit; only test encrypt */
                                        if (dir == IMB_DIR_DECRYPT)
                                                continue;
                                        /* use a 16-byte-aligned length above MB_MAX_LEN16 */
                                        job->msg_len_to_cipher_in_bytes = (1 << 16);
                                        break;
                                        /* not allowed with null hash */
                                case IMB_CIPHER_CHACHA20_POLY1305:
                                case IMB_CIPHER_CHACHA20_POLY1305_SGL:
                                        continue;
                                case IMB_CIPHER_ZUC_NEA6:
                                        /* max is 2^16 - 2 bytes (0xFFFF is the
                                         * NULL lane sentinel in the flush path)
                                         */
                                        job->msg_len_to_cipher_in_bytes = ((1ULL << 16) - 1);
                                        break;
                                case IMB_CIPHER_ZUC_EEA3:
                                        /* max is 8188 bytes */
                                        job->msg_len_to_cipher_in_bytes = 8190;
                                        break;
                                case IMB_CIPHER_SNOW3G_UEA2:
                                        /* byte-aligned max is floor((2^32 - 1) / 8) */
                                        job->msg_len_to_cipher_in_bytes = (1ULL << 29);
                                        break;
                                case IMB_CIPHER_SNOW5G_NEA4:
                                case IMB_CIPHER_AES_NEA5:
                                        /* max is floor((2^32 - 1) / 8) bytes (3GPP limit) */
                                        job->msg_len_to_cipher_in_bytes =
                                                (((UINT32_MAX - 1) / 8) + 1);
                                        break;
                                case IMB_CIPHER_KASUMI_UEA1:
                                        /* max is 20000 bits (2500 bytes) */
                                        job->msg_len_to_cipher_in_bytes = (20008 / 8);
                                        break;
                                case IMB_CIPHER_CHACHA20:
                                        /* Chacha20 limit (2^32 - 1) x 64 */
                                        job->msg_len_to_cipher_in_bytes = ((1ULL << 38) - 64) + 1;
                                        break;
                                default:
                                        /* most MB max len is 2^16 - 2 */
                                        job->msg_len_to_cipher_in_bytes = ((1 << 16) - 1);
                                        break;
                                }
                                if (!is_submit_invalid(mb_mgr, job, TEST_CIPH_MSG_LEN_GT_MAX,
                                                       IMB_ERR_JOB_CIPH_LEN))
                                        return 1;

                                imb_set_session(mb_mgr, job);
                                if (!is_submit_burst_invalid(mb_mgr, job, TEST_CIPH_MSG_LEN_GT_MAX,
                                                             IMB_ERR_JOB_CIPH_LEN))
                                        return 1;

                                print_progress();
                        }

        /*
         * Invalid cipher IV length tests
         */
        const struct invalid_cipher_iv_params {
                IMB_CIPHER_MODE cipher_mode;
                uint64_t invalid_iv_len;
        } invalid_iv_lens[] = { /* IVs must be 16 bytes */
                                { IMB_CIPHER_SM4_CBC, 15 },
                                { IMB_CIPHER_SM4_CBC, 17 },
                                { IMB_CIPHER_CBC, 15 },
                                { IMB_CIPHER_CBC, 17 },
                                { IMB_CIPHER_DOCSIS_SEC_BPI, 15 },
                                { IMB_CIPHER_DOCSIS_SEC_BPI, 17 },
                                { IMB_CIPHER_PON_AES_CNTR, 15 },
                                { IMB_CIPHER_PON_AES_CNTR, 17 },
                                { IMB_CIPHER_SNOW3G_UEA2, 15 },
                                { IMB_CIPHER_SNOW3G_UEA2, 17 },
                                { IMB_CIPHER_CFB, 15 },
                                { IMB_CIPHER_CFB, 17 },
                                { IMB_CIPHER_ZUC_EEA3, 15 },
                                { IMB_CIPHER_ZUC_EEA3, 17 },
                                /* CCM IV must be 13 to 7 bytes */
                                { IMB_CIPHER_CCM, 6 },
                                { IMB_CIPHER_CCM, 14 },
                                /* CNTR IV must be 12 or 16 bytes */
                                { IMB_CIPHER_CNTR, 11 },
                                { IMB_CIPHER_CNTR, 14 },
                                { IMB_CIPHER_CNTR, 17 },
                                { IMB_CIPHER_SM4_CNTR, 11 },
                                { IMB_CIPHER_SM4_CNTR, 14 },
                                { IMB_CIPHER_SM4_CNTR, 17 },
                                /* DES IVs must be 8 bytes */
                                { IMB_CIPHER_DES, 7 },
                                { IMB_CIPHER_DES, 9 },
                                { IMB_CIPHER_DOCSIS_DES, 7 },
                                { IMB_CIPHER_DOCSIS_DES, 9 },
                                { IMB_CIPHER_DES3, 7 },
                                { IMB_CIPHER_DES3, 9 },
                                /* KASUMI IV must be 8 bytes */
                                { IMB_CIPHER_KASUMI_UEA1, 7 },
                                { IMB_CIPHER_KASUMI_UEA1, 9 },
                                /* CHACHA20 IVs must be 12 bytes */
                                { IMB_CIPHER_CHACHA20, 15 },
                                { IMB_CIPHER_CHACHA20, 17 },
                                { IMB_CIPHER_CHACHA20_POLY1305, 15 },
                                { IMB_CIPHER_CHACHA20_POLY1305, 17 },
                                { IMB_CIPHER_CHACHA20_POLY1305_SGL, 15 },
                                { IMB_CIPHER_CHACHA20_POLY1305_SGL, 17 },
                                /* GCM IVs must be not be 0 bytes */
                                { IMB_CIPHER_GCM, 0 },
                                { IMB_CIPHER_GCM_SGL, 0 },
                                /* IVs must be 12 bytes */
                                { IMB_CIPHER_SM4_GCM, 13 },
                                /* NEAx algos IV must be 16 bytes */
                                { IMB_CIPHER_ZUC_NEA6, 15 },
                                { IMB_CIPHER_ZUC_NEA6, 17 },
                                { IMB_CIPHER_SNOW5G_NEA4, 15 },
                                { IMB_CIPHER_SNOW5G_NEA4, 17 },
                                { IMB_CIPHER_AES_NEA5, 15 },
                                { IMB_CIPHER_AES_NEA5, 17 }
        };

        dir = IMB_DIR_ENCRYPT;

        for (order = IMB_ORDER_CIPHER_HASH; order <= IMB_ORDER_HASH_CIPHER; order++) {
                uint64_t key_len;

                for (key_len = IMB_KEY_128_BYTES; key_len <= IMB_KEY_256_BYTES; key_len += 8) {
                        uint32_t i;

                        for (i = 0; i < DIM(invalid_iv_lens); i++) {
                                IMB_JOB *job = &template_job;

                                /* set cipher mode */
                                cipher = invalid_iv_lens[i].cipher_mode;

                                /* set up job fields */
                                fill_in_job(job, cipher, dir, hash, order, &chacha_ctx, &gcm_ctx);

                                /* set key length */
                                job->key_len_in_bytes = key_len;

                                /* set invalid IV length */
                                job->iv_len_in_bytes = invalid_iv_lens[i].invalid_iv_len;

                                /* skip some key lengths for specific ciphers */
                                switch (cipher) {
                                case IMB_CIPHER_CCM:
                                case IMB_CIPHER_DOCSIS_SEC_BPI:
                                case IMB_CIPHER_ZUC_EEA3:
                                        if (key_len != IMB_KEY_128_BYTES)
                                                continue;
                                        break;
                                case IMB_CIPHER_DES:
                                case IMB_CIPHER_DOCSIS_DES:
                                        /* override default key len for DES */
                                        job->key_len_in_bytes = 8;
                                        break;
                                case IMB_CIPHER_DES3:
                                        if (key_len != IMB_KEY_192_BYTES)
                                                continue;
                                        break;
                                case IMB_CIPHER_CHACHA20:
                                case IMB_CIPHER_CHACHA20_POLY1305:
                                case IMB_CIPHER_CHACHA20_POLY1305_SGL:
                                case IMB_CIPHER_ZUC_NEA6:
                                case IMB_CIPHER_SNOW5G_NEA4:
                                case IMB_CIPHER_AES_NEA5:
                                        if (key_len != IMB_KEY_256_BYTES)
                                                continue;
                                        break;
                                case IMB_CIPHER_CFB:
                                        if (key_len != IMB_KEY_128_BYTES &&
                                            key_len != IMB_KEY_192_BYTES &&
                                            key_len != IMB_KEY_256_BYTES)
                                                continue;
                                        break;
                                case IMB_CIPHER_PON_AES_CNTR:
                                case IMB_CIPHER_SNOW3G_UEA2:
                                case IMB_CIPHER_KASUMI_UEA1:
                                case IMB_CIPHER_SM4_ECB:
                                case IMB_CIPHER_SM4_CBC:
                                case IMB_CIPHER_SM4_CNTR:
                                case IMB_CIPHER_SM4_GCM:
                                        if (key_len != IMB_KEY_128_BYTES)
                                                continue;
                                        break;
                                default:
                                        break;
                                }

                                if (!is_submit_invalid(mb_mgr, job, TEST_CIPH_IV_LEN,
                                                       IMB_ERR_JOB_IV_LEN))
                                        return 1;

                                imb_set_session(mb_mgr, job);
                                if (!is_submit_burst_invalid(mb_mgr, job, TEST_CIPH_IV_LEN,
                                                             IMB_ERR_JOB_IV_LEN))
                                        return 1;
                                print_progress();
                        }
                }
        }

        /* clean up */
        while (IMB_FLUSH_JOB(mb_mgr) != NULL)
                ;

        if (!quiet_mode)
                printf("\n");
        return 0;
}

/*
 * @brief Tests misc invalid settings
 */
static int
test_job_invalid_misc_args(struct IMB_MGR *mb_mgr)
{
        IMB_HASH_ALG hash;
        IMB_CIPHER_DIRECTION dir;
        IMB_CIPHER_MODE cipher;
        IMB_CHAIN_ORDER order;
        struct IMB_JOB template_job;
        struct chacha20_poly1305_context_data chacha_ctx;
        struct gcm_context_data gcm_ctx;

        printf("Invalid MISC JOB arguments test:\n");

        /* prep */
        while (IMB_FLUSH_JOB(mb_mgr) != NULL)
                ;

        /*
         * Invalid PLI for PON
         * - cipher length 8 exercises the AES-CTR path
         * - cipher length 0 exercises the no AES-CTR path, where the CRC
         *   length is bound by msg_len_to_hash_in_bytes instead
         */
        for (order = IMB_ORDER_CIPHER_HASH; order <= IMB_ORDER_HASH_CIPHER; order++)
                for (dir = IMB_DIR_ENCRYPT; dir <= IMB_DIR_DECRYPT; dir++) {
                        static const uint64_t pon_cipher_lens[] = { 8, 0 };

                        cipher = IMB_CIPHER_PON_AES_CNTR;
                        hash = IMB_AUTH_PON_CRC_BIP;

                        for (unsigned i = 0; i < IMB_DIM(pon_cipher_lens); i++) {
                                /*
                                 * XGEM header is set to all 1s in fill_in_job()
                                 * This will result in an invalid PLI field
                                 */
                                fill_in_job(&template_job, cipher, dir, hash, order, &chacha_ctx,
                                            &gcm_ctx);

                                /* Set msg len to ensure PLI error */
                                template_job.msg_len_to_cipher_in_bytes = pon_cipher_lens[i];

                                if (!is_submit_invalid(mb_mgr, &template_job, TEST_INVALID_PON_PLI,
                                                       IMB_ERR_JOB_PON_PLI))
                                        return 1;

                                imb_set_session(mb_mgr, &template_job);

                                if (!is_submit_burst_invalid(mb_mgr, &template_job,
                                                             TEST_INVALID_PON_PLI,
                                                             IMB_ERR_JOB_PON_PLI))
                                        return 1;
                                print_progress();
                        }
                }

        /*
         * AEAD MSG_LEN > MAX
         */
        for (order = IMB_ORDER_CIPHER_HASH; order <= IMB_ORDER_HASH_CIPHER; order++)
                for (dir = IMB_DIR_ENCRYPT; dir <= IMB_DIR_DECRYPT; dir++)
                        for (cipher = IMB_CIPHER_CBC; cipher < IMB_CIPHER_NUM; cipher++) {
                                /* reset hash alg */
                                hash = IMB_AUTH_NULL;

                                /* Skip non AEAD algorithms */
                                if (!check_aead(hash, cipher))
                                        continue;

                                IMB_JOB *job = &template_job;

                                fill_in_job(job, cipher, dir, hash, order, &chacha_ctx, &gcm_ctx);

                                switch (cipher) {
                                        /* skip algos with no max limit */
                                case IMB_CIPHER_PON_AES_CNTR:
                                case IMB_CIPHER_CHACHA20_POLY1305:
                                case IMB_CIPHER_CHACHA20_POLY1305_SGL:
                                case IMB_CIPHER_CCM:
                                        continue;
                                case IMB_CIPHER_GCM:
                                case IMB_CIPHER_GCM_SGL:
                                        /* must be < ((2^39) - 256)  bytes */
                                        job->msg_len_to_cipher_in_bytes = ((1ULL << 39) - 256);
                                        break;
                                default:
                                        continue;
                                }
                                if (!is_submit_invalid(mb_mgr, job, TEST_CIPH_MSG_LEN_GT_MAX,
                                                       IMB_ERR_JOB_CIPH_LEN))
                                        return 1;

                                imb_set_session(mb_mgr, job);
                                if (!is_submit_burst_invalid(mb_mgr, job, TEST_CIPH_MSG_LEN_GT_MAX,
                                                             IMB_ERR_JOB_CIPH_LEN))
                                        return 1;

                                print_progress();
                        }

        /*
         * INVALID SGL PARAMS
         */
        IMB_CIPHER_MODE sgl_cipher_modes[] = { IMB_CIPHER_GCM_SGL,
                                               IMB_CIPHER_CHACHA20_POLY1305_SGL };
        IMB_HASH_ALG sgl_auth_modes[] = { IMB_AUTH_GCM_SGL, IMB_AUTH_CHACHA20_POLY1305_SGL };

        for (order = IMB_ORDER_CIPHER_HASH; order <= IMB_ORDER_HASH_CIPHER; order++)
                for (dir = IMB_DIR_ENCRYPT; dir <= IMB_DIR_DECRYPT; dir++) {
                        for (unsigned i = 0; i < DIM(sgl_cipher_modes); i++) {
                                cipher = sgl_cipher_modes[i];
                                hash = sgl_auth_modes[i];

                                IMB_JOB *job = &template_job;

                                fill_in_job(job, cipher, dir, hash, order, &chacha_ctx, &gcm_ctx);

                                /* Invalid SGL state */
                                job->sgl_state = IMB_SGL_ALL + 1;

                                if (!is_submit_invalid(mb_mgr, job, TEST_INVALID_JOB,
                                                       IMB_ERR_JOB_SGL_STATE))
                                        return 1;

                                imb_set_session(mb_mgr, job);
                                if (!is_submit_burst_invalid(mb_mgr, job, TEST_INVALID_JOB,
                                                             IMB_ERR_JOB_SGL_STATE))
                                        return 1;

                                /* Invalid SGL segments */
                                job->sgl_state = IMB_SGL_ALL;
                                job->num_sgl_io_segs = 2;
                                job->sgl_io_segs = NULL;

                                if (!is_submit_invalid(mb_mgr, job, TEST_INVALID_JOB,
                                                       IMB_ERR_JOB_NULL_SRC))
                                        return 1;

                                imb_set_session(mb_mgr, job);
                                if (!is_submit_burst_invalid(mb_mgr, job, TEST_INVALID_JOB,
                                                             IMB_ERR_JOB_NULL_SRC))
                                        return 1;

                                /* Null source in non-zero length segment */
                                struct IMB_SGL_IOV segs[2];
                                uint8_t buf[50];

                                job->sgl_io_segs = segs;

                                segs[0].in = NULL;
                                segs[0].out = buf;
                                segs[0].len = 50;

                                if (!is_submit_invalid(mb_mgr, job, TEST_INVALID_JOB,
                                                       IMB_ERR_JOB_NULL_SRC))
                                        return 1;

                                imb_set_session(mb_mgr, job);
                                if (!is_submit_burst_invalid(mb_mgr, job, TEST_INVALID_JOB,
                                                             IMB_ERR_JOB_NULL_SRC))
                                        return 1;

                                segs[0].in = buf;
                                segs[0].out = NULL;

                                if (!is_submit_invalid(mb_mgr, job, TEST_INVALID_JOB,
                                                       IMB_ERR_JOB_NULL_DST))
                                        return 1;

                                imb_set_session(mb_mgr, job);
                                if (!is_submit_burst_invalid(mb_mgr, job, TEST_INVALID_JOB,
                                                             IMB_ERR_JOB_NULL_DST))
                                        return 1;

                                /* Null destination in non-zero length segment */

                                /* Single segment length above maximum */
                                const uint64_t sgl_max_len =
                                        (cipher == IMB_CIPHER_GCM_SGL)
                                                ? IMB_GCM_MAX_LEN
                                                : IMB_CHACHA20_POLY1305_MAX_LEN;

                                job->num_sgl_io_segs = 1;
                                segs[0].in = buf;
                                segs[0].out = buf;
                                segs[0].len = sgl_max_len + 1;

                                if (!is_submit_invalid(mb_mgr, job, TEST_INVALID_JOB,
                                                       IMB_ERR_JOB_CIPH_LEN))
                                        return 1;

                                imb_set_session(mb_mgr, job);
                                if (!is_submit_burst_invalid(mb_mgr, job, TEST_INVALID_JOB,
                                                             IMB_ERR_JOB_CIPH_LEN))
                                        return 1;

                                /* Total segment length above maximum */
                                job->num_sgl_io_segs = 2;
                                segs[0].len = sgl_max_len;
                                segs[1].in = buf;
                                segs[1].out = buf;
                                segs[1].len = 1;

                                if (!is_submit_invalid(mb_mgr, job, TEST_INVALID_JOB,
                                                       IMB_ERR_JOB_CIPH_LEN))
                                        return 1;

                                imb_set_session(mb_mgr, job);
                                if (!is_submit_burst_invalid(mb_mgr, job, TEST_INVALID_JOB,
                                                             IMB_ERR_JOB_CIPH_LEN))
                                        return 1;

                                print_progress();
                        }
                }

        /* CHACHA20-POLY1305 AEAD paired with other than its own hash algorithm */
        static const IMB_CIPHER_MODE chacha_aead_tab[] = { IMB_CIPHER_CHACHA20_POLY1305,
                                                           IMB_CIPHER_CHACHA20_POLY1305_SGL };
        static const IMB_HASH_ALG chacha_inv_hash_tab[] = { IMB_AUTH_NULL, IMB_AUTH_AES_GMAC_128 };

        for (size_t i = 0; i < DIM(chacha_aead_tab); i++)
                for (size_t j = 0; j < DIM(chacha_inv_hash_tab); j++) {
                        cipher = chacha_aead_tab[i];
                        hash = cipher == IMB_CIPHER_CHACHA20_POLY1305
                                       ? IMB_AUTH_CHACHA20_POLY1305
                                       : IMB_AUTH_CHACHA20_POLY1305_SGL;
                        fill_in_job(&template_job, cipher, IMB_DIR_ENCRYPT, hash,
                                    IMB_ORDER_CIPHER_HASH, &chacha_ctx, &gcm_ctx);
                        template_job.hash_alg = chacha_inv_hash_tab[j];

                        if (!is_submit_invalid(mb_mgr, &template_job, TEST_INVALID_JOB,
                                               IMB_ERR_HASH_ALGO))
                                return 1;

                        imb_set_session(mb_mgr, &template_job);
                        if (!is_submit_burst_invalid(mb_mgr, &template_job, TEST_INVALID_JOB,
                                                     IMB_ERR_HASH_ALGO))
                                return 1;
                        print_progress();
                }

        /* clean up */
        while (IMB_FLUSH_JOB(mb_mgr) != NULL)
                ;

        if (!quiet_mode)
                printf("\n");
        return 0;
}

/*
 * Submits a job and, if job is not returned straight away,
 * MB_MGR function pointers are reset, but OOO manager contents
 * should remain, so after a flush, a job should be retrieved.
 */
static int
submit_reset_check_job(struct IMB_MGR *mb_mgr, IMB_CIPHER_MODE cipher, IMB_CIPHER_DIRECTION dir,
                       IMB_HASH_ALG hash, IMB_CHAIN_ORDER order)
{
        struct IMB_JOB *job, *next_job;
        struct chacha20_poly1305_context_data chacha_ctx;
        struct gcm_context_data gcm_ctx;

        job = IMB_GET_NEXT_JOB(mb_mgr);

        fill_in_job(job, cipher, dir, hash, order, &chacha_ctx, &gcm_ctx);

        next_job = IMB_SUBMIT_JOB(mb_mgr);

        if (next_job == NULL) {
                /*
                 * If job is not retrieved, could mean
                 * that the job is still in OOO managers
                 * (due to a multi-buffer implementation)
                 */

                /*
                 * Reset MB MGR pointers first and
                 * check if job can be retrieved later
                 */
                uint64_t flags = 0;

                if (imb_get_flags(mb_mgr, &flags) != 0)
                        return 1;
                if (imb_set_pointers_mb_mgr(mb_mgr, flags, 0) == NULL)
                        return 1;

                next_job = IMB_FLUSH_JOB(mb_mgr);
                if (next_job == NULL) {
                        printf("Could not retrieve any job\n");
                        return 1;
                }
        }

        /* the expected tag is not set, so verify jobs are expected to mismatch */
        if (next_job->status != IMB_STATUS_COMPLETED &&
            !(is_job_verify(next_job) && next_job->status == IMB_STATUS_ERROR)) {
                printf("Returned job's status is not completed\n");
                printf("cipher = %d\n", cipher);
                printf("imb errno = %d (%s)\n", imb_get_errno(mb_mgr),
                       imb_get_strerror(imb_get_errno(mb_mgr)));
                return 1;
        }

        return 0;
}

/*
 * @brief Test reset API
 */
static int
test_reset_api(struct IMB_MGR *mb_mgr)
{
        IMB_HASH_ALG hash;
        IMB_CIPHER_DIRECTION dir;
        IMB_CIPHER_MODE cipher;
        IMB_CHAIN_ORDER order;

        printf("Reset API test:\n");

        /* prep */
        while (IMB_FLUSH_JOB(mb_mgr) != NULL)
                ;

        /* Reset MB MGR pointers first */
        uint64_t flags = 0;

        if (imb_get_flags(mb_mgr, &flags) != 0)
                return 1;
        if (imb_set_pointers_mb_mgr(mb_mgr, flags, 0) == NULL)
                return 1;

        /* Loop around all cipher algorithms */
        for (order = IMB_ORDER_CIPHER_HASH; order <= IMB_ORDER_HASH_CIPHER; order++) {
                for (dir = IMB_DIR_ENCRYPT; dir <= IMB_DIR_DECRYPT; dir++) {
                        for (cipher = IMB_CIPHER_CBC; cipher < IMB_CIPHER_NUM; cipher++) {
                                /* Cipher only */
                                hash = IMB_AUTH_NULL;

                                /*
                                 * Skip cipher algorithms belonging to AEAD
                                 * algorithms, as the test is for cipher
                                 * only algorithms
                                 */
                                if (check_aead(hash, cipher))
                                        continue;

                                if (submit_reset_check_job(mb_mgr, cipher, dir, hash, order) > 0)
                                        return 1;
                        }
                }
        }
        /* Loop around all authentication algorithms */
        for (order = IMB_ORDER_CIPHER_HASH; order <= IMB_ORDER_HASH_CIPHER; order++) {
                for (dir = IMB_DIR_ENCRYPT; dir <= IMB_DIR_DECRYPT; dir++) {
                        for (hash = IMB_AUTH_HMAC_SHA_1; hash < IMB_AUTH_NUM; hash++) {
                                if (hash == IMB_AUTH_NULL)
                                        continue;

                                /* Hash only */
                                cipher = IMB_CIPHER_NULL;

                                /*
                                 * Skip hash algorithms belonging to AEAD
                                 * algorithms, as the test is for authentication
                                 * only algorithms
                                 */
                                if (check_aead(hash, cipher))
                                        continue;

                                if (submit_reset_check_job(mb_mgr, cipher, dir, hash, order) > 0)
                                        return 1;
                        }
                }
        }

        /* Test AEAD algorithms */
        const IMB_HASH_ALG aead_hash_algos[] = { IMB_AUTH_AES_GMAC, IMB_AUTH_AES_CCM,
                                                 IMB_AUTH_CHACHA20_POLY1305, IMB_AUTH_PON_CRC_BIP,
                                                 IMB_AUTH_DOCSIS_CRC32 };
        const IMB_CIPHER_MODE aead_cipher_algos[] = { IMB_CIPHER_GCM, IMB_CIPHER_CCM,
                                                      IMB_CIPHER_CHACHA20_POLY1305,
                                                      IMB_CIPHER_PON_AES_CNTR,
                                                      IMB_CIPHER_DOCSIS_SEC_BPI };

        unsigned int i;

        for (i = 0; i < DIM(aead_cipher_algos); i++) {
                hash = aead_hash_algos[i];
                cipher = aead_cipher_algos[i];

                if (cipher == IMB_CIPHER_CCM || cipher == IMB_CIPHER_DOCSIS_SEC_BPI)
                        order = IMB_ORDER_HASH_CIPHER;
                else
                        order = IMB_ORDER_CIPHER_HASH;
                dir = IMB_DIR_ENCRYPT;

                if (submit_reset_check_job(mb_mgr, cipher, dir, hash, order) > 0)
                        return 1;

                if (cipher == IMB_CIPHER_CCM || cipher == IMB_CIPHER_DOCSIS_SEC_BPI)
                        order = IMB_ORDER_CIPHER_HASH;
                else
                        order = IMB_ORDER_HASH_CIPHER;
                dir = IMB_DIR_DECRYPT;

                if (submit_reset_check_job(mb_mgr, cipher, dir, hash, order) > 0)
                        return 1;
        }

        /* clean up */
        while (IMB_FLUSH_JOB(mb_mgr) != NULL)
                ;

        if (!quiet_mode)
                printf("\n");
        return 0;
}

/*
 * @brief Test Self-Test API
 */
struct self_test_context {
        int is_corrupt;

        int to_corrupt;
        int corrupted_counter;

        int error_counter;

        int start_counter;
        int corrupt_counter;
        int fail_counter;
        int pass_counter;
        int all_counter;

        /* optional: manager under test - PASS flag must not be visible mid-test */
        struct IMB_MGR *mgr;
        int pass_flag_seen;
};

static int
self_test_callback(void *arg, const IMB_SELF_TEST_CALLBACK_DATA *data)
{
        struct self_test_context *p = (struct self_test_context *) arg;
        const char *phase = "";

        IMB_ASSERT(p != NULL);
        if (p == NULL)
                return 1;

        p->all_counter++;

        if (p->mgr != NULL) {
                uint64_t features = 0;

                if (imb_get_features(p->mgr, &features) == 0 &&
                    (features & IMB_FEATURE_SELF_TEST_PASS) != 0)
                        p->pass_flag_seen++;
        }

        IMB_ASSERT(data != NULL);
        if (data == NULL) {
                p->error_counter++;
                return 1;
        }

        if (data->phase != NULL)
                phase = data->phase;
        else
                p->error_counter++;

        if (strcmp(phase, IMB_SELF_TEST_PHASE_START) == 0) {
                p->start_counter++;
                if (data->type == NULL || data->descr == NULL)
                        p->error_counter++;
        } else if (strcmp(phase, IMB_SELF_TEST_PHASE_CORRUPT) == 0) {
                p->corrupt_counter++;
                if (p->is_corrupt) {
                        /*
                         * if this is corrupt test then what value
                         * should be returned (0 -> corrupt)
                         */
                        if (p->to_corrupt > p->corrupted_counter) {
                                p->corrupted_counter++;
                                return 0;
                        }
                }
                return 1;
        } else if (strcmp(phase, IMB_SELF_TEST_PHASE_PASS) == 0) {
                p->pass_counter++;
        } else if (strcmp(phase, IMB_SELF_TEST_PHASE_FAIL) == 0) {
                p->fail_counter++;
        } else {
                p->error_counter++;
        }

        return 1;
}

static int
self_test_check_context(const struct self_test_context *p)
{
        if (p->start_counter != p->corrupt_counter)
                return 0;

        if (p->start_counter != (p->fail_counter + p->pass_counter))
                return 0;

        if (p->all_counter !=
            (p->fail_counter + p->pass_counter + p->corrupt_counter + p->start_counter))
                return 0;

        if (p->is_corrupt) {
                if (p->fail_counter != p->corrupted_counter)
                        return 0;
                if (p->to_corrupt != p->corrupted_counter)
                        return 0;
        }

        if (p->error_counter != 0)
                return 0;
        return 1;
}

static void
self_test_set_context(struct self_test_context *p, const int is_corrupt, const int to_corrupt)
{
        memset(p, 0, sizeof(*p));
        p->is_corrupt = is_corrupt;
        p->to_corrupt = to_corrupt;
}

static int
test_self_test_api(struct IMB_MGR *mb_mgr)
{
        printf("Self-Test API test:\n");

        /* invalid get test scenarios */
        imb_self_test_cb_t cb_fn;
        void *cb_arg;

        if (imb_self_test_get_cb(NULL, &cb_fn, &cb_arg) != IMB_ERR_NULL_MBMGR)
                return 1;

        if (imb_self_test_get_cb(mb_mgr, NULL, &cb_arg) != EINVAL)
                return 1;

        if (imb_self_test_get_cb(mb_mgr, &cb_fn, NULL) != EINVAL)
                return 1;

        if (imb_self_test_get_cb(mb_mgr, NULL, NULL) != EINVAL)
                return 1;

        if (imb_self_test_get_cb(NULL, NULL, NULL) != IMB_ERR_NULL_MBMGR)
                return 1;

        if (!quiet_mode)
                printf(".");

        /* invalid set test scenarios */
        if (imb_self_test_set_cb(NULL, NULL, NULL) != IMB_ERR_NULL_MBMGR)
                return 1;

        if (!quiet_mode)
                printf(".");

        /* valid test scenarios */
        imb_self_test_cb_t cb_fn1, cb_fn2;
        void *cb_arg1, *cb_arg2;

        /* check if get called twice returns same values */
        if (imb_self_test_get_cb(mb_mgr, &cb_fn1, &cb_arg1) != 0)
                return 1;

        if (imb_self_test_get_cb(mb_mgr, &cb_fn2, &cb_arg2) != 0)
                return 1;

        if ((cb_fn1 != cb_fn2) || (cb_arg1 != cb_arg2))
                return 1;

        if (!quiet_mode)
                printf(".");

        /* check set followed by get */
        if (imb_self_test_set_cb(mb_mgr, self_test_callback, mb_mgr) != 0)
                return 1;

        if (imb_self_test_get_cb(mb_mgr, &cb_fn1, &cb_arg1) != 0)
                return 1;

        if ((cb_fn1 != self_test_callback) || (cb_arg1 != (void *) mb_mgr))
                return 1;

        /* check set with NULL argument */
        if (imb_self_test_set_cb(mb_mgr, self_test_callback, NULL) != 0)
                return 1;

        if (imb_self_test_get_cb(mb_mgr, &cb_fn1, &cb_arg1) != 0)
                return 1;

        if ((cb_fn1 != self_test_callback) || (cb_arg1 != NULL))
                return 1;

        if (!quiet_mode)
                printf(".");

        /* check set with NULL callback */
        if (imb_self_test_set_cb(mb_mgr, NULL, mb_mgr) != 0)
                return 1;

        if (imb_self_test_get_cb(mb_mgr, &cb_fn1, &cb_arg1) != 0)
                return 1;

        if ((cb_fn1 != NULL) || (cb_arg1 != (void *) mb_mgr))
                return 1;

        if (!quiet_mode)
                printf(".");

        /* check callback set followed by init - success scenario */
        struct IMB_MGR *t_mgr = alloc_mb_mgr(0);
        struct self_test_context test_ctx;
        IMB_ARCH arch;

        if (t_mgr == NULL)
                return 1;

        self_test_set_context(&test_ctx, 0, 0);

        if (imb_self_test_set_cb(t_mgr, self_test_callback, &test_ctx) != 0) {
                free_mb_mgr(t_mgr);
                return 1;
        }

        init_mb_mgr_auto(t_mgr, &arch);
        free_mb_mgr(t_mgr);

        if (self_test_check_context(&test_ctx) == 0)
                return 1;

        const int num_tests = test_ctx.start_counter;

        if (!quiet_mode)
                printf(".");

        /* check callback set followed by init - fail scenario */
        for (int i = 0; i <= num_tests; i++) {
                t_mgr = alloc_mb_mgr(0);

                if (t_mgr == NULL)
                        return 1;

                self_test_set_context(&test_ctx, 1, i);

                if (imb_self_test_set_cb(t_mgr, self_test_callback, &test_ctx) != 0) {
                        free_mb_mgr(t_mgr);
                        return 1;
                }

                init_mb_mgr_auto(t_mgr, &arch);
                free_mb_mgr(t_mgr);

                if (self_test_check_context(&test_ctx) == 0)
                        return 1;

                if (!quiet_mode)
                        printf(".");
        }

        /* check callback set, set NULL and then init - callback disabled */

        if (!quiet_mode)
                printf("\n");
        return 0;
}

/*
 * @brief Test fail-closed behaviour after a self-test failure
 *
 * Forces a self-test failure through the corrupt callback and checks that
 * every API class refuses to operate and reports IMB_ERR_SELFTEST, then
 * verifies that a clean re-initialization restores the manager.
 */
static int
test_self_test_fail_closed(void)
{
        struct IMB_MGR *t_mgr = alloc_mb_mgr(0);
        struct self_test_context test_ctx;
        IMB_ARCH arch;
        uint64_t features;
        IMB_ML_KEM *kem = NULL;
        IMB_ML_DSA *dsa = NULL;
        int ret = 1;

        printf("Self-Test fail-closed test:\n");

        if (t_mgr == NULL)
                return 1;

        /* healthy init first - create PQC contexts that outlive the failed re-init */
        init_mb_mgr_auto(t_mgr, &arch);
        if (imb_get_errno(t_mgr) != 0 || imb_get_features(t_mgr, &features) != 0)
                goto exit;
        if ((features & IMB_FEATURE_SELF_TEST) == 0) {
                /* self-test compiled out - nothing to check */
                ret = 0;
                goto exit;
        }
        if (imb_ml_kem_new(t_mgr, IMB_ML_KEM_768, &kem) != 0 || kem == NULL ||
            imb_ml_dsa_new(t_mgr, IMB_ML_DSA_65, &dsa) != 0 || dsa == NULL) {
                printf("%s: PQC context creation failed on healthy manager\n", __func__);
                goto exit;
        }

        /* corrupt the first self-test vector to force failure */
        self_test_set_context(&test_ctx, 1, 1);
        test_ctx.mgr = t_mgr;
        if (imb_self_test_set_cb(t_mgr, self_test_callback, &test_ctx) != 0)
                goto exit;

        init_mb_mgr_auto(t_mgr, &arch);

        if (test_ctx.pass_flag_seen != 0) {
                printf("%s: IMB_FEATURE_SELF_TEST_PASS visible while self-test in progress\n",
                       __func__);
                goto exit;
        }
        if (imb_get_features(t_mgr, &features) != 0)
                goto exit;
        if (features & IMB_FEATURE_SELF_TEST_PASS) {
                printf("%s: self-test unexpectedly passed\n", __func__);
                goto exit;
        }
        if (imb_get_errno(t_mgr) != IMB_ERR_SELFTEST) {
                printf("%s: IMB_ERR_SELFTEST not set after init\n", __func__);
                goto exit;
        }
        print_progress();

#define CHECK_ST(_cond, _name)                                                                     \
        do {                                                                                       \
                if (!(_cond) || imb_get_errno(t_mgr) != IMB_ERR_SELFTEST) {                        \
                        printf("%s: %s not fail-closed\n", __func__, _name);                       \
                        goto exit;                                                                 \
                }                                                                                  \
                print_progress();                                                                  \
        } while (0)

        /* job API */
        CHECK_ST(IMB_GET_NEXT_JOB(t_mgr) == NULL, "IMB_GET_NEXT_JOB");
        CHECK_ST(IMB_SUBMIT_JOB(t_mgr) == NULL, "IMB_SUBMIT_JOB");
        CHECK_ST(IMB_SUBMIT_JOB_NOCHECK(t_mgr) == NULL, "IMB_SUBMIT_JOB_NOCHECK");
        CHECK_ST(IMB_FLUSH_JOB(t_mgr) == NULL, "IMB_FLUSH_JOB");
        CHECK_ST(IMB_GET_COMPLETED_JOB(t_mgr) == NULL, "IMB_GET_COMPLETED_JOB");
        CHECK_ST(IMB_QUEUE_SIZE(t_mgr) == 0, "IMB_QUEUE_SIZE");

        /* burst API */
        IMB_JOB *jobs[4] = { NULL };
        IMB_JOB job_arr[4];

        memset(job_arr, 0, sizeof(job_arr));
        CHECK_ST(IMB_GET_NEXT_BURST(t_mgr, 4, jobs) == 0, "IMB_GET_NEXT_BURST");
        CHECK_ST(IMB_SUBMIT_BURST(t_mgr, 4, jobs) == 0, "IMB_SUBMIT_BURST");
        CHECK_ST(IMB_SUBMIT_BURST_NOCHECK(t_mgr, 4, jobs) == 0, "IMB_SUBMIT_BURST_NOCHECK");
        CHECK_ST(IMB_FLUSH_BURST(t_mgr, 4, jobs) == 0, "IMB_FLUSH_BURST");
        CHECK_ST(IMB_SUBMIT_CIPHER_BURST(t_mgr, job_arr, 4, IMB_CIPHER_CBC, IMB_DIR_ENCRYPT,
                                         IMB_KEY_128_BYTES) == 0,
                 "IMB_SUBMIT_CIPHER_BURST");
        CHECK_ST(IMB_SUBMIT_HASH_BURST(t_mgr, job_arr, 4, IMB_AUTH_SHA_256) == 0,
                 "IMB_SUBMIT_HASH_BURST");
        CHECK_ST(IMB_SUBMIT_AEAD_BURST(t_mgr, job_arr, 4, IMB_CIPHER_GCM, IMB_DIR_ENCRYPT,
                                       IMB_KEY_128_BYTES) == 0,
                 "IMB_SUBMIT_AEAD_BURST");

        /* direct API - output buffers/structures must stay untouched */
        uint8_t key[32], out[64];
        DECLARE_ALIGNED(uint32_t enc_keys[15 * 4], 16);
        DECLARE_ALIGNED(uint32_t dec_keys[15 * 4], 16);
        struct gcm_key_data gdata;
        struct gcm_context_data gctx;
        /* sentinel copies of every output object */
        uint8_t ref_out[sizeof(out)];
        DECLARE_ALIGNED(uint32_t ref_enc_keys[15 * 4], 16);
        DECLARE_ALIGNED(uint32_t ref_dec_keys[15 * 4], 16);
        struct gcm_key_data ref_gdata;
        struct gcm_context_data ref_gctx;

        memset(key, 0x11, sizeof(key));
        memset(out, 0xa5, sizeof(out));
        memset(enc_keys, 0xa5, sizeof(enc_keys));
        memset(dec_keys, 0x5a, sizeof(dec_keys));
        memset(&gdata, 0xa5, sizeof(gdata));
        memset(&gctx, 0x5a, sizeof(gctx));
        memcpy(ref_out, out, sizeof(out));
        memcpy(ref_enc_keys, enc_keys, sizeof(enc_keys));
        memcpy(ref_dec_keys, dec_keys, sizeof(dec_keys));
        memcpy(&ref_gdata, &gdata, sizeof(gdata));
        memcpy(&ref_gctx, &gctx, sizeof(gctx));

        IMB_AES_KEYEXP_128(t_mgr, key, enc_keys, dec_keys);
        CHECK_ST(memcmp(enc_keys, ref_enc_keys, sizeof(enc_keys)) == 0 &&
                         memcmp(dec_keys, ref_dec_keys, sizeof(dec_keys)) == 0,
                 "IMB_AES_KEYEXP_128");

        IMB_SHA256(t_mgr, key, sizeof(key), out);
        CHECK_ST(memcmp(out, ref_out, sizeof(out)) == 0, "IMB_SHA256");

        IMB_AES128_GCM_PRE(t_mgr, key, &gdata);
        CHECK_ST(memcmp(&gdata, &ref_gdata, sizeof(gdata)) == 0, "IMB_AES128_GCM_PRE");

        IMB_AES128_GCM_ENC(t_mgr, &gdata, &gctx, out, key, 16, key, key, 16, out + 32, 16);
        CHECK_ST(memcmp(out, ref_out, sizeof(out)) == 0 &&
                         memcmp(&gdata, &ref_gdata, sizeof(gdata)) == 0 &&
                         memcmp(&gctx, &ref_gctx, sizeof(gctx)) == 0,
                 "IMB_AES128_GCM_ENC");

        /* status returning wrappers (no errno) must report the self-test state */
        if (IMB_AES128_CFB_ONE(t_mgr, out, key, key, enc_keys, 16) != IMB_ERR_SELFTEST ||
            IMB_AES256_CFB_ONE(t_mgr, out, key, key, enc_keys, 16) != IMB_ERR_SELFTEST ||
            memcmp(out, ref_out, sizeof(out)) != 0) {
                printf("%s: IMB_AES128/256_CFB_ONE not fail-closed\n", __func__);
                goto exit;
        }
        print_progress();

        /* direct entry point doing work outside of manager dispatch */
        imb_sm4_gcm_pre(t_mgr, key, &gdata);
        CHECK_ST(memcmp(&gdata, &ref_gdata, sizeof(gdata)) == 0, "imb_sm4_gcm_pre");

        CHECK_ST(IMB_HEC_32(t_mgr, key) == 0, "IMB_HEC_32");
        CHECK_ST(IMB_SNOW3G_KEY_SCHED_SIZE(t_mgr) == 0, "IMB_SNOW3G_KEY_SCHED_SIZE");

        imb_hmac_ipad_opad(t_mgr, IMB_AUTH_HMAC_SHA_256, key, sizeof(key), out, out + 32);
        CHECK_ST(memcmp(out, ref_out, sizeof(out)) == 0, "imb_hmac_ipad_opad");
#undef CHECK_ST

#define CHECK_PQC(_call, _name)                                                                    \
        do {                                                                                       \
                if ((_call) != IMB_ERR_SELFTEST) {                                                 \
                        printf("%s: %s not fail-closed\n", __func__, _name);                       \
                        goto exit;                                                                 \
                }                                                                                  \
                print_progress();                                                                  \
        } while (0)

        /* PQC context creation is rejected */
        IMB_ML_KEM *kem2 = NULL;
        IMB_ML_DSA *dsa2 = NULL;

        CHECK_PQC(imb_ml_kem_new(t_mgr, IMB_ML_KEM_768, &kem2), "imb_ml_kem_new");
        CHECK_PQC(imb_ml_dsa_new(t_mgr, IMB_ML_DSA_65, &dsa2), "imb_ml_dsa_new");
        if (kem2 != NULL || dsa2 != NULL) {
                printf("%s: PQC context created on failed manager\n", __func__);
                imb_ml_kem_free(kem2);
                imb_ml_dsa_free(dsa2);
                goto exit;
        }

        /* PQC contexts created before the failed re-init are disabled too */
        uint8_t kem_ek[IMB_ML_KEM_768_PUBKEY_BYTES], kem_dk[IMB_ML_KEM_768_PRIVKEY_BYTES];
        uint8_t kem_ct[IMB_ML_KEM_768_CIPHERTEXT_BYTES], kem_ss[32];
        uint8_t dsa_pk[IMB_ML_DSA_65_PUBKEY_BYTES], dsa_sk[IMB_ML_DSA_65_PRIVKEY_BYTES];
        uint8_t dsa_sig[IMB_ML_DSA_65_SIG_BYTES];
        size_t dsa_sig_len = sizeof(dsa_sig);

        memset(kem_ek, 0, sizeof(kem_ek));
        memset(kem_dk, 0, sizeof(kem_dk));
        memset(kem_ct, 0, sizeof(kem_ct));
        memset(dsa_pk, 0, sizeof(dsa_pk));
        memset(dsa_sk, 0, sizeof(dsa_sk));
        memset(dsa_sig, 0, sizeof(dsa_sig));

        CHECK_PQC(imb_ml_kem_keypair(kem, kem_ek, sizeof(kem_ek), kem_dk, sizeof(kem_dk), NULL),
                  "imb_ml_kem_keypair");
        CHECK_PQC(imb_ml_kem_set_pubkey(kem, kem_ek, sizeof(kem_ek)), "imb_ml_kem_set_pubkey");
        CHECK_PQC(imb_ml_kem_set_privkey(kem, kem_dk, sizeof(kem_dk)), "imb_ml_kem_set_privkey");
        CHECK_PQC(imb_ml_kem_encap(kem, kem_ct, sizeof(kem_ct), kem_ss, sizeof(kem_ss), NULL),
                  "imb_ml_kem_encap");
        CHECK_PQC(imb_ml_kem_decap(kem, kem_ss, sizeof(kem_ss), kem_ct, sizeof(kem_ct), NULL),
                  "imb_ml_kem_decap");
        CHECK_PQC(imb_ml_kem_pubkey_validate(kem, kem_ek, sizeof(kem_ek)),
                  "imb_ml_kem_pubkey_validate");
        CHECK_PQC(imb_ml_kem_privkey_validate(kem, kem_dk, sizeof(kem_dk)),
                  "imb_ml_kem_privkey_validate");

        CHECK_PQC(imb_ml_dsa_keypair(dsa, dsa_pk, sizeof(dsa_pk), dsa_sk, sizeof(dsa_sk), NULL),
                  "imb_ml_dsa_keypair");
        CHECK_PQC(imb_ml_dsa_set_pubkey(dsa, dsa_pk, sizeof(dsa_pk)), "imb_ml_dsa_set_pubkey");
        CHECK_PQC(imb_ml_dsa_set_privkey(dsa, dsa_sk, sizeof(dsa_sk)), "imb_ml_dsa_set_privkey");
        CHECK_PQC(imb_ml_dsa_sign(dsa, dsa_sig, &dsa_sig_len, key, sizeof(key), NULL),
                  "imb_ml_dsa_sign");
        CHECK_PQC(imb_ml_dsa_verify(dsa, key, sizeof(key), dsa_sig, sizeof(dsa_sig), NULL),
                  "imb_ml_dsa_verify");
        CHECK_PQC(imb_ml_dsa_sign_internal(dsa, dsa_sig, &dsa_sig_len, key, sizeof(key), NULL, 0),
                  "imb_ml_dsa_sign_internal");
        CHECK_PQC(imb_ml_dsa_verify_internal(dsa, key, sizeof(key), dsa_sig, sizeof(dsa_sig)),
                  "imb_ml_dsa_verify_internal");
        CHECK_PQC(imb_ml_dsa_pubkey_validate(dsa, dsa_pk, sizeof(dsa_pk)),
                  "imb_ml_dsa_pubkey_validate");
        CHECK_PQC(imb_ml_dsa_privkey_validate(dsa, dsa_sk, sizeof(dsa_sk)),
                  "imb_ml_dsa_privkey_validate");
        CHECK_PQC(
                imb_ml_dsa_pubkey_from_privkey(dsa, dsa_sk, sizeof(dsa_sk), dsa_pk, sizeof(dsa_pk)),
                "imb_ml_dsa_pubkey_from_privkey");
#undef CHECK_PQC

        /* pointer reset without re-running the self-test must not lift the state */
        if (imb_set_pointers_mb_mgr(t_mgr, 0, 0) != t_mgr) {
                printf("%s: imb_set_pointers_mb_mgr failed\n", __func__);
                goto exit;
        }
        if (imb_get_errno(t_mgr) != IMB_ERR_SELFTEST || imb_get_features(t_mgr, &features) != 0 ||
            (features & IMB_FEATURE_SELF_TEST) == 0 ||
            (features & IMB_FEATURE_SELF_TEST_PASS) != 0) {
                printf("%s: imb_set_pointers_mb_mgr cleared the fail-closed state\n", __func__);
                goto exit;
        }
        memset(out, 0xa5, sizeof(out));
        IMB_SHA256(t_mgr, key, sizeof(key), out);
        if (IMB_GET_NEXT_JOB(t_mgr) != NULL || imb_get_errno(t_mgr) != IMB_ERR_SELFTEST ||
            memcmp(out, ref_out, sizeof(out)) != 0) {
                printf("%s: API's usable after imb_set_pointers_mb_mgr on failed manager\n",
                       __func__);
                goto exit;
        }
        print_progress();

        /*
         * No init_mb_mgr_*() call may lift the fail-closed state unless it
         * completes AND the self-test passes. The corrupting callback is
         * still installed here, so on every machine each entry point takes
         * one of two paths, both of which must leave the manager locked:
         * - the CPU supports the architecture: the init completes, the
         *   self-test runs and fails again -> IMB_ERR_SELFTEST;
         * - the CPU does not support it: the init returns early and must
         *   leave the existing fail-closed state untouched
         *   -> IMB_ERR_MISSING_CPUFLAGS_INIT_MGR.
         * This matters most for the ML-KEM/ML-DSA API's, which are not
         * covered by the manager function pointer stubs.
         */
        static const struct {
                void (*init_fn)(IMB_MGR *);
                uint64_t cpuflags;
                const char *name;
        } init_tab[] = {
                { .init_fn = init_mb_mgr_sse, .cpuflags = IMB_CPUFLAGS_SSE, .name = "sse" },
                { .init_fn = init_mb_mgr_avx2, .cpuflags = IMB_CPUFLAGS_AVX2, .name = "avx2" },
                { .init_fn = init_mb_mgr_avx512,
                  .cpuflags = IMB_CPUFLAGS_AVX512,
                  .name = "avx512" },
                { .init_fn = init_mb_mgr_avx10, .cpuflags = IMB_CPUFLAGS_AVX10, .name = "avx10" },
        };

        for (size_t i = 0; i < IMB_DIM(init_tab); i++) {
                if (imb_get_features(t_mgr, &features) != 0)
                        goto exit;

                const int exp_errno = ((features & init_tab[i].cpuflags) == init_tab[i].cpuflags)
                                              ? IMB_ERR_SELFTEST
                                              : IMB_ERR_MISSING_CPUFLAGS_INIT_MGR;

                /* re-arm the corrupting callback for architectures that run the test */
                test_ctx.corrupted_counter = 0;

                init_tab[i].init_fn(t_mgr);

                if (imb_get_errno(t_mgr) != exp_errno || imb_get_features(t_mgr, &features) != 0 ||
                    (features & IMB_FEATURE_SELF_TEST) == 0 ||
                    (features & IMB_FEATURE_SELF_TEST_PASS) != 0) {
                        printf("%s: init_mb_mgr_%s() cleared the fail-closed state\n", __func__,
                               init_tab[i].name);
                        goto exit;
                }

                /* PQC API's are not covered by the function pointer stubs */
                IMB_ML_DSA *new_dsa = NULL;

                if (imb_ml_dsa_new(t_mgr, IMB_ML_DSA_87, &new_dsa) != IMB_ERR_SELFTEST) {
                        printf("%s: init_mb_mgr_%s() re-enabled the ML-DSA API\n", __func__,
                               init_tab[i].name);
                        imb_ml_dsa_free(new_dsa);
                        goto exit;
                }
                print_progress();
        }

        /* clean re-initialization must restore the manager */
        if (imb_self_test_set_cb(t_mgr, NULL, NULL) != 0)
                goto exit;
        init_mb_mgr_auto(t_mgr, &arch);
        if (imb_get_errno(t_mgr) != 0 || imb_get_features(t_mgr, &features) != 0 ||
            (features & IMB_FEATURE_SELF_TEST_PASS) == 0) {
                printf("%s: re-init after self-test failure did not recover\n", __func__);
                goto exit;
        }
        if (IMB_GET_NEXT_JOB(t_mgr) == NULL) {
                printf("%s: job API not restored after re-init\n", __func__);
                goto exit;
        }
        print_progress();

        ret = 0;
exit:
        /* free() must keep working on a fail-closed manager */
        if (kem != NULL)
                imb_ml_kem_free(kem);
        if (dsa != NULL)
                imb_ml_dsa_free(dsa);
        free_mb_mgr(t_mgr);
        if (!quiet_mode)
                printf("\n");
        return ret;
}

static int
test_get_apis(struct IMB_MGR *mb_mgr)
{
        printf("Get APIs test:\n");

        /* ======== test imb_get_features with NULL parameters */
        uint64_t features;

        /* NULL mb_mgr */
        if (imb_get_features(NULL, &features) != EINVAL) {
                printf("%s: imb_get_features(NULL, &features) should return EINVAL\n", __func__);
                return 1;
        }
        print_progress();

        /* NULL p_features */
        if (imb_get_features(mb_mgr, NULL) != EINVAL) {
                printf("%s: imb_get_features(mb_mgr, NULL) should return EINVAL\n", __func__);
                return 1;
        }
        print_progress();

        /* Both NULL */
        if (imb_get_features(NULL, NULL) != EINVAL) {
                printf("%s: imb_get_features(NULL, NULL) should return EINVAL\n", __func__);
                return 1;
        }
        print_progress();

        /* Valid call */
        if (imb_get_features(mb_mgr, &features) != 0) {
                printf("%s: imb_get_features(mb_mgr, &features) should return 0\n", __func__);
                return 1;
        }
        print_progress();

        /* ======== test imb_get_flags with NULL parameters */
        uint64_t flags;

        /* NULL mb_mgr */
        if (imb_get_flags(NULL, &flags) != EINVAL) {
                printf("%s: imb_get_flags(NULL, &flags) should return EINVAL\n", __func__);
                return 1;
        }
        print_progress();

        /* NULL p_flags */
        if (imb_get_flags(mb_mgr, NULL) != EINVAL) {
                printf("%s: imb_get_flags(mb_mgr, NULL) should return EINVAL\n", __func__);
                return 1;
        }
        print_progress();

        /* Both NULL */
        if (imb_get_flags(NULL, NULL) != EINVAL) {
                printf("%s: imb_get_flags(NULL, NULL) should return EINVAL\n", __func__);
                return 1;
        }
        print_progress();

        /* Valid call */
        if (imb_get_flags(mb_mgr, &flags) != 0) {
                printf("%s: imb_get_flags(mb_mgr, &flags) should return 0\n", __func__);
                return 1;
        }
        print_progress();

        /* ======== test imb_get_ooo_mgr with NULL and invalid parameters */
        void *ooo_ptr;
        size_t ooo_size;
        const char *ooo_name;

        /* NULL state */
        if (imb_get_ooo_mgr(NULL, 0, &ooo_ptr, &ooo_size, &ooo_name) != EINVAL) {
                printf("%s: imb_get_ooo_mgr(NULL, ...) should return EINVAL\n", __func__);
                return 1;
        }
        print_progress();

        /* Invalid index - too large (20 OOO managers in table, indices 0-19) */
        if (imb_get_ooo_mgr(mb_mgr, 100, &ooo_ptr, &ooo_size, &ooo_name) != EINVAL) {
                printf("%s: imb_get_ooo_mgr with index 100 should return EINVAL\n", __func__);
                return 1;
        }
        print_progress();

        /* Valid call with index -1 (IMB_MGR itself) - note: ANY negative index works */
        if (imb_get_ooo_mgr(mb_mgr, -1, &ooo_ptr, &ooo_size, &ooo_name) != 0) {
                printf("%s: imb_get_ooo_mgr with index -1 should return 0\n", __func__);
                return 1;
        }
        if (ooo_ptr != (void *) mb_mgr) {
                printf("%s: imb_get_ooo_mgr with index -1 should return mb_mgr pointer\n",
                       __func__);
                return 1;
        }
        print_progress();

        /* Test with another negative index - should also work and return IMB_MGR info */
        if (imb_get_ooo_mgr(mb_mgr, -5, &ooo_ptr, &ooo_size, &ooo_name) != 0) {
                printf("%s: imb_get_ooo_mgr with negative index should return 0\n", __func__);
                return 1;
        }
        if (ooo_ptr != (void *) mb_mgr) {
                printf("%s: imb_get_ooo_mgr with negative index should return mb_mgr pointer\n",
                       __func__);
                return 1;
        }
        print_progress();

        /* Valid call with NULL output pointers (should still succeed) */
        if (imb_get_ooo_mgr(mb_mgr, 0, NULL, NULL, NULL) != 0) {
                printf("%s: imb_get_ooo_mgr with all NULL outputs should return 0\n", __func__);
                return 1;
        }
        print_progress();

        /* Valid call with valid index 0 */
        if (imb_get_ooo_mgr(mb_mgr, 0, &ooo_ptr, &ooo_size, &ooo_name) != 0) {
                printf("%s: imb_get_ooo_mgr with index 0 should return 0\n", __func__);
                return 1;
        }
        print_progress();

        /* Valid call with partial NULL outputs */
        if (imb_get_ooo_mgr(mb_mgr, 1, &ooo_ptr, NULL, NULL) != 0) {
                printf("%s: imb_get_ooo_mgr with only ooo_ptr should return 0\n", __func__);
                return 1;
        }
        print_progress();

        if (imb_get_ooo_mgr(mb_mgr, 2, NULL, &ooo_size, NULL) != 0) {
                printf("%s: imb_get_ooo_mgr with only ooo_size should return 0\n", __func__);
                return 1;
        }
        print_progress();

        if (imb_get_ooo_mgr(mb_mgr, 3, NULL, NULL, &ooo_name) != 0) {
                printf("%s: imb_get_ooo_mgr with only ooo_name should return 0\n", __func__);
                return 1;
        }
        print_progress();

        if (!quiet_mode)
                printf("\n");
        return 0;
}

/*
 * @brief Tests invalid tag verification job arguments
 */
static int
test_job_verify_api(struct IMB_MGR *mb_mgr)
{
        struct chacha20_poly1305_context_data chacha_ctx;
        struct gcm_context_data gcm_ctx;
        struct IMB_JOB template_job;
        static const struct {
                IMB_CIPHER_MODE cipher;
                IMB_CIPHER_DIRECTION dir;
                IMB_HASH_ALG hash;
                IMB_CHAIN_ORDER order;
                int err;
        } inv_tab[] = {
                { IMB_CIPHER_GCM_VERIFY, IMB_DIR_ENCRYPT, IMB_AUTH_AES_GMAC, IMB_ORDER_HASH_CIPHER,
                  IMB_ERR_JOB_CIPH_DIR },
                { IMB_CIPHER_GCM_VERIFY, IMB_DIR_DECRYPT, IMB_AUTH_NULL, IMB_ORDER_HASH_CIPHER,
                  IMB_ERR_HASH_ALGO },
                { IMB_CIPHER_CCM, IMB_DIR_ENCRYPT, IMB_AUTH_AES_CCM_VERIFY, IMB_ORDER_HASH_CIPHER,
                  IMB_ERR_JOB_CIPH_DIR },
                { IMB_CIPHER_CCM, IMB_DIR_DECRYPT, IMB_AUTH_AES_CCM_VERIFY, IMB_ORDER_HASH_CIPHER,
                  IMB_ERR_JOB_CHAIN_ORDER },
                { IMB_CIPHER_NULL, IMB_DIR_DECRYPT, IMB_AUTH_AES_CCM_VERIFY, IMB_ORDER_CIPHER_HASH,
                  IMB_ERR_CIPH_MODE },
        };

        printf("Invalid tag verification arguments test:\n");

        for (size_t i = 0; i < DIM(inv_tab); i++) {
                fill_in_job(&template_job, inv_tab[i].cipher, inv_tab[i].dir, inv_tab[i].hash,
                            inv_tab[i].order, &chacha_ctx, &gcm_ctx);
                /* fill_in_job() selects IMB_CIPHER_GCM for IMB_AUTH_AES_GMAC */
                template_job.cipher_mode = inv_tab[i].cipher;
                template_job.hash_alg = inv_tab[i].hash;
                if (!is_submit_invalid(mb_mgr, &template_job, (int) i, inv_tab[i].err))
                        return 1;
                print_progress();
        }

        fill_in_job(&template_job, IMB_CIPHER_GCM_VERIFY, IMB_DIR_DECRYPT, IMB_AUTH_AES_GMAC,
                    IMB_ORDER_HASH_CIPHER, &chacha_ctx, &gcm_ctx);
        template_job.cipher_mode = IMB_CIPHER_GCM_VERIFY;

        /* tag verification is not supported by the AEAD burst API */
        if (IMB_SUBMIT_AEAD_BURST(mb_mgr, &template_job, 1, IMB_CIPHER_GCM_VERIFY, IMB_DIR_DECRYPT,
                                  IMB_KEY_128_BYTES) != 0 ||
            imb_get_errno(mb_mgr) != IMB_ERR_CIPH_MODE) {
                printf("%s: AEAD burst API accepted IMB_CIPHER_GCM_VERIFY\n", __func__);
                return 1;
        }
        print_progress();

        fill_in_job(&template_job, IMB_CIPHER_CCM, IMB_DIR_DECRYPT, IMB_AUTH_AES_CCM_VERIFY,
                    IMB_ORDER_CIPHER_HASH, &chacha_ctx, &gcm_ctx);
        if (IMB_SUBMIT_AEAD_BURST(mb_mgr, &template_job, 1, IMB_CIPHER_CCM, IMB_DIR_DECRYPT,
                                  IMB_KEY_128_BYTES) != 0 ||
            imb_get_errno(mb_mgr) != IMB_ERR_HASH_ALGO ||
            template_job.status != IMB_STATUS_INVALID_ARGS) {
                printf("%s: AEAD burst API accepted IMB_AUTH_AES_CCM_VERIFY\n", __func__);
                return 1;
        }
        print_progress();

        /* tag verification is not supported by the hash burst API */
        fill_in_job(&template_job, IMB_CIPHER_NULL, IMB_DIR_ENCRYPT, IMB_AUTH_AES_GMAC_128_VERIFY,
                    IMB_ORDER_HASH_CIPHER, &chacha_ctx, &gcm_ctx);
        if (IMB_SUBMIT_HASH_BURST(mb_mgr, &template_job, 1, IMB_AUTH_AES_GMAC_128_VERIFY) != 0 ||
            imb_get_errno(mb_mgr) != IMB_ERR_HASH_ALGO) {
                printf("%s: hash burst API accepted IMB_AUTH_AES_GMAC_128_VERIFY\n", __func__);
                return 1;
        }
        print_progress();

        if (!quiet_mode)
                printf("\n");
        return 0;
}

int
api_test(struct IMB_MGR *mb_mgr)
{
        int errors = 0, run = 0;
        struct test_suite_context ctx;

        test_suite_start(&ctx, "INVALID-JOB-ARGS");

        errors += test_job_api(mb_mgr);
        run++;

        errors += test_burst_api(mb_mgr);
        run++;

        errors += test_job_invalid_mac_args(mb_mgr);
        run++;

        errors += test_job_invalid_cipher_args(mb_mgr);
        run++;

        errors += test_job_invalid_misc_args(mb_mgr);
        run++;

        errors += test_job_verify_api(mb_mgr);
        run++;

        errors += test_reset_api(mb_mgr);
        run++;

        errors += test_self_test_api(mb_mgr);
        run++;

        errors += test_self_test_fail_closed();
        run++;

        errors += test_get_apis(mb_mgr);
        run++;

        test_suite_update(&ctx, run - errors, errors);

        test_suite_end(&ctx);

        return errors;
}
