/**********************************************************************
  Copyright(c) 2026, Intel Corporation All rights reserved.

  SPDX-License-Identifier: BSD-3-Clause
**********************************************************************/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <intel-ipsec-mb.h>

#include "algo_maps.h"
#include "job_utils.h"
#include "utils.h"
#include "xvalid_provider.h"
#include "xvalid_provider_impl.h"

struct native_provider_ctx {
        IMB_MGR *mb_mgr;
        IMB_ARCH arch;
        uint64_t features;
};

/* Return the display name for a selected library architecture. */
static const char *
native_ipsec_provider_arch_name(const IMB_ARCH arch)
{
        switch (arch) {
        case IMB_ARCH_SSE:
                return "sse";
        case IMB_ARCH_AVX2:
                return "avx2";
        case IMB_ARCH_AVX512:
                return "avx512";
        case IMB_ARCH_AVX10:
                return "avx10";
        case IMB_ARCH_NONE:
        default:
                return "native";
        }
}

/* Translate the xvalid direction to the library job direction. */
static IMB_CIPHER_DIRECTION
native_ipsec_provider_direction(enum xvalid_cipher_direction dir)
{
        return (dir == XVALID_CIPHER_DIR_DECRYPT) ? IMB_DIR_DECRYPT : IMB_DIR_ENCRYPT;
}

/* Validate and stage a key in a zero-padded buffer. */
static int
native_ipsec_provider_stage_key(const uint8_t *src, uint32_t src_len, uint8_t *dst, size_t dst_len)
{
        if ((dst == NULL) || ((src == NULL) && (src_len != 0)))
                return -1;

        if (src_len > dst_len)
                return -1;

        memset(dst, 0, dst_len);
        if (src_len > 0)
                memcpy(dst, src, src_len);
        return 0;
}

/* Compare tags without returning early on a mismatching byte. */
static int
native_ipsec_provider_tag_equal(const uint8_t *expected, const uint8_t *actual, uint32_t len)
{
        uint8_t diff = 0;

        if ((expected == NULL) || (actual == NULL))
                return -1;

        /* Accumulate differences across the full tag to avoid an early-exit comparison. */
        for (uint32_t i = 0; i < len; i++)
                diff |= expected[i] ^ actual[i];

        return diff;
}

/* Check the supplied cipher key length against the selected parameters. */
static int
native_ipsec_provider_validate_key_len(const struct params_s *job_params, const uint32_t key_len)
{
        if ((job_params == NULL) || (job_params->cipher_mode == IMB_CIPHER_NULL))
                return 0;

        if (key_len != job_params->key_size)
                return -1;

        return 0;
}

/* Check the IV length required by the selected cipher mode. */
static int
native_ipsec_provider_validate_iv_len(const struct params_s *job_params, const uint32_t iv_len)
{
        if ((job_params == NULL) || (job_params->cipher_mode == IMB_CIPHER_NULL))
                return 0;

        switch (job_params->cipher_mode) {
        case IMB_CIPHER_DES:
        case IMB_CIPHER_DOCSIS_DES:
        case IMB_CIPHER_DES3:
        case IMB_CIPHER_KASUMI_UEA1:
                return (iv_len == 8) ? 0 : -1;
        case IMB_CIPHER_CHACHA20:
        case IMB_CIPHER_CHACHA20_POLY1305:
        case IMB_CIPHER_CHACHA20_POLY1305_SGL:
        case IMB_CIPHER_SM4_GCM:
                return (iv_len == 12) ? 0 : -1;
        /* AES-GCM supports non-96-bit IVs; the job API requires a non-empty IV. */
        case IMB_CIPHER_GCM:
        case IMB_CIPHER_GCM_SGL:
                return (iv_len > 0) ? 0 : -1;
        /* CCM encodes its message-length field in the nonce, limiting it to 7-13 bytes. */
        case IMB_CIPHER_CCM:
                return ((iv_len >= 7) && (iv_len <= 13)) ? 0 : -1;
        /* AES-CTR and SM4-CTR accept either a 12-byte or full 16-byte counter block. */
        case IMB_CIPHER_CNTR:
        case IMB_CIPHER_SM4_CNTR:
                return ((iv_len == 12) || (iv_len == 16)) ? 0 : -1;
        case IMB_CIPHER_ZUC_EEA3:
        case IMB_CIPHER_ZUC_NEA6:
        case IMB_CIPHER_SNOW3G_UEA2:
        case IMB_CIPHER_SNOW5G_NEA4:
        case IMB_CIPHER_AES_NEA5:
        case IMB_CIPHER_CBC:
        case IMB_CIPHER_CFB:
        case IMB_CIPHER_DOCSIS_SEC_BPI:
        case IMB_CIPHER_SM4_CBC:
                return (iv_len == 16) ? 0 : -1;
        case IMB_CIPHER_ECB:
        case IMB_CIPHER_SM4_ECB:
                return (iv_len == 0) ? 0 : -1;
        default:
                return (iv_len != 0) ? 0 : -1;
        }
}

/* Return whether the cipher mode appears in the native algorithm map. */
static int
native_ipsec_provider_supports_cipher_mode(const IMB_CIPHER_MODE cipher_mode)
{
        for (size_t i = 0; i < num_cipher_algo_str_map; i++) {
                if (cipher_algo_str_map[i].values.job_params.cipher_mode == cipher_mode)
                        return 1;
        }

        return 0;
}

/* Enforce fixed authentication-key lengths for the algorithms listed here. */
static int
native_ipsec_provider_validate_auth_key_len(const IMB_HASH_ALG hash_alg, const uint32_t key_len)
{
        uint32_t expected_len;

        /* Enforce fixed auth-key sizes for the algorithms listed in this helper. */
        switch (hash_alg) {
        case IMB_AUTH_AES_XCBC:
        case IMB_AUTH_AES_CMAC:
        case IMB_AUTH_ZUC_EIA3:
        case IMB_AUTH_SNOW3G_UIA2:
        case IMB_AUTH_KASUMI_UIA1:
        case IMB_AUTH_GHASH:
        case IMB_AUTH_AES_GMAC_128:
                expected_len = 16;
                break;
        case IMB_AUTH_AES_GMAC_192:
                expected_len = 24;
                break;
        case IMB_AUTH_AES_CMAC_256:
        case IMB_AUTH_POLY1305:
        case IMB_AUTH_AES_NIA5:
        case IMB_AUTH_ZUC_NIA6:
        case IMB_AUTH_SNOW5G_NIA4:
        case IMB_AUTH_AES_GMAC_256:
                expected_len = 32;
                break;
        default:
                return 0;
        }

        return (key_len == expected_len) ? 0 : -1;
}

/* Return whether the hash algorithm appears in the native algorithm map. */
static int
native_ipsec_provider_supports_hash_alg(const IMB_HASH_ALG hash_alg)
{
        for (size_t i = 0; i < num_hash_algo_str_map; i++) {
                if (hash_algo_str_map[i].values.job_params.hash_alg == hash_alg)
                        return 1;
        }

        return 0;
}

/* Return whether the cipher and hash form a supported AEAD combination. */
static int
native_ipsec_provider_supports_aead_pair(const IMB_CIPHER_MODE cipher_mode,
                                         const IMB_HASH_ALG hash_alg)
{
        for (size_t i = 0; i < num_aead_algo_str_map; i++) {
                if ((aead_algo_str_map[i].values.job_params.cipher_mode == cipher_mode) &&
                    (aead_algo_str_map[i].values.job_params.hash_alg == hash_alg))
                        return 1;
        }

        return 0;
}

/* Determine whether the native provider supports the requested parameters. */
static int
native_ipsec_provider_supports_params(const struct xval_prov *provider, const void *params)
{
        const struct params_s *job_params = (const struct params_s *) params;

        (void) provider;

        if (job_params == NULL)
                return 0;

        if (job_params->cipher_mode == IMB_CIPHER_NULL && job_params->hash_alg == IMB_AUTH_NULL)
                return 0;

        /* AEAD support is defined by a valid cipher/hash pair, not either mode alone. */
        if ((job_params->cipher_mode != IMB_CIPHER_NULL) && (job_params->hash_alg != IMB_AUTH_NULL))
                return native_ipsec_provider_supports_aead_pair(job_params->cipher_mode,
                                                                job_params->hash_alg);

        if (job_params->cipher_mode != IMB_CIPHER_NULL &&
            !native_ipsec_provider_supports_cipher_mode(job_params->cipher_mode))
                return 0;

        if (job_params->hash_alg != IMB_AUTH_NULL &&
            !native_ipsec_provider_supports_hash_alg(job_params->hash_alg))
                return 0;

        if (job_params->cipher_mode == IMB_CIPHER_NULL)
                return job_params->hash_alg != IMB_AUTH_NULL;

        return 1;
}

/* Run an AEAD operation through the multi-buffer job API. */
static int
native_ipsec_provider_aead_crypt(const struct xval_prov *provider, const void *params,
                                 const struct xvalid_aead_request *request)
{
        struct native_provider_ctx *ctx = NULL;
        struct cipher_auth_keys keys;
        IMB_JOB template_job;
        IMB_JOB *job;
        uint8_t *tmp_buf = NULL;
        uint8_t auth_iv[16] = { 0 };
        uint8_t iv_copy_local[16] = { 0 };
        uint8_t *iv_copy = iv_copy_local;
        uint8_t *iv_copy_dynamic = NULL;
        uint8_t computed_tag[16] = { 0 };
        uint8_t *tag_out = NULL;
        uint8_t key_buf[MAX_KEY_SIZE] = { 0 };
        struct params_s job_params_local;
        const struct params_s *job_params;
        int ret = -1;

        if ((provider == NULL) || (provider->ctx == NULL) || (request == NULL) || (params == NULL))
                return -1;

        ctx = provider->ctx;
        job_params = (const struct params_s *) params;

        if (!native_ipsec_provider_supports_params(provider, params) ||
            (job_params->cipher_mode == IMB_CIPHER_NULL) ||
            (job_params->hash_alg == IMB_AUTH_NULL) || (request->key == NULL) ||
            (request->iv == NULL) || (request->tag == NULL) || (request->src == NULL) ||
            (request->dst == NULL) || ((request->aad_len > 0) && (request->aad == NULL)))
                return -1;

        if (request->tag_len > sizeof(computed_tag))
                return -1;

        if (native_ipsec_provider_validate_key_len(job_params, request->key_len) < 0)
                return -1;

        if (native_ipsec_provider_validate_iv_len(job_params, request->iv_len) < 0)
                return -1;

        if (request->key_len > sizeof(key_buf))
                return -1;

        if (native_ipsec_provider_stage_key(request->key, request->key_len, key_buf,
                                            sizeof(key_buf)) < 0)
                return -1;

        job_params_local = *job_params;
        job_params_local.aad_size = request->aad_len;

        memset(&keys, 0, sizeof(keys));
        memset(&template_job, 0, sizeof(template_job));

        tmp_buf = malloc(request->msg_len + offset);
        if (tmp_buf == NULL)
                goto exit;

        memset(tmp_buf, 0, offset);
        memcpy(tmp_buf + offset, request->src, request->msg_len);

        if (fill_keys(ctx->mb_mgr, &keys, key_buf, NULL, job_params, NULL) < 0)
                goto exit;

        /* Only GCM modes accept IVs larger than the local buffer. */
        if (request->iv_len > sizeof(iv_copy_local)) {
                if ((job_params->cipher_mode != IMB_CIPHER_GCM) &&
                    (job_params->cipher_mode != IMB_CIPHER_GCM_SGL))
                        goto exit;

                iv_copy_dynamic = malloc(request->iv_len);
                if (iv_copy_dynamic == NULL)
                        goto exit;
                iv_copy = iv_copy_dynamic;
        }

        memcpy(iv_copy, request->iv, request->iv_len);

        /* Decrypt into a temporary tag, then compare it with the caller's expected tag. */
        tag_out = (request->dir == XVALID_CIPHER_DIR_DECRYPT) ? computed_tag : request->tag;

        if (fill_job(&template_job, &job_params_local, tmp_buf + offset, tag_out, request->aad,
                     request->msg_len, (uint8_t) request->tag_len,
                     native_ipsec_provider_direction(request->dir), &keys, iv_copy, auth_iv, 0) < 0)
                goto exit;

        template_job.iv = iv_copy;
        template_job.iv_len_in_bytes = request->iv_len;

        job = IMB_GET_NEXT_JOB(ctx->mb_mgr);
        *job = template_job;
        job = IMB_SUBMIT_JOB(ctx->mb_mgr);

        if (job == NULL)
                job = IMB_FLUSH_JOB(ctx->mb_mgr);

        if ((job == NULL) || (job->status != IMB_STATUS_COMPLETED))
                goto exit;

        if (request->dir == XVALID_CIPHER_DIR_DECRYPT) {
                if (native_ipsec_provider_tag_equal(request->tag, computed_tag, request->tag_len) !=
                    0)
                        goto exit;
        }

        memcpy(request->dst, tmp_buf + offset, request->msg_len);
        ret = 0;

exit:
        if (tmp_buf != NULL) {
                imb_clear_mem(tmp_buf, request->msg_len + offset);
                free(tmp_buf);
        }
        if (iv_copy_dynamic != NULL) {
                imb_clear_mem(iv_copy_dynamic, request->iv_len);
                free(iv_copy_dynamic);
        }
        imb_clear_mem(key_buf, sizeof(key_buf));
        imb_clear_mem(iv_copy_local, sizeof(iv_copy_local));
        imb_clear_mem(auth_iv, sizeof(auth_iv));
        imb_clear_mem(computed_tag, sizeof(computed_tag));
        imb_clear_mem(&keys, sizeof(keys));
        return ret;
}

/* Compute a standalone digest or authentication tag through the job API. */
static int
native_ipsec_provider_hash_compute(const struct xval_prov *provider, const void *params,
                                   const struct xvalid_hash_request *request)
{
        struct native_provider_ctx *ctx = NULL;
        struct cipher_auth_keys keys;
        IMB_JOB template_job;
        IMB_JOB *job;
        uint8_t *tmp_buf = NULL;
        uint8_t auth_iv[16] = { 0 };
        uint8_t *auth_iv_dynamic = NULL;
        uint8_t *auth_iv_ptr = auth_iv;
        uint8_t auth_key_buf[MAX_KEY_SIZE] = { 0 };
        const struct params_s *job_params;
        int ret = -1;

        if ((provider == NULL) || (provider->ctx == NULL) || (request == NULL) || (params == NULL))
                return -1;

        ctx = provider->ctx;
        job_params = (const struct params_s *) params;

        if (!native_ipsec_provider_supports_params(provider, params) ||
            (job_params->cipher_mode != IMB_CIPHER_NULL) || (job_params->hash_alg == IMB_AUTH_NULL))
                return -1;

        if ((request->auth_iv == NULL) && (request->auth_iv_len > 0))
                return -1;

        if ((request->auth_key == NULL) && (request->auth_key_len > 0))
                return -1;

        if ((job_params->hash_alg == IMB_AUTH_AES_GMAC_128) ||
            (job_params->hash_alg == IMB_AUTH_AES_GMAC_192) ||
            (job_params->hash_alg == IMB_AUTH_AES_GMAC_256)) {
                /* GMAC requires a non-empty IV, unlike the other hash-only algorithms. */
                if ((request->auth_iv == NULL) || (request->auth_iv_len == 0))
                        return -1;
        } else if ((job_params->hash_alg == IMB_AUTH_ZUC_EIA3) ||
                   (job_params->hash_alg == IMB_AUTH_ZUC_NIA6) ||
                   (job_params->hash_alg == IMB_AUTH_SNOW3G_UIA2) ||
                   (job_params->hash_alg == IMB_AUTH_SNOW5G_NIA4) ||
                   (job_params->hash_alg == IMB_AUTH_AES_NIA5)) {
                /* Wireless integrity algorithms consume a fixed 16-byte auth IV. */
                if ((request->auth_iv == NULL) || (request->auth_iv_len != 16))
                        return -1;
        }

        if ((request->msg == NULL) && (request->msg_len > 0))
                return -1;

        if ((request->digest == NULL) && (request->digest_len > 0))
                return -1;

        if (request->auth_key_len > sizeof(auth_key_buf))
                return -1;

        if (native_ipsec_provider_validate_auth_key_len(job_params->hash_alg,
                                                        request->auth_key_len) < 0)
                return -1;

        /* Keep variable-length GMAC IVs off the stack when they exceed the local buffer. */
        if (request->auth_iv_len > sizeof(auth_iv)) {
                if ((job_params->hash_alg != IMB_AUTH_AES_GMAC_128) &&
                    (job_params->hash_alg != IMB_AUTH_AES_GMAC_192) &&
                    (job_params->hash_alg != IMB_AUTH_AES_GMAC_256))
                        return -1;

                auth_iv_dynamic = malloc(request->auth_iv_len);
                if (auth_iv_dynamic == NULL)
                        return -1;
                auth_iv_ptr = auth_iv_dynamic;
        }

        if ((request->auth_iv != NULL) && (request->auth_iv_len > 0))
                memcpy(auth_iv_ptr, request->auth_iv, request->auth_iv_len);

        memset(&keys, 0, sizeof(keys));
        memset(&template_job, 0, sizeof(template_job));

        if (native_ipsec_provider_stage_key(request->auth_key, request->auth_key_len, auth_key_buf,
                                            sizeof(auth_key_buf)) < 0)
                goto exit;

        tmp_buf = malloc(request->msg_len + offset);
        if (tmp_buf == NULL)
                goto exit;

        memset(tmp_buf, 0, offset);
        if (request->msg_len > 0)
                memcpy(tmp_buf + offset, request->msg, request->msg_len);

        /* HMAC uses precomputed ipad/opad keys; other algorithms use fill_keys(). */
        if (job_params->hash_alg == IMB_AUTH_HMAC_SHA_1 ||
            job_params->hash_alg == IMB_AUTH_HMAC_SHA_224 ||
            job_params->hash_alg == IMB_AUTH_HMAC_SHA_256 ||
            job_params->hash_alg == IMB_AUTH_HMAC_SHA_384 ||
            job_params->hash_alg == IMB_AUTH_HMAC_SHA_512 ||
            job_params->hash_alg == IMB_AUTH_HMAC_SM3 ||
            job_params->hash_alg == IMB_AUTH_HMAC_SHA3_224 ||
            job_params->hash_alg == IMB_AUTH_HMAC_SHA3_256 ||
            job_params->hash_alg == IMB_AUTH_HMAC_SHA3_384 ||
            job_params->hash_alg == IMB_AUTH_HMAC_SHA3_512 ||
            job_params->hash_alg == IMB_AUTH_MD5) {
                imb_hmac_ipad_opad(ctx->mb_mgr, job_params->hash_alg, auth_key_buf,
                                   request->auth_key_len, keys.ipad, keys.opad);
        } else if (fill_keys(ctx->mb_mgr, &keys, NULL, auth_key_buf, job_params, NULL) < 0) {
                goto exit;
        }

        if (fill_job(&template_job, job_params, tmp_buf + offset, request->digest, NULL,
                     request->msg_len, (uint8_t) request->digest_len,
                     native_ipsec_provider_direction(XVALID_CIPHER_DIR_ENCRYPT), &keys, NULL,
                     auth_iv_ptr, 0) < 0)
                goto exit;

        if ((job_params->hash_alg == IMB_AUTH_AES_GMAC_128) ||
            (job_params->hash_alg == IMB_AUTH_AES_GMAC_192) ||
            (job_params->hash_alg == IMB_AUTH_AES_GMAC_256)) {
                template_job.u.GMAC._iv = auth_iv_ptr;
                template_job.u.GMAC.iv_len_in_bytes = request->auth_iv_len;
        }

        template_job.auth_tag_output_len_in_bytes = request->digest_len;

        job = IMB_GET_NEXT_JOB(ctx->mb_mgr);
        *job = template_job;
        job = IMB_SUBMIT_JOB(ctx->mb_mgr);

        if (job == NULL)
                job = IMB_FLUSH_JOB(ctx->mb_mgr);

        if ((job == NULL) || (job->status != IMB_STATUS_COMPLETED))
                goto exit;

        ret = 0;

exit:
        if (tmp_buf != NULL) {
                imb_clear_mem(tmp_buf, request->msg_len + offset);
                free(tmp_buf);
        }
        imb_clear_mem(auth_iv, sizeof(auth_iv));
        if (auth_iv_dynamic != NULL) {
                imb_clear_mem(auth_iv_dynamic, request->auth_iv_len);
                free(auth_iv_dynamic);
        }
        imb_clear_mem(auth_key_buf, sizeof(auth_key_buf));
        imb_clear_mem(&keys, sizeof(keys));
        return ret;
}

/* Run a cipher-only operation through the multi-buffer job API. */
static int
native_ipsec_provider_cipher_crypt(const struct xval_prov *provider, const void *params,
                                   const struct xvalid_cipher_request *request)
{
        struct native_provider_ctx *ctx = NULL;
        struct cipher_auth_keys keys;
        IMB_JOB template_job;
        IMB_JOB *job;
        uint8_t *tmp_buf = NULL;
        uint8_t key_buf[MAX_KEY_SIZE] = { 0 };
        uint8_t iv_copy[16] = { 0 };
        DECLARE_ALIGNED(uint64_t ks1[IMB_DES_KEY_SCHED_SIZE / sizeof(uint64_t)], 16);
        DECLARE_ALIGNED(uint64_t ks2[IMB_DES_KEY_SCHED_SIZE / sizeof(uint64_t)], 16);
        DECLARE_ALIGNED(uint64_t ks3[IMB_DES_KEY_SCHED_SIZE / sizeof(uint64_t)], 16);
        const void *des3_keys[3] = { ks1, ks2, ks3 };
        const struct params_s *job_params;
        int ret = -1;

        if ((provider == NULL) || (provider->ctx == NULL) || (request == NULL) || (params == NULL))
                return -1;

        ctx = provider->ctx;
        job_params = (const struct params_s *) params;

        if (!native_ipsec_provider_supports_params(provider, params) ||
            (job_params->cipher_mode == IMB_CIPHER_NULL) || (job_params->hash_alg != IMB_AUTH_NULL))
                return -1;

        if ((request->key == NULL) && (request->key_len > 0))
                return -1;

        if ((request->src == NULL) && (request->msg_len > 0))
                return -1;

        if ((request->dst == NULL) && (request->msg_len > 0))
                return -1;

        if ((request->iv == NULL) && (request->iv_len > 0))
                return -1;

        if (native_ipsec_provider_validate_key_len(job_params, request->key_len) < 0)
                return -1;

        if (native_ipsec_provider_validate_iv_len(job_params, request->iv_len) < 0)
                return -1;

        if (request->key_len > sizeof(key_buf))
                return -1;

        if (native_ipsec_provider_stage_key(request->key, request->key_len, key_buf,
                                            sizeof(key_buf)) < 0)
                return -1;

        memset(&keys, 0, sizeof(keys));
        memset(&template_job, 0, sizeof(template_job));

        tmp_buf = malloc(request->msg_len + offset);
        if (tmp_buf == NULL)
                goto exit;

        memset(tmp_buf, 0, offset);
        if (request->msg_len > 0)
                memcpy(tmp_buf + offset, request->src, request->msg_len);

        /* 3DES needs three independent DES schedules instead of fill_keys(). */
        if (job_params->cipher_mode == IMB_CIPHER_DES3) {
                if (request->key_len < 24)
                        goto exit;

                des_key_schedule(ks1, key_buf);
                des_key_schedule(ks2, key_buf + 8);
                des_key_schedule(ks3, key_buf + 16);
        } else {
                if (fill_keys(ctx->mb_mgr, &keys, key_buf, NULL, job_params, NULL) < 0)
                        goto exit;
        }

        if (request->iv_len > sizeof(iv_copy))
                goto exit;

        if (request->iv_len > 0)
                memcpy(iv_copy, request->iv, request->iv_len);

        if (fill_job(&template_job, job_params, tmp_buf + offset, NULL, NULL, request->msg_len, 0,
                     native_ipsec_provider_direction(request->dir), &keys, iv_copy, NULL, 0) < 0)
                goto exit;

        if (job_params->cipher_mode == IMB_CIPHER_DES3) {
                template_job.enc_keys = des3_keys;
                template_job.dec_keys = des3_keys;
        }

        template_job.iv = iv_copy;
        template_job.iv_len_in_bytes = request->iv_len;

        job = IMB_GET_NEXT_JOB(ctx->mb_mgr);
        *job = template_job;
        job = IMB_SUBMIT_JOB(ctx->mb_mgr);

        if (job == NULL)
                job = IMB_FLUSH_JOB(ctx->mb_mgr);

        if ((job == NULL) || (job->status != IMB_STATUS_COMPLETED))
                goto exit;

        if (request->msg_len > 0)
                memcpy(request->dst, tmp_buf + offset, request->msg_len);
        ret = 0;

exit:
        if (tmp_buf != NULL) {
                imb_clear_mem(tmp_buf, request->msg_len + offset);
                free(tmp_buf);
        }
        imb_clear_mem(key_buf, sizeof(key_buf));
        imb_clear_mem(iv_copy, sizeof(iv_copy));
        if (job_params->cipher_mode == IMB_CIPHER_DES3) {
                imb_clear_mem(ks1, sizeof(ks1));
                imb_clear_mem(ks2, sizeof(ks2));
                imb_clear_mem(ks3, sizeof(ks3));
        }
        imb_clear_mem(&keys, sizeof(keys));
        return ret;
}

/* Release the manager and context owned by the native provider. */
static void
native_ipsec_provider_free(struct xval_prov *provider)
{
        struct native_provider_ctx *ctx = NULL;

        if (provider == NULL)
                return;

        ctx = provider->ctx;
        if (ctx != NULL) {
                if (ctx->mb_mgr != NULL)
                        free_mb_mgr(ctx->mb_mgr);
                free(ctx);
                provider->ctx = NULL;
        }
}

/* Initialize a provider context for the requested library architecture. */
static int
init_native_provider_arch(struct xval_prov *provider, const struct xval_prov_params *params,
                          IMB_ARCH arch)
{
        struct native_provider_ctx *ctx = NULL;

        if ((provider == NULL) || (params == NULL))
                return -1;

        ctx = calloc(1, sizeof(*ctx));
        if (ctx == NULL) {
                fprintf(stderr, "Native provider allocation failed\n");
                return -1;
        }

        ctx->mb_mgr = alloc_mb_mgr(params->flags);
        if (ctx->mb_mgr == NULL) {
                fprintf(stderr, "MB MGR could not be allocated\n");
                free(ctx);
                return -1;
        }

        switch (arch) {
        case IMB_ARCH_NONE:
                init_mb_mgr_auto(ctx->mb_mgr, &ctx->arch);
                break;
        case IMB_ARCH_SSE:
                init_mb_mgr_sse(ctx->mb_mgr);
                ctx->arch = IMB_ARCH_SSE;
                break;
        case IMB_ARCH_AVX2:
                init_mb_mgr_avx2(ctx->mb_mgr);
                ctx->arch = IMB_ARCH_AVX2;
                break;
        case IMB_ARCH_AVX512:
                init_mb_mgr_avx512(ctx->mb_mgr);
                ctx->arch = IMB_ARCH_AVX512;
                break;
        case IMB_ARCH_AVX10:
                init_mb_mgr_avx10(ctx->mb_mgr);
                ctx->arch = IMB_ARCH_AVX10;
                break;
        default:
                fprintf(stderr, "Invalid architecture\n");
                free_mb_mgr(ctx->mb_mgr);
                free(ctx);
                return -1;
        }

        if (imb_get_errno(ctx->mb_mgr) != 0) {
                fprintf(stderr, "Error initializing MB_MGR structure! %s\n",
                        imb_get_strerror(imb_get_errno(ctx->mb_mgr)));
                free_mb_mgr(ctx->mb_mgr);
                free(ctx);
                return -1;
        }

        ctx->features = 0;
        if (imb_get_features(ctx->mb_mgr, &ctx->features) != 0) {
                fprintf(stderr, "MB MGR get features failure\n");
                free_mb_mgr(ctx->mb_mgr);
                free(ctx);
                return -1;
        }

        provider->name = native_ipsec_provider_arch_name(ctx->arch);
        provider->supports_params = native_ipsec_provider_supports_params;
        provider->cipher_crypt = native_ipsec_provider_cipher_crypt;
        provider->hash_compute = native_ipsec_provider_hash_compute;
        provider->aead_crypt = native_ipsec_provider_aead_crypt;
        provider->free = native_ipsec_provider_free;
        provider->ctx = ctx;
        return 0;
}

/* Initialize the native provider using automatic architecture selection. */
static int
init_native_provider(struct xval_prov *provider, const struct xval_prov_params *params)
{
        return init_native_provider_arch(provider, params, IMB_ARCH_NONE);
}

/* Initialize the native backend through the private provider interface. */
int
xval_prov_private_init(struct xval_prov *provider, const struct xval_prov_params *params)
{
        return init_native_provider(provider, params);
}

/* Initialize a native provider pinned to SSE. */
static int
init_sse_provider(struct xval_prov *provider, const struct xval_prov_params *params)
{
        return init_native_provider_arch(provider, params, IMB_ARCH_SSE);
}

/* Initialize a native provider pinned to AVX2. */
static int
init_avx2_provider(struct xval_prov *provider, const struct xval_prov_params *params)
{
        return init_native_provider_arch(provider, params, IMB_ARCH_AVX2);
}

/* Initialize a native provider pinned to AVX-512. */
static int
init_avx512_provider(struct xval_prov *provider, const struct xval_prov_params *params)
{
        return init_native_provider_arch(provider, params, IMB_ARCH_AVX512);
}

/* Initialize a native provider pinned to AVX10. */
static int
init_avx10_provider(struct xval_prov *provider, const struct xval_prov_params *params)
{
        return init_native_provider_arch(provider, params, IMB_ARCH_AVX10);
}

const struct xval_prov_impl xval_prov_native_impl = {
        .name = "native",
        .init = init_native_provider,
};

const struct xval_prov_impl xval_prov_sse_impl = {
        .name = "sse",
        .init = init_sse_provider,
};

const struct xval_prov_impl xval_prov_avx2_impl = {
        .name = "avx2",
        .init = init_avx2_provider,
};

const struct xval_prov_impl xval_prov_avx512_impl = {
        .name = "avx512",
        .init = init_avx512_provider,
};

const struct xval_prov_impl xval_prov_avx10_impl = {
        .name = "avx10",
        .init = init_avx10_provider,
};
