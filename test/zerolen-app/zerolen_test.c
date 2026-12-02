/*****************************************************************************
 Copyright (c) 2026, Intel Corporation

 SPDX-License-Identifier: BSD-3-Clause
*****************************************************************************/

/**
 * @brief Zero-length message NOCHECK and checked API regression test
 *
 * Verifies that submitting zero-length cipher, hash and AEAD jobs through the
 * checked and NOCHECK single-job, type-specific burst and generic burst submit
 * paths does not cause buffer overreads, overwrites, or crashes.
 *
 * Technique: a single guard page (PROT_NONE / PAGE_NOACCESS) is allocated and
 * src/dst pointers are aimed directly at it. Since the message length is zero,
 * no memory access should occur. Any read or write to src/dst triggers a
 * hardware page fault (SIGSEGV / EXCEPTION_ACCESS_VIOLATION), which is caught
 * and reported as a test failure.
 *
 * Special combined modes (PON, DOCSIS-CRC32) that require a minimum non-zero
 * hash length use a small read/write buffer for the header portion, with the
 * cipher payload length set to zero.
 *
 * A job rejected by the parameter checker is returned straight away and never
 * reaches the implementation, so the guard page is never exercised. Such a run
 * would report a pass while testing nothing. To prevent that, every vector
 * records whether the checked API is expected to accept a zero length message
 * and the checked submit paths verify the job was accepted or rejected exactly
 * as expected. The NOCHECK paths bypass parameter validation altogether and are
 * therefore not subject to this check.
 *
 * The same technique is applied to the PQC direct APIs. ML-DSA (FIPS 204)
 * accepts a zero-length message and a zero-length context string, so the
 * message and context pointers are aimed at the guard page while their lengths
 * are set to zero. In addition to the fault check, the signature produced over
 * the empty message must verify successfully, so that a zero length is not
 * silently turned into a no-op. ML-KEM has no variable-length input and is
 * therefore out of scope here.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <setjmp.h>
#include <signal.h>

#include "guard_mem.h"
#include <intel-ipsec-mb.h>
#include "utils.h"

/* ========================================================================== */
/* SIGSEGV / Access Violation handler                                         */
/* ========================================================================== */

#ifdef _WIN32
static jmp_buf test_jmp_env;

static LONG WINAPI
test_exception_handler(EXCEPTION_POINTERS *ep)
{
        if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
                longjmp(test_jmp_env, 1);
        }
        return EXCEPTION_CONTINUE_SEARCH;
}

#define TEST_SETJMP() setjmp(test_jmp_env)
#else
static sigjmp_buf test_jmp_env;

static void
test_sigsegv_handler(int signum) __attribute__((noreturn));

/**
 * @brief SIGSEGV signal handler - longjmps back to the test checkpoint.
 *
 * Uses siglongjmp to restore the signal mask so that subsequent SIGSEGV
 * signals are not blocked after recovery.
 *
 * @param [in] signum signal number (unused)
 */
static void
test_sigsegv_handler(int signum)
{
        (void) signum;
        signal(SIGSEGV, test_sigsegv_handler);
        siglongjmp(test_jmp_env, 1);
}

#define TEST_SETJMP() sigsetjmp(test_jmp_env, 1)
#endif

/* ========================================================================== */
/* Constants and shared buffers                                               */
/* ========================================================================== */

#define IV_SIZE_MAX  32 /**< max IV size across all algorithms */
#define TAG_SIZE_MAX 64 /**< max auth tag size (SHA-512 = 64 bytes) */

/**
 * Large aligned buffer for key-related pointers (enc_keys, dec_keys,
 * HMAC ipad/opad, XCBC/CMAC keys, GCM key data, etc.).
 * Must be large enough for struct gcm_key_data and 64-byte aligned.
 */
#ifdef _MSC_VER
__declspec(align(64)) static uint8_t key_store[8192];
#else
static uint8_t key_store[8192] __attribute__((aligned(64)));
#endif

/** 3DES key schedule pointers (3 x key schedule) */
static const void *ks_ptrs[3];

/* ========================================================================== */
/* Architecture init helper                                                   */
/* ========================================================================== */

/**
 * @brief Initialize \a mgr for a specific architecture.
 *
 * @param [in,out] mgr multi-buffer manager to initialize
 * @param [in] arch target architecture
 *
 * @return Operation status
 * @retval 0 success
 * @retval -1 unsupported architecture
 */
static int
init_mgr_for_arch(IMB_MGR *mgr, const IMB_ARCH arch)
{
        switch (arch) {
        case IMB_ARCH_SSE:
                init_mb_mgr_sse(mgr);
                break;
        case IMB_ARCH_AVX2:
                init_mb_mgr_avx2(mgr);
                break;
        case IMB_ARCH_AVX512:
                init_mb_mgr_avx512(mgr);
                break;
        case IMB_ARCH_AVX10:
                init_mb_mgr_avx10(mgr);
                break;
        default:
                return -1;
        }

        const int ret = imb_get_errno(mgr);

        if (ret != 0) {
                printf("zerolen-app: %s\n", imb_get_strerror(ret));
                return -1;
        }

        return 0;
}

/**
 * @brief Verify the outcome of a zero-length job submitted via the checked API.
 *
 * A job rejected by the parameter checker is returned straight away and never
 * reaches the implementation, so the guard page is never exercised and the
 * test provides no memory safety coverage at all. Confirm that the job was
 * accepted or rejected exactly as expected, so that such vacuous coverage
 * cannot silently appear as a pass.
 *
 * @param [in] name         test name for display
 * @param [in] variant      submit path description (may be empty string)
 * @param [in] job          job returned by the checked submit/flush, may be NULL
 * @param [in] zero_len_ok  non-zero if a zero length message is supported
 *
 * @return Test status
 * @retval 0 pass
 * @retval -1 fail
 */
static int
check_zerolen_job(const char *name, const char *variant, const IMB_JOB *job, const int zero_len_ok)
{
        if (zero_len_ok) {
                /* verify jobs compare against a zeroed expected tag */
                if (job != NULL && job->status == IMB_STATUS_ERROR && is_job_verify(job))
                        return 0;
                if (job == NULL || job->status != IMB_STATUS_COMPLETED) {
                        printf("  FAIL: %s%s zero length job not completed by CHECKED API "
                               "(status %d)\n",
                               name, variant, (job == NULL) ? -1 : (int) job->status);
                        return -1;
                }
        } else {
                if (job == NULL || job->status != IMB_STATUS_INVALID_ARGS) {
                        printf("  FAIL: %s%s zero length job unexpectedly accepted by "
                               "CHECKED API (status %d)\n",
                               name, variant, (job == NULL) ? -1 : (int) job->status);
                        return -1;
                }
        }

        return 0;
}

/* ========================================================================== */
/* Cipher test vectors and functions                                          */
/* ========================================================================== */

/** Cipher test vector descriptor */
struct cipher_test_vec {
        const char *name;         /**< test name for display */
        IMB_CIPHER_MODE cipher;   /**< cipher mode to test */
        IMB_CIPHER_DIRECTION dir; /**< encrypt or decrypt */
        unsigned key_len;         /**< key length in bytes */
        unsigned iv_len;          /**< IV length in bytes */
        int zero_len_ok;          /**< checked API accepts a zero length message */
};

/** Table of cipher algorithms to test with zero-length messages */
static const struct cipher_test_vec cipher_tests[] = {
        /* AES-CBC decrypt */
        { "AES-128-CBC-DEC", IMB_CIPHER_CBC, IMB_DIR_DECRYPT, 16, 16, 1 },
        { "AES-192-CBC-DEC", IMB_CIPHER_CBC, IMB_DIR_DECRYPT, 24, 16, 1 },
        { "AES-256-CBC-DEC", IMB_CIPHER_CBC, IMB_DIR_DECRYPT, 32, 16, 1 },
        /* AES-CBC encrypt */
        { "AES-128-CBC-ENC", IMB_CIPHER_CBC, IMB_DIR_ENCRYPT, 16, 16, 1 },
        { "AES-192-CBC-ENC", IMB_CIPHER_CBC, IMB_DIR_ENCRYPT, 24, 16, 1 },
        { "AES-256-CBC-ENC", IMB_CIPHER_CBC, IMB_DIR_ENCRYPT, 32, 16, 1 },
        /* AES-CTR */
        { "AES-128-CTR-ENC", IMB_CIPHER_CNTR, IMB_DIR_ENCRYPT, 16, 16, 0 },
        { "AES-192-CTR-ENC", IMB_CIPHER_CNTR, IMB_DIR_ENCRYPT, 24, 16, 0 },
        { "AES-256-CTR-ENC", IMB_CIPHER_CNTR, IMB_DIR_ENCRYPT, 32, 16, 0 },
        { "AES-128-CTR-DEC", IMB_CIPHER_CNTR, IMB_DIR_DECRYPT, 16, 16, 0 },
        { "AES-192-CTR-DEC", IMB_CIPHER_CNTR, IMB_DIR_DECRYPT, 24, 16, 0 },
        { "AES-256-CTR-DEC", IMB_CIPHER_CNTR, IMB_DIR_DECRYPT, 32, 16, 0 },
        /* AES-ECB */
        { "AES-128-ECB-ENC", IMB_CIPHER_ECB, IMB_DIR_ENCRYPT, 16, 0, 0 },
        { "AES-128-ECB-DEC", IMB_CIPHER_ECB, IMB_DIR_DECRYPT, 16, 0, 0 },
        { "AES-192-ECB-ENC", IMB_CIPHER_ECB, IMB_DIR_ENCRYPT, 24, 0, 0 },
        { "AES-192-ECB-DEC", IMB_CIPHER_ECB, IMB_DIR_DECRYPT, 24, 0, 0 },
        { "AES-256-ECB-ENC", IMB_CIPHER_ECB, IMB_DIR_ENCRYPT, 32, 0, 0 },
        { "AES-256-ECB-DEC", IMB_CIPHER_ECB, IMB_DIR_DECRYPT, 32, 0, 0 },
        /* AES-CFB */
        { "AES-128-CFB-ENC", IMB_CIPHER_CFB, IMB_DIR_ENCRYPT, 16, 16, 1 },
        { "AES-128-CFB-DEC", IMB_CIPHER_CFB, IMB_DIR_DECRYPT, 16, 16, 1 },
        /* DES-CBC */
        { "DES-CBC-ENC", IMB_CIPHER_DES, IMB_DIR_ENCRYPT, 8, 8, 0 },
        { "DES-CBC-DEC", IMB_CIPHER_DES, IMB_DIR_DECRYPT, 8, 8, 0 },
        /* 3DES-CBC */
        { "3DES-CBC-ENC", IMB_CIPHER_DES3, IMB_DIR_ENCRYPT, 24, 8, 0 },
        { "3DES-CBC-DEC", IMB_CIPHER_DES3, IMB_DIR_DECRYPT, 24, 8, 0 },
        /* DOCSIS-DES */
        { "DOCSIS-DES-ENC", IMB_CIPHER_DOCSIS_DES, IMB_DIR_ENCRYPT, 8, 8, 0 },
        { "DOCSIS-DES-DEC", IMB_CIPHER_DOCSIS_DES, IMB_DIR_DECRYPT, 8, 8, 0 },
        /* DOCSIS-SEC-BPI (AES) */
        { "DOCSIS-BPI-ENC", IMB_CIPHER_DOCSIS_SEC_BPI, IMB_DIR_ENCRYPT, 16, 16, 1 },
        { "DOCSIS-BPI-DEC", IMB_CIPHER_DOCSIS_SEC_BPI, IMB_DIR_DECRYPT, 16, 16, 1 },
        /* CHACHA20 */
        { "CHACHA20-ENC", IMB_CIPHER_CHACHA20, IMB_DIR_ENCRYPT, 32, 12, 0 },
        { "CHACHA20-DEC", IMB_CIPHER_CHACHA20, IMB_DIR_DECRYPT, 32, 12, 0 },
        /* SM4-ECB */
        { "SM4-ECB-ENC", IMB_CIPHER_SM4_ECB, IMB_DIR_ENCRYPT, 16, 0, 0 },
        { "SM4-ECB-DEC", IMB_CIPHER_SM4_ECB, IMB_DIR_DECRYPT, 16, 0, 0 },
        /* SM4-CBC */
        { "SM4-CBC-ENC", IMB_CIPHER_SM4_CBC, IMB_DIR_ENCRYPT, 16, 16, 0 },
        { "SM4-CBC-DEC", IMB_CIPHER_SM4_CBC, IMB_DIR_DECRYPT, 16, 16, 0 },
        /* SM4-CTR */
        { "SM4-CTR-ENC", IMB_CIPHER_SM4_CNTR, IMB_DIR_ENCRYPT, 16, 16, 0 },
        { "SM4-CTR-DEC", IMB_CIPHER_SM4_CNTR, IMB_DIR_DECRYPT, 16, 16, 0 },
        /* ZUC-EEA3 (3GPP cipher) */
        { "ZUC-EEA3-ENC", IMB_CIPHER_ZUC_EEA3, IMB_DIR_ENCRYPT, 16, 16, 0 },
        { "ZUC-EEA3-DEC", IMB_CIPHER_ZUC_EEA3, IMB_DIR_DECRYPT, 16, 16, 0 },
        /* SNOW3G-UEA2 (3GPP cipher) */
        { "SNOW3G-UEA2-ENC", IMB_CIPHER_SNOW3G_UEA2, IMB_DIR_ENCRYPT, 16, 16, 0 },
        { "SNOW3G-UEA2-DEC", IMB_CIPHER_SNOW3G_UEA2, IMB_DIR_DECRYPT, 16, 16, 0 },
        /* KASUMI-UEA1 (3GPP cipher) */
        { "KASUMI-UEA1-ENC", IMB_CIPHER_KASUMI_UEA1, IMB_DIR_ENCRYPT, 16, 8, 0 },
        { "KASUMI-UEA1-DEC", IMB_CIPHER_KASUMI_UEA1, IMB_DIR_DECRYPT, 16, 8, 0 },
        /* 5G NEA cipher algorithms */
        { "AES-NEA5-ENC", IMB_CIPHER_AES_NEA5, IMB_DIR_ENCRYPT, 32, 16, 0 },
        { "AES-NEA5-DEC", IMB_CIPHER_AES_NEA5, IMB_DIR_DECRYPT, 32, 16, 0 },
        { "ZUC-NEA6-ENC", IMB_CIPHER_ZUC_NEA6, IMB_DIR_ENCRYPT, 32, 16, 0 },
        { "ZUC-NEA6-DEC", IMB_CIPHER_ZUC_NEA6, IMB_DIR_DECRYPT, 32, 16, 0 },
        { "SNOW5G-NEA4-ENC", IMB_CIPHER_SNOW5G_NEA4, IMB_DIR_ENCRYPT, 32, 16, 0 },
        { "SNOW5G-NEA4-DEC", IMB_CIPHER_SNOW5G_NEA4, IMB_DIR_DECRYPT, 32, 16, 0 },
};

/**
 * @brief Set up a cipher job for zero-length testing.
 *
 * Configures all required fields on \a job for cipher mode \a tv with
 * msg_len_to_cipher = 0. The \a src and \a dst pointers should point
 * to a guard page so that any access triggers a fault.
 *
 * @param [out] job  job structure to configure
 * @param [in]  tv   cipher test vector descriptor
 * @param [in]  src  source pointer (guard page)
 * @param [in]  dst  destination pointer (guard page)
 * @param [in]  iv   IV buffer (valid memory)
 */
static void
setup_cipher_job(IMB_JOB *job, const struct cipher_test_vec *tv, const uint8_t *src, uint8_t *dst,
                 const uint8_t *iv)
{
        memset(job, 0, sizeof(*job));
        job->cipher_mode = tv->cipher;
        job->cipher_direction = tv->dir;
        job->chain_order = IMB_ORDER_CIPHER_HASH;
        job->src = src;
        job->dst = dst;
        job->iv = iv;
        job->iv_len_in_bytes = tv->iv_len;
        job->cipher_start_src_offset_in_bytes = 0;
        job->msg_len_to_cipher_in_bytes = 0;
        job->hash_alg = IMB_AUTH_NULL;
        job->key_len_in_bytes = tv->key_len;

        if (tv->cipher == IMB_CIPHER_DES3) {
                job->enc_keys = ks_ptrs;
                job->dec_keys = ks_ptrs;
        } else {
                job->enc_keys = key_store;
                job->dec_keys = key_store;
        }
}

/**
 * @brief Test zero-length cipher via JOB API.
 *
 * Points src and dst at a guard page. If the implementation incorrectly
 * reads or writes any bytes, the CPU triggers a SIGSEGV.
 *
 * @param [in] mgr  multi-buffer manager (re-initialized before call)
 * @param [in] tv   cipher test vector
 * @param [in] gp   guard page allocation
 * @param [in] use_nocheck non-zero to use NOCHECK API, 0 for checked API
 *
 * @return Test status
 * @retval 0 pass
 * @retval -1 fail (segfault or error)
 */
static int
test_cipher_zerolen(IMB_MGR *mgr, const struct cipher_test_vec *tv, const struct guard_page *gp,
                    const int use_nocheck)
{
        uint8_t iv[IV_SIZE_MAX];
        IMB_JOB *job;
        int segfault;

        memset(iv, 0xBB, sizeof(iv));

        while (IMB_FLUSH_JOB(mgr) != NULL)
                ;

        segfault = TEST_SETJMP();
        if (segfault) {
                printf("  FAIL: %s SEGFAULT during %s submit\n", tv->name,
                       use_nocheck ? "NOCHECK" : "CHECKED");
                return -1;
        }

        job = IMB_GET_NEXT_JOB(mgr);
        if (job == NULL) {
                printf("  FAIL: %s IMB_GET_NEXT_JOB returned NULL\n", tv->name);
                return -1;
        }

        setup_cipher_job(job, tv, (const uint8_t *) gp->ptr, (uint8_t *) gp->ptr, iv);

        if (use_nocheck) {
                job = IMB_SUBMIT_JOB_NOCHECK(mgr);
        } else {
                job = IMB_SUBMIT_JOB(mgr);
                if (job == NULL)
                        job = IMB_FLUSH_JOB(mgr);
                if (check_zerolen_job(tv->name, "", job, tv->zero_len_ok) < 0) {
                        while (IMB_FLUSH_JOB(mgr) != NULL)
                                ;
                        return -1;
                }
        }

        (void) job;

        while (IMB_FLUSH_JOB(mgr) != NULL)
                ;

        return 0;
}

/**
 * @brief Test zero-length cipher via burst API.
 *
 * @param [in] mgr  multi-buffer manager (re-initialized before call)
 * @param [in] tv   cipher test vector
 * @param [in] gp   guard page allocation
 * @param [in] use_nocheck non-zero to use NOCHECK API, 0 for checked API
 *
 * @return Test status
 * @retval 0 pass
 * @retval -1 fail (segfault or error)
 */
static int
test_cipher_burst_zerolen(IMB_MGR *mgr, const struct cipher_test_vec *tv,
                          const struct guard_page *gp, const int use_nocheck)
{
        uint8_t iv[IV_SIZE_MAX];
        IMB_JOB jobs[1];
        int segfault;

        memset(iv, 0xBB, sizeof(iv));

        segfault = TEST_SETJMP();
        if (segfault) {
                printf("  FAIL: %s (burst) SEGFAULT during %s submit\n", tv->name,
                       use_nocheck ? "NOCHECK" : "CHECKED");
                return -1;
        }

        setup_cipher_job(&jobs[0], tv, (const uint8_t *) gp->ptr, (uint8_t *) gp->ptr, iv);

        if (use_nocheck)
                IMB_SUBMIT_CIPHER_BURST_NOCHECK(mgr, jobs, 1, tv->cipher, tv->dir, tv->key_len);
        else
                IMB_SUBMIT_CIPHER_BURST(mgr, jobs, 1, tv->cipher, tv->dir, tv->key_len);

        return 0;
}

/**
 * @brief Test zero-length cipher via generic burst API.
 *
 * Uses IMB_GET_NEXT_BURST / imb_set_session / IMB_SUBMIT_BURST path
 * rather than the cipher-specific burst API.
 *
 * @param [in] mgr  multi-buffer manager
 * @param [in] tv   cipher test vector
 * @param [in] gp   guard page allocation
 * @param [in] use_nocheck non-zero to use NOCHECK API, 0 for checked API
 *
 * @return Test status
 * @retval 0 pass
 * @retval -1 fail (segfault or error)
 */
static int
test_cipher_generic_burst_zerolen(IMB_MGR *mgr, const struct cipher_test_vec *tv,
                                  const struct guard_page *gp, const int use_nocheck)
{
        uint8_t iv[IV_SIZE_MAX];
        IMB_JOB *jobs[1];

        memset(iv, 0xBB, sizeof(iv));

        while (IMB_FLUSH_JOB(mgr) != NULL)
                ;

        const int segfault = TEST_SETJMP();
        if (segfault) {
                printf("  FAIL: %s (generic burst) SEGFAULT during %s submit\n", tv->name,
                       use_nocheck ? "NOCHECK" : "CHECKED");
                return -1;
        }

        const uint32_t n = IMB_GET_NEXT_BURST(mgr, 1, jobs);
        if (n == 0 || jobs[0] == NULL) {
                printf("  FAIL: %s IMB_GET_NEXT_BURST returned 0\n", tv->name);
                return -1;
        }

        setup_cipher_job(jobs[0], tv, (const uint8_t *) gp->ptr, (uint8_t *) gp->ptr, iv);
        imb_set_session(mgr, jobs[0]);

        if (use_nocheck)
                IMB_SUBMIT_BURST_NOCHECK(mgr, 1, jobs);
        else
                IMB_SUBMIT_BURST(mgr, 1, jobs);

        IMB_FLUSH_BURST(mgr, 1, jobs);

        return 0;
}

/* ========================================================================== */
/* Hash test vectors and functions                                            */
/* ========================================================================== */

/** Indicates which union fields to populate in the job for a given hash */
enum hash_setup {
        HASH_PLAIN,    /**< no special union fields (SHA, CRC, SHA3, etc.) */
        HASH_HMAC,     /**< u.HMAC ipad/opad */
        HASH_XCBC,     /**< u.XCBC k1/k2/k3 */
        HASH_CMAC,     /**< u.CMAC key_expanded/skey1/skey2 */
        HASH_GMAC,     /**< u.GMAC key/iv/iv_len */
        HASH_GHASH,    /**< u.GHASH key/init_tag */
        HASH_POLY1305, /**< u.POLY1305 key */
        HASH_ZUC,      /**< u.ZUC_EIA3 key/iv */
        HASH_SNOW3G,   /**< u.SNOW3G_UIA2 key/iv */
        HASH_KASUMI,   /**< u.KASUMI_UIA1 key */
        HASH_NIA,      /**< u.NIA key/iv (AES-NIA5, ZUC-NIA6, SNOW5G-NIA4) */
};

/** Hash test vector descriptor */
struct hash_test_vec {
        const char *name;      /**< test name for display */
        IMB_HASH_ALG hash;     /**< hash algorithm to test */
        unsigned tag_len;      /**< authentication tag length in bytes */
        enum hash_setup setup; /**< which union fields to configure */
        int zero_len_ok;       /**< checked API accepts a zero length message */
};

/** Table of hash algorithms to test with zero-length messages */

static const struct hash_test_vec hash_tests[] = {
        /* HMAC */
        { "HMAC-SHA-1", IMB_AUTH_HMAC_SHA_1, 12, HASH_HMAC, 1 },
        { "HMAC-SHA-224", IMB_AUTH_HMAC_SHA_224, 14, HASH_HMAC, 1 },
        { "HMAC-SHA-256", IMB_AUTH_HMAC_SHA_256, 16, HASH_HMAC, 1 },
        { "HMAC-SHA-384", IMB_AUTH_HMAC_SHA_384, 24, HASH_HMAC, 1 },
        { "HMAC-SHA-512", IMB_AUTH_HMAC_SHA_512, 32, HASH_HMAC, 1 },
        { "HMAC-MD5", IMB_AUTH_MD5, 12, HASH_HMAC, 1 },
        { "HMAC-SM3", IMB_AUTH_HMAC_SM3, 32, HASH_HMAC, 1 },
        /* SHA (plain) */
        { "SHA-1", IMB_AUTH_SHA_1, 20, HASH_PLAIN, 1 },
        { "SHA-224", IMB_AUTH_SHA_224, 28, HASH_PLAIN, 1 },
        { "SHA-256", IMB_AUTH_SHA_256, 32, HASH_PLAIN, 1 },
        { "SHA-384", IMB_AUTH_SHA_384, 48, HASH_PLAIN, 1 },
        { "SHA-512", IMB_AUTH_SHA_512, 64, HASH_PLAIN, 1 },
        /* SM3 */
        { "SM3", IMB_AUTH_SM3, 32, HASH_PLAIN, 1 },
        /* AES-XCBC */
        { "AES-XCBC", IMB_AUTH_AES_XCBC, 12, HASH_XCBC, 1 },
        /* AES-CMAC */
        { "AES-CMAC", IMB_AUTH_AES_CMAC, 16, HASH_CMAC, 1 },
        { "AES-CMAC-256", IMB_AUTH_AES_CMAC_256, 16, HASH_CMAC, 1 },
        /* AES-GMAC (standalone, not paired with GCM cipher) */
        { "AES-GMAC-128", IMB_AUTH_AES_GMAC_128, 16, HASH_GMAC, 1 },
        { "AES-GMAC-192", IMB_AUTH_AES_GMAC_192, 16, HASH_GMAC, 1 },
        { "AES-GMAC-256", IMB_AUTH_AES_GMAC_256, 16, HASH_GMAC, 1 },
        { "AES-GMAC-128-VERIFY", IMB_AUTH_AES_GMAC_128_VERIFY, 16, HASH_GMAC, 1 },
        { "AES-GMAC-192-VERIFY", IMB_AUTH_AES_GMAC_192_VERIFY, 16, HASH_GMAC, 1 },
        { "AES-GMAC-256-VERIFY", IMB_AUTH_AES_GMAC_256_VERIFY, 16, HASH_GMAC, 1 },
        { "AES-CMAC-VERIFY", IMB_AUTH_AES_CMAC_VERIFY, 16, HASH_CMAC, 1 },
        { "AES-CMAC-256-VERIFY", IMB_AUTH_AES_CMAC_256_VERIFY, 16, HASH_CMAC, 1 },
        /* GHASH */
        { "GHASH", IMB_AUTH_GHASH, 16, HASH_GHASH, 1 },
        /* POLY1305 */
        { "POLY1305", IMB_AUTH_POLY1305, 16, HASH_POLY1305, 1 },
        /* CRC variants */
        { "CRC32-ETH-FCS", IMB_AUTH_CRC32_ETHERNET_FCS, 4, HASH_PLAIN, 1 },
        { "CRC32-SCTP", IMB_AUTH_CRC32_SCTP, 4, HASH_PLAIN, 1 },
        { "CRC32-WIMAX", IMB_AUTH_CRC32_WIMAX_OFDMA_DATA, 4, HASH_PLAIN, 1 },
        { "CRC24-LTE-A", IMB_AUTH_CRC24_LTE_A, 4, HASH_PLAIN, 1 },
        { "CRC24-LTE-B", IMB_AUTH_CRC24_LTE_B, 4, HASH_PLAIN, 1 },
        { "CRC16-X25", IMB_AUTH_CRC16_X25, 4, HASH_PLAIN, 1 },
        { "CRC16-FP-DATA", IMB_AUTH_CRC16_FP_DATA, 4, HASH_PLAIN, 1 },
        { "CRC11-FP-HDR", IMB_AUTH_CRC11_FP_HEADER, 4, HASH_PLAIN, 1 },
        { "CRC10-IUUP", IMB_AUTH_CRC10_IUUP_DATA, 4, HASH_PLAIN, 1 },
        { "CRC8-WIMAX-HCS", IMB_AUTH_CRC8_WIMAX_OFDMA_HCS, 4, HASH_PLAIN, 1 },
        { "CRC7-FP-HDR", IMB_AUTH_CRC7_FP_HEADER, 4, HASH_PLAIN, 1 },
        { "CRC6-IUUP-HDR", IMB_AUTH_CRC6_IUUP_HEADER, 4, HASH_PLAIN, 1 },
        /* 3GPP integrity algorithms */
        { "ZUC-EIA3", IMB_AUTH_ZUC_EIA3, 4, HASH_ZUC, 0 },
        { "SNOW3G-UIA2", IMB_AUTH_SNOW3G_UIA2, 4, HASH_SNOW3G, 0 },
        { "KASUMI-UIA1", IMB_AUTH_KASUMI_UIA1, 4, HASH_KASUMI, 0 },
        /* SHA3 */
        { "SHA3-224", IMB_AUTH_SHA3_224, 28, HASH_PLAIN, 1 },
        { "SHA3-256", IMB_AUTH_SHA3_256, 32, HASH_PLAIN, 1 },
        { "SHA3-384", IMB_AUTH_SHA3_384, 48, HASH_PLAIN, 1 },
        { "SHA3-512", IMB_AUTH_SHA3_512, 64, HASH_PLAIN, 1 },
        /* HMAC-SHA3 */
        { "HMAC-SHA3-224", IMB_AUTH_HMAC_SHA3_224, 28, HASH_HMAC, 1 },
        { "HMAC-SHA3-256", IMB_AUTH_HMAC_SHA3_256, 32, HASH_HMAC, 1 },
        { "HMAC-SHA3-384", IMB_AUTH_HMAC_SHA3_384, 48, HASH_HMAC, 1 },
        { "HMAC-SHA3-512", IMB_AUTH_HMAC_SHA3_512, 64, HASH_HMAC, 1 },
        /* SHAKE */
        { "SHAKE128", IMB_AUTH_SHAKE128, 16, HASH_PLAIN, 1 },
        { "SHAKE256", IMB_AUTH_SHAKE256, 32, HASH_PLAIN, 1 },
        /* 5G NIA integrity algorithms */
        { "AES-NIA5", IMB_AUTH_AES_NIA5, 16, HASH_NIA, 0 },
        { "ZUC-NIA6", IMB_AUTH_ZUC_NIA6, 16, HASH_NIA, 0 },
        { "SNOW5G-NIA4", IMB_AUTH_SNOW5G_NIA4, 16, HASH_NIA, 0 },
};

/**
 * @brief Populate hash-specific union fields in \a job.
 *
 * @param [in,out] job   job structure
 * @param [in]     setup which union to configure
 */
static void
setup_hash_fields(IMB_JOB *job, const enum hash_setup setup)
{
        switch (setup) {
        case HASH_HMAC:
                job->u.HMAC._hashed_auth_key_xor_ipad = key_store;
                job->u.HMAC._hashed_auth_key_xor_opad = key_store + 256;
                break;
        case HASH_XCBC:
                job->u.XCBC._k1_expanded = (const uint32_t *) key_store;
                job->u.XCBC._k2 = key_store + 256;
                job->u.XCBC._k3 = key_store + 512;
                break;
        case HASH_CMAC:
                job->u.CMAC._key_expanded = key_store;
                job->u.CMAC._skey1 = key_store + 256;
                job->u.CMAC._skey2 = key_store + 512;
                break;
        case HASH_GMAC:
                job->u.GMAC._key = (const struct gcm_key_data *) key_store;
                job->u.GMAC._iv = key_store + 4096;
                job->u.GMAC.iv_len_in_bytes = 12;
                break;
        case HASH_GHASH:
                job->u.GHASH._key = (const struct gcm_key_data *) key_store;
                job->u.GHASH._init_tag = key_store + 4096;
                break;
        case HASH_POLY1305:
                job->u.POLY1305._key = key_store;
                break;
        case HASH_ZUC:
                job->u.ZUC_EIA3._key = key_store;
                job->u.ZUC_EIA3._iv = key_store + 256;
                break;
        case HASH_SNOW3G:
                job->u.SNOW3G_UIA2._key = key_store;
                job->u.SNOW3G_UIA2._iv = key_store + 256;
                break;
        case HASH_KASUMI:
                job->u.KASUMI_UIA1._key = key_store;
                break;
        case HASH_NIA:
                job->u.NIA._key = key_store;
                job->u.NIA._iv = key_store + 256;
                break;
        case HASH_PLAIN:
        default:
                break;
        }
}

/**
 * @brief Test zero-length hash via JOB API.
 *
 * @param [in] mgr  multi-buffer manager
 * @param [in] tv   hash test vector
 * @param [in] gp   guard page allocation
 * @param [in] use_nocheck non-zero to use NOCHECK API, 0 for checked API
 *
 * @return Test status
 * @retval 0 pass
 * @retval -1 fail
 */
static int
test_hash_zerolen(IMB_MGR *mgr, const struct hash_test_vec *tv, const struct guard_page *gp,
                  const int use_nocheck)
{
        uint8_t tag[TAG_SIZE_MAX];

        memset(tag, 0, sizeof(tag));

        while (IMB_FLUSH_JOB(mgr) != NULL)
                ;

        const int segfault = TEST_SETJMP();

        if (segfault) {
                printf("  FAIL: %s SEGFAULT during %s submit\n", tv->name,
                       use_nocheck ? "NOCHECK" : "CHECKED");
                return -1;
        }

        IMB_JOB *job = IMB_GET_NEXT_JOB(mgr);

        if (job == NULL) {
                printf("  FAIL: %s IMB_GET_NEXT_JOB returned NULL\n", tv->name);
                return -1;
        }

        memset(job, 0, sizeof(*job));
        job->hash_alg = tv->hash;
        job->chain_order = IMB_ORDER_HASH_CIPHER;
        job->cipher_mode = IMB_CIPHER_NULL;
        job->src = (const uint8_t *) gp->ptr;
        job->hash_start_src_offset_in_bytes = 0;
        job->msg_len_to_hash_in_bytes = 0;
        job->auth_tag_output = tag;
        job->auth_tag_output_len_in_bytes = tv->tag_len;

        setup_hash_fields(job, tv->setup);

        if (use_nocheck) {
                job = IMB_SUBMIT_JOB_NOCHECK(mgr);
        } else {
                job = IMB_SUBMIT_JOB(mgr);
                if (job == NULL)
                        job = IMB_FLUSH_JOB(mgr);
                if (check_zerolen_job(tv->name, "", job, tv->zero_len_ok) < 0) {
                        while (IMB_FLUSH_JOB(mgr) != NULL)
                                ;
                        return -1;
                }
        }

        (void) job;

        while (IMB_FLUSH_JOB(mgr) != NULL)
                ;

        return 0;
}

/**
 * @brief Test zero-length hash via burst API.
 *
 * @param [in] mgr  multi-buffer manager
 * @param [in] tv   hash test vector
 * @param [in] gp   guard page allocation
 * @param [in] use_nocheck non-zero to use NOCHECK API, 0 for checked API
 *
 * @return Test status
 * @retval 0 pass
 * @retval -1 fail
 */
static int
test_hash_burst_zerolen(IMB_MGR *mgr, const struct hash_test_vec *tv, const struct guard_page *gp,
                        const int use_nocheck)
{
        uint8_t tag[TAG_SIZE_MAX];

        memset(tag, 0, sizeof(tag));

        const int segfault = TEST_SETJMP();

        if (segfault) {
                printf("  FAIL: %s (burst) SEGFAULT during %s submit\n", tv->name,
                       use_nocheck ? "NOCHECK" : "CHECKED");
                return -1;
        }

        IMB_JOB jobs[1];

        memset(&jobs[0], 0, sizeof(jobs[0]));

        jobs[0].hash_alg = tv->hash;
        jobs[0].chain_order = IMB_ORDER_HASH_CIPHER;
        jobs[0].cipher_mode = IMB_CIPHER_NULL;
        jobs[0].src = (const uint8_t *) gp->ptr;
        jobs[0].hash_start_src_offset_in_bytes = 0;
        jobs[0].msg_len_to_hash_in_bytes = 0;
        jobs[0].auth_tag_output = tag;
        jobs[0].auth_tag_output_len_in_bytes = tv->tag_len;

        setup_hash_fields(&jobs[0], tv->setup);

        if (use_nocheck)
                IMB_SUBMIT_HASH_BURST_NOCHECK(mgr, jobs, 1, tv->hash);
        else
                IMB_SUBMIT_HASH_BURST(mgr, jobs, 1, tv->hash);

        return 0;
}

/**
 * @brief Test zero-length hash via generic burst API.
 *
 * Uses IMB_GET_NEXT_BURST / imb_set_session / IMB_SUBMIT_BURST path
 * rather than the hash-specific burst API.
 *
 * @param [in] mgr  multi-buffer manager
 * @param [in] tv   hash test vector
 * @param [in] gp   guard page allocation
 * @param [in] use_nocheck non-zero to use NOCHECK API, 0 for checked API
 *
 * @return Test status
 * @retval 0 pass
 * @retval -1 fail
 */
static int
test_hash_generic_burst_zerolen(IMB_MGR *mgr, const struct hash_test_vec *tv,
                                const struct guard_page *gp, const int use_nocheck)
{
        uint8_t tag[TAG_SIZE_MAX];

        memset(tag, 0, sizeof(tag));

        while (IMB_FLUSH_JOB(mgr) != NULL)
                ;

        const int segfault = TEST_SETJMP();

        if (segfault) {
                printf("  FAIL: %s (generic burst) SEGFAULT during %s submit\n", tv->name,
                       use_nocheck ? "NOCHECK" : "CHECKED");
                return -1;
        }

        IMB_JOB *jobs[1];

        const uint32_t n = IMB_GET_NEXT_BURST(mgr, 1, jobs);
        if (n == 0 || jobs[0] == NULL) {
                printf("  FAIL: %s IMB_GET_NEXT_BURST returned 0\n", tv->name);
                return -1;
        }

        memset(jobs[0], 0, sizeof(*jobs[0]));
        jobs[0]->hash_alg = tv->hash;
        jobs[0]->chain_order = IMB_ORDER_HASH_CIPHER;
        jobs[0]->cipher_mode = IMB_CIPHER_NULL;
        jobs[0]->src = (const uint8_t *) gp->ptr;
        jobs[0]->hash_start_src_offset_in_bytes = 0;
        jobs[0]->msg_len_to_hash_in_bytes = 0;
        jobs[0]->auth_tag_output = tag;
        jobs[0]->auth_tag_output_len_in_bytes = tv->tag_len;

        setup_hash_fields(jobs[0], tv->setup);
        imb_set_session(mgr, jobs[0]);

        if (use_nocheck)
                IMB_SUBMIT_BURST_NOCHECK(mgr, 1, jobs);
        else
                IMB_SUBMIT_BURST(mgr, 1, jobs);

        IMB_FLUSH_BURST(mgr, 1, jobs);

        return 0;
}

/* ========================================================================== */
/* AEAD test vectors and functions                                            */
/* ========================================================================== */

/** AEAD test vector descriptor */
struct aead_test_vec {
        const char *name;         /**< test name for display */
        IMB_CIPHER_MODE cipher;   /**< cipher mode */
        IMB_HASH_ALG hash;        /**< hash algorithm (paired) */
        IMB_CIPHER_DIRECTION dir; /**< encrypt or decrypt */
        unsigned key_len;         /**< key length in bytes */
        unsigned iv_len;          /**< IV length in bytes */
        unsigned tag_len;         /**< authentication tag length */
};

/** Table of AEAD algorithms to test with zero-length messages */
static const struct aead_test_vec aead_tests[] = {
        /* AES-GCM */
        { "AES-GCM-128-ENC", IMB_CIPHER_GCM, IMB_AUTH_AES_GMAC, IMB_DIR_ENCRYPT, 16, 12, 16 },
        { "AES-GCM-128-DEC", IMB_CIPHER_GCM, IMB_AUTH_AES_GMAC, IMB_DIR_DECRYPT, 16, 12, 16 },
        { "AES-GCM-192-ENC", IMB_CIPHER_GCM, IMB_AUTH_AES_GMAC, IMB_DIR_ENCRYPT, 24, 12, 16 },
        { "AES-GCM-192-DEC", IMB_CIPHER_GCM, IMB_AUTH_AES_GMAC, IMB_DIR_DECRYPT, 24, 12, 16 },
        { "AES-GCM-256-ENC", IMB_CIPHER_GCM, IMB_AUTH_AES_GMAC, IMB_DIR_ENCRYPT, 32, 12, 16 },
        { "AES-GCM-256-DEC", IMB_CIPHER_GCM, IMB_AUTH_AES_GMAC, IMB_DIR_DECRYPT, 32, 12, 16 },
        /* AES-CCM */
        { "AES-CCM-128-ENC", IMB_CIPHER_CCM, IMB_AUTH_AES_CCM, IMB_DIR_ENCRYPT, 16, 13, 8 },
        { "AES-CCM-128-DEC", IMB_CIPHER_CCM, IMB_AUTH_AES_CCM, IMB_DIR_DECRYPT, 16, 13, 8 },
        /* tag verification */
        { "AES-GCM-128-DEC-VERIFY", IMB_CIPHER_GCM_VERIFY, IMB_AUTH_AES_GMAC, IMB_DIR_DECRYPT, 16,
          12, 16 },
        { "AES-GCM-256-DEC-VERIFY", IMB_CIPHER_GCM_VERIFY, IMB_AUTH_AES_GMAC, IMB_DIR_DECRYPT, 32,
          12, 16 },
        { "AES-CCM-128-DEC-VERIFY", IMB_CIPHER_CCM, IMB_AUTH_AES_CCM_VERIFY, IMB_DIR_DECRYPT, 16,
          13, 8 },
        /* CHACHA20-POLY1305 */
        { "CHACHA20-POLY-ENC", IMB_CIPHER_CHACHA20_POLY1305, IMB_AUTH_CHACHA20_POLY1305,
          IMB_DIR_ENCRYPT, 32, 12, 16 },
        { "CHACHA20-POLY-DEC", IMB_CIPHER_CHACHA20_POLY1305, IMB_AUTH_CHACHA20_POLY1305,
          IMB_DIR_DECRYPT, 32, 12, 16 },
        /* SM4-GCM */
        { "SM4-GCM-ENC", IMB_CIPHER_SM4_GCM, IMB_AUTH_SM4_GCM, IMB_DIR_ENCRYPT, 16, 12, 16 },
        { "SM4-GCM-DEC", IMB_CIPHER_SM4_GCM, IMB_AUTH_SM4_GCM, IMB_DIR_DECRYPT, 16, 12, 16 },
        /* 5G NCA AEAD algorithms */
        { "AES-NCA5-ENC", IMB_CIPHER_AES_NCA5, IMB_AUTH_AES_NCA5, IMB_DIR_ENCRYPT, 32, 16, 16 },
        { "AES-NCA5-DEC", IMB_CIPHER_AES_NCA5, IMB_AUTH_AES_NCA5, IMB_DIR_DECRYPT, 32, 16, 16 },
        { "ZUC-NCA6-ENC", IMB_CIPHER_ZUC_NCA6, IMB_AUTH_ZUC_NCA6, IMB_DIR_ENCRYPT, 32, 16, 16 },
        { "ZUC-NCA6-DEC", IMB_CIPHER_ZUC_NCA6, IMB_AUTH_ZUC_NCA6, IMB_DIR_DECRYPT, 32, 16, 16 },
        { "SNOW5G-NCA4-ENC", IMB_CIPHER_SNOW5G_NCA4, IMB_AUTH_SNOW5G_NCA4, IMB_DIR_ENCRYPT, 32, 16,
          16 },
        { "SNOW5G-NCA4-DEC", IMB_CIPHER_SNOW5G_NCA4, IMB_AUTH_SNOW5G_NCA4, IMB_DIR_DECRYPT, 32, 16,
          16 },
};

/**
 * @brief Set up an AEAD job for zero-length testing.
 *
 * @param [out] job  job structure
 * @param [in]  tv   AEAD test vector
 * @param [in]  src  source pointer (guard page)
 * @param [in]  dst  destination pointer (guard page)
 * @param [in]  iv   IV buffer (valid memory)
 * @param [out] tag  authentication tag output buffer
 */
static void
setup_aead_job(IMB_JOB *job, const struct aead_test_vec *tv, const uint8_t *src, uint8_t *dst,
               const uint8_t *iv, uint8_t *tag)
{
        memset(job, 0, sizeof(*job));
        job->cipher_mode = tv->cipher;
        job->cipher_direction = tv->dir;
        job->hash_alg = tv->hash;
        job->chain_order = IMB_ORDER_CIPHER_HASH;
        job->src = src;
        job->dst = dst;
        job->iv = iv;
        job->iv_len_in_bytes = tv->iv_len;
        job->enc_keys = key_store;
        job->dec_keys = key_store;
        job->key_len_in_bytes = tv->key_len;
        job->cipher_start_src_offset_in_bytes = 0;
        job->msg_len_to_cipher_in_bytes = 0;
        job->hash_start_src_offset_in_bytes = 0;
        job->msg_len_to_hash_in_bytes = 0;
        job->auth_tag_output = tag;
        job->auth_tag_output_len_in_bytes = tv->tag_len;

        /* reuse protected \a src pointer for AAD */
        switch (tv->hash) {
        case IMB_AUTH_AES_GMAC:
        case IMB_AUTH_SM4_GCM:
                job->u.GCM.aad = src;
                job->u.GCM.aad_len_in_bytes = 0;
                break;
        case IMB_AUTH_AES_CCM:
        case IMB_AUTH_AES_CCM_VERIFY:
                job->u.CCM.aad = src;
                job->u.CCM.aad_len_in_bytes = 0;
                break;
        case IMB_AUTH_CHACHA20_POLY1305:
                job->u.CHACHA20_POLY1305.aad = src;
                job->u.CHACHA20_POLY1305.aad_len_in_bytes = 0;
                break;
        case IMB_AUTH_AES_NCA5:
        case IMB_AUTH_ZUC_NCA6:
        case IMB_AUTH_SNOW5G_NCA4:
                job->u.NCA.aad = src;
                job->u.NCA.aad_len_in_bytes = 0;
                break;
        default:
                break;
        }
}

/**
 * @brief Test zero-length AEAD via JOB API.
 *
 * @param [in] mgr  multi-buffer manager
 * @param [in] tv   AEAD test vector
 * @param [in] gp   guard page allocation
 * @param [in] use_nocheck non-zero to use NOCHECK API, 0 for checked API
 *
 * @return Test status
 * @retval 0 pass
 * @retval -1 fail
 */
static int
test_aead_zerolen(IMB_MGR *mgr, const struct aead_test_vec *tv, const struct guard_page *gp,
                  int use_nocheck)
{
        uint8_t iv[IV_SIZE_MAX];
        uint8_t tag[TAG_SIZE_MAX];

        memset(iv, 0xBB, sizeof(iv));
        memset(tag, 0, sizeof(tag));

        while (IMB_FLUSH_JOB(mgr) != NULL)
                ;

        const int segfault = TEST_SETJMP();

        if (segfault) {
                printf("  FAIL: %s SEGFAULT during %s submit\n", tv->name,
                       use_nocheck ? "NOCHECK" : "CHECKED");
                return -1;
        }

        IMB_JOB *job = IMB_GET_NEXT_JOB(mgr);

        if (job == NULL) {
                printf("  FAIL: %s IMB_GET_NEXT_JOB returned NULL\n", tv->name);
                return -1;
        }

        setup_aead_job(job, tv, (const uint8_t *) gp->ptr, (uint8_t *) gp->ptr, iv, tag);

        if (use_nocheck) {
                job = IMB_SUBMIT_JOB_NOCHECK(mgr);
        } else {
                job = IMB_SUBMIT_JOB(mgr);
                if (job == NULL)
                        job = IMB_FLUSH_JOB(mgr);
                if (check_zerolen_job(tv->name, "", job, 1) < 0) {
                        while (IMB_FLUSH_JOB(mgr) != NULL)
                                ;
                        return -1;
                }
        }

        (void) job;

        while (IMB_FLUSH_JOB(mgr) != NULL)
                ;

        return 0;
}

/**
 * @brief Test zero-length AEAD via burst API.
 *
 * @param [in] mgr  multi-buffer manager
 * @param [in] tv   AEAD test vector
 * @param [in] gp   guard page allocation
 * @param [in] use_nocheck non-zero to use NOCHECK API, 0 for checked API
 *
 * @return Test status
 * @retval 0 pass
 * @retval -1 fail
 */
static int
test_aead_burst_zerolen(IMB_MGR *mgr, const struct aead_test_vec *tv, const struct guard_page *gp,
                        const int use_nocheck)
{
        uint8_t iv[IV_SIZE_MAX];
        uint8_t tag[TAG_SIZE_MAX];

        /* tag verification is not supported by the AEAD burst API */
        if (is_hash_verify(tv->hash))
                return 0;

        memset(iv, 0xBB, sizeof(iv));
        memset(tag, 0, sizeof(tag));

        const int segfault = TEST_SETJMP();
        if (segfault) {
                printf("  FAIL: %s (burst) SEGFAULT during %s submit\n", tv->name,
                       use_nocheck ? "NOCHECK" : "CHECKED");
                return -1;
        }

        IMB_JOB jobs[1];

        setup_aead_job(&jobs[0], tv, (const uint8_t *) gp->ptr, (uint8_t *) gp->ptr, iv, tag);

        if (use_nocheck)
                IMB_SUBMIT_AEAD_BURST_NOCHECK(mgr, jobs, 1, tv->cipher, tv->dir, tv->key_len);
        else
                IMB_SUBMIT_AEAD_BURST(mgr, jobs, 1, tv->cipher, tv->dir, tv->key_len);

        return 0;
}

/**
 * @brief Test zero-length AEAD via generic burst API.
 *
 * Uses IMB_GET_NEXT_BURST / imb_set_session / IMB_SUBMIT_BURST path
 * rather than the AEAD-specific burst API.
 *
 * @param [in] mgr  multi-buffer manager
 * @param [in] tv   AEAD test vector
 * @param [in] gp   guard page allocation
 * @param [in] use_nocheck non-zero to use NOCHECK API, 0 for checked API
 *
 * @return Test status
 * @retval 0 pass
 * @retval -1 fail
 */
static int
test_aead_generic_burst_zerolen(IMB_MGR *mgr, const struct aead_test_vec *tv,
                                const struct guard_page *gp, const int use_nocheck)
{
        uint8_t iv[IV_SIZE_MAX];
        uint8_t tag[TAG_SIZE_MAX];

        memset(iv, 0xBB, sizeof(iv));
        memset(tag, 0, sizeof(tag));

        while (IMB_FLUSH_JOB(mgr) != NULL)
                ;

        const int segfault = TEST_SETJMP();
        if (segfault) {
                printf("  FAIL: %s (generic burst) SEGFAULT during %s submit\n", tv->name,
                       use_nocheck ? "NOCHECK" : "CHECKED");
                return -1;
        }

        IMB_JOB *jobs[1];

        const uint32_t n = IMB_GET_NEXT_BURST(mgr, 1, jobs);
        if (n == 0 || jobs[0] == NULL) {
                printf("  FAIL: %s IMB_GET_NEXT_BURST returned 0\n", tv->name);
                return -1;
        }

        setup_aead_job(jobs[0], tv, (const uint8_t *) gp->ptr, (uint8_t *) gp->ptr, iv, tag);
        imb_set_session(mgr, jobs[0]);

        if (use_nocheck)
                IMB_SUBMIT_BURST_NOCHECK(mgr, 1, jobs);
        else
                IMB_SUBMIT_BURST(mgr, 1, jobs);

        IMB_FLUSH_BURST(mgr, 1, jobs);

        return 0;
}

/* ========================================================================== */
/* Test: Special combined cipher+hash modes (PON, DOCSIS-CRC32)              */
/*       These have unique coupling constraints and are tested separately.    */
/* ========================================================================== */

/* ========================================================================== */
/* Special combined-mode tests (PON, DOCSIS-CRC32)                           */
/* ========================================================================== */

/**
 * @brief Test PON BIP-only mode (zero cipher length) via JOB API.
 *
 * PON requires an 8-byte XGEM header that is always hashed (BIP). The cipher
 * payload length is set to zero so the BIP computation covers only the header.
 * The guard_mem allocation places the 8-byte header right before a guard page
 * so any overread past the XGEM header triggers a fault.
 *
 * @param [in] mgr  multi-buffer manager
 * @param [in] dir  encrypt or decrypt direction
 * @param [in] name test name for display
 * @param [in] gm   guard memory allocation (8 bytes usable)
 * @param [in] use_nocheck non-zero to use NOCHECK API, 0 for checked API
 *
 * @return Test status
 * @retval 0 pass
 * @retval -1 fail
 */
static int
test_pon_zerolen(IMB_MGR *mgr, IMB_CIPHER_DIRECTION dir, const char *name,
                 const struct guard_mem *gm, const int use_nocheck)
{
        const uint64_t xgem_offset = 8;
        uint8_t tag[8];

        /* End-align 8-byte header so (hdr + 8) abuts the trailing guard page */
        uint8_t *hdr = (uint8_t *) gm->usable + gm->size - xgem_offset;

        memset(hdr, 0, xgem_offset);
        memset(tag, 0, sizeof(tag));

        while (IMB_FLUSH_JOB(mgr) != NULL)
                ;

        const int segfault = TEST_SETJMP();
        if (segfault) {
                printf("  FAIL: %s SEGFAULT during %s submit\n", name,
                       use_nocheck ? "NOCHECK" : "CHECKED");
                return -1;
        }

        IMB_JOB *job = IMB_GET_NEXT_JOB(mgr);

        if (job == NULL) {
                printf("  FAIL: %s IMB_GET_NEXT_JOB returned NULL\n", name);
                return -1;
        }

        memset(job, 0, sizeof(*job));

        job->cipher_mode = IMB_CIPHER_PON_AES_CNTR;
        job->cipher_direction = dir;
        job->chain_order = IMB_ORDER_CIPHER_HASH;
        job->hash_alg = IMB_AUTH_PON_CRC_BIP;

        job->src = (const uint8_t *) hdr;
        job->dst = hdr + xgem_offset;
        job->cipher_start_src_offset_in_bytes = xgem_offset;
        job->hash_start_src_offset_in_bytes = 0;

        job->msg_len_to_cipher_in_bytes = 0;
        job->enc_keys = NULL;
        job->dec_keys = NULL;
        job->key_len_in_bytes = 0;
        job->iv = NULL;
        job->iv_len_in_bytes = 0;

        job->msg_len_to_hash_in_bytes = 8;
        job->auth_tag_output = tag;
        job->auth_tag_output_len_in_bytes = 8;

        if (use_nocheck) {
                job = IMB_SUBMIT_JOB_NOCHECK(mgr);
        } else {
                job = IMB_SUBMIT_JOB(mgr);
                if (job == NULL)
                        job = IMB_FLUSH_JOB(mgr);
                if (check_zerolen_job(name, "", job, 1) < 0) {
                        while (IMB_FLUSH_JOB(mgr) != NULL)
                                ;
                        return -1;
                }
        }

        (void) job;

        while (IMB_FLUSH_JOB(mgr) != NULL)
                ;

        return 0;
}

/**
 * @brief Test DOCSIS-CRC32 with zero cipher and hash length via JOB API.
 *
 * Both msg_len_to_cipher and msg_len_to_hash are set to zero. The src/dst
 * pointers point at a guard page so any access triggers a fault.
 *
 * @param [in] mgr  multi-buffer manager
 * @param [in] dir  encrypt or decrypt direction
 * @param [in] name test name for display
 * @param [in] gp   guard page allocation
 * @param [in] use_nocheck non-zero to use NOCHECK API, 0 for checked API
 *
 * @return Test status
 * @retval 0 pass
 * @retval -1 fail
 */
static int
test_docsis_crc32_zerolen(IMB_MGR *mgr, IMB_CIPHER_DIRECTION dir, const char *name,
                          const struct guard_page *gp, const int use_nocheck)
{
        uint8_t iv[IV_SIZE_MAX];
        uint8_t tag[TAG_SIZE_MAX];

        memset(iv, 0xBB, sizeof(iv));
        memset(tag, 0, sizeof(tag));

        while (IMB_FLUSH_JOB(mgr) != NULL)
                ;

        const int segfault = TEST_SETJMP();

        if (segfault) {
                printf("  FAIL: %s SEGFAULT during %s submit\n", name,
                       use_nocheck ? "NOCHECK" : "CHECKED");
                return -1;
        }

        IMB_JOB *job = IMB_GET_NEXT_JOB(mgr);

        if (job == NULL) {
                printf("  FAIL: %s IMB_GET_NEXT_JOB returned NULL\n", name);
                return -1;
        }

        memset(job, 0, sizeof(*job));
        job->cipher_mode = IMB_CIPHER_DOCSIS_SEC_BPI;
        job->cipher_direction = dir;
        job->hash_alg = IMB_AUTH_DOCSIS_CRC32;

        if (dir == IMB_DIR_ENCRYPT)
                job->chain_order = IMB_ORDER_HASH_CIPHER;
        else
                job->chain_order = IMB_ORDER_CIPHER_HASH;

        job->src = (const uint8_t *) gp->ptr;
        job->dst = (uint8_t *) gp->ptr;
        job->iv = iv;
        job->iv_len_in_bytes = 16;
        job->enc_keys = key_store;
        job->dec_keys = key_store;
        job->key_len_in_bytes = 16;

        job->cipher_start_src_offset_in_bytes = 0;
        job->msg_len_to_cipher_in_bytes = 0;
        job->hash_start_src_offset_in_bytes = 0;
        job->msg_len_to_hash_in_bytes = 0;
        job->auth_tag_output = tag;
        job->auth_tag_output_len_in_bytes = 4;

        if (use_nocheck) {
                job = IMB_SUBMIT_JOB_NOCHECK(mgr);
        } else {
                job = IMB_SUBMIT_JOB(mgr);
                if (job == NULL)
                        job = IMB_FLUSH_JOB(mgr);
                if (check_zerolen_job(name, "", job, 1) < 0) {
                        while (IMB_FLUSH_JOB(mgr) != NULL)
                                ;
                        return -1;
                }
        }

        (void) job;

        while (IMB_FLUSH_JOB(mgr) != NULL)
                ;

        return 0;
}

/* ========================================================================== */
/* PQC (ML-DSA) test vectors and functions                                    */
/* ========================================================================== */

/**
 * ML-DSA test vector descriptor.
 *
 * ML-KEM is intentionally not covered: none of its inputs are variable
 * length, so it has no zero-length case to exercise.
 */
struct ml_dsa_test_vec {
        const char *name;   /**< test name for display */
        IMB_ML_DSA_ALG alg; /**< ML-DSA parameter set */
        size_t pk_len;      /**< encoded public key length in bytes */
        size_t sk_len;      /**< encoded private key length in bytes */
        size_t sig_len;     /**< signature length in bytes */
};

/** Table of ML-DSA parameter sets to test with zero-length messages */
static const struct ml_dsa_test_vec ml_dsa_tests[] = {
        { "ML-DSA-44", IMB_ML_DSA_44, IMB_ML_DSA_44_PUBKEY_BYTES, IMB_ML_DSA_44_PRIVKEY_BYTES,
          IMB_ML_DSA_44_SIG_BYTES },
        { "ML-DSA-65", IMB_ML_DSA_65, IMB_ML_DSA_65_PUBKEY_BYTES, IMB_ML_DSA_65_PRIVKEY_BYTES,
          IMB_ML_DSA_65_SIG_BYTES },
        { "ML-DSA-87", IMB_ML_DSA_87, IMB_ML_DSA_87_PUBKEY_BYTES, IMB_ML_DSA_87_PRIVKEY_BYTES,
          IMB_ML_DSA_87_SIG_BYTES },
};

/** Key and signature buffers, sized for the largest parameter set */
static uint8_t ml_dsa_pk[IMB_ML_DSA_87_PUBKEY_BYTES];
static uint8_t ml_dsa_sk[IMB_ML_DSA_87_PRIVKEY_BYTES];
static uint8_t ml_dsa_sig[IMB_ML_DSA_87_SIG_BYTES];

/**
 * Zero-length sub-cases exercised for every ML-DSA parameter set.
 *
 * All three submit a zero-length message located on the guard page. They
 * differ in the optional parameters passed alongside it.
 */
enum ml_dsa_zerolen_mode {
        /**
         * params == NULL: the common-case caller. No context string is
         * supplied at all and signing is hedged.
         */
        ML_DSA_ZL_DEFAULT,
        /**
         * Context string pointer aimed at the guard page with ctx_len = 0.
         * The only sub-case that passes a non-NULL context pointer, so the
         * only one able to detect a context-string overread.
         */
        ML_DSA_ZL_ZERO_CTX,
        /**
         * As ML_DSA_ZL_ZERO_CTX, but with an all-zero randomizer selecting
         * deterministic signing. Hedged signing draws fresh randomness per
         * call, so this sub-case provides a reproducible run.
         */
        ML_DSA_ZL_DET,
        ML_DSA_ZL_NUM /**< number of sub-cases */
};

/** Display names for the ML-DSA zero-length sub-cases */
static const char *const ml_dsa_mode_names[ML_DSA_ZL_NUM] = { "default params", "zero-length ctx",
                                                              "deterministic" };

/**
 * @brief Report an unexpected ML-DSA API return code.
 *
 * @param [in] name  test name for display
 * @param [in] mode  zero-length sub-case
 * @param [in] op    API operation name
 * @param [in] rc    return code from the API
 */
static void
ml_dsa_report_err(const char *name, const enum ml_dsa_zerolen_mode mode, const char *op,
                  const int rc)
{
        printf("  FAIL: %s (%s) %s returned %d: %s\n", name, ml_dsa_mode_names[mode], op, rc,
               imb_get_strerror(rc));
}

/**
 * @brief Test zero-length ML-DSA signing and verification.
 *
 * Generates a key pair, then signs and verifies a zero-length message whose
 * buffer pointer is aimed at a guard page. Depending on \a mode the FIPS 204
 * context string is also zero length and aimed at the guard page. Any read of
 * the message or context buffer triggers a fault, and the signature produced
 * over the empty message must verify successfully so that a zero length is not
 * silently treated as a no-op.
 *
 * @param [in] mgr  multi-buffer manager
 * @param [in] tv   ML-DSA test vector
 * @param [in] gp   guard page allocation
 * @param [in] mode zero-length sub-case to exercise
 *
 * @return Test status
 * @retval 0 pass
 * @retval -1 fail (segfault, API error or verification failure)
 */
static int
test_ml_dsa_zerolen(IMB_MGR *mgr, const struct ml_dsa_test_vec *tv, const struct guard_page *gp,
                    const enum ml_dsa_zerolen_mode mode)
{
        static const uint8_t det_rnd[IMB_ML_DSA_SIGN_RND_BYTES] = { 0 };
        /**
         * static: the handle must survive the siglongjmp() out of a faulting
         * sign or verify call so that it can still be released. An automatic
         * variable would be indeterminate at that point.
         */
        static IMB_ML_DSA *ml_dsa_ctx;
        IMB_ML_DSA_SIGN_PARAMS sign_params;
        IMB_ML_DSA_VERIFY_PARAMS verify_params;
        /*
         * volatile: these are set before the fault checkpoint and only read
         * afterwards, but the qualifier keeps them off the -Wclobbered list.
         */
        const IMB_ML_DSA_SIGN_PARAMS *volatile sp = NULL;
        const IMB_ML_DSA_VERIFY_PARAMS *volatile vp = NULL;
        size_t sig_len = tv->sig_len;
        int rc;

        ml_dsa_ctx = NULL;

        /*
         * Set the optional parameters up before the fault checkpoint, so that
         * they are not modified across a siglongjmp().
         */
        if (mode != ML_DSA_ZL_DEFAULT) {
                IMB_ML_DSA_SIGN_PARAMS_INIT(&sign_params);
                IMB_ML_DSA_VERIFY_PARAMS_INIT(&verify_params);

                /* zero-length context string placed on the guard page */
                sign_params.ctx = (const void *) gp->ptr;
                sign_params.ctx_len = 0;
                verify_params.ctx = (const void *) gp->ptr;
                verify_params.ctx_len = 0;

                if (mode == ML_DSA_ZL_DET) {
                        sign_params.rnd_32 = det_rnd;
                        sign_params.rnd_len = sizeof(det_rnd);
                }

                sp = &sign_params;
                vp = &verify_params;
        }

        const int segfault = TEST_SETJMP();

        if (segfault) {
                printf("  FAIL: %s (%s) SEGFAULT during ML-DSA operation\n", tv->name,
                       ml_dsa_mode_names[mode]);
                imb_ml_dsa_free(ml_dsa_ctx);
                ml_dsa_ctx = NULL;
                return -1;
        }

        rc = imb_ml_dsa_new(mgr, tv->alg, &ml_dsa_ctx);
        if (rc != 0) {
                ml_dsa_report_err(tv->name, mode, "imb_ml_dsa_new", rc);
                return -1;
        }

        rc = imb_ml_dsa_keypair(ml_dsa_ctx, ml_dsa_pk, tv->pk_len, ml_dsa_sk, tv->sk_len, NULL);
        if (rc != 0) {
                ml_dsa_report_err(tv->name, mode, "imb_ml_dsa_keypair", rc);
                goto err;
        }

        /* sign a zero-length message located on the guard page */
        rc = imb_ml_dsa_sign(ml_dsa_ctx, ml_dsa_sig, &sig_len, (const void *) gp->ptr, 0, sp);
        if (rc != 0) {
                ml_dsa_report_err(tv->name, mode, "imb_ml_dsa_sign", rc);
                goto err;
        }

        if (sig_len != tv->sig_len) {
                printf("  FAIL: %s (%s) unexpected signature length %zu (expected %zu)\n", tv->name,
                       ml_dsa_mode_names[mode], sig_len, tv->sig_len);
                goto err;
        }

        /* the signature over the empty message must verify */
        rc = imb_ml_dsa_verify(ml_dsa_ctx, (const void *) gp->ptr, 0, ml_dsa_sig, sig_len, vp);
        if (rc != 0) {
                ml_dsa_report_err(tv->name, mode, "imb_ml_dsa_verify", rc);
                goto err;
        }

        imb_ml_dsa_free(ml_dsa_ctx);
        ml_dsa_ctx = NULL;

        return 0;

err:
        imb_ml_dsa_free(ml_dsa_ctx);
        ml_dsa_ctx = NULL;

        return -1;
}

/* ========================================================================== */
/* Test runner                                                                */
/* ========================================================================== */

/**
 * @brief Run all zero-length tests for a given architecture.
 *
 * Iterates over cipher, hash, AEAD and special combined-mode tests,
 * catching any SIGSEGV or EXCEPTION_ACCESS_VIOLATION as a test failure.
 * Each test category is run with NOCHECK and CHECKED submit paths for
 * single-job, type-specific burst and generic burst APIs.
 *
 * @param [in] mgr  multi-buffer manager
 * @param [in] gp   guard page allocation
 * @param [in] gm   guard memory allocation (for PON tests)
 * @param [in] run_pqc non-zero to also run the PQC (ML-DSA) tests
 *
 * @return Aggregate status
 * @retval 0 all tests passed
 * @retval -1 one or more tests failed
 */
static int
run_tests_for_arch(IMB_MGR *mgr, const struct guard_page *gp, const struct guard_mem *gm,
                   const int run_pqc)
{
        unsigned pass = 0, fail = 0;
#ifdef _WIN32
        LPTOP_LEVEL_EXCEPTION_FILTER prev_handler;
#else
        void (*prev_handler)(int);
#endif

        static const struct {
                const char *name;
                IMB_CIPHER_DIRECTION dir;
                int is_pon; /* 1 = PON, 0 = DOCSIS-CRC32 */
        } special_tests[] = {
                { "PON-BIP-ONLY-ENC", IMB_DIR_ENCRYPT, 1 },
                { "PON-BIP-ONLY-DEC", IMB_DIR_DECRYPT, 1 },
                { "DOCSIS-CRC32-ENC", IMB_DIR_ENCRYPT, 0 },
                { "DOCSIS-CRC32-DEC", IMB_DIR_DECRYPT, 0 },
        };

        /* Install signal/exception handler */
#ifdef _WIN32
        prev_handler = SetUnhandledExceptionFilter(test_exception_handler);
#else
        prev_handler = signal(SIGSEGV, test_sigsegv_handler);
#endif

        for (int use_nocheck = 0; use_nocheck <= 1; use_nocheck++) {
                const char *api_name = use_nocheck ? "NOCHECK" : "CHECKED";

                /* ---- Cipher tests (single job) ---- */
                if (!quiet_mode)
                        printf("  Cipher tests (single-job %s, msg_len=0):\n", api_name);

                for (unsigned i = 0; i < DIM(cipher_tests); i++) {
                        if (test_cipher_zerolen(mgr, &cipher_tests[i], gp, use_nocheck) == 0) {
                                pass++;
                                if (!quiet_mode)
                                        printf("    %-28s PASS\n", cipher_tests[i].name);
                        } else {
                                fail++;
                                printf("    %-28s FAIL\n", cipher_tests[i].name);
                        }
                }

                /* ---- Cipher tests (burst) ---- */
                if (!quiet_mode)
                        printf("  Cipher tests (burst %s, msg_len=0):\n", api_name);

                for (unsigned i = 0; i < DIM(cipher_tests); i++) {
                        if (test_cipher_burst_zerolen(mgr, &cipher_tests[i], gp, use_nocheck) ==
                            0) {
                                pass++;
                                if (!quiet_mode)
                                        printf("    %-28s PASS (burst)\n", cipher_tests[i].name);
                        } else {
                                fail++;
                                printf("    %-28s FAIL (burst)\n", cipher_tests[i].name);
                        }
                }

                /* ---- Cipher tests (generic burst) ---- */
                if (!quiet_mode)
                        printf("  Cipher tests (generic burst %s, msg_len=0):\n", api_name);

                for (unsigned i = 0; i < DIM(cipher_tests); i++) {
                        if (test_cipher_generic_burst_zerolen(mgr, &cipher_tests[i], gp,
                                                              use_nocheck) == 0) {
                                pass++;
                                if (!quiet_mode)
                                        printf("    %-28s PASS (generic burst)\n",
                                               cipher_tests[i].name);
                        } else {
                                fail++;
                                printf("    %-28s FAIL (generic burst)\n", cipher_tests[i].name);
                        }
                }

                /* ---- Hash tests (single job) ---- */
                if (!quiet_mode)
                        printf("  Hash tests (single-job %s, msg_len=0):\n", api_name);

                for (unsigned i = 0; i < DIM(hash_tests); i++) {
                        if (test_hash_zerolen(mgr, &hash_tests[i], gp, use_nocheck) == 0) {
                                pass++;
                                if (!quiet_mode)
                                        printf("    %-28s PASS\n", hash_tests[i].name);
                        } else {
                                fail++;
                                printf("    %-28s FAIL\n", hash_tests[i].name);
                        }
                }

                /* ---- Hash tests (burst) ---- */
                if (!quiet_mode)
                        printf("  Hash tests (burst %s, msg_len=0):\n", api_name);

                for (unsigned i = 0; i < DIM(hash_tests); i++) {
                        if (test_hash_burst_zerolen(mgr, &hash_tests[i], gp, use_nocheck) == 0) {
                                pass++;
                                if (!quiet_mode)
                                        printf("    %-28s PASS (burst)\n", hash_tests[i].name);
                        } else {
                                fail++;
                                printf("    %-28s FAIL (burst)\n", hash_tests[i].name);
                        }
                }

                /* ---- Hash tests (generic burst) ---- */
                if (!quiet_mode)
                        printf("  Hash tests (generic burst %s, msg_len=0):\n", api_name);

                for (unsigned i = 0; i < DIM(hash_tests); i++) {
                        if (test_hash_generic_burst_zerolen(mgr, &hash_tests[i], gp, use_nocheck) ==
                            0) {
                                pass++;
                                if (!quiet_mode)
                                        printf("    %-28s PASS (generic burst)\n",
                                               hash_tests[i].name);
                        } else {
                                fail++;
                                printf("    %-28s FAIL (generic burst)\n", hash_tests[i].name);
                        }
                }

                /* ---- AEAD tests (single job) ---- */
                if (!quiet_mode)
                        printf("  AEAD tests (single-job %s, msg_len=0):\n", api_name);

                for (unsigned i = 0; i < DIM(aead_tests); i++) {
                        if (test_aead_zerolen(mgr, &aead_tests[i], gp, use_nocheck) == 0) {
                                pass++;
                                if (!quiet_mode)
                                        printf("    %-28s PASS\n", aead_tests[i].name);
                        } else {
                                fail++;
                                printf("    %-28s FAIL\n", aead_tests[i].name);
                        }
                }

                /* ---- AEAD tests (burst) ---- */
                if (!quiet_mode)
                        printf("  AEAD tests (burst %s, msg_len=0):\n", api_name);

                for (unsigned i = 0; i < DIM(aead_tests); i++) {
                        if (test_aead_burst_zerolen(mgr, &aead_tests[i], gp, use_nocheck) == 0) {
                                pass++;
                                if (!quiet_mode)
                                        printf("    %-28s PASS (burst)\n", aead_tests[i].name);
                        } else {
                                fail++;
                                printf("    %-28s FAIL (burst)\n", aead_tests[i].name);
                        }
                }

                /* ---- AEAD tests (generic burst) ---- */
                if (!quiet_mode)
                        printf("  AEAD tests (generic burst %s, msg_len=0):\n", api_name);

                for (unsigned i = 0; i < DIM(aead_tests); i++) {
                        if (test_aead_generic_burst_zerolen(mgr, &aead_tests[i], gp, use_nocheck) ==
                            0) {
                                pass++;
                                if (!quiet_mode)
                                        printf("    %-28s PASS (generic burst)\n",
                                               aead_tests[i].name);
                        } else {
                                fail++;
                                printf("    %-28s FAIL (generic burst)\n", aead_tests[i].name);
                        }
                }

                /* ---- Special combined mode tests (PON, DOCSIS-CRC32) ---- */
                if (!quiet_mode)
                        printf("  Special combined mode tests (%s, cipher_len=0):\n", api_name);

                for (unsigned i = 0; i < DIM(special_tests); i++) {
                        int ok;

                        if (special_tests[i].is_pon)
                                ok = test_pon_zerolen(mgr, special_tests[i].dir,
                                                      special_tests[i].name, gm, use_nocheck);
                        else
                                ok = test_docsis_crc32_zerolen(mgr, special_tests[i].dir,
                                                               special_tests[i].name, gp,
                                                               use_nocheck);
                        if (ok == 0) {
                                pass++;
                                if (!quiet_mode)
                                        printf("    %-28s PASS\n", special_tests[i].name);
                        } else {
                                fail++;
                                printf("    %-28s FAIL\n", special_tests[i].name);
                        }
                }
        }

        /*
         * PQC tests. Run once per architecture: the ML-DSA API has no
         * NOCHECK variant, so it is not part of the loop above.
         */
        if (run_pqc) {
                if (!quiet_mode)
                        printf("  PQC tests (msg_len=0):\n");

                for (unsigned i = 0; i < DIM(ml_dsa_tests); i++) {
                        for (enum ml_dsa_zerolen_mode m = ML_DSA_ZL_DEFAULT; m < ML_DSA_ZL_NUM;
                             m++) {
                                if (test_ml_dsa_zerolen(mgr, &ml_dsa_tests[i], gp, m) == 0) {
                                        pass++;
                                        if (!quiet_mode)
                                                printf("    %-28s PASS (%s)\n",
                                                       ml_dsa_tests[i].name, ml_dsa_mode_names[m]);
                                } else {
                                        fail++;
                                        printf("    %-28s FAIL (%s)\n", ml_dsa_tests[i].name,
                                               ml_dsa_mode_names[m]);
                                }
                        }
                }
        }

        /* Restore signal/exception handler */
#ifdef _WIN32
        SetUnhandledExceptionFilter(prev_handler);
#else
        signal(SIGSEGV, prev_handler);
#endif

        printf("  Results: %u passed, %u failed\n", pass, fail);
        return (fail > 0) ? -1 : 0;
}

/* ========================================================================== */
/* Usage                                                                      */
/* ========================================================================== */

/**
 * @brief Print command-line usage information.
 *
 * @param [in] prog program name (argv[0])
 */
static void
usage(const char *prog)
{
        printf("Usage: %s [options]\n"
               "Options:\n"
               "  --no-sse      Skip SSE architecture\n"
               "  --no-avx2     Skip AVX2 architecture\n"
               "  --no-avx512   Skip AVX512 architecture\n"
               "  --no-avx10    Skip AVX10 architecture\n"
               "  --shani-on    Enable SHA-NI extensions\n"
               "  --shani-off   Disable SHA-NI extensions\n"
               "  --gfni-on     Enable GFNI extensions\n"
               "  --gfni-off    Disable GFNI extensions\n"
               "  --no-pqc      Skip PQC (ML-DSA) tests\n"
               "  --verbose     Increase tool verbosity\n"
               "  -h, --help    Show this help\n",
               prog);
}

/* ========================================================================== */
/* Algorithm coverage check                                                   */
/* ========================================================================== */

/**
 * @brief Verify that every library cipher mode and hash algorithm is covered
 *        by at least one of the test arrays (cipher, hash, AEAD, special).
 *
 * Uses the IMB_CIPHER_NUM / IMB_AUTH_NUM sentinel values so this check
 * automatically catches newly added enum values that have no test entry.
 *
 * @return number of uncovered algorithms
 * @retval 0 full coverage
 */
static int
check_algorithm_coverage(void)
{
        int missing = 0;
        uint8_t cipher_seen[IMB_CIPHER_NUM] = { 0 };
        uint8_t hash_seen[IMB_AUTH_NUM] = { 0 };

        /* Scan cipher_tests[] */
        for (unsigned i = 0; i < DIM(cipher_tests); i++)
                cipher_seen[cipher_tests[i].cipher] = 1;

        /* Scan hash_tests[] */
        for (unsigned i = 0; i < DIM(hash_tests); i++)
                hash_seen[hash_tests[i].hash] = 1;

        /* Scan aead_tests[] (covers both cipher and hash) */
        for (unsigned i = 0; i < DIM(aead_tests); i++) {
                cipher_seen[aead_tests[i].cipher] = 1;
                hash_seen[aead_tests[i].hash] = 1;
        }

        /* Algorithms tested in special_tests or intentionally skipped */
        cipher_seen[IMB_CIPHER_NULL] = 1;
        cipher_seen[IMB_CIPHER_PON_AES_CNTR] = 1;          /* tested in special_tests */
        cipher_seen[IMB_CIPHER_GCM_SGL] = 1;               /* SGL variant */
        cipher_seen[IMB_CIPHER_CHACHA20_POLY1305_SGL] = 1; /* SGL variant */

        hash_seen[IMB_AUTH_NULL] = 1;
        hash_seen[IMB_AUTH_PON_CRC_BIP] = 1;           /* tested in special_tests */
        hash_seen[IMB_AUTH_DOCSIS_CRC32] = 1;          /* tested in special_tests */
        hash_seen[IMB_AUTH_GCM_SGL] = 1;               /* SGL variant */
        hash_seen[IMB_AUTH_CHACHA20_POLY1305_SGL] = 1; /* SGL variant */

        for (int i = 1; i < IMB_CIPHER_NUM; i++) {
                if (!cipher_seen[i]) {
                        printf("WARNING: cipher mode %d not tested\n", i);
                        missing++;
                }
        }

        for (int i = 1; i < IMB_AUTH_NUM; i++) {
                if (!hash_seen[i]) {
                        printf("WARNING: hash algorithm %d not tested\n", i);
                        missing++;
                }
        }

        return missing;
}

/* ========================================================================== */
/* Main                                                                       */
/* ========================================================================== */

int
main(int argc, char **argv)
{
        uint8_t arch_support[IMB_ARCH_NUM];
        uint8_t arch_select[IMB_ARCH_NUM];
        struct guard_page gp;
        struct guard_mem gm;
        int errors = 0;
        uint64_t flags = 0;
        int run_pqc = 1;

        memset(arch_select, 0xff, sizeof(arch_select));

        /* reduce verbosity by default */
        quiet_mode = 1;

        for (int i = 1; i < argc; i++) {
                if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
                        usage(argv[0]);
                        return EXIT_SUCCESS;
                } else if (update_flags_and_archs(argv[i], arch_select, &flags)) {
                        continue;
                } else if (strcmp(argv[i], "--verbose") == 0) {
                        quiet_mode = 0;
                } else if (strcmp(argv[i], "--no-pqc") == 0) {
                        run_pqc = 0;
                } else {
                        printf("Unknown option: %s\n", argv[i]);
                        usage(argv[0]);
                        return EXIT_FAILURE;
                }
        }

        /* Initialize key_store with dummy data and 3DES key schedule pointers */
        memset(key_store, 0xAA, sizeof(key_store));
        ks_ptrs[0] = key_store;
        ks_ptrs[1] = key_store + 256;
        ks_ptrs[2] = key_store + 512;

        /* Allocate a single guard page used by all tests */
        if (guard_page_alloc(&gp) != 0) {
                printf("Error allocating guard page!\n");
                return EXIT_FAILURE;
        }

        /* Allocate guard memory for PON tests (8-byte XGEM header) */
        if (guard_mem_alloc(&gm, 8) != 0) {
                printf("Error allocating guard memory!\n");
                guard_page_free(&gp);
                return EXIT_FAILURE;
        }

        printf("Zero-Length Message Test\n"
               "Library version: %s\n",
               imb_get_version_str());

        /* Warn if any algorithm is missing from the test arrays */
        errors += check_algorithm_coverage();

        /* Detect available architectures */
        if (detect_arch(arch_support, flags) < 0) {
                guard_mem_free(&gm);
                guard_page_free(&gp);
                return EXIT_FAILURE;
        }

        /* Run tests for each supported architecture */
        for (IMB_ARCH atype = IMB_ARCH_SSE; atype < IMB_ARCH_NUM; atype++) {

                arch_support[atype] = arch_support[atype] & arch_select[atype];

                if (!arch_support[atype])
                        continue;

                IMB_MGR *mgr = alloc_mb_mgr(flags);

                if (mgr == NULL) {
                        printf("Error allocating MB_MGR structure!\n");
                        guard_mem_free(&gm);
                        guard_page_free(&gp);
                        return EXIT_FAILURE;
                }

                if (init_mgr_for_arch(mgr, atype) != 0) {
                        free_mb_mgr(mgr);
                        continue;
                }

                uint64_t features = 0;

                (void) imb_get_features(mgr, &features);
                print_tested_arch(features, atype);

                if (run_tests_for_arch(mgr, &gp, &gm, run_pqc) != 0)
                        errors++;

                free_mb_mgr(mgr);
        }

        guard_mem_free(&gm);
        guard_page_free(&gp);

        if (errors == 0)
                printf("ALL TESTS PASSED\n");
        else
                printf("TESTS FAILED (%d architecture(s) with failures)\n", errors);

        return (errors == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
