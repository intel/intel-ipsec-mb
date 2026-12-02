/*****************************************************************************
 Copyright (c) 2018-2026, Intel Corporation

 SPDX-License-Identifier: BSD-3-Clause
*****************************************************************************/

#ifndef TESTAPP_UTILS_H
#define TESTAPP_UTILS_H

#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#ifdef _WIN32
#include <malloc.h>
#endif
#include <intel-ipsec-mb.h>

#ifdef _WIN32
#include <io.h>
#define IMB_DUP     _dup
#define IMB_DUP2    _dup2
#define IMB_OPEN    _open
#define IMB_CLOSE   _close
#define IMB_DEVNULL "NUL"
#ifndef STDERR_FILENO
#define STDERR_FILENO 2
#endif
#else
#include <unistd.h>
#define IMB_DUP     dup
#define IMB_DUP2    dup2
#define IMB_OPEN    open
#define IMB_CLOSE   close
#define IMB_DEVNULL "/dev/null"
#endif

#define DIM(_x)            (sizeof(_x) / sizeof(_x[0]))
#define DIV_ROUND_UP(x, y) ((x + y - 1) / y)

/*
 * Reduced maximum number of jobs used by KAT tests. Set to the widest
 * multi-buffer OOO manager lane count plus 1 (AVX512_NUM_MD5_LANES + 1 = 33), which is
 * enough to exercise all submit/flush code paths (lane fill, refill and flush
 * of a partial batch) without the runtime cost of processing
 * IMB_MAX_BURST_SIZE (128) jobs.
 */
#define TEST_MAX_NUM_JOBS 33

#if TEST_MAX_NUM_JOBS > IMB_MAX_BURST_SIZE
#error "TEST_MAX_NUM_JOBS must not exceed IMB_MAX_BURST_SIZE"
#endif

extern int quiet_mode;
extern const unsigned test_num_jobs[];
extern const size_t test_num_jobs_size;
struct mac_test;
struct cipher_test;

void
hexdump(FILE *fp, const char *msg, const void *p, size_t len);
void
hexdump_ex(FILE *fp, const char *msg, const void *p, size_t len, const void *start_ptr);
void
byte_hexdump(const char *message, const uint8_t *ptr, int len);

int
update_flags_and_archs(const char *arg, uint8_t arch_support[IMB_ARCH_NUM], uint64_t *flags);
int
detect_arch(uint8_t arch_support[IMB_ARCH_NUM], const uint64_t flags);
void
print_tested_arch(const uint64_t features, const IMB_ARCH arch);

struct test_suite_context {
        unsigned pass;
        unsigned fail;
        const char *alg_name;
};

void
test_suite_start(struct test_suite_context *ctx, const char *alg_name);
void
test_suite_update(struct test_suite_context *ctx, const unsigned passed, const unsigned failed);
int
test_suite_end(struct test_suite_context *ctx);

void
generate_random_buf(uint8_t *buf, const uint32_t length);

void
memory_copy(void *dst, const void *src, size_t length);
void
memory_set(void *dst, const int val, size_t length);

/**
 * @brief Sets GCM family (AES-GCM, AES-GCM-SGL and SM4-GCM) job key pointers
 *
 * The library uses enc_keys for encrypt direction and dec_keys for decrypt
 * direction, so only the direction specific pointer is set here.
 * The pattern of setting both pointers to the same key structure is covered
 * by other test applications.
 *
 * @param job        pointer to job structure
 * @param key        pointer to GCM key structure
 * @param cipher_dir cipher direction of \a job
 */
static inline void
set_gcm_job_keys(struct IMB_JOB *job, const void *key, const IMB_CIPHER_DIRECTION cipher_dir)
{
        job->enc_keys = (cipher_dir == IMB_DIR_ENCRYPT) ? key : NULL;
        job->dec_keys = (cipher_dir == IMB_DIR_ENCRYPT) ? NULL : key;
}

/**
 * @brief Maps a cipher mode with tag verification to its base cipher mode
 *
 * @param cipher_mode cipher mode
 *
 * @return base cipher mode, or \a cipher_mode if it is not a verify mode
 */
static inline IMB_CIPHER_MODE
cipher_verify_base(const IMB_CIPHER_MODE cipher_mode)
{
        return (cipher_mode == IMB_CIPHER_GCM_VERIFY) ? IMB_CIPHER_GCM : cipher_mode;
}

/**
 * @brief Checks if a job requests library tag verification
 *
 * @param cipher_mode cipher mode
 *
 * @retval 1 tag verification requested
 * @retval 0 otherwise
 */
static inline int
is_verify(const IMB_CIPHER_MODE cipher_mode)
{
        return cipher_mode == IMB_CIPHER_GCM_VERIFY;
}

/**
 * @brief Maps a hash algorithm with tag verification to its base algorithm
 *
 * @param hash_alg hash algorithm
 *
 * @return base hash algorithm, or \a hash_alg if it is not a verify algorithm
 */
static inline IMB_HASH_ALG
hash_verify_base(const IMB_HASH_ALG hash_alg)
{
        switch (hash_alg) {
        case IMB_AUTH_AES_GMAC_128_VERIFY:
                return IMB_AUTH_AES_GMAC_128;
        case IMB_AUTH_AES_GMAC_192_VERIFY:
                return IMB_AUTH_AES_GMAC_192;
        case IMB_AUTH_AES_GMAC_256_VERIFY:
                return IMB_AUTH_AES_GMAC_256;
        case IMB_AUTH_AES_CMAC_VERIFY:
                return IMB_AUTH_AES_CMAC;
        case IMB_AUTH_AES_CMAC_256_VERIFY:
                return IMB_AUTH_AES_CMAC_256;
        case IMB_AUTH_AES_CCM_VERIFY:
                return IMB_AUTH_AES_CCM;
        default:
                return hash_alg;
        }
}

/**
 * @brief Checks if a hash algorithm requests library tag verification
 *
 * @param hash_alg hash algorithm
 *
 * @retval 1 tag verification requested
 * @retval 0 otherwise
 */
static inline int
is_hash_verify(const IMB_HASH_ALG hash_alg)
{
        return hash_verify_base(hash_alg) != hash_alg;
}

/**
 * @brief Checks if a job requests library tag verification
 *
 * @param job pointer to job
 *
 * @retval 1 tag verification requested
 * @retval 0 otherwise
 */
static inline int
is_job_verify(const IMB_JOB *job)
{
        return is_verify(job->cipher_mode) || is_hash_verify(job->hash_alg);
}

/**
 * @brief Library tag verification test modes
 */
enum test_verify_mode {
        TEST_VERIFY_NONE = 0,   /**< library outputs the computed tag */
        TEST_VERIFY_PASS,       /**< library verifies the correct expected tag */
        TEST_VERIFY_FAIL_FIRST, /**< expected tag corrupted in the first byte */
        TEST_VERIFY_FAIL_MID,   /**< expected tag corrupted in the middle byte */
        TEST_VERIFY_FAIL_LAST,  /**< expected tag corrupted in the last byte */
        TEST_VERIFY_MIXED,      /**< PASS for even and FAIL_LAST for odd job index */
};

/**
 * @brief Returns the corrupted tag byte position of a verify failure mode
 *
 * @param mode    verification test mode (TEST_VERIFY_FAIL_*)
 * @param tag_len tag length in bytes
 *
 * @return byte position in the expected tag
 */
static inline size_t
test_verify_fail_pos(const enum test_verify_mode mode, const size_t tag_len)
{
        if (mode == TEST_VERIFY_FAIL_FIRST)
                return 0;
        if (mode == TEST_VERIFY_FAIL_MID)
                return tag_len / 2;
        return tag_len - 1;
}

/**
 * @brief Sets up library tag verification on a prepared job
 *
 * Copies the expected tag into the tag buffer (corrupted for TEST_VERIFY_FAIL_*)
 * and selects the verify variant of the job algorithm.
 *
 * @param job     pointer to job, auth_tag_output must be writable
 * @param exp_tag pointer to expected tag
 * @param tag_len tag length in bytes
 * @param mode    verification test mode
 */
static inline void
test_verify_job_setup(struct IMB_JOB *job, const void *exp_tag, const size_t tag_len,
                      const enum test_verify_mode mode)
{
        if (mode == TEST_VERIFY_NONE)
                return;
        memcpy(job->auth_tag_output, exp_tag, tag_len);
        job->auth_tag_input_len_in_bytes = tag_len;
        if (mode != TEST_VERIFY_PASS && tag_len != 0) {
                const size_t pos = test_verify_fail_pos(mode, tag_len);

                job->auth_tag_output[pos] = ((const uint8_t *) exp_tag)[pos] ^ 0x80;
        }
        if (job->cipher_mode == IMB_CIPHER_GCM)
                job->cipher_mode = IMB_CIPHER_GCM_VERIFY;
        else if (job->hash_alg == IMB_AUTH_AES_GMAC_128)
                job->hash_alg = IMB_AUTH_AES_GMAC_128_VERIFY;
        else if (job->hash_alg == IMB_AUTH_AES_GMAC_192)
                job->hash_alg = IMB_AUTH_AES_GMAC_192_VERIFY;
        else if (job->hash_alg == IMB_AUTH_AES_GMAC_256)
                job->hash_alg = IMB_AUTH_AES_GMAC_256_VERIFY;
        else if (job->hash_alg == IMB_AUTH_AES_CMAC)
                job->hash_alg = IMB_AUTH_AES_CMAC_VERIFY;
        else if (job->hash_alg == IMB_AUTH_AES_CMAC_256)
                job->hash_alg = IMB_AUTH_AES_CMAC_256_VERIFY;
        else if (job->hash_alg == IMB_AUTH_AES_CCM)
                job->hash_alg = IMB_AUTH_AES_CCM_VERIFY;
}

/**
 * @brief Checks the outcome of a job with library tag verification
 *
 * @param job       pointer to completed job
 * @param exp_tag   pointer to expected tag
 * @param tag_len   tag length in bytes
 * @param mode      verification test mode (not TEST_VERIFY_NONE)
 * @param dst_clear dst must be cleared on verification failure
 * @param err       errno of the call that completed the job; for jobs returned
 *                  later (multi-buffer managers) the last non-zero errno seen
 *
 * @return 0 on success or -1 on failure.
 */
static inline int
test_verify_job_check(const struct IMB_JOB *job, const void *exp_tag, const size_t tag_len,
                      const enum test_verify_mode mode, const int dst_clear, const int err)
{
        const uint8_t *tag = job->auth_tag_input;
        const uint8_t *exp = (const uint8_t *) exp_tag;

        if (!is_job_verify(job))
                return -1;

        if (mode == TEST_VERIFY_PASS) {
                if (job->status != IMB_STATUS_COMPLETED || err != 0)
                        return -1;
                return memcmp(tag, exp_tag, tag_len) != 0 ? -1 : 0;
        }

        if (job->status != IMB_STATUS_ERROR || err != IMB_ERR_JOB_AUTH_VERIFY_FAILED)
                return -1;
        /* the corrupted expected tag must not be overwritten */
        const size_t pos = test_verify_fail_pos(mode, tag_len);

        for (size_t i = 0; i < tag_len; i++)
                if (tag[i] != (exp[i] ^ (i == pos ? 0x80 : 0)))
                        return -1;
        if (dst_clear)
                for (uint64_t i = 0; i < job->msg_len_to_cipher_in_bytes; i++)
                        if (job->dst[i] != 0)
                                return -1;
        return 0;
}

void *
test_aligned_alloc(const size_t alignment, const size_t size);

void *
test_aligned_alloc_copy(const size_t alignment, const void *src, const size_t size);

void
test_aligned_free(void *ptr);

/* Directory containing JSON vector files (set by --vector-dir; default: "<app>/vectors") */
extern const char *kat_vector_dir;

int
suppress_stderr(void);
void
restore_stderr(int saved);

#include "vector_utils.h"

#endif /* TESTAPP_UTILS_H */
