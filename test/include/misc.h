/*****************************************************************************
 Copyright (c) 2019-2026, Intel Corporation

 SPDX-License-Identifier: BSD-3-Clause
*****************************************************************************/

#include <intel-ipsec-mb.h>

#ifndef XVALIDAPP_MISC_H
#define XVALIDAPP_MISC_H

/* RAX, RBX, RCX, RDX, RDI, RSI, R8-R15 */
#define GP_MEM_SIZE 14 * 8

#define XMM_MEM_SIZE 16 * 16
#define YMM_MEM_SIZE 16 * 32
#define ZMM_MEM_SIZE 32 * 64

/* Memory allocated in BSS section in misc.asm */
extern uint8_t gps[GP_MEM_SIZE];
extern uint8_t simd_regs[ZMM_MEM_SIZE];

/* Sensitive data search patterns used by mem_search_avx2() */
extern uint64_t pattern8_cipher_key;
extern uint64_t pattern8_auth_key;
extern uint64_t pattern8_plain_text;

/* Read RSP pointer */
void *
rdrsp(void);

/* Functions to dump all registers into predefined memory */
void
dump_gps(void);
void
dump_xmms_sse(void);
void
dump_xmms_avx(void);
void
dump_ymms(void);
void
dump_zmms(void);

/* Functions to clear all scratch SIMD registers */
void
clr_scratch_xmms_sse(void);
void
clr_scratch_xmms_avx(void);
void
clr_scratch_ymms(void);
void
clr_scratch_zmms(void);

/* custom replacement for memset() */
void *
nosimd_memset(void *p, int c, size_t n);

/* custom replacement for memcpy() */
void *
nosimd_memcpy(void *dst, const void *src, size_t n);

/*
 * Detects if SIMD registers are in the state that
 * can cause AVX-SSE transition penalty
 */
uint32_t
avx_sse_transition_check(void);

/*
 * Quick search for patterns in memory (AVX2)
 */
uint64_t
mem_search_avx2(const void *ptr, const size_t size);

#define MISC_AVX_SSE_YMM0_15_ISSUE (1 << 2)
#define MISC_AVX_SSE_ZMM0_15_ISSUE (1 << 6)
#define MISC_AVX_SSE_ISSUE         (MISC_AVX_SSE_YMM0_15_ISSUE | MISC_AVX_SSE_ZMM0_15_ISSUE)

/* CPUID feature detection code follows here */

struct misc_cpuid_regs {
        uint32_t eax;
        uint32_t ebx;
        uint32_t ecx;
        uint32_t edx;
};

/**
 * @brief C wrapper for CPUID opcode
 *
 * @param leaf[in]    CPUID leaf number (EAX)
 * @param subleaf[in] CPUID sub-leaf number (ECX)
 * @param out[out]    registers structure to store results of CPUID into
 */
void
misc_cpuid(const unsigned leaf, const unsigned subleaf, struct misc_cpuid_regs *out);

/**
 * @brief Detects if XGETBV instruction is available to use.
 *        Call it before calling avx_sse_transition_check().
 *
 * @retval 0 XGETBV NOT available
 * @retval 1 XGETBV available
 */
static inline int
avx_sse_detectability(void)
{
        struct misc_cpuid_regs r;

        /* Get highest supported CPUID leaf number */
        misc_cpuid(0x0, 0x0, &r);

        const unsigned hi_leaf_number = r.eax;

        if (hi_leaf_number < 0xd)
                return 0;

        /* Get CPUID leaf 0xd subleaf 0x1 */
        misc_cpuid(0xd, 0x1, &r);

        /* return bit 2 from EAX */
        return (r.eax >> 2) & 1;
}

/* decodes cipher mode to string */
static inline const char *
misc_cipher_mode_to_str(const IMB_CIPHER_MODE mode)
{
        static char cb[64];

        switch (mode) {
        case IMB_CIPHER_CBC:
                return "aes-cbc";
        case IMB_CIPHER_CNTR:
                return "aes-ctr";
        case IMB_CIPHER_NULL:
                return "null";
        case IMB_CIPHER_DOCSIS_SEC_BPI:
                return "aes-docsis";
        case IMB_CIPHER_GCM:
                return "aead-aes-gcm";
        case IMB_CIPHER_GCM_VERIFY:
                return "aead-aes-gcm-verify";
        case IMB_CIPHER_DES:
                return "des-cbc";
        case IMB_CIPHER_DOCSIS_DES:
                return "des-docsis";
        case IMB_CIPHER_CCM:
                return "aes-ccm";
        case IMB_CIPHER_DES3:
                return "3des-cbc";
        case IMB_CIPHER_PON_AES_CNTR:
                return "pon-aes-ctr";
        case IMB_CIPHER_ECB:
                return "aes-ecb";
        case IMB_CIPHER_ZUC_EEA3:
                return "zuc-eea3";
        case IMB_CIPHER_SNOW3G_UEA2:
                return "snow3g-uea2";
        case IMB_CIPHER_KASUMI_UEA1:
                return "kasumi-uea1";
        case IMB_CIPHER_CHACHA20:
                return "chacha20";
        case IMB_CIPHER_CHACHA20_POLY1305:
                return "aead-chacha20-poly1305";
        case IMB_CIPHER_CHACHA20_POLY1305_SGL:
                return "aead-chacha20-poly1305-sgl";
        case IMB_CIPHER_GCM_SGL:
                return "aead-aes-gcm-sgl";
        case IMB_CIPHER_CFB:
                return "aes-cfb";
        case IMB_CIPHER_SNOW5G_NEA4:
                return "snow5g_nea4";
        case IMB_CIPHER_NUM:
        default:
                break;
        }

        memset(cb, 0, sizeof(cb));
        snprintf(cb, sizeof(cb) - 1, "unknown<%u>", (unsigned) mode);
        return cb;
}

/* decodes hash algorithm to string */
static inline const char *
misc_hash_alg_to_str(const IMB_HASH_ALG mode)
{
        static char cb[64];

        switch (mode) {
        case IMB_AUTH_HMAC_SHA_1:
                return "hmac-sha1";
        case IMB_AUTH_HMAC_SHA_224:
                return "hmac-sha224";
        case IMB_AUTH_HMAC_SHA_256:
                return "hmac-sha256";
        case IMB_AUTH_HMAC_SHA_384:
                return "hmac-sha384";
        case IMB_AUTH_HMAC_SHA_512:
                return "hmac-sha512";
        case IMB_AUTH_AES_XCBC:
                return "aes-xcbc";
        case IMB_AUTH_MD5:
                return "hmac-md5";
        case IMB_AUTH_NULL:
                return "null";
        case IMB_AUTH_AES_GMAC:
                return "aead-aes-gcm";
        case IMB_AUTH_AES_CCM:
                return "aes-ccm";
        case IMB_AUTH_AES_CMAC:
                return "aes-cmac-128";
        case IMB_AUTH_SHA_1:
                return "sha1";
        case IMB_AUTH_SHA_224:
                return "sha224";
        case IMB_AUTH_SHA_256:
                return "sha256";
        case IMB_AUTH_SHA_384:
                return "sha384";
        case IMB_AUTH_SHA_512:
                return "sha512";
        case IMB_AUTH_PON_CRC_BIP:
                return "pon-crc-bip";
        case IMB_AUTH_ZUC_EIA3:
                return "zuc-eia3";
        case IMB_AUTH_DOCSIS_CRC32:
                return "docsis-crc32";
        case IMB_AUTH_SNOW3G_UIA2:
                return "snow3g-uia2";
        case IMB_AUTH_KASUMI_UIA1:
                return "kasumi-uia1";
        case IMB_AUTH_AES_GMAC_128:
                return "aes-gmac-128";
        case IMB_AUTH_AES_GMAC_192:
                return "aes-gmac-192";
        case IMB_AUTH_AES_GMAC_256:
                return "aes-gmac-256";
        case IMB_AUTH_AES_GMAC_128_VERIFY:
                return "aes-gmac-128-verify";
        case IMB_AUTH_AES_GMAC_192_VERIFY:
                return "aes-gmac-192-verify";
        case IMB_AUTH_AES_GMAC_256_VERIFY:
                return "aes-gmac-256-verify";
        case IMB_AUTH_AES_CMAC_VERIFY:
                return "aes-cmac-verify";
        case IMB_AUTH_AES_CMAC_256_VERIFY:
                return "aes-cmac-256-verify";
        case IMB_AUTH_AES_CCM_VERIFY:
                return "aes-ccm-verify";
        case IMB_AUTH_AES_CMAC_256:
                return "aes-cmac-256";
        case IMB_AUTH_POLY1305:
                return "poly1305";
        case IMB_AUTH_CHACHA20_POLY1305:
                return "aead-chacha20-poly1305";
        case IMB_AUTH_CHACHA20_POLY1305_SGL:
                return "aead-chacha20-poly1305-sgl";
        case IMB_AUTH_GCM_SGL:
                return "aead-aes-gcm-sgl";
        case IMB_AUTH_CRC32_ETHERNET_FCS:
                return "crc32-ethernet-fcs";
        case IMB_AUTH_CRC32_SCTP:
                return "crc32-sctp";
        case IMB_AUTH_CRC32_WIMAX_OFDMA_DATA:
                return "crc32-wimax-ofdma-data";
        case IMB_AUTH_CRC24_LTE_A:
                return "crc24-lte-a";
        case IMB_AUTH_CRC24_LTE_B:
                return "crc24-lte-b";
        case IMB_AUTH_CRC16_X25:
                return "crc16-x25";
        case IMB_AUTH_CRC16_FP_DATA:
                return "crc16-fp-data";
        case IMB_AUTH_CRC11_FP_HEADER:
                return "crc11-fp-header";
        case IMB_AUTH_CRC10_IUUP_DATA:
                return "crc10-iuup-data";
        case IMB_AUTH_CRC8_WIMAX_OFDMA_HCS:
                return "crc8-wimax-ofdma-hcs";
        case IMB_AUTH_CRC7_FP_HEADER:
                return "crc7-fp-header";
        case IMB_AUTH_CRC6_IUUP_HEADER:
                return "crc6-iuup-header";
        case IMB_AUTH_GHASH:
                return "ghash";
        case IMB_AUTH_SM3:
                return "sm3";
        case IMB_AUTH_HMAC_SM3:
                return "hmac-sm3";
        case IMB_AUTH_SHA3_224:
                return "sha3-224";
        case IMB_AUTH_SHA3_256:
                return "sha3-256";
        case IMB_AUTH_SHA3_384:
                return "sha3-384";
        case IMB_AUTH_SHA3_512:
                return "sha3-512";
        case IMB_AUTH_SHAKE128:
                return "shake-128";
        case IMB_AUTH_SHAKE256:
                return "shake-256";
        case IMB_AUTH_HMAC_SHA3_224:
                return "hmac-sha3-224";
        case IMB_AUTH_HMAC_SHA3_256:
                return "hmac-sha3-256";
        case IMB_AUTH_HMAC_SHA3_384:
                return "hmac-sha3-384";
        case IMB_AUTH_HMAC_SHA3_512:
                return "hmac-sha3-512";
        case IMB_AUTH_NUM:
        default:
                break;
        }

        memset(cb, 0, sizeof(cb));
        snprintf(cb, sizeof(cb) - 1, "unknown<%u>", (unsigned) mode);
        return cb;
}
#endif /* XVALIDAPP_MISC_H */
