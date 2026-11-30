;;
;; Copyright (c) 2024-2026, Intel Corporation
;;
;; SPDX-License-Identifier: BSD-3-Clause
;;

%include "include/os.inc"
%include "include/imb_job.inc"
%include "include/mb_mgr_datastruct.inc"
%include "include/reg_sizes.inc"
%include "include/const.inc"
%include "include/clear_regs.inc"

%ifndef AES_ENC_X16
%define AES_ENC_X16 aes256_cbc_mac_vaes_avx2
%define NUM_KEYS 15
%define SUBMIT_JOB_AES_ENC submit_job_aes256_cmac_auth_vaes_avx2
%define FLUSH_JOB_AES_ENC flush_job_aes256_cmac_auth_vaes_avx2
%define SUBMIT_JOB_AES_CMAC_VERIFY submit_job_aes256_cmac_verify_vaes_avx2
%define FLUSH_JOB_AES_CMAC_VERIFY flush_job_aes256_cmac_verify_vaes_avx2
%endif

%include "avx2_t2/mb_mgr_aes128_cmac_submit_flush_x16_vaes_avx2.asm"
