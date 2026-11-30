;;
;; Copyright (c) 2026, Intel Corporation
;;
;; SPDX-License-Identifier: BSD-3-Clause
;;

%ifndef AUTH_TAG_VERIFY_INC
%define AUTH_TAG_VERIFY_INC

%include "include/reg_sizes.inc"
%include "include/memcpy.inc"

;;; ===========================================================================
;;; AUTH_TAG_VERIFY
;;; Compares the first TAG_LEN bytes of the computed tag with the expected tag
;;; in constant time with respect to the tag contents. On match
;;; IMB_STATUS_COMPLETED_AUTH is OR'ed into the job status, on mismatch the
;;; status is set to IMB_STATUS_ERROR. A tag length outside 1 to 16 is
;;; treated as a mismatch: no expected tag byte is read for a length of 0 and
;;; at most 16 bytes are read for a length above 16.
;;; The expected tag is not modified.
;;; Requires include/imb_job.inc.
;;; ===========================================================================
%macro AUTH_TAG_VERIFY 8
%define %%JOB      %1 ;; [in] job pointer
%define %%TAG_PTR  %2 ;; [in] pointer to expected tag
%define %%TAG_LEN  %3 ;; [in] 64-bit GP register with tag length in bytes
%define %%XCOMP    %4 ;; [in/clobbered] XMM with computed tag
%define %%XTMP     %5 ;; [clobbered] temporary XMM
%define %%T1       %6 ;; [clobbered] temporary GP register
%define %%T2       %7 ;; [clobbered] temporary GP register
%define %%SIMDTYPE %8 ;; [in] "SSE" or "AVX"

%ifidn %%SIMDTYPE, SSE
        simd_load_sse_16 %%XTMP, %%TAG_PTR, %%TAG_LEN
        pcmpeqb         %%XTMP, %%XCOMP
        pmovmskb        DWORD(%%T1), %%XTMP
%else
        simd_load_avx_16 %%XTMP, %%TAG_PTR, %%TAG_LEN
        vpcmpeqb        %%XTMP, %%XTMP, %%XCOMP
        vpmovmskb       DWORD(%%T1), %%XTMP
%endif
        ;; T1 = bit set for each differing byte within TAG_LEN
        not             DWORD(%%T1)
        xor             DWORD(%%T2), DWORD(%%T2)
        bts             DWORD(%%T2), DWORD(%%TAG_LEN)
        dec             DWORD(%%T2)
        and             DWORD(%%T1), DWORD(%%T2)

        ;; force a mismatch on a tag length outside 1 to 16
        lea             %%T2, [%%TAG_LEN - 1]
        cmp             %%T2, 15
        cmova           %%T1, %%T2

        mov             DWORD(%%T2), [%%JOB + _status]
        or              DWORD(%%T2), IMB_STATUS_COMPLETED_AUTH
        test            %%T1, %%T1
        mov             DWORD(%%T1), IMB_STATUS_ERROR
        cmovz           DWORD(%%T1), DWORD(%%T2)
        mov             [%%JOB + _status], DWORD(%%T1)

%ifdef SAFE_DATA
%ifidn %%SIMDTYPE, SSE
        pxor            %%XTMP, %%XTMP
        pxor            %%XCOMP, %%XCOMP
%else
        vpxor           %%XTMP, %%XTMP, %%XTMP
        vpxor           %%XCOMP, %%XCOMP, %%XCOMP
%endif
%endif
%endmacro

%endif ; AUTH_TAG_VERIFY_INC
