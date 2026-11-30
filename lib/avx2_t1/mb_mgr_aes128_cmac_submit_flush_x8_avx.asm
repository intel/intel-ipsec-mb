;;
;; Copyright (c) 2018-2026, Intel Corporation
;;
;; SPDX-License-Identifier: BSD-3-Clause
;;

%include "include/os.inc"
%include "include/imb_job.inc"
%include "include/mb_mgr_datastruct.inc"
%include "include/reg_sizes.inc"
%include "include/memcpy.inc"
%include "include/auth_tag_verify.inc"
%include "include/const.inc"
;%define DO_DBGPRINT
%include "include/dbgprint.inc"
%include "include/align_avx.inc"

%ifndef AES_CBC_MAC
%define AES_CBC_MAC aes128_cbc_mac_x8
%define SUBMIT_JOB_AES_CMAC_AUTH submit_job_aes128_cmac_auth_avx
%define FLUSH_JOB_AES_CMAC_AUTH flush_job_aes128_cmac_auth_avx
%define SUBMIT_JOB_AES_CMAC_VERIFY submit_job_aes128_cmac_verify_avx
%define FLUSH_JOB_AES_CMAC_VERIFY flush_job_aes128_cmac_verify_avx
%endif

extern AES_CBC_MAC

mksection .rodata
default rel

align 16
len_masks:
        ;ddq 0x0000000000000000000000000000FFFF
        dq 0x000000000000FFFF, 0x0000000000000000
        ;ddq 0x000000000000000000000000FFFF0000
        dq 0x00000000FFFF0000, 0x0000000000000000
        ;ddq 0x00000000000000000000FFFF00000000
        dq 0x0000FFFF00000000, 0x0000000000000000
        ;ddq 0x0000000000000000FFFF000000000000
        dq 0xFFFF000000000000, 0x0000000000000000
        ;ddq 0x000000000000FFFF0000000000000000
        dq 0x0000000000000000, 0x000000000000FFFF
        ;ddq 0x00000000FFFF00000000000000000000
        dq 0x0000000000000000, 0x00000000FFFF0000
        ;ddq 0x0000FFFF000000000000000000000000
        dq 0x0000000000000000, 0x0000FFFF00000000
        ;ddq 0xFFFF0000000000000000000000000000
        dq 0x0000000000000000, 0xFFFF000000000000
dupw:
        ;ddq 0x01000100010001000100010001000100
        dq 0x0100010001000100, 0x0100010001000100
one:    dq  1
two:    dq  2
three:  dq  3
four:   dq  4
five:   dq  5
six:    dq  6
seven:  dq  7

align 16
len_shuf_masks:
        dq 0XFFFFFFFF09080100, 0XFFFFFFFFFFFFFFFF
        dq 0X09080100FFFFFFFF, 0XFFFFFFFFFFFFFFFF
        dq 0XFFFFFFFFFFFFFFFF, 0XFFFFFFFF09080100
        dq 0XFFFFFFFFFFFFFFFF, 0X09080100FFFFFFFF

mksection .text

%define APPEND(a,b) a %+ b

%ifdef LINUX
%define arg1    rdi
%define arg2    rsi
%else
%define arg1    rcx
%define arg2    rdx
%endif

%define state   arg1
%define job     arg2
%define len2    arg2

%define job_rax          rax

; idx needs to be in rbp
%define len              rbp
%define idx              rbp
%define tmp              rbp

%define lane             r8

%define iv               r9
%define m_last           r10
%define n                r11

%define unused_lanes     rbx
%define r                rbx

%define tmp3             r12
%define tmp4             r13
%define tmp2             r14

%define good_lane        r15

; STACK_SPACE needs to be an odd multiple of 8
; This routine and its callee clobbers all GPRs
struc STACK
_gpr_save:      resq    8
%ifndef LINUX
_xmm_save:      resq    20      ; xmm6-xmm15, Windows only
%endif
_rsp_save:      resq    1
endstruc

;;; ===========================================================================
;;; ===========================================================================
;;; MACROS
;;; ===========================================================================
;;; ===========================================================================

;;; ===========================================================================
;;; Saves callee-saved registers and sets up the stack frame
;;; ===========================================================================
%macro FUNC_SAVE 0
        mov     rax, rsp
        sub     rsp, STACK_size
        and     rsp, -16

        mov     [rsp + _gpr_save + 8*0], rbx
        mov     [rsp + _gpr_save + 8*1], rbp
        mov     [rsp + _gpr_save + 8*2], r12
        mov     [rsp + _gpr_save + 8*3], r13
        mov     [rsp + _gpr_save + 8*4], r14
        mov     [rsp + _gpr_save + 8*5], r15
%ifndef LINUX
        mov     [rsp + _gpr_save + 8*6], rsi
        mov     [rsp + _gpr_save + 8*7], rdi
        vmovdqa [rsp + _xmm_save + 16*0], xmm6
        vmovdqa [rsp + _xmm_save + 16*1], xmm7
        vmovdqa [rsp + _xmm_save + 16*2], xmm8
        vmovdqa [rsp + _xmm_save + 16*3], xmm9
        vmovdqa [rsp + _xmm_save + 16*4], xmm10
        vmovdqa [rsp + _xmm_save + 16*5], xmm11
        vmovdqa [rsp + _xmm_save + 16*6], xmm12
        vmovdqa [rsp + _xmm_save + 16*7], xmm13
        vmovdqa [rsp + _xmm_save + 16*8], xmm14
        vmovdqa [rsp + _xmm_save + 16*9], xmm15
%endif
        mov     [rsp + _rsp_save], rax  ; original SP
%endmacro

;;; ===========================================================================
;;; Restores callee-saved registers and the stack pointer
;;; ===========================================================================
%macro FUNC_RESTORE 0
        mov     rbx, [rsp + _gpr_save + 8*0]
        mov     rbp, [rsp + _gpr_save + 8*1]
        mov     r12, [rsp + _gpr_save + 8*2]
        mov     r13, [rsp + _gpr_save + 8*3]
        mov     r14, [rsp + _gpr_save + 8*4]
        mov     r15, [rsp + _gpr_save + 8*5]
%ifndef LINUX
        mov     rsi, [rsp + _gpr_save + 8*6]
        mov     rdi, [rsp + _gpr_save + 8*7]
        vmovdqa xmm6,  [rsp + _xmm_save + 16*0]
        vmovdqa xmm7,  [rsp + _xmm_save + 16*1]
        vmovdqa xmm8,  [rsp + _xmm_save + 16*2]
        vmovdqa xmm9,  [rsp + _xmm_save + 16*3]
        vmovdqa xmm10, [rsp + _xmm_save + 16*4]
        vmovdqa xmm11, [rsp + _xmm_save + 16*5]
        vmovdqa xmm12, [rsp + _xmm_save + 16*6]
        vmovdqa xmm13, [rsp + _xmm_save + 16*7]
        vmovdqa xmm14, [rsp + _xmm_save + 16*8]
        vmovdqa xmm15, [rsp + _xmm_save + 16*9]
%endif
        mov     rsp, [rsp + _rsp_save]  ; original SP
%endmacro

;;; ===========================================================================
;;; AES CMAC job submit & flush
;;; ===========================================================================
;;; SUBMIT_FLUSH [in] - SUBMIT, FLUSH job selection
%macro GENERIC_SUBMIT_FLUSH_JOB_AES_CMAC_AVX 1-2 NO_VERIFY
%define %%SUBMIT_FLUSH %1
%define %%TAG_MODE     %2 ;; [in] "VERIFY" compares tag with auth_tag_input (default = NO_VERIFY)

        ;; Find free lane
        mov     unused_lanes, [state + _aes_cmac_unused_lanes]

%ifidn %%SUBMIT_FLUSH, SUBMIT

        mov     lane, unused_lanes
        and     lane, 0xF
        shr     unused_lanes, 4
        mov     [state + _aes_cmac_unused_lanes], unused_lanes

        ;; Copy job info into lane
        mov     [state + _aes_cmac_job_in_lane + lane*8], job
        ;; Copy keys into lane args
        mov     tmp, [job + _key_expanded]
        mov     [state + _aes_cmac_args_keys + lane*8], tmp
        mov     tmp, lane
        shl     tmp, 4  ; lane*16

        ;; Zero IV to store digest
        vpxor   xmm0, xmm0
        vmovdqa [state + _aes_cmac_args_IV + tmp], xmm0

        lea     m_last, [state + _aes_cmac_scratch + tmp]

        ;; calculate len
        ;; message length is in bytes
        mov     len, [job + _msg_len_to_hash_in_bytes]

        ;; Check number of blocks and for partial block
        mov     r, len  ; set remainder
        and     r, 0xf

        lea     n, [len + 0xf] ; set num blocks
        shr     n, 4

        jz      %%_lt_one_block ; check one or more blocks?

        ;; One or more blocks, potentially partial
        mov     word [state + _aes_cmac_init_done + lane*2], 0

        mov     tmp2, [job + _src]
        add     tmp2, [job + _hash_start_src_offset_in_bytes]
        mov     [state + _aes_cmac_args_in + lane*8], tmp2

        ;; len = (n-1)*16
        lea     tmp2, [n - 1]
        shl     tmp2, 4
        vmovdqa xmm0, [state + _aes_cmac_lens]
        XVPINSRW xmm0, xmm1, tmp, lane, tmp2, scale_x16
        vmovdqa [state + _aes_cmac_lens], xmm0

        ;; check if complete block
        or      r, r
        jz      %%_complete_block

align_label
%%_not_complete_block:
        ;; M_last = padding(M_n) XOR K2
        lea     tmp, [rel padding_0x80_tab16 + 16]
        sub     tmp, r
        vmovdqu xmm0, [tmp]
        vmovdqa [m_last], xmm0

        mov     tmp, [job + _src]
        add     tmp, [job + _hash_start_src_offset_in_bytes]
        lea     tmp3, [n - 1]
        shl     tmp3, 4
        add     tmp, tmp3

        memcpy_avx_16 m_last, tmp, r, tmp4, iv

%ifdef SAFE_DATA
        ;; memcpy above leaves fragments of the message in the scratch GP
        ;; registers - clear them before any subsequent call spills them onto
        ;; the stack
        xor     tmp4, tmp4
        xor     iv, iv
%endif

        ;; src + n + r
        mov     tmp3, [job + _skey2]
        vmovdqa xmm1, [m_last]
        vmovdqu xmm0, [tmp3]
        vpxor   xmm0, xmm1
        vmovdqa [m_last], xmm0

align_label
%%_step_5:
        ;; Find min length
        vmovdqa xmm0, [state + _aes_cmac_lens]
        vphminposuw xmm1, xmm0

        cmp     byte [state + _aes_cmac_unused_lanes], 0xf
        jne     %%_return_null

%else ; end SUBMIT

        ;; Check at least one job
        bt      unused_lanes, 35
        jc      %%_return_null

        ;; Find a lane with a non-null job
        xor     good_lane, good_lane
        cmp     qword [state + _aes_cmac_job_in_lane + 1*8], 0
        cmovne  good_lane, [rel one]
        cmp     qword [state + _aes_cmac_job_in_lane + 2*8], 0
        cmovne  good_lane, [rel two]
        cmp     qword [state + _aes_cmac_job_in_lane + 3*8], 0
        cmovne  good_lane, [rel three]
        cmp     qword [state + _aes_cmac_job_in_lane + 4*8], 0
        cmovne  good_lane, [rel four]
        cmp     qword [state + _aes_cmac_job_in_lane + 5*8], 0
        cmovne  good_lane, [rel five]
        cmp     qword [state + _aes_cmac_job_in_lane + 6*8], 0
        cmovne  good_lane, [rel six]
        cmp     qword [state + _aes_cmac_job_in_lane + 7*8], 0
        cmovne  good_lane, [rel seven]

        ; Copy good_lane to empty lanes
        mov     tmp2, [state + _aes_cmac_args_in + good_lane*8]
        mov     tmp3, [state + _aes_cmac_args_keys + good_lane*8]
        shl     good_lane, 4 ; multiply by 16
        vmovdqa xmm2, [state + _aes_cmac_args_IV + good_lane]
        vmovdqa xmm0, [state + _aes_cmac_lens]

%assign I 0
%rep 8
        cmp     qword [state + _aes_cmac_job_in_lane + I*8], 0
        jne     APPEND(%%_skip_,I)
        mov     [state + _aes_cmac_args_in + I*8], tmp2
        mov     [state + _aes_cmac_args_keys + I*8], tmp3
        vmovdqa [state + _aes_cmac_args_IV + I*16], xmm2
        vpor    xmm0, [rel len_masks + 16*I]
APPEND(%%_skip_,I):
%assign I (I+1)
%endrep
        ;; Find min length
        vphminposuw xmm1, xmm0
        jmp     %%_cmac_round

align_loop
%%_cmac_round_flush:
        ;; - good lane already known
        ;; - copy good_lane input pointer to empty lanes
        ;; - lens updated and vphminposuw executed
        mov     tmp2, [state + _aes_cmac_args_in + good_lane*8]
        xor     tmp3, tmp3
%assign I 0
%rep 8
        cmp     qword [state + _aes_cmac_job_in_lane + I*8], tmp3
        jne     APPEND(%%_skip2_,I)
        mov     [state + _aes_cmac_args_in + I*8], tmp2
APPEND(%%_skip2_,I):
%assign I (I+1)
%endrep

%endif ; end FLUSH

align_loop
%%_cmac_round:
        vpextrw DWORD(len2), xmm1, 0   ; min value
        vpextrw DWORD(idx), xmm1, 1    ; min index (0...3)
        cmp     len2, 0
        je      %%_len_is_0
        vpshufb xmm1, xmm1, [rel dupw]   ; duplicate words across all lanes
        vpsubw  xmm0, xmm1
        vmovdqa [state + _aes_cmac_lens], xmm0

        ; "state" and "args" are the same address, arg1
        ; len2 is arg2
        call    AES_CBC_MAC
        ; state and idx are intact

        vmovdqa xmm0, [state + _aes_cmac_lens]  ; preload lens
align_label
%%_len_is_0:
        ; Check if job complete
        test    word [state + _aes_cmac_init_done + idx*2], 0xffff
        jnz     %%_copy_complete_digest

        ; Finish step 6
        mov     word [state + _aes_cmac_init_done + idx*2], 1

        ; Reset NULL lane lens to UINT16_MAX
%ifidn %%SUBMIT_FLUSH, FLUSH
        vpxor           xmm5, xmm5

        vpcmpeqq        xmm1, xmm5, [state + _aes_cmac_job_in_lane + 0]
        vpshufb         xmm1, xmm1, [rel len_shuf_masks + 0]

        vpcmpeqq        xmm2, xmm5, [state + _aes_cmac_job_in_lane + 16]
        vpshufb         xmm2, xmm2, [rel len_shuf_masks + 16]

        vpcmpeqq        xmm3, xmm5, [state + _aes_cmac_job_in_lane + 32]
        vpshufb         xmm3, xmm3, [rel len_shuf_masks + 32]

        vpcmpeqq        xmm4, xmm5, [state + _aes_cmac_job_in_lane + 48]
        vpshufb         xmm4, xmm4, [rel len_shuf_masks + 48]

        vpor            xmm1, xmm2
        vpor            xmm1, xmm3
        vpor            xmm1, xmm4
        vpor            xmm0, xmm1
%endif ; %%SUBMIT_FLUSH == FLUSH

        XVPINSRW xmm0, xmm1, tmp3, idx, 16, scale_x16
        vmovdqa [state + _aes_cmac_lens], xmm0

        vphminposuw xmm1, xmm0 ; find min length

        mov     tmp3, idx
        shl     tmp3, 4  ; idx*16
        lea     m_last, [state + _aes_cmac_scratch + tmp3]
        mov     [state + _aes_cmac_args_in + idx*8], m_last

%ifidn %%SUBMIT_FLUSH, SUBMIT
        jmp     %%_cmac_round
%else
        mov     good_lane, idx
        jmp     %%_cmac_round_flush
%endif

align_label
%%_copy_complete_digest:
        ; Job complete, copy digest to AT output
        mov     job_rax, [state + _aes_cmac_job_in_lane + idx*8]

        mov     tmp4, idx
        shl     tmp4, 4
        lea     tmp3, [state + _aes_cmac_args_IV + tmp4]
%ifidn %%TAG_MODE, VERIFY
        mov     tmp4, [job_rax + _auth_tag_input_len_in_bytes]
        mov     tmp2, [job_rax + _auth_tag_input]
        vmovdqa xmm0, [tmp3]
        AUTH_TAG_VERIFY job_rax, tmp2, tmp4, xmm0, xmm1, lane, iv, AVX
%else
        mov     tmp4, [job_rax + _auth_tag_output_len_in_bytes]
        mov     tmp2, [job_rax + _auth_tag_output]

        cmp     tmp4, 16
        jne     %%_ne_16_copy

        ;; 16 byte AT copy
        vmovdqa xmm0, [tmp3]
        vmovdqu [tmp2], xmm0
        jmp     %%_update_lanes

align_label
%%_ne_16_copy:
        memcpy_avx_16 tmp2, tmp3, tmp4, lane, iv
%endif

align_label
%%_update_lanes:
        ; Update unused lanes
        mov     unused_lanes, [state + _aes_cmac_unused_lanes]
        shl     unused_lanes, 4
        or      unused_lanes, idx
        mov     [state + _aes_cmac_unused_lanes], unused_lanes

        ; Set return job
        mov     job_rax, [state + _aes_cmac_job_in_lane + idx*8]

        mov     qword [state + _aes_cmac_job_in_lane + idx*8], 0
%ifnidn %%TAG_MODE, VERIFY
        or      dword [job_rax + _status], IMB_STATUS_COMPLETED_AUTH
%endif

%ifdef SAFE_DATA
        vpxor   xmm0, xmm0, xmm0
        shl     idx, 4
        vmovdqa [state + _aes_cmac_scratch + idx], xmm0
        vmovdqa [state + _aes_cmac_args_IV + idx], xmm0
%endif
        jmp     %%_return

%ifidn %%SUBMIT_FLUSH, SUBMIT
align_label
%%_complete_block:

        ;; Block size aligned
        mov     tmp2, [job + _src]
        add     tmp2, [job + _hash_start_src_offset_in_bytes]
        lea     tmp3, [n - 1]
        shl     tmp3, 4
        add     tmp2, tmp3

        ;; M_last = M_n XOR K1
        mov     tmp3, [job + _skey1]
        vmovdqu xmm0, [tmp3]
        vmovdqu xmm1, [tmp2]
        vpxor   xmm0, xmm1
        vmovdqa [m_last], xmm0

        jmp     %%_step_5

align_label
%%_lt_one_block:
        ;; Single partial block
        mov     word [state + _aes_cmac_init_done + lane*2], 1
        mov     [state + _aes_cmac_args_in + lane*8], m_last

        vmovdqa xmm0, [state + _aes_cmac_lens]
        XVPINSRW xmm0, xmm1, tmp2, lane, 16, scale_x16
        vmovdqa [state + _aes_cmac_lens], xmm0

        mov     n, 1
        jmp     %%_not_complete_block

%endif

align_label
%%_return_null:
        xor     job_rax, job_rax

align_label
%%_return:
%endmacro

align_function
; IMB_JOB * submit_job_aes_cmac_auth_avx(MB_MGR_CMAC_OOO *state, IMB_JOB *job)
; arg 1 : state
; arg 2 : job
MKGLOBAL(SUBMIT_JOB_AES_CMAC_AUTH,function,internal)
SUBMIT_JOB_AES_CMAC_AUTH:
        FUNC_SAVE
        GENERIC_SUBMIT_FLUSH_JOB_AES_CMAC_AVX SUBMIT
        FUNC_RESTORE
        ret

; IMB_JOB * flush_job_aes_cmac_auth_avx(MB_MGR_CMAC_OOO *state)
; arg 1 : state
MKGLOBAL(FLUSH_JOB_AES_CMAC_AUTH,function,internal)
align_function
FLUSH_JOB_AES_CMAC_AUTH:
        FUNC_SAVE
        GENERIC_SUBMIT_FLUSH_JOB_AES_CMAC_AVX FLUSH
        FUNC_RESTORE
        ret

; IMB_JOB * submit_job_aes_cmac_verify_avx(MB_MGR_CMAC_OOO *state, IMB_JOB *job)
; arg 1 : state
; arg 2 : job
MKGLOBAL(SUBMIT_JOB_AES_CMAC_VERIFY,function,internal)
align_function
SUBMIT_JOB_AES_CMAC_VERIFY:
        FUNC_SAVE
        GENERIC_SUBMIT_FLUSH_JOB_AES_CMAC_AVX SUBMIT, VERIFY
        FUNC_RESTORE
        ret

; IMB_JOB * flush_job_aes_cmac_verify_avx(MB_MGR_CMAC_OOO *state)
; arg 1 : state
MKGLOBAL(FLUSH_JOB_AES_CMAC_VERIFY,function,internal)
align_function
FLUSH_JOB_AES_CMAC_VERIFY:
        FUNC_SAVE
        GENERIC_SUBMIT_FLUSH_JOB_AES_CMAC_AVX FLUSH, VERIFY
        FUNC_RESTORE
        ret

mksection stack-noexec
