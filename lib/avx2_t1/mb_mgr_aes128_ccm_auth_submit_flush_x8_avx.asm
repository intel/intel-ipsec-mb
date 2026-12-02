;;
;; Copyright (c) 2019-2026, Intel Corporation
;;
;; SPDX-License-Identifier: BSD-3-Clause
;;

%include "include/os.inc"
%include "include/imb_job.inc"
%include "include/mb_mgr_datastruct.inc"
%include "include/reg_sizes.inc"
%include "include/const.inc"
%include "include/memcpy.inc"
%include "include/auth_tag_verify.inc"
%include "include/cet.inc"
%include "include/align_avx.inc"

%ifndef AES_CBC_MAC

%define AES_CBC_MAC aes128_cbc_mac_x8
%define SUBMIT_JOB_AES_CCM_AUTH submit_job_aes128_ccm_auth_avx
%define FLUSH_JOB_AES_CCM_AUTH flush_job_aes128_ccm_auth_avx
%define SUBMIT_JOB_AES_CCM_VERIFY submit_job_aes128_ccm_verify_avx
%define FLUSH_JOB_AES_CCM_VERIFY flush_job_aes128_ccm_verify_avx

%endif

extern AES_CBC_MAC

mksection .rodata
default rel

align 16
len_mask:
        dq 0xFFFFFFFFFFFFFFF0
align 16
len_masks:
        dq 0x000000000000FFFF, 0x0000000000000000
        dq 0x00000000FFFF0000, 0x0000000000000000
        dq 0x0000FFFF00000000, 0x0000000000000000
        dq 0xFFFF000000000000, 0x0000000000000000
        dq 0x0000000000000000, 0x000000000000FFFF
        dq 0x0000000000000000, 0x00000000FFFF0000
        dq 0x0000000000000000, 0x0000FFFF00000000
        dq 0x0000000000000000, 0xFFFF000000000000

align 16
len_shuf_masks:
        dq 0XFFFFFFFF09080100, 0XFFFFFFFFFFFFFFFF
        dq 0X09080100FFFFFFFF, 0XFFFFFFFFFFFFFFFF
        dq 0XFFFFFFFFFFFFFFFF, 0XFFFFFFFF09080100
        dq 0XFFFFFFFFFFFFFFFF, 0X09080100FFFFFFFF

dupw:
        dq 0x0100010001000100, 0x0100010001000100
counter_mask:
        dq 0xFFFFFFFFFFFFFF07, 0x0000FFFFFFFFFFFF
one:    dq  1
two:    dq  2
three:  dq  3
four:   dq  4
five:   dq  5
six:    dq  6
seven:  dq  7

mksection .text

%define APPEND(a,b) a %+ b

%ifndef NROUNDS
%define NROUNDS 9 ; AES-CCM-128
%endif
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
%define tmp4             rax
%define auth_len_aad     rax

%define min_idx          rbp
%define flags            rbp

%define lane             r8

%define iv_len           r9
%define auth_len         r9

%define aad_len          r10
%define init_block_addr  r11

%define unused_lanes     rbx
%define r                rbx

%define tmp              r12
%define tmp2             r13
%define tmp3             r14

%define good_lane        r15
%define min_job          r15

%define init_block0      xmm0
%define ccm_lens         xmm1
%define min_len_idx      xmm2
%define xtmp0            xmm3
%define xtmp1            xmm4
%define xtmp2            xmm5
%define xtmp3            xmm6
%define xtmp4            xmm7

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

%macro  ENCRYPT_SINGLE_BLOCK 2
%define %%GDATA %1
%define %%XMM0  %2

                vpxor           %%XMM0, [%%GDATA+16*0]
%assign i 1
%rep NROUNDS
                vaesenc         %%XMM0, [%%GDATA+16*i]
%assign i (i+1)
%endrep
                vaesenclast     %%XMM0, [%%GDATA+16*i]
%endmacro

;; Set all NULL job lanes to UINT16_MAX
%macro SET_NULL_JOB_LENS_TO_MAX 6
%define %%CCM_LENS      %1 ;; [in/out] xmm containing lane lengths
%define %%XTMP0         %2 ;; [clobbered] tmp xmm reg
%define %%XTMP1         %3 ;; [clobbered] tmp xmm reg
%define %%XTMP2         %4 ;; [clobbered] tmp xmm reg
%define %%XTMP3         %5 ;; [clobbered] tmp xmm reg
%define %%XTMP4         %6 ;; [clobbered] tmp xmm reg

        vpxor           %%XTMP0, %%XTMP0

        vpcmpeqq        %%XTMP1, %%XTMP0, [state + _aes_ccm_job_in_lane + 0]
        vpshufb         %%XTMP1, %%XTMP1, [rel len_shuf_masks + 0]

        vpcmpeqq        %%XTMP2, %%XTMP0, [state + _aes_ccm_job_in_lane + 16]
        vpshufb         %%XTMP2, %%XTMP2, [rel len_shuf_masks + 16]

        vpcmpeqq        %%XTMP3, %%XTMP0, [state + _aes_ccm_job_in_lane + 32]
        vpshufb         %%XTMP3, %%XTMP3, [rel len_shuf_masks + 32]

        vpcmpeqq        %%XTMP4, %%XTMP0, [state + _aes_ccm_job_in_lane + 48]
        vpshufb         %%XTMP4, %%XTMP4, [rel len_shuf_masks + 48]

        vpor            %%XTMP1, %%XTMP2
        vpor            %%XTMP1, %%XTMP3
        vpor            %%XTMP1, %%XTMP4
        vpor            %%CCM_LENS, %%XTMP1
%endmacro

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
;;; AES CCM auth job submit & flush
;;; ===========================================================================
;;; SUBMIT_FLUSH [in] - SUBMIT, FLUSH job selection
%macro GENERIC_SUBMIT_FLUSH_JOB_AES_CCM_AUTH_AVX 1-2 NO_VERIFY
%define %%SUBMIT_FLUSH %1 ;; [in] "SUBMIT" or "FLUSH" selection
%define %%TAG_MODE     %2 ;; [in] "VERIFY" compares tag with auth_tag_input (default = NO_VERIFY)

        ;; Find free lane
        mov     unused_lanes, [state + _aes_ccm_unused_lanes]

%ifidn %%SUBMIT_FLUSH, SUBMIT

        mov     lane, unused_lanes
        and     lane, 15
        shr     unused_lanes, 4
        mov     [state + _aes_ccm_unused_lanes], unused_lanes

        ;; Copy job info into lane
        mov     [state + _aes_ccm_job_in_lane + lane*8], job
        ;; Copy keys into lane args
        mov     tmp, [job + _enc_keys]
        mov     [state + _aes_ccm_args_keys + lane*8], tmp
        ;; init_done = 0
        mov     word [state + _aes_ccm_init_done + lane*2], 0
        lea     tmp, [lane * 8]

        vpxor   init_block0, init_block0
        vmovdqa [state + _aes_ccm_args_IV + tmp*2], init_block0

        ;; Prepare initial Block 0 for CBC-MAC-128

        ;; Byte 0: flags with L' and M' (AAD later)
        ;; Calculate L' = 15 - IV length - 1 = 14 - IV length
        mov     flags, 14
        mov     iv_len, [job + _iv_len_in_bytes]
        sub     flags, iv_len
        ;; Calculate M' = (Digest length - 2) / 2
        mov     tmp, [job + _auth_tag_output_len_in_bytes]
        sub     tmp, 2

        shl     tmp, 2 ; M' << 3 (combine 1xshr, to div by 2, and 3xshl)
        or      flags, tmp

        ;; Bytes 1 - 13: Nonce (7 - 13 bytes long)

        ;; Bytes 1 - 7 are always copied (first 7 bytes)
        mov     tmp, [job + _iv]
        vpinsrb init_block0, [tmp], 1
        vpinsrw init_block0, [tmp + 1], 1
        vpinsrd init_block0, [tmp + 3], 1

        cmp     iv_len, 10
        je      %%_iv_length_10
        ja      %%_iv_length_11_to_13

        cmp     iv_len, 8
        je      %%_iv_length_8
        jb      %%_finish_nonce_move   ; iv_len = 7
        jmp     %%_iv_length_9         ; iv_len = 9

%%_iv_length_11_to_13:
        ; iv_len > 10 (11, 12, or 13)
        cmp     iv_len, 12
        je      %%_iv_length_12
        jb      %%_iv_length_11

        ;; Bytes 8 - 13
%%_iv_length_13:
        vpinsrb init_block0, [tmp + 12], 13
%%_iv_length_12:
        vpinsrb init_block0, [tmp + 11], 12
%%_iv_length_11:
        vpinsrd init_block0, [tmp + 7], 2
        jmp     %%_finish_nonce_move
%%_iv_length_10:
        vpinsrb init_block0, [tmp + 9], 10
%%_iv_length_9:
        vpinsrb init_block0, [tmp + 8], 9
%%_iv_length_8:
        vpinsrb init_block0, [tmp + 7], 8

align_label
%%_finish_nonce_move:

        ;; Bytes 14 & 15 (message length), in Big Endian
        mov     ax, [job + _msg_len_to_hash_in_bytes]
        xchg    al, ah
        vpinsrw init_block0, ax, 7

        mov     aad_len, [job + _cbcmac_aad_len]
        ;; Initial length to authenticate (Block 0)
        mov     auth_len, 16
        ;; Length to authenticate (Block 0 + len(AAD) (2B) + AAD padded,
        ;; so length is multiple of 64B)
        lea     auth_len_aad, [aad_len + (2 + 15) + 16]
        and     auth_len_aad, -16

        or      aad_len, aad_len
        cmovne  auth_len, auth_len_aad
        ;; Update lengths to authenticate and find min length
        vmovdqa ccm_lens, [state + _aes_ccm_lens]
        XVPINSRW ccm_lens, xtmp0, tmp2, lane, auth_len, scale_x16
        vmovdqa [state + _aes_ccm_lens], ccm_lens
        vphminposuw min_len_idx, ccm_lens

        mov     tmp, lane
        shl     tmp, 6
        lea     init_block_addr, [state + _aes_ccm_init_blocks + tmp]
        or      aad_len, aad_len
        je      %%_aad_complete

        or      flags, (1 << 6) ; Set Adata bit in flags

        ;; Copy AAD
        ;; Set all 0s in last block (padding)
        lea     tmp, [init_block_addr + auth_len]
        sub     tmp, 16
        vpxor   xtmp0, xtmp0
        vmovdqa [tmp], xtmp0

        ;; Start copying from second block
        lea     tmp, [init_block_addr+16]
        mov     rax, aad_len
        xchg    al, ah
        mov     [tmp], ax
        add     tmp, 2
        mov     tmp2, [job + _cbcmac_aad]
        memcpy_avx_64_1 tmp, tmp2, aad_len, tmp3, tmp4, xtmp0, xtmp1, xtmp2, xtmp3

align_label
%%_aad_complete:

        ;; Finish Block 0 with Byte 0
        vpinsrb init_block0, BYTE(flags), 0
        vmovdqa [init_block_addr], init_block0

        mov     [state + _aes_ccm_args_in + lane * 8], init_block_addr

        cmp     byte [state + _aes_ccm_unused_lanes], 0xf
        jne     %%_return_null

%else ; end SUBMIT

        ;; Check at least one job
        bt      unused_lanes, 35
        jc      %%_return_null

        ;; Find a lane with a non-null job
        xor     good_lane, good_lane
        cmp     QWORD [state + _aes_ccm_job_in_lane + 1*8], 0
        cmovne  good_lane, [rel one]
        cmp     QWORD [state + _aes_ccm_job_in_lane + 2*8], 0
        cmovne  good_lane, [rel two]
        cmp     QWORD [state + _aes_ccm_job_in_lane + 3*8], 0
        cmovne  good_lane, [rel three]
        cmp     qword [state + _aes_ccm_job_in_lane + 4*8], 0
        cmovne  good_lane, [rel four]
        cmp     qword [state + _aes_ccm_job_in_lane + 5*8], 0
        cmovne  good_lane, [rel five]
        cmp     qword [state + _aes_ccm_job_in_lane + 6*8], 0
        cmovne  good_lane, [rel six]
        cmp     qword [state + _aes_ccm_job_in_lane + 7*8], 0
        cmovne  good_lane, [rel seven]

        ; Copy good_lane to empty lanes
        movzx   tmp,  word [state + _aes_ccm_init_done + good_lane*2]
        mov     tmp2, [state + _aes_ccm_args_in + good_lane*8]
        mov     tmp3, [state + _aes_ccm_args_keys + good_lane*8]
        shl     good_lane, 4 ; multiply by 16
        vmovdqa xtmp0, [state + _aes_ccm_args_IV + good_lane]
        vmovdqa ccm_lens, [state + _aes_ccm_lens]

%assign I 0
%rep 8
        cmp     qword [state + _aes_ccm_job_in_lane + I*8], 0
        jne     APPEND(%%_skip_,I)
        vpor    ccm_lens, [rel len_masks + 16*I]
        mov     [state + _aes_ccm_init_done + I*2], WORD(tmp)
        mov     [state + _aes_ccm_args_in + I*8], tmp2
        mov     [state + _aes_ccm_args_keys + I*8], tmp3
        vmovdqa [state + _aes_ccm_args_IV + I*16], xtmp0
APPEND(%%_skip_,I):
%assign I (I+1)
%endrep
        vmovdqa [state + _aes_ccm_lens], ccm_lens
        ;; Find min length
        vphminposuw min_len_idx, ccm_lens
        jmp     %%_ccm_round

align_loop
%%_ccm_round_flush:
        ;; This is identical to the above block but optimized for
        ;; a repeat flush operation when keys etc. are already set
        ;; - vphminposuw was already executed
        ;; - good_lane is already known
        ;; - copy input pointer from good lane to empty lanes
        mov     tmp2, [state + _aes_ccm_args_in + good_lane*8]
%assign I 0
%rep 8
        cmp     qword [state + _aes_ccm_job_in_lane + I*8], 0
        jne     APPEND(%%_skip2_,I)
        mov     [state + _aes_ccm_args_in + I*8], tmp2
APPEND(%%_skip2_,I):
%assign I (I+1)
%endrep

%endif ; end FLUSH

align_loop
%%_ccm_round:
        vpextrw len2, min_len_idx, 0    ; min value
        vpextrw min_idx, min_len_idx, 1 ; min index (0...7)

        or      len2, len2
        je      %%_len_is_0
        ;; subtract min length from all lengths
        vpshufb min_len_idx, min_len_idx, [rel dupw] ; broadcast min length
        vpsubw  ccm_lens, min_len_idx
        vmovdqa [state + _aes_ccm_lens], ccm_lens

        ; "state" and "args" are the same address, arg1
        ; len2 is arg2
        call    AES_CBC_MAC
        ; state and min_idx are intact

align_label
%%_len_is_0:

        ;; load the job pointer after the call - min_job is a callee-saved
        ;; register and only ARG1 (state) and min_idx (rbp) survive AES_CBC_MAC
        mov     min_job, [state + _aes_ccm_job_in_lane + min_idx*8]

        movzx   tmp, WORD [state + _aes_ccm_init_done + min_idx*2]
        cmp     WORD(tmp), 0
        je      %%_prepare_full_blocks_to_auth
        cmp     WORD(tmp), 1
        je      %%_prepare_partial_block_to_auth

align_label
%%_encrypt_digest:

        ;; Set counter block 0 (reusing previous initial block 0)
        mov     tmp, min_idx
        shl     tmp, 3
        vmovdqa init_block0, [state + _aes_ccm_init_blocks + tmp * 8]

        vpand   init_block0, [rel counter_mask]

        mov     tmp2, [state + _aes_ccm_args_keys + tmp]
        ENCRYPT_SINGLE_BLOCK tmp2, init_block0
        vpxor   init_block0, [state + _aes_ccm_args_IV + tmp * 2]

        mov     min_job, [state + _aes_ccm_job_in_lane + tmp]
%ifidn %%TAG_MODE, VERIFY
        mov     tmp3, [min_job + _auth_tag_input_len_in_bytes]
        mov     tmp2, [min_job + _auth_tag_input]
        AUTH_TAG_VERIFY min_job, tmp2, tmp3, init_block0, xtmp0, tmp, tmp4, AVX
%else
        ;; Copy Mlen bytes into auth_tag_output (Mlen = 4,6,8,10,12,14,16)
        mov     tmp3, [min_job + _auth_tag_output_len_in_bytes]
        mov     tmp2, [min_job + _auth_tag_output]

        simd_store_avx tmp2, init_block0, tmp3, tmp, tmp4
%endif
align_label
%%_update_lanes:
        ; Update unused lanes
        mov     unused_lanes, [state + _aes_ccm_unused_lanes]
        shl     unused_lanes, 4
        or      unused_lanes, min_idx
        mov     [state + _aes_ccm_unused_lanes], unused_lanes

        ; Set return job
        mov     job_rax, min_job

        mov     qword [state + _aes_ccm_job_in_lane + min_idx*8], 0
%ifnidn %%TAG_MODE, VERIFY
        or      dword [job_rax + _status], IMB_STATUS_COMPLETED_AUTH
%endif

%ifdef SAFE_DATA
        ;; Clear expanded keys
        vpxor   xtmp0, xtmp0

%ifidn %%SUBMIT_FLUSH, FLUSH
        xor     tmp, tmp        ; tmp = LANE_ID * 8, 8 lanes to process
        xor     tmp2, tmp2      ; tmp2 used to compare against zero
align_loop
%%_safe_data_flush:
        cmp     qword [state + _aes_ccm_job_in_lane + tmp], tmp2
        jne     %%_safe_data_flush_skip

        ;; clear init blocks, tmp = LANE_ID * 8, tmp * 8 = LANE_ID * 64
        vmovdqa [state + _aes_ccm_init_blocks + tmp*8 + 0*16], xtmp0
        vmovdqa [state + _aes_ccm_init_blocks + tmp*8 + 1*16], xtmp0
        vmovdqa [state + _aes_ccm_init_blocks + tmp*8 + 2*16], xtmp0
        vmovdqa [state + _aes_ccm_init_blocks + tmp*8 + 3*16], xtmp0

align_label
%%_safe_data_flush_skip:
        add     tmp, 8
        cmp     tmp, 8*8
        jne     %%_safe_data_flush

%else ;; SUBMIT_FLUSH
        ;; clear init block
        shl     min_idx, 6
        vmovdqa [state + _aes_ccm_init_blocks + min_idx + 0*16], xtmp0
        vmovdqa [state + _aes_ccm_init_blocks + min_idx + 1*16], xtmp0
        vmovdqa [state + _aes_ccm_init_blocks + min_idx + 2*16], xtmp0
        vmovdqa [state + _aes_ccm_init_blocks + min_idx + 3*16], xtmp0
%endif ;;  SUBMIT_FLUSH

%endif ;; SAFE_DATA
        jmp     %%_return

align_label
%%_prepare_full_blocks_to_auth:

        cmp     dword [min_job + _cipher_direction], 2 ; DECRYPT
        je      %%_decrypt

align_label
%%_encrypt:
        mov     tmp, [min_job + _src]
        add     tmp, [min_job + _hash_start_src_offset_in_bytes]
        jmp     %%_set_init_done_1

align_label
%%_decrypt:
        mov     tmp, [min_job + _dst]

align_label
%%_set_init_done_1:
        mov     [state + _aes_ccm_args_in + min_idx*8], tmp
        mov     word [state + _aes_ccm_init_done + min_idx*2], 1

        ; Check if there are full blocks to hash
        mov     tmp, [min_job + _msg_len_to_hash_in_bytes]
        and     tmp, -16
        je      %%_prepare_partial_block_to_auth

        ;; Update lengths to authenticate and find min length
        vmovdqa ccm_lens, [state + _aes_ccm_lens]

        ; Reset NULL lane lens to UINT16_MAX
%ifidn %%SUBMIT_FLUSH, FLUSH
        SET_NULL_JOB_LENS_TO_MAX ccm_lens, xtmp0, xtmp1, xtmp2, xtmp3, xtmp4
        mov     good_lane, min_idx
%endif
        XVPINSRW ccm_lens, xtmp0, tmp2, min_idx, tmp, scale_x16
        vphminposuw min_len_idx, ccm_lens
        vmovdqa [state + _aes_ccm_lens], ccm_lens

%ifidn %%SUBMIT_FLUSH, FLUSH
        jmp     %%_ccm_round_flush
%else
        jmp     %%_ccm_round
%endif

align_label
%%_prepare_partial_block_to_auth:
        ; Check if partial block needs to be hashed
        mov     auth_len, [min_job + _msg_len_to_hash_in_bytes]
        and     auth_len, 15
        je      %%_encrypt_digest

        mov     word [state + _aes_ccm_init_done + min_idx * 2], 2
        ;; Update lengths to authenticate and find min length
        vmovdqa  ccm_lens, [state + _aes_ccm_lens]
%ifidn %%SUBMIT_FLUSH, FLUSH
        SET_NULL_JOB_LENS_TO_MAX ccm_lens, xtmp0, xtmp1, xtmp2, xtmp3, xtmp4
%endif
        XVPINSRW ccm_lens, xtmp0, tmp2, min_idx, 16, scale_x16
        vphminposuw min_len_idx, ccm_lens
        vmovdqa  [state + _aes_ccm_lens], ccm_lens

        mov     tmp2, min_idx
        shl     tmp2, 6
        add     tmp2, 16 ; pb[AES_BLOCK_SIZE]
        lea     init_block_addr, [state + _aes_ccm_init_blocks + tmp2]
        mov     tmp2, [state + _aes_ccm_args_in + min_idx * 8]

        simd_load_avx_15_1 xtmp0, tmp2, auth_len

align_label
%%_finish_partial_block_copy:
        vmovdqa [init_block_addr], xtmp0
        mov     [state + _aes_ccm_args_in + min_idx * 8], init_block_addr

%ifidn %%SUBMIT_FLUSH, FLUSH
        mov     good_lane, min_idx
        jmp     %%_ccm_round_flush
%else
        jmp     %%_ccm_round
%endif

align_label
%%_return_null:
        xor     job_rax, job_rax

align_label
%%_return:
%endmacro

align_function
; IMB_JOB * submit_job_aes128/256_ccm_auth_avx(MB_MGR_CCM_OOO *state, IMB_JOB *job)
; arg 1 : state
; arg 2 : job
MKGLOBAL(SUBMIT_JOB_AES_CCM_AUTH,function,internal)
SUBMIT_JOB_AES_CCM_AUTH:
        endbranch64
        FUNC_SAVE
        GENERIC_SUBMIT_FLUSH_JOB_AES_CCM_AUTH_AVX SUBMIT
        FUNC_RESTORE
        ret

; IMB_JOB * flush_job_aes128/256_ccm_auth_avx(MB_MGR_CCM_OOO *state)
; arg 1 : state
MKGLOBAL(FLUSH_JOB_AES_CCM_AUTH,function,internal)
align_function
FLUSH_JOB_AES_CCM_AUTH:
        endbranch64
        FUNC_SAVE
        GENERIC_SUBMIT_FLUSH_JOB_AES_CCM_AUTH_AVX FLUSH
        FUNC_RESTORE
        ret

; IMB_JOB * submit_job_aes128/256_ccm_verify_avx(MB_MGR_CCM_OOO *state, IMB_JOB *job)
; arg 1 : state
; arg 2 : job
MKGLOBAL(SUBMIT_JOB_AES_CCM_VERIFY,function,internal)
align_function
SUBMIT_JOB_AES_CCM_VERIFY:
        endbranch64
        FUNC_SAVE
        GENERIC_SUBMIT_FLUSH_JOB_AES_CCM_AUTH_AVX SUBMIT, VERIFY
        FUNC_RESTORE
        ret

; IMB_JOB * flush_job_aes128/256_ccm_verify_avx(MB_MGR_CCM_OOO *state)
; arg 1 : state
MKGLOBAL(FLUSH_JOB_AES_CCM_VERIFY,function,internal)
align_function
FLUSH_JOB_AES_CCM_VERIFY:
        endbranch64
        FUNC_SAVE
        GENERIC_SUBMIT_FLUSH_JOB_AES_CCM_AUTH_AVX FLUSH, VERIFY
        FUNC_RESTORE
        ret

mksection stack-noexec
