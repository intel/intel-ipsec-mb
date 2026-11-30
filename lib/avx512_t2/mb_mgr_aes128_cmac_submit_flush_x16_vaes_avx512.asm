;;
;; Copyright (c) 2020-2026, Intel Corporation
;;
;; SPDX-License-Identifier: BSD-3-Clause
;;

%include "include/os.inc"
%include "include/imb_job.inc"
%include "include/mb_mgr_datastruct.inc"
%include "include/reg_sizes.inc"
%include "include/const.inc"
%include "include/clear_regs.inc"
%include "include/auth_tag_verify.inc"
%include "include/align_avx512.inc"

%ifndef AES_CBC_MAC
%define AES_CBC_MAC aes128_cbc_mac_vaes_avx512
%define AES_CBC_MAC_FLUSH aes128_cbc_mac_flush_vaes_avx512
%define SUBMIT_JOB_AES_CMAC_AUTH submit_job_aes128_cmac_auth_vaes_avx512
%define FLUSH_JOB_AES_CMAC_AUTH flush_job_aes128_cmac_auth_vaes_avx512
%define SUBMIT_JOB_AES_CMAC_VERIFY submit_job_aes128_cmac_verify_vaes_avx512
%define FLUSH_JOB_AES_CMAC_VERIFY flush_job_aes128_cmac_verify_vaes_avx512
%define NUM_KEYS 11
%endif

extern AES_CBC_MAC
extern AES_CBC_MAC_FLUSH

mksection .rodata
default rel

mksection .text

%define APPEND(a,b) a %+ b

%ifdef LINUX
%define arg1    rdi
%define arg2    rsi
%define arg3    rdx
%else
%define arg1    rcx
%define arg2    rdx
%define arg3    r8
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

%define tmp5             r9
%define m_last           r10
%define n                r11

%define unused_lanes     rbx
%define r                rbx

%define tmp3             r12
%define tmp4             r13
%define tmp2             r14

; STACK_SPACE needs to be an odd multiple of 8
; This routine and its callee clobbers all GPRs
struc STACK
_gpr_save:      resq    8
%ifndef LINUX
_xmm_save:      resq    20
%endif
_rsp_save:      resq    1
endstruc

;;; ===========================================================================
;;; ===========================================================================
;;; MACROS
;;; ===========================================================================
;;; ===========================================================================

; transpose keys and insert into key table
%macro INSERT_KEYS 5
%define %%KP    %1 ; [in] GP reg with pointer to expanded keys
%define %%LANE  %2 ; [in] GP reg with lane number
%define %%COL   %3 ; [clobbered] GP reg
%define %%ZTMP  %4 ; [clobbered] ZMM reg
%define %%IA0   %5 ; [clobbered] GP reg

%assign ROW (16*16)

        mov             %%COL, %%LANE
        shl             %%COL, 4
        lea             %%IA0, [state + _aes_cmac_args_key_tab]
        add             %%COL, %%IA0

        vmovdqu64       %%ZTMP, [%%KP]
        vextracti64x2   [%%COL + ROW*0], %%ZTMP, 0
        vextracti64x2   [%%COL + ROW*1], %%ZTMP, 1
        vextracti64x2   [%%COL + ROW*2], %%ZTMP, 2
        vextracti64x2   [%%COL + ROW*3], %%ZTMP, 3

        vmovdqu64       %%ZTMP, [%%KP + 64]
        vextracti64x2   [%%COL + ROW*4], %%ZTMP, 0
        vextracti64x2   [%%COL + ROW*5], %%ZTMP, 1
        vextracti64x2   [%%COL + ROW*6], %%ZTMP, 2
        vextracti64x2   [%%COL + ROW*7], %%ZTMP, 3

%if NUM_KEYS == 11
        mov             %%IA0, 0x3f
        kmovq           k1, %%IA0
        vmovdqu64       %%ZTMP{k1}{z}, [%%KP + 128]

        vextracti64x2   [%%COL + ROW*8], %%ZTMP, 0
        vextracti64x2   [%%COL + ROW*9], %%ZTMP, 1
        vextracti64x2   [%%COL + ROW*10], %%ZTMP, 2

%else ;; assume 15 keys for CMAC 256
        vmovdqu64       %%ZTMP, [%%KP + 128]
        vextracti64x2   [%%COL + ROW*8], %%ZTMP, 0
        vextracti64x2   [%%COL + ROW*9], %%ZTMP, 1
        vextracti64x2   [%%COL + ROW*10], %%ZTMP, 2
        vextracti64x2   [%%COL + ROW*11], %%ZTMP, 3

        mov             %%IA0, 0x3f
        kmovq           k1, %%IA0
        vmovdqu64       %%ZTMP{k1}{z}, [%%KP + 192]

        vextracti64x2   [%%COL + ROW*12], %%ZTMP, 0
        vextracti64x2   [%%COL + ROW*13], %%ZTMP, 1
        vextracti64x2   [%%COL + ROW*14], %%ZTMP, 2
%endif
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

        vmovdqa64 [rsp + _xmm_save + 16*0], xmm6
        vmovdqa64 [rsp + _xmm_save + 16*1], xmm7
        vmovdqa64 [rsp + _xmm_save + 16*2], xmm8
        vmovdqa64 [rsp + _xmm_save + 16*3], xmm9
        vmovdqa64 [rsp + _xmm_save + 16*4], xmm10
        vmovdqa64 [rsp + _xmm_save + 16*5], xmm11
        vmovdqa64 [rsp + _xmm_save + 16*6], xmm12
        vmovdqa64 [rsp + _xmm_save + 16*7], xmm13
        vmovdqa64 [rsp + _xmm_save + 16*8], xmm14
        vmovdqa64 [rsp + _xmm_save + 16*9], xmm15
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

        vmovdqa64 xmm6,  [rsp + _xmm_save + 16*0]
        vmovdqa64 xmm7,  [rsp + _xmm_save + 16*1]
        vmovdqa64 xmm8,  [rsp + _xmm_save + 16*2]
        vmovdqa64 xmm9,  [rsp + _xmm_save + 16*3]
        vmovdqa64 xmm10, [rsp + _xmm_save + 16*4]
        vmovdqa64 xmm11, [rsp + _xmm_save + 16*5]
        vmovdqa64 xmm12, [rsp + _xmm_save + 16*6]
        vmovdqa64 xmm13, [rsp + _xmm_save + 16*7]
        vmovdqa64 xmm14, [rsp + _xmm_save + 16*8]
        vmovdqa64 xmm15, [rsp + _xmm_save + 16*9]
%endif
        mov     rsp, [rsp + _rsp_save]  ; original SP
%endmacro

;;; ===========================================================================
;;; AES CMAC job submit & flush
;;; ===========================================================================
;;; SUBMIT_FLUSH [in] - SUBMIT, FLUSH job selection
%macro GENERIC_SUBMIT_FLUSH_JOB_AES_CMAC_VAES_AVX512 1-2 NO_VERIFY
%define %%SUBMIT_FLUSH %1
%define %%TAG_MODE     %2 ;; [in] "VERIFY" compares tag with auth_tag_input (default = NO_VERIFY)

        ;; Find free lane
        mov     unused_lanes, [state + _aes_cmac_unused_lanes]

%ifidn %%SUBMIT_FLUSH, SUBMIT

        mov     lane, unused_lanes
        and     lane, 0xF
        shr     unused_lanes, 4
        mov     [state + _aes_cmac_unused_lanes], unused_lanes
        add     qword [state + _aes_cmac_num_lanes_inuse], 1

        ;; Copy job info into lane
        mov     [state + _aes_cmac_job_in_lane + lane*8], job

        mov     tmp, lane
        shl     tmp, 4  ; lane*16

        ;; Zero IV to store digest
        vpxor   xmm0, xmm0
        vmovdqa [state + _aes_cmac_args_IV + tmp], xmm0

        lea     m_last, [state + _aes_cmac_scratch + tmp]

        ;; Insert expanded keys
        mov     tmp, [job + _key_expanded]
        INSERT_KEYS tmp, lane, tmp2, zmm4, tmp3

        ;; Calculate len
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

        ;; Update lane len
        vmovdqa64 ymm0, [state + _aes_cmac_lens]
        xor     DWORD(tmp), DWORD(tmp)
        bts     DWORD(tmp), DWORD(lane)
        kmovq   k1, tmp

        vpbroadcastw    ymm1, WORD(tmp2)
        vmovdqu16       ymm0{k1}, ymm1
        vmovdqa64       [state + _aes_cmac_lens], ymm0

        ;; check if complete block
        or      r, r
        jz      %%_complete_block

align_label
%%_not_complete_block:
        ;; M_last = padding(M_n) XOR K2

        mov     tmp, [job + _src]
        add     tmp, [job + _hash_start_src_offset_in_bytes]
        lea     tmp3, [n - 1]
        shl     tmp3, 4
        add     tmp, tmp3
        ;; tmp = address of last (partial) block with r valid bytes

        ;; get mask for data (k2) and padding (k1)
        xor     tmp4, tmp4
        bts     tmp4, r         ;; tmp4 = 1 << r
        dec     tmp4            ;; tmp4 = (1 << r) - 1 = bits 0..r-1
        kmovd   k2, DWORD(tmp4) ;; k2 = data positions (bits 0..r-1)
        knotw   k1, k2          ;; k1 = padding positions (bits r..15)

        ;; safely load only r valid bytes from source (zero rest)
        vmovdqu8 xmm1{k2}{z}, [tmp]

        ;; merge padding for remaining bytes r..15
        lea     tmp, [rel padding_0x80_tab16 + 16]
        sub     tmp, r
        vmovdqu8 xmm1{k1}, [tmp]

        ;; src + n + r
        mov     tmp3, [job + _skey2]
        vmovdqu xmm2, [tmp3]
        vpxor   xmm2, xmm1
        vmovdqa [m_last], xmm2

align_label
%%_step_5:
        ;; Find min length for lanes 0-7
        vphminposuw     xmm2, xmm0

        cmp     qword [state + _aes_cmac_num_lanes_inuse], 16
        jne     %%_return_null
%else ; end SUBMIT

        ;; Check at least one job
        cmp     qword [state + _aes_cmac_num_lanes_inuse], 0
        je      %%_return_null

        ; find a lane with a non-null job
        vpxord          zmm0, zmm0, zmm0
        vmovdqu64       zmm1, [state + _aes_cmac_job_in_lane + (0*PTR_SZ)]
        vmovdqu64       zmm2, [state + _aes_cmac_job_in_lane + (8*PTR_SZ)]
        vpcmpq          k1, zmm1, zmm0, 4 ; NEQ
        vpcmpq          k2, zmm2, zmm0, 4 ; NEQ

        kshiftlw        k2, k2, 8
        korw            k6, k2, k1
        kmovw           DWORD(arg3), k6 ; mask of non-null lanes in arg3
        knotw           k6, k6
        kmovw           k4, k6
        kshiftrw        k5, k4, 8 ; mask of NULL jobs in k4, k5 and k6
        xor             tmp2, tmp2
        bsf             WORD(tmp2), WORD(arg3)   ; index of the 1st set bit in tmp2

        ;; copy good lane data into NULL lanes
        mov             tmp, [state + _aes_cmac_args_in + tmp2*8]
        vpbroadcastq    zmm1, tmp
        vmovdqa64       [state + _aes_cmac_args_in + (0*PTR_SZ)]{k4}, zmm1
        vmovdqa64       [state + _aes_cmac_args_in + (8*PTR_SZ)]{k5}, zmm1

        ;; - set len to UINT16_MAX
        mov             WORD(tmp), 0xffff
        vpbroadcastw    ymm3, WORD(tmp)
        vmovdqa64       ymm0, [state + _aes_cmac_lens]
        vmovdqu16       ymm0{k6}, ymm3
        vmovdqa64       [state + _aes_cmac_lens], ymm0

        ;; Find min length for lanes 0-7
        vphminposuw xmm2, xmm0

%endif ; end FLUSH

align_loop
%%_cmac_round:
        ; Find min length for lanes 8-15
        vpextrw         DWORD(len2), xmm2, 0   ; min value
        vpextrw         DWORD(idx), xmm2, 1   ; min index
        vextracti128    xmm1, ymm0, 1
        vphminposuw     xmm2, xmm1
        vpextrw         DWORD(tmp4), xmm2, 0       ; min value
        cmp             DWORD(len2), DWORD(tmp4)
        jle             %%_use_min
        vpextrw         DWORD(idx), xmm2, 1   ; min index
        add             DWORD(idx), 8               ; but index +8
        mov             len2, tmp4                    ; min len
align_label
%%_use_min:
        cmp             len2, 0
        je              %%_len_is_0

        vpbroadcastw    ymm3, WORD(len2)
        vpsubw          ymm0, ymm0, ymm3
        vmovdqa         [state + _aes_cmac_lens], ymm0

        ; "state" and "args" are the same address, arg1
        ; len2 is arg2
%ifidn %%SUBMIT_FLUSH, SUBMIT
        call    AES_CBC_MAC
%else
        ; valid lane mask is arg3
        call    AES_CBC_MAC_FLUSH
%endif
        ; state and idx are intact

        vmovdqa ymm0, [state + _aes_cmac_lens]  ; preload lens
align_label
%%_len_is_0:
        ; Check if job complete
        test    word [state + _aes_cmac_init_done + idx*2], 0xffff
        jnz     %%_copy_complete_digest

        ; Finish step 6
        mov     word [state + _aes_cmac_init_done + idx*2], 1

        ; Set len to 16
        mov             DWORD(tmp3), 16
        xor             DWORD(tmp4), DWORD(tmp4)
        bts             DWORD(tmp4), DWORD(idx)
        kmovw           k1, DWORD(tmp4)

        vpbroadcastw    ymm1, WORD(tmp3)
        vmovdqu16       ymm0{k1}, ymm1

%ifidn %%SUBMIT_FLUSH, FLUSH
        ;; reset null lane lens to UINT16_MAX on flush
        mov             WORD(tmp3), 0xffff
        vpbroadcastw    ymm3, WORD(tmp3)
        vmovdqu16       ymm0{k6}, ymm3
%endif
        vmovdqa64       [state + _aes_cmac_lens], ymm0

        vphminposuw xmm2, xmm0 ; find min length for lanes 0-7

        mov     tmp3, idx
        shl     tmp3, 4  ; idx*16
        lea     m_last, [state + _aes_cmac_scratch + tmp3]

%ifidn %%SUBMIT_FLUSH, FLUSH
        ;; update input pointers for idx (processed) lane
        ;; and null lanes to point to idx lane final block
        vpbroadcastq    zmm1, m_last
        korw            k4, k6, k1 ;; create mask with all lanes to be updated (k4)
        kshiftrw        k5, k4, 8  ;; lanes 8-15 mask in k5
        vmovdqa64       [state + _aes_cmac_args_in + (0*PTR_SZ)]{k4}, zmm1
        vmovdqa64       [state + _aes_cmac_args_in + (8*PTR_SZ)]{k5}, zmm1

        ;; reset valid lanes in arg3
        knotw           k4, k6
        kmovw           DWORD(arg3), k4

%else
        ;; only update processed lane input pointer on submit
        mov     [state + _aes_cmac_args_in + idx*8], m_last
%endif

        jmp     %%_cmac_round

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
        AUTH_TAG_VERIFY job_rax, tmp2, tmp4, xmm0, xmm1, lane, tmp5, AVX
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
        vmovdqa xmm0, [tmp3]

        ;; get mask for padding
        ;; tmp4 = authentication tag length
        xor     DWORD(tmp5), DWORD(tmp5)
        bts     DWORD(tmp5), DWORD(tmp4)
        dec     DWORD(tmp5)
        kmovq   k1, tmp5

        vmovdqu8 [tmp2]{k1}, xmm0
%endif

align_label
%%_update_lanes:
        ; Update unused lanes
        mov     unused_lanes, [state + _aes_cmac_unused_lanes]
        shl     unused_lanes, 4
        or      unused_lanes, idx
        mov     [state + _aes_cmac_unused_lanes], unused_lanes
        sub     qword [state + _aes_cmac_num_lanes_inuse], 1

        ; Set return job
        mov     job_rax, [state + _aes_cmac_job_in_lane + idx*8]

        mov     qword [state + _aes_cmac_job_in_lane + idx*8], 0
%ifnidn %%TAG_MODE, VERIFY
        or      dword [job_rax + _status], IMB_STATUS_COMPLETED_AUTH
%endif

%ifdef SAFE_DATA
        vpxor   xmm0, xmm0
        ;; Clear IV and scratch memory of returned job
        shl     idx, 4
        vmovdqa [state + _aes_cmac_scratch + idx], xmm0
        vmovdqa [state + _aes_cmac_args_IV + idx], xmm0

        ;; Clear expanded keys
%assign round 0
%rep NUM_KEYS
        vmovdqa [state + _aes_cmac_args_key_tab + round * (16*16) + idx], xmm0
%assign round (round + 1)
%endrep

%endif ;; SAFE_DATA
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
        vmovdqu xmm4, [tmp3]
        vmovdqu xmm5, [tmp2]
        vpxor   xmm4, xmm5
        vmovdqa [m_last], xmm4

        jmp     %%_step_5

align_label
%%_lt_one_block:
        ;; Single partial block

        ;; zero length - build m_last from padding and K2 only (no src access)
        ;; (must test len before it gets clobbered by tmp alias below)
        test    len, len
        jnz     %%_lt_one_block_nonzero

        mov     word [state + _aes_cmac_init_done + lane*2], 1
        mov     [state + _aes_cmac_args_in + lane*8], m_last

        ;; Set len to 16
        vmovdqa64       ymm0, [state + _aes_cmac_lens]
        xor             DWORD(tmp3), DWORD(tmp3)
        bts             DWORD(tmp3), DWORD(lane)
        kmovd           k1, DWORD(tmp3)
        mov             DWORD(tmp2), 16
        vpbroadcastw    ymm1, WORD(tmp2)
        vmovdqu16       ymm0{k1}, ymm1
        vmovdqa64       [state + _aes_cmac_lens], ymm0

        ;; M_last = padding(M_n) XOR K2
        ;; Note that M_n = 0x80 followed by zeros
        vmovdqu xmm1, [rel padding_0x80_tab16 + 16]
        mov     tmp3, [job + _skey2]
        vmovdqu xmm2, [tmp3]
        vpxor   xmm2, xmm1
        vmovdqa [m_last], xmm2
        jmp     %%_step_5

align_label
%%_lt_one_block_nonzero:
        mov     word [state + _aes_cmac_init_done + lane*2], 1
        mov     [state + _aes_cmac_args_in + lane*8], m_last

        ;; Set len to 16
        vmovdqa64       ymm0, [state + _aes_cmac_lens]
        mov             DWORD(tmp2), 16
        xor             DWORD(tmp), DWORD(tmp)
        bts             DWORD(tmp), DWORD(lane)
        kmovq           k1, tmp

        vpbroadcastw    ymm1, WORD(tmp2)
        vmovdqu16       ymm0{k1}, ymm1
        vmovdqa64       [state + _aes_cmac_lens], ymm0

        mov     n, 1
        jmp     %%_not_complete_block

%endif

align_label
%%_return_null:
        xor     job_rax, job_rax

align_label
%%_return:
%ifdef SAFE_DATA
        clear_scratch_zmms_asm
%else
        vzeroupper
%endif ;; SAFE_DATA
%endmacro

align_function
; IMB_JOB * submit_job_aes_cmac_auth_vaes_avx512(MB_MGR_CMAC_OOO *state, IMB_JOB *job)
; arg 1 : state
; arg 2 : job
MKGLOBAL(SUBMIT_JOB_AES_CMAC_AUTH,function,internal)
align_function
SUBMIT_JOB_AES_CMAC_AUTH:
        FUNC_SAVE
        GENERIC_SUBMIT_FLUSH_JOB_AES_CMAC_VAES_AVX512 SUBMIT
        FUNC_RESTORE
        ret

; IMB_JOB * flush_job_aes_cmac_auth_vaes_avx512(MB_MGR_CMAC_OOO *state)
; arg 1 : state
MKGLOBAL(FLUSH_JOB_AES_CMAC_AUTH,function,internal)
align_function
FLUSH_JOB_AES_CMAC_AUTH:
        FUNC_SAVE
        GENERIC_SUBMIT_FLUSH_JOB_AES_CMAC_VAES_AVX512 FLUSH
        FUNC_RESTORE
        ret

; IMB_JOB * submit_job_aes_cmac_verify_vaes_avx512(MB_MGR_CMAC_OOO *state, IMB_JOB *job)
; arg 1 : state
; arg 2 : job
MKGLOBAL(SUBMIT_JOB_AES_CMAC_VERIFY,function,internal)
align_function
SUBMIT_JOB_AES_CMAC_VERIFY:
        FUNC_SAVE
        GENERIC_SUBMIT_FLUSH_JOB_AES_CMAC_VAES_AVX512 SUBMIT, VERIFY
        FUNC_RESTORE
        ret

; IMB_JOB * flush_job_aes_cmac_verify_vaes_avx512(MB_MGR_CMAC_OOO *state)
; arg 1 : state
MKGLOBAL(FLUSH_JOB_AES_CMAC_VERIFY,function,internal)
align_function
FLUSH_JOB_AES_CMAC_VERIFY:
        FUNC_SAVE
        GENERIC_SUBMIT_FLUSH_JOB_AES_CMAC_VAES_AVX512 FLUSH, VERIFY
        FUNC_RESTORE
        ret

mksection stack-noexec
