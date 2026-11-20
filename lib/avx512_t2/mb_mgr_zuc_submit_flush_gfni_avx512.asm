;;
;; Copyright (c) 2020-2026, Intel Corporation
;;
;; SPDX-License-Identifier: BSD-3-Clause
;;

%define SUBMIT_JOB_ZUC128_EEA3 submit_job_zuc_eea3_gfni_avx512
%define FLUSH_JOB_ZUC128_EEA3 flush_job_zuc_eea3_gfni_avx512
%define SUBMIT_JOB_ZUC_NEA6 submit_job_zuc_nea6_gfni_avx512
%define FLUSH_JOB_ZUC_NEA6 flush_job_zuc_nea6_gfni_avx512
%define SUBMIT_JOB_ZUC128_EIA3 submit_job_zuc_eia3_gfni_avx512
%define FLUSH_JOB_ZUC128_EIA3 flush_job_zuc_eia3_gfni_avx512
%define ZUC128_INIT_16        asm_ZucInitialization_16_gfni_avx512
%define ZUC_CIPHER         asm_ZucCipher_16_gfni_avx512
%define ZUC_CIPHER_INIT    asm_ZucCipherInit_16_gfni_avx512
%define ZUC128_LFSR_LOAD_16  asm_ZucLfsrLoad_gfni_avx512
%define ZUCNEA6_LFSR_LOAD_16 asm_ZucNEA6LfsrLoad_gfni_avx512
%define ZUCNEA6_INIT_16     asm_ZucNEA6Initialization_16_gfni_avx512
%define ZUC_REMAINDER_16   asm_Eia3RemainderAVX512_16_VPCLMUL
%define ZUC_KEYGEN_SKIP8_16 asm_ZucGenKeystream_16_skip8_gfni_avx512
%define ZUC_KEYGEN64B_SKIP8_16 asm_ZucGenKeystream64B_16_skip8_gfni_avx512
%define ZUC_KEYGEN_16      asm_ZucGenKeystream_16_gfni_avx512
%define ZUC_KEYGEN64B_16   asm_ZucGenKeystream64B_16_gfni_avx512
%define ZUC_ROUND64B       asm_Eia3Round64B_16_VPCLMUL
%define ZUC_EIA3_N64B      asm_Eia3_Nx64B_AVX512_16_VPCLMUL
%define SUBMIT_JOB_ZUC_NIA6 submit_job_zuc_nia6_gfni_avx512
%define FLUSH_JOB_ZUC_NIA6 flush_job_zuc_nia6_gfni_avx512
%define SUBMIT_JOB_ZUC_NCA6 submit_job_zuc_nca6_gfni_avx512
%define FLUSH_JOB_ZUC_NCA6 flush_job_zuc_nca6_gfni_avx512

%include "include/os.inc"
%include "include/imb_job.inc"
%include "include/mb_mgr_datastruct.inc"
%include "include/constants.inc"
%include "include/reg_sizes.inc"
%include "include/const.inc"
%include "include/clear_regs.inc"
%include "include/align_avx512.inc"

default rel

extern asm_ZucInitialization_16_gfni_avx512
extern asm_ZucCipher_16_gfni_avx512
extern asm_ZucCipherInit_16_gfni_avx512
extern asm_ZucLfsrLoad_gfni_avx512
extern asm_ZucNEA6LfsrLoad_gfni_avx512
extern asm_ZucNEA6Initialization_16_gfni_avx512
extern asm_Eia3RemainderAVX512_16_VPCLMUL
extern asm_ZucGenKeystream_16_skip8_gfni_avx512
extern asm_ZucGenKeystream64B_16_skip8_gfni_avx512
extern asm_ZucGenKeystream_16_gfni_avx512
extern asm_ZucGenKeystream64B_16_gfni_avx512
extern asm_Eia3Round64B_16_VPCLMUL
extern asm_Eia3_Nx64B_AVX512_16_VPCLMUL
extern nia_vclmul_avx512
extern asm_ZucCipherComplete_16_gfni_avx512
extern nca_vclmul_avx512

%ifdef LINUX
%define arg1    rdi
%define arg2    rsi
%define arg3    rdx
%define arg4    rcx
%define arg5    r8
%define arg6    r9
%define arg7    qword [rsp]
%else
%define arg1    rcx
%define arg2    rdx
%define arg3    r8
%define arg4    r9
%define arg5    qword [rsp + 32]
%define arg6    qword [rsp + 40]
%define arg7    qword [rsp + 48]
%endif

%define state   arg1
%define job     arg2

%define job_rax          rax

; This routine and its callee clobbers all GPRs
struc STACK
_gpr_save:        resq    8  ; slots 0-7: callee-saved GPRs (rbx, rbp, r12-r15; rsi/rdi on Windows)
%ifndef LINUX
_xmm_save:        resq    20 ; xmm6-xmm15, Windows only
%endif
_rsp_save:        resq    1
_state_save:      resq    1
_job_save:        resq    1
_init_mask_save:  resq    1
endstruc

%define OFS_R1  (16*(4*16))
%define OFS_R2  (OFS_R1 + (4*16))

%define APPEND(a,b) a %+ b

%macro SUBMIT_FLUSH_JOB_ZUC_EEA3 2
%define %%ALGO            %1 ; [constant] ZUC128 or ZUCNEA6
%define %%SUBMIT_FLUSH    %2 ; [in] submit/flush selector

%define unused_lanes     rbx
%define tmp1             rbx

%define tmp2             rax

; idx needs to be in rbp (will be maintained after function calls)
%define tmp              rbp
%define idx              rbp

%define len              rbp

%define lane             r8

%define tmp3             r8
%define tmp4             r9
%define null_jobs_mask   r13 ; Will be maintained after function calls
%define min_len          r14 ; Will be maintained after function calls
%define state            r12 ; Callee-saved; holds state pointer throughout

        mov     rax, rsp
        sub     rsp, STACK_size
        and     rsp, -16

        mov     [rsp + _gpr_save + 8*0], rbx
        mov     [rsp + _gpr_save + 8*1], rbp
        mov     [rsp + _gpr_save + 8*2], r12
        mov     state, arg1               ; load state into r12 after saving original r12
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
        mov     [rsp + _job_save], job
        mov     [rsp + _rsp_save], rax  ; original SP

        xor     job_rax, job_rax        ;; assume NULL return job

%ifidn %%SUBMIT_FLUSH, submit
        mov     unused_lanes, [state + _zuc_unused_lanes]
        mov     lane, unused_lanes
        and     lane, 0xF ;; just a nibble
        shr     unused_lanes, 4
        mov     tmp, [job + _iv]
        shl     lane, 4

        ; Read the 16 bytes of IV
        vmovdqu xmm0, [tmp]
        vmovdqa [state + _zuc_args_IV + lane], xmm0
        shr     lane, 4
        mov     [state + _zuc_unused_lanes], unused_lanes
        add     qword [state + _zuc_lanes_in_use], 1

        mov     [state + _zuc_job_in_lane + lane*8], job
        ; New job that needs init (update bit in zuc_init_not_done bitmask)
        xor     DWORD(tmp), DWORD(tmp)
        bts     DWORD(tmp), DWORD(lane)
        or      [state + _zuc_init_not_done], DWORD(tmp)
        or      [state + _zuc_fresh_init], DWORD(tmp)
        not     DWORD(tmp)
        and     [state + _zuc_unused_lane_bitmask], DWORD(tmp)

        ;; Copy job args to lane
        mov     tmp, [job + _src]
        add     tmp, [job + _cipher_start_src_offset_in_bytes]
        mov     [state + _zuc_args_in + lane*8], tmp
        mov     tmp, [job + _enc_keys]
        mov     [state + _zuc_args_keys + lane*8], tmp
        mov     tmp2, [job + _dst]
        mov     [state + _zuc_args_out + lane*8], tmp2

        ;; Load LFSR for this lane from key/IV.
        ;; ZUC128_LFSR_LOAD zeros rax (job_rax) as a side-effect, satisfying
        ;; the NULL-return contract when lanes_in_use < 16.
        mov     tmp2, [job + _iv]          ; tmp2 (rax) = IV pointer
        mov     r15, lane                  ; save lane across the call
        lea     arg1, [state + _zuc_state] ; arg1 = &zuc_state
        mov     arg2, tmp                  ; arg2 = key pointer (set above)
        mov     arg3, tmp2                 ; arg3 = IV pointer
        mov     arg4, r15                  ; arg4 = lane index

%ifidn %%ALGO, ZUC128
        call    ZUC128_LFSR_LOAD_16
%else
        call    ZUCNEA6_LFSR_LOAD_16
%endif

        ;; Restore job/lane (LFSR_LOAD clobbers caller-saved regs; state/state is callee-saved)
        mov     job, [rsp + _job_save]
        mov     lane, r15

        cmp     qword [state + _zuc_lanes_in_use], 16
        jne     %%submit_flush_cleanup

        ;; r15 = _zuc_init_not_done (init lanes)
        mov     DWORD(r15), [state + _zuc_init_not_done]

        ;; no null jobs
        xor     DWORD(null_jobs_mask), DWORD(null_jobs_mask)

%else   ;; FLUSH
        cmp             qword [state + _zuc_lanes_in_use], job_rax
        je              %%return_submit_flush_eea3   ;; RAX is NULL

        ; Find lanes with NULL jobs
        vpxorq          zmm0, zmm0
        vmovdqu64       zmm1, [state + _zuc_job_in_lane]
        vmovdqu64       zmm2, [state + _zuc_job_in_lane + (8*8)]
        vpcmpq          k1, zmm1, zmm0, 0 ; EQ ; mask of null jobs (L8)
        vpcmpq          k2, zmm2, zmm0, 0 ; EQ ; mask of null jobs (H8)
        kshiftlw        k3, k2, 8
        korw            k3, k3, k1 ; mask of NULL jobs for all lanes
        kmovw           DWORD(null_jobs_mask), k3
        ;; - Update lengths of NULL lanes to 0xFFFF, to find minimum
        vmovdqa         ymm0, [state + _zuc_lens]
        vpcmpeqd        ymm1, ymm1, ymm1        ; all F's
        vmovdqu16       ymm0{k3}, ymm1
        vmovdqa64       [state + _zuc_lens], ymm0

        ;; r15 = _zuc_init_not_done (init lanes)
        mov             DWORD(r15), [state + _zuc_init_not_done]

        ;; CIPHER64B skips output writes for init-mask lanes, so null lane pOut
        ;; is never written.  No need to reset it here.
        ;; in pointers are cloned from a work lane each loop iteration.
%endif

        ;; Load lens into ymm0 before any per-lane updates.
        vmovdqa64       ymm0, [state + _zuc_lens]

        ;; For init lanes: set pIn to KS scratch so CIPHER_INIT uses init
        ;; feedback (not work feedback).  Fresh init lanes (tracked via
        ;; _zuc_fresh_init bitmask) also get the init length (128 or 192 bytes)
        ;; set.  Resumed init lanes just get pIn reset to KS base since
        ;; CIPHER_INIT leaves pIn unchanged for init lanes.
        or              DWORD(r15), DWORD(r15)
        jz              %%find_min_submit_flush

        ;; Use _zuc_fresh_init bitmask to identify fresh init lanes:
        ;; - fresh init lanes get init length (128/192) set in lens
        ;; - all init lanes get pIn reset to KS base
        kmovd           k4, dword [state + _zuc_fresh_init]
        mov             dword [state + _zuc_fresh_init], 0 ; consume fresh_init bits
        kmovw           k3, DWORD(r15)                  ; k3 = init_not_done (all 16 lanes)
        kandw           k4, k4, k3                      ; k4 = fresh & active init lanes

%ifidn %%ALGO, ZUC128
        vpbroadcastq    ymm1, [rel zuc128_init_round_bytes]
%else
        vpbroadcastq    ymm1, [rel zuc5g_init_round_bytes]
%endif
        vmovdqu16       ymm0{k4}, ymm1
        vmovdqa64       [state + _zuc_lens], ymm0

        lea             tmp4, [state + _zuc_args_KS]
        vpbroadcastq    zmm6, tmp4
        kshiftrw        k6, k3, 8               ; k6 = high 8 init lanes
        vmovdqu64       [state + _zuc_args_in]{k3}, zmm6
        vmovdqu64       [state + _zuc_args_in + 64]{k6}, zmm6

align_loop
%%find_min_submit_flush:
        ;; ymm0 already loaded/updated above
        ;; Issue both half-reductions back-to-back so they run in parallel:
        ;; xmm2 (low half) and xmm3 (high half) are independent outputs.
        vphminposuw     xmm2, xmm0
        vextracti128    xmm1, ymm0, 1
        vphminposuw     xmm3, xmm1             ;; high-half result -> xmm3 (parallel)
        vpextrw         DWORD(min_len), xmm2, 0
        vpextrw         DWORD(idx), xmm2, 1
        vpextrw         DWORD(tmp3), xmm3, 0
        cmp             DWORD(min_len), DWORD(tmp3)
        jbe             %%use_min_unified_submit_flush
        vpextrw         DWORD(idx), xmm3, 1
        add             DWORD(idx), 8
        mov             min_len, tmp3

align_label
%%use_min_unified_submit_flush:
        or              min_len, min_len
        jz              %%len_is_0_submit_flush_handler

        ;; Clone the work lane's in pointer into null lanes so reads within
        ;; ZUC_CIPHER_INIT stay in bounds (CIPHER_INIT won't write this pointer back).
        or              DWORD(null_jobs_mask), DWORD(null_jobs_mask)
        jz              %%no_clone_in

        vpbroadcastq    zmm1, [state + _zuc_args_in + idx*8]
        kmovw           k5, DWORD(null_jobs_mask)
        kshiftrw        k6, k5, 8
        vmovdqu64       [state + _zuc_args_in]{k5}, zmm1
        vmovdqu64       [state + _zuc_args_in + 64]{k6}, zmm1

align_label
%%no_clone_in:
        ;; Build init_mask: init lanes + null lanes treated as init-mode by CIPHER_INIT
        ;; (LFSR uses init feedback, in/out pointers NOT advanced).
        ;; Fast path: when tmp4 == 0, no init/null lanes - call faster ZUC_CIPHER.
        mov             DWORD(tmp4), [state + _zuc_init_not_done]
        or              DWORD(tmp4), DWORD(null_jobs_mask)  ; ZF set iff both are zero
        jnz             %%call_cipher_init_sf

        RESERVE_STACK_SPACE 5
        lea             arg1, [state + _zuc_state]
        lea             arg2, [state + _zuc_args_in]
        lea             arg3, [state + _zuc_args_out]
        lea             arg4, [state + _zuc_lens]
        mov             arg5, min_len
        call            ZUC_CIPHER
        RESTORE_STACK_SPACE 5

        vmovdqa64       ymm0, [state + _zuc_lens]
        jmp             %%find_min_submit_flush

align_label
%%call_cipher_init_sf:
        ;; Slow path: init or null lanes present.
        ;; Lanes in init_mask (tmp4 = init_not_done | null_jobs_mask):
        ;; LFSR uses init feedback, in/out pointers NOT advanced.
        ;; CIPHER64B skips output writes for init-mask lanes, so null/init-phase
        ;; lane pOut (fixed at KS scratch) is never overflowed regardless of min_len.
        ;; Work + discard lanes: XOR output written; in/out pointers advance by
        ;; min_len rounded up to nearest 64-byte boundary.
        RESERVE_STACK_SPACE 6
        lea             arg1, [state + _zuc_state]
        lea             arg2, [state + _zuc_args_in]
        lea             arg3, [state + _zuc_args_out]
        mov             arg6, tmp4              ; set arg6 before lea arg4 clobbers tmp4/r9 on Windows
        lea             arg4, [state + _zuc_lens]
        mov             arg5, min_len
        call            ZUC_CIPHER_INIT
        RESTORE_STACK_SPACE 6

        ;; Reload lens (CIPHER_INIT updated them).
        vmovdqa64       ymm0, [state + _zuc_lens]
        ;; Restore NULL lane lengths to 0xFFFF so find_min ignores them.
        ;; Skip when there are no null lanes (common fast path).
        or              DWORD(null_jobs_mask), DWORD(null_jobs_mask)
        jz              %%find_min_submit_flush
        vpcmpeqd        ymm1, ymm1, ymm1
        kmovw           k3, DWORD(null_jobs_mask)
        vmovdqu16       ymm0{k3}, ymm1
        vmovdqa64       [state + _zuc_lens], ymm0
        jmp             %%find_min_submit_flush

align_label
%%len_is_0_submit_flush_handler:
        ;; A lane has reached length 0. Determine its phase.
        ;; idx = lane index with length == 0

        ;; Check if lane is in init phase (init_not_done bit)
        ;; - use bit test and clear operation to avoid double bit operation
        ;; CIPHER_INIT already ran the discard round internally when init
        ;; completed, so we transition directly to work mode.
        mov             DWORD(tmp3), [state + _zuc_init_not_done]
        btr             DWORD(tmp3), DWORD(idx)
        jnc             %%not_in_init_submit_flush

        ;; Lane finished init+discard -> transition directly to work phase.
        ;; init_not_done bit is already cleared and restore real src/dst/len from job.
        mov             [state + _zuc_init_not_done], DWORD(tmp3)
        mov             tmp3, [state + _zuc_job_in_lane + idx*8]
        mov             tmp4, [tmp3 + _src]
        add             tmp4, [tmp3 + _cipher_start_src_offset_in_bytes]
        mov             [state + _zuc_args_in + idx*8], tmp4
        mov             tmp4, [tmp3 + _dst]
        mov             [state + _zuc_args_out + idx*8], tmp4

        ;; Update ymm0 in-register (lane idx -> real length) then write back
        vpbroadcastw    ymm1, word [tmp3 + _msg_len_to_cipher_in_bytes]
        lea             tmp3, [rel index_to_mask]
        kmovd           k5, dword [tmp3 + idx*4]
        vmovdqu16       ymm0{k5}, ymm1
        vmovdqa64       [state + _zuc_lens], ymm0
        jmp             %%find_min_submit_flush

align_label
%%not_in_init_submit_flush:
        ;; Lane is in work mode and finished -> return this job

        ;; process completed job "idx"
        ;; - decrement number of jobs in use
        ;; - put the lane back into unused list
        sub             qword [state + _zuc_lanes_in_use], 1
        mov             job_rax, [state + _zuc_job_in_lane + idx*8]
        mov             unused_lanes, [state + _zuc_unused_lanes]
        mov             qword [state + _zuc_job_in_lane + idx*8], 0
        or              dword [job_rax + _status], IMB_STATUS_COMPLETED_CIPHER
        shl             unused_lanes, 4
        or              unused_lanes, idx
        mov             [state + _zuc_unused_lanes], unused_lanes

        mov             DWORD(tmp3), [state + _zuc_unused_lane_bitmask]
        bts             DWORD(tmp3), DWORD(idx)
        mov             [state + _zuc_unused_lane_bitmask], DWORD(tmp3)

%ifdef SAFE_DATA
        ;; Clear ZUC state using tmp3 bitmask set above
        kmovd           k1, DWORD(tmp3)
        vpxorq          xmm0, xmm0
%assign i 0
%rep (16 + 6)
        vmovdqa32       [state + _zuc_state + i*64]{k1}, zmm0
%assign i (i + 1)
%endrep
%endif

align_label
%%submit_flush_cleanup:
%ifdef SAFE_DATA
        clear_scratch_zmms_asm
%else
        vzeroupper
%endif

align_label
%%return_submit_flush_eea3:

        mov             rbx, [rsp + _gpr_save + 8*0]
        mov             rbp, [rsp + _gpr_save + 8*1]
        mov             r12, [rsp + _gpr_save + 8*2]
        mov             r13, [rsp + _gpr_save + 8*3]
        mov             r14, [rsp + _gpr_save + 8*4]
        mov             r15, [rsp + _gpr_save + 8*5]
%ifndef LINUX
        mov             rsi, [rsp + _gpr_save + 8*6]
        mov             rdi, [rsp + _gpr_save + 8*7]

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
        mov             rsp, [rsp + _rsp_save]  ; original SP
%define state arg1
%endmacro

%macro ZUC_EIA3_16_BUFFER 4
%define %%OOO           %1 ; [in] Pointer to ZUC OOO manager
%define %%L             %2 ; [clobbered] Temporary GP register (dword)
%define %%REMAIN_BYTES  %3 ; [clobbered] Temporary GP register (dword)
%define %%TMP           %4 ; [clobbered] Temporary GP register

        ; Find minimum length
        vmovdqa xmm0, [%%OOO + _zuc_lens]
        vphminposuw xmm0, xmm0
        vmovdqa xmm1, [%%OOO + _zuc_lens + 16]
        vphminposuw xmm1, xmm1
        vpextrw %%REMAIN_BYTES, xmm0, 0
        vpextrw DWORD(%%TMP), xmm1, 0
        cmp     DWORD(%%TMP), %%REMAIN_BYTES
        cmovbe  %%REMAIN_BYTES, DWORD(%%TMP)

        ; Get number of KS 32-bit words to generate ([length/4] + tag_size)
        lea     %%L, [%%REMAIN_BYTES + 11]

        shr     %%L, 2

        cmp     %%L, 16
        jae     %%_above_eq_16

        ; Generate L KS words (less than 16), except for old buffers, which only need L-2,
        ; since 2 words are reused from previous iteration
        RESERVE_STACK_SPACE 5

        lea     arg1, [%%OOO + _zuc_state]
        lea     arg2, [%%OOO + _zuc_args_KS]
        xor     arg3, arg3 ; offset = 0
        mov     DWORD(arg4), [%%OOO + _zuc_init_not_done]

%ifdef LINUX
        mov     DWORD(arg5), %%L
%else
        mov     [rsp + 32], %%L
%endif

        call    ZUC_KEYGEN_SKIP8_16

        RESTORE_STACK_SPACE 5

        jmp     %%_exit

align_label
%%_above_eq_16:
        ; Generate 16 KS words, except for old buffers. which only need 14 (16 - 2),
        ; since 2 words are reused from previous iteration
        lea     arg1, [%%OOO + _zuc_state]
        lea     arg2, [%%OOO + _zuc_args_KS]
        xor     arg3, arg3 ; offset = 0
        mov     DWORD(arg4), [%%OOO + _zuc_init_not_done]

        call    ZUC_KEYGEN64B_SKIP8_16
        sub     %%L, 16

align_loop
%%_loop:
        cmp     %%REMAIN_BYTES, 64
        jbe     %%_exit_loop

        cmp     %%L, 16
        jae     %%_above_eq_16_loop

        ; Generate last KS words needed
        lea     arg1, [%%OOO + _zuc_state]
        lea     arg2, [%%OOO + _zuc_args_KS]
        mov     arg3, 64 ; offset = 64
        mov     DWORD(arg4), %%L

        call    ZUC_KEYGEN_16

        RESERVE_STACK_SPACE 4

        ; Digest 64 bytes of data
        lea     arg1, [%%OOO + _zuc_args_digest]
        lea     arg2, [%%OOO + _zuc_args_KS]
        lea     arg3, [%%OOO + _zuc_args_in]
        lea     arg4, [%%OOO + _zuc_lens]

        call    ZUC_ROUND64B

        RESTORE_STACK_SPACE 4

        sub     %%REMAIN_BYTES, 64
        jmp     %%_exit

align_label
%%_above_eq_16_loop:

        ; Generate next 16 KS words and digest 64 bytes of data
        RESERVE_STACK_SPACE 6

        mov     DWORD(%%TMP), %%L
        shr     DWORD(%%TMP), 4 ; Number of rounds of 64 bytes

        ;; Calculate number of remaining bytes after function call
        mov     eax, 64
        mul     %%TMP
        sub     %%REMAIN_BYTES, eax
        lea     arg1, [%%OOO + _zuc_state]
        lea     arg2, [%%OOO + _zuc_args_KS]
        lea     arg3, [%%OOO + _zuc_args_digest]
        lea     arg4, [%%OOO + _zuc_args_in]
%ifdef LINUX
        mov     arg6, %%TMP
        lea     arg5, [%%OOO + _zuc_lens]
%else
        mov     [rsp + 40], %%TMP
        lea     %%TMP, [%%OOO + _zuc_lens]
        mov     [rsp + 32], %%TMP
%endif

        call    ZUC_EIA3_N64B

        RESTORE_STACK_SPACE 6

        and     %%L, 0xf ; Remaining words of KS left to generate

        jmp     %%_loop

align_label
%%_exit_loop:
        or      %%L, %%L
        jz      %%_exit
        lea     arg1, [%%OOO + _zuc_state]
        lea     arg2, [%%OOO + _zuc_args_KS]
        mov     arg3, 64 ; offset = 64
        mov     DWORD(arg4), %%L

        ; Generate final KS words
        call    ZUC_KEYGEN_16

align_label
%%_exit:
        RESERVE_STACK_SPACE 5

        ; Digest final bytes of data and generate tag for finished buffers
        lea     arg1, [%%OOO + _zuc_args_digest]
        lea     arg2, [%%OOO + _zuc_args_KS]
        lea     arg3, [%%OOO + _zuc_args_in]
        lea     arg4, [%%OOO + _zuc_lens]
%ifdef LINUX
        mov     DWORD(arg5), %%REMAIN_BYTES
%else
        mov     [rsp + 32], %%REMAIN_BYTES
%endif

        call    ZUC_REMAINDER_16
        RESTORE_STACK_SPACE 5

        mov     dword [%%OOO + _zuc_init_not_done], 0
%endmacro

%macro SUBMIT_JOB_ZUC_EIA3 0

; idx needs to be in rbp
%define len              rbp
%define idx              rbp

%define lane             r8
%define unused_lanes     rbx
%define tmp              r15
%define tmp2             r13
%define tmp3             r14
%define min_len          r14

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
        mov     [rsp + _state_save], state
        mov     [rsp + _job_save], job
        mov     [rsp + _rsp_save], rax  ; original SP

        mov     unused_lanes, [state + _zuc_unused_lanes]
        mov     lane, unused_lanes
        and     lane, 0xF           ;; just a nibble
        shr     unused_lanes, 4
        mov     tmp, [job + _zuc_eia3_iv]
        shl     lane, 4
        ; Read first 16 bytes of IV
        vmovdqu xmm0, [tmp]
        vmovdqa [state + _zuc_args_IV + lane], xmm0
        shr     lane, 4
        mov     [state + _zuc_unused_lanes], unused_lanes
        add     qword [state + _zuc_lanes_in_use], 1

        mov     [state + _zuc_job_in_lane + lane*8], job
        ; New job that needs init (update bit in zuc_init_not_done bitmask)
        lea     tmp2, [rel index_to_mask]
        mov     DWORD(tmp), [tmp2 + lane*4]
        or      [state + _zuc_init_not_done], DWORD(tmp)
        kmovd   k1, [tmp2 + lane*4]
        not     DWORD(tmp)
        and     [state + _zuc_unused_lane_bitmask], DWORD(tmp)
        ; Reset temporary digest for the lane
        mov     dword [state + _zuc_args_digest + lane*4], 0
        mov     tmp, [job + _src]
        add     tmp, [job + _hash_start_src_offset_in_bytes]
        mov     [state + _zuc_args_in + lane*8], tmp
        mov     tmp, [job + _zuc_eia3_key]
        mov     [state + _zuc_args_keys + lane*8], tmp

        ;; insert len into proper lane
        mov     len, [job + _msg_len_to_hash_in_bytes]

        ;; Update lane len
        vmovdqa64       ymm0, [state + _zuc_lens]
        vpbroadcastw    ymm1, WORD(len)
        vmovdqu16       ymm0{k1}, ymm1
        vmovdqa64       [state + _zuc_lens], ymm0

        xor     job_rax, job_rax
        cmp     qword [state + _zuc_lanes_in_use], 16
        jne     %%return_submit_eia3

        ;; Find min length for lanes 0-7
        vphminposuw     xmm2, xmm0

        ; Find min length for lanes 8-15
        vpextrw         DWORD(min_len), xmm2, 0   ; min value
        vpextrw         DWORD(idx), xmm2, 1   ; min index
        vextracti128    xmm1, ymm0, 1
        vphminposuw     xmm2, xmm1
        vpextrw         DWORD(tmp), xmm2, 0       ; min value
        cmp             DWORD(min_len), DWORD(tmp)
        jle             %%use_min_eia3
        vpextrw         DWORD(idx), xmm2, 1   ; min index
        add             DWORD(idx), 8               ; but index +8
        mov             min_len, tmp                    ; min len
align_label
%%use_min_eia3:
        or              min_len, min_len
        jz              %%len_is_0_submit_eia3

        ; Move state into r12, as register for state will be used
        ; to pass parameter to next function
        mov     r12, state

        lea     arg1, [r12 + _zuc_args_keys]
        lea     arg2, [r12 + _zuc_args_IV]
        lea     arg3, [r12 + _zuc_state]
        mov     DWORD(arg4), [r12 + _zuc_init_not_done]

        call    ZUC128_INIT_16

        ZUC_EIA3_16_BUFFER r12, DWORD(tmp), DWORD(tmp2), tmp3

        mov     state, [rsp + _state_save]
        mov     job,   [rsp + _job_save]

align_label
%%len_is_0_submit_eia3:
        ; process completed job "idx"
        ;; - decrement number of jobs in use
        sub     qword [state + _zuc_lanes_in_use], 1
        mov     job_rax, [state + _zuc_job_in_lane + idx*8]
        mov     unused_lanes, [state + _zuc_unused_lanes]
        mov     qword [state + _zuc_job_in_lane + idx*8], 0
        or      dword [job_rax + _status], IMB_STATUS_COMPLETED_AUTH
        ; Copy digest to auth tag output
        mov     r11, [job_rax + _auth_tag_output]
        mov     r10d, [state + _zuc_args_digest + idx*4]
        mov     [r11], r10d
        shl     unused_lanes, 4
        or      unused_lanes, idx
        mov     [state + _zuc_unused_lanes], unused_lanes
        lea     tmp2, [rel index_to_mask]
        mov     DWORD(tmp), [tmp2 + idx*4]
        or      [state + _zuc_unused_lane_bitmask], DWORD(tmp)

        ; Clear ZUC state of lane that is returned
%ifdef SAFE_DATA
        vpxorq          zmm0, zmm0
        kmovd           k1, [tmp2 + idx*4]
%assign i 0
%rep (16 + 6)
        vmovdqa32       [state + _zuc_state]{k1}, zmm0
%assign i (i + 1)
%endrep
%endif

align_label
%%return_submit_eia3:
%ifdef SAFE_DATA
        clear_scratch_zmms_asm
%else
        vzeroupper
%endif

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

%macro FLUSH_JOB_ZUC_EIA3 0

%define unused_lanes     rbx
%define tmp1             rbx

%define tmp2             r13

%define tmp              rbp

%define tmp3             r8
%define tmp4             r15
%define idx              r14 ; Will be maintained after function calls
%define min_len          r15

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
        mov     [rsp + _state_save], state
        mov     [rsp + _rsp_save], rax  ; original SP

        ; check for empty
        xor     job_rax, job_rax
        cmp     qword [state + _zuc_lanes_in_use], 0
        jz      %%return_flush_eia3

        ; find a lane with a null job
        vpxorq          zmm0, zmm0
        vmovdqu64       zmm1, [state + _zuc_job_in_lane]
        vmovdqu64       zmm2, [state + _zuc_job_in_lane + (8*8)]
        vpcmpq          k1, zmm1, zmm0, 0 ; EQ ; mask of null jobs (L8)
        vpcmpq          k2, zmm2, zmm0, 0 ; EQ ; mask of null jobs (H8)
        kshiftlw        k3, k2, 8
        korw            k3, k3, k1 ; mask of NULL jobs for all lanes
        ;; - Update lengths of NULL lanes to 0xFFFF, to find minimum
        vmovdqa         ymm0, [state + _zuc_lens]
        vpcmpeqd        ymm1, ymm1, ymm1        ; all F's
        vmovdqu16       ymm0{k3}, ymm1
        vmovdqa64       [state + _zuc_lens], ymm0

        ; Find if a job has been finished (length is zero)
        vpxor           ymm1, ymm1
        vpcmpw          k4, ymm0, ymm1, 0
        kmovw           DWORD(tmp), k4
        bsf             DWORD(idx), DWORD(tmp)
        jnz             %%len_is_0_flush_eia3

        ;; Find min length for lanes 0-7
        vphminposuw     xmm2, xmm0

        ; extract min length of lanes 0-7
        vpextrw         DWORD(min_len), xmm2, 0   ; min value
        vpextrw         DWORD(idx), xmm2, 1   ; min index

        ;; Update lens and find min for lanes 8-15
        vextracti128    xmm1, ymm0, 1
        vphminposuw     xmm2, xmm1
        vpextrw         DWORD(tmp3), xmm2, 0       ; min value
        cmp             DWORD(min_len), DWORD(tmp3)
        jle             %%use_min_flush_eia3
        vpextrw         DWORD(idx), xmm2, 1   ; min index
        add             DWORD(idx), 8               ; but index +8
        mov             min_len, tmp3                    ; min len
align_label
%%use_min_flush_eia3:

        ;; copy good lane data into NULL lanes
        ;; - k1(L8)/k2(H8)/k3 - masks of NULL jobs
        ;; - idx - index of 1st non-null job

        ;; - in pointer
        vpbroadcastq    zmm1, [state + _zuc_args_in + idx*8]
        vmovdqa64       [state + _zuc_args_in + (0*PTR_SZ)]{k1}, zmm1
        vmovdqa64       [state + _zuc_args_in + (8*PTR_SZ)]{k2}, zmm1
        ;; - key pointer
        vpbroadcastq    zmm1, [state + _zuc_args_keys + idx*8]
        vmovdqa64       [state + _zuc_args_keys + (0*PTR_SZ)]{k1}, zmm1
        vmovdqa64       [state + _zuc_args_keys + (8*PTR_SZ)]{k2}, zmm1

        ; Move state into r12, as register for state will be used
        ; to pass parameter to next function
        mov     r12, state

        cmp     dword [r12 + _zuc_init_not_done], 0
        je      %%skip_init_flush_eia3

        lea     arg1, [r12 + _zuc_args_keys]
        lea     arg2, [r12 + _zuc_args_IV]
        lea     arg3, [r12 + _zuc_state]
        mov     DWORD(arg4), [r12 + _zuc_init_not_done]

        call    ZUC128_INIT_16

align_label
%%skip_init_flush_eia3:
        ZUC_EIA3_16_BUFFER r12, DWORD(tmp), DWORD(tmp2), tmp4

        mov     state, [rsp + _state_save]

        ; Prepare bitmask to clear ZUC state with lane
        ; that is returned and NULL lanes
%ifdef SAFE_DATA
        lea     tmp2, [rel index_to_mask]
        mov     DWORD(tmp1), [tmp2 + idx*4]
        mov     DWORD(tmp3), [state + _zuc_unused_lane_bitmask]
        or      tmp3, tmp1 ;; bitmask with NULL lanes and job to return
        kmovd   k1, DWORD(tmp3)

        jmp     %%skip_flush_clear_state_eia3
%endif
align_label
%%len_is_0_flush_eia3:
%ifdef SAFE_DATA
        ; Prepare bitmask to clear ZUC state with lane that is returned
        lea     tmp3, [rel index_to_mask]
        kmovd   k1, [tmp3 + idx*4]

align_label
%%skip_flush_clear_state_eia3:
%endif
        ; process completed job "idx"
        ;; - decrement number of jobs in use
        sub     qword [state + _zuc_lanes_in_use], 1
        mov     job_rax, [state + _zuc_job_in_lane + idx*8]
        mov     unused_lanes, [state + _zuc_unused_lanes]
        mov     qword [state + _zuc_job_in_lane + idx*8], 0
        or      dword [job_rax + _status], IMB_STATUS_COMPLETED_AUTH
        ; Copy digest to auth tag output
        mov     tmp4, [job_rax + _auth_tag_output]
        mov     DWORD(tmp3), [state + _zuc_args_digest + idx*4]
        mov     [tmp4], DWORD(tmp3)
        shl     unused_lanes, 4
        or      unused_lanes, idx
        mov     [state + _zuc_unused_lanes], unused_lanes

        lea     tmp4, [rel index_to_mask]
        mov     DWORD(tmp3), [tmp4 + idx*4]
        or      [state + _zuc_unused_lane_bitmask], DWORD(tmp3)
        ; Clear ZUC state using k1 bitmask set above
%ifdef SAFE_DATA
        vpxorq          xmm0, xmm0
%assign i 0
%rep (16 + 6)
        vmovdqa32       [state + _zuc_state]{k1}, zmm0
%assign i (i + 1)
%endrep
%endif

%ifdef SAFE_DATA
        clear_scratch_zmms_asm
%else
        vzeroupper
%endif

align_label
%%return_flush_eia3:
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

%macro SUBMIT_JOB_ZUC_NIA6_16 0

; idx needs to be in rbp
%define len              rbp
%define idx              rbp

%define lane             r8
%define unused_lanes     rbx
%define tmp              r15
%define tmp2             r13
%define tmp3             r14
%define min_len          r14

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
        mov     [rsp + _state_save], state
        mov     [rsp + _job_save], job
        mov     [rsp + _rsp_save], rax  ; original SP

        mov     unused_lanes, [state + _zuc_unused_lanes]
        mov     lane, unused_lanes
        and     lane, 0xF           ;; just a nibble
        shr     unused_lanes, 4
        mov     tmp, [job + _zuc_eia3_iv]
        shl     lane, 4
        ; Read the 16 bytes of IV
        vmovdqu  xmm0, [tmp]
        vmovdqa  [state + _zuc_args_IV + lane], xmm0
        shr     lane, 4
        mov     [state + _zuc_unused_lanes], unused_lanes
        add     qword [state + _zuc_lanes_in_use], 1

        mov     [state + _zuc_job_in_lane + lane*8], job
        lea     tmp2, [rel index_to_mask]
        mov     DWORD(tmp), [tmp2 + lane*4]
        kmovd   k1, [tmp2 + lane*4]
        not     DWORD(tmp)
        and     [state + _zuc_unused_lane_bitmask], DWORD(tmp)
        mov     tmp, [job + _src]
        add     tmp, [job + _hash_start_src_offset_in_bytes]
        mov     [state + _zuc_args_in + lane*8], tmp
        mov     tmp, [job + _zuc_eia3_key]
        mov     [state + _zuc_args_keys + lane*8], tmp
        mov     tmp, [job + _auth_tag_output]
        mov     [state + _zuc_args_out + lane*8], tmp

        ;; insert len into proper lane
        mov     len, [job + _msg_len_to_hash_in_bytes]

        vmovdqa64       ymm0, [state + _zuc_lens]
        vpbroadcastw    ymm1, WORD(len)
        vmovdqu16       ymm0{k1}, ymm1
        vmovdqa64       [state + _zuc_lens], ymm0

        cmp     qword [state + _zuc_lanes_in_use], 16
        jne     %%return_null_submit_nia6

        ;; Find min length for lanes 0-7
        vphminposuw     xmm2, xmm0

        ; Find min length for lanes 8-15
        vpextrw         DWORD(min_len), xmm2, 0   ; min value
        vpextrw         DWORD(idx), xmm2, 1   ; min index
        vextracti128    xmm1, ymm0, 1
        vphminposuw     xmm2, xmm1
        vpextrw         DWORD(tmp), xmm2, 0       ; min value
        cmp             DWORD(min_len), DWORD(tmp)
        jle             %%use_min_nia6
        vpextrw         DWORD(idx), xmm2, 1   ; min index
        add             DWORD(idx), 8               ; but index +8
        mov             min_len, tmp                    ; min len
align_label
%%use_min_nia6:
        or              min_len, min_len
        jz              %%len_is_0_submit_nia6

        ZUC_NIA6_CORE state, 0, 0

        mov     state, [rsp + _state_save]
        mov     job,   [rsp + _job_save]

        ;; Clear all lengths (function will authenticate all buffers)
        vpxorq          ymm0, ymm0
        vmovdqa64       [state + _zuc_lens], ymm0

align_label
%%len_is_0_submit_nia6:
        ; process completed job "idx"
        sub     qword [state + _zuc_lanes_in_use], 1
        mov     job_rax, [state + _zuc_job_in_lane + idx*8]
        mov     unused_lanes, [state + _zuc_unused_lanes]
        mov     qword [state + _zuc_job_in_lane + idx*8], 0
        or      dword [job_rax + _status], IMB_STATUS_COMPLETED_AUTH
        ;; TODO: fix double store (above setting the length to 0 and now setting to FFFFF)
        mov     word [state + _zuc_lens + idx*2], 0xFFFF
        shl     unused_lanes, 4
        or      unused_lanes, idx
        mov     [state + _zuc_unused_lanes], unused_lanes
        mov     DWORD(tmp2), [state + _zuc_unused_lane_bitmask]
        bts     DWORD(tmp2), DWORD(idx)
        mov     [state + _zuc_unused_lane_bitmask], DWORD(tmp2)

align_label
%%return_submit_nia6:
%ifdef SAFE_DATA
        clear_scratch_zmms_asm
%else
        vzeroupper
%endif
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

        jmp     %%exit_submit

align_label
%%return_null_submit_nia6:
        xor     job_rax, job_rax
        jmp     %%return_submit_nia6

align_label
%%exit_submit:
%endmacro

%macro FLUSH_JOB_ZUC_NIA6_16 0

%define unused_lanes     rbx
%define tmp1             rbx

%define tmp2             r13

%define tmp              rbp

%define tmp3             r8
%define tmp4             r15
%define idx              r14 ; Will be maintained after function calls
%define min_len          r15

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
        mov     [rsp + _state_save], state
        mov     [rsp + _rsp_save], rax  ; original SP

        ; check for empty
        xor     job_rax, job_rax
        cmp     qword [state + _zuc_lanes_in_use], 0
        jz      %%return_flush_nia6

        ; find a lane with a null job
        vpxorq          zmm0, zmm0
        vmovdqu64       zmm1, [state + _zuc_job_in_lane]
        vmovdqu64       zmm2, [state + _zuc_job_in_lane + (8*8)]
        vpcmpq          k1, zmm1, zmm0, 0 ; EQ ; mask of null jobs (L8)
        vpcmpq          k2, zmm2, zmm0, 0 ; EQ ; mask of null jobs (H8)
        kshiftlw        k3, k2, 8
        korw            k3, k3, k1 ; mask of NULL jobs for all lanes
        ;; - Update lengths of NULL lanes to 0xFFFF, to find minimum
        vmovdqa         ymm0, [state + _zuc_lens]
        mov             WORD(tmp3), 0xffff
        vpbroadcastw    ymm1, WORD(tmp3)
        vmovdqu16       ymm0{k3}, ymm1
        vmovdqa64       [state + _zuc_lens], ymm0

        ; Find if a job has been finished (length is zero)
        vpxor           ymm1, ymm1
        vpcmpw          k4, ymm0, ymm1, 0
        kmovw           DWORD(tmp), k4
        bsf             DWORD(idx), DWORD(tmp)
        jnz             %%len_is_0_flush_nia6

        ;; Find min length for lanes 0-7
        vphminposuw     xmm2, xmm0

        ; extract min length of lanes 0-7
        vpextrw         DWORD(min_len), xmm2, 0   ; min value
        vpextrw         DWORD(idx), xmm2, 1   ; min index

        ;; Update lens and find min for lanes 8-15
        vextracti128    xmm1, ymm0, 1
        vphminposuw     xmm2, xmm1
        vpextrw         DWORD(tmp3), xmm2, 0       ; min value
        cmp             DWORD(min_len), DWORD(tmp3)
        jle             %%use_min_flush_nia6
        vpextrw         DWORD(idx), xmm2, 1   ; min index
        add             DWORD(idx), 8               ; but index +8
        mov             min_len, tmp3                    ; min len
align_label
%%use_min_flush_nia6:

        ;; copy good lane data into NULL lanes
        ;; - k1(L8)/k2(H8)/k3 - masks of NULL jobs
        ;; - idx - index of 1st non-null job

        ;; - in pointer
        mov             tmp3, [state + _zuc_args_in + idx*8]
        vpbroadcastq    zmm1, tmp3
        vmovdqu64       [state + _zuc_args_in + (0*PTR_SZ)]{k1}, zmm1
        vmovdqu64       [state + _zuc_args_in + (8*PTR_SZ)]{k2}, zmm1
        ;; - key pointer
        mov             tmp3, [state + _zuc_args_keys + idx*8]
        vpbroadcastq    zmm1, tmp3
        vmovdqu64       [state + _zuc_args_keys + (0*PTR_SZ)]{k1}, zmm1
        vmovdqu64       [state + _zuc_args_keys + (8*PTR_SZ)]{k2}, zmm1

        ZUC_NIA6_CORE state, 1, idx

        mov     state, [rsp + _state_save]

        ;; Clear all lengths of valid jobs and set to FFFF to NULL jobs
        vpxorq          ymm0, ymm0
        vmovdqa64       [state + _zuc_lens], ymm0

align_label
%%len_is_0_flush_nia6:
        ; process completed job "idx"
        sub     qword [state + _zuc_lanes_in_use], 1
        mov     job_rax, [state + _zuc_job_in_lane + idx*8]
        mov     unused_lanes, [state + _zuc_unused_lanes]
        mov     qword [state + _zuc_job_in_lane + idx*8], 0
        or      dword [job_rax + _status], IMB_STATUS_COMPLETED_AUTH
        ;; TODO: fix double store (above setting the length to 0 and now setting to FFFFF)
        mov     word [state + _zuc_lens + idx*2], 0xFFFF
        shl     unused_lanes, 4
        or      unused_lanes, idx
        mov     [state + _zuc_unused_lanes], unused_lanes

        mov     DWORD(tmp3), [state + _zuc_unused_lane_bitmask]
        bts     DWORD(tmp3), DWORD(idx)
        mov     [state + _zuc_unused_lane_bitmask], DWORD(tmp3)

align_label
%%return_flush_nia6:
%ifdef SAFE_DATA
        clear_scratch_zmms_asm
%else
        vzeroupper
%endif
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

        jmp     %%exit_flush

align_label
%%return_null_flush_nia6:
        xor     job_rax, job_rax
        jmp     %%return_flush_nia6

align_label
%%exit_flush:
%endmacro

struc NCA6_STACK
%ifdef WIN_ABI
; Shadow space and the cipher's fifth argument, padded to 16 bytes.
_nca6_abi_space: resb    48
%endif
_nca6_dir:       resq    1
_nca6_rsp:       resq    1
_nca6_min:       resq    1
                alignb  64

; Per-lane buffers passed to the existing ZUC cipher and POLYVAL routines.
_nca6_in:        resq    16
_nca6_out:       resq    16
_nca6_lens:      resw    16
endstruc

struc ZUC_POLYVAL_STACK
%ifdef WIN_ABI
; Shadow space plus the two stack-passed NCA POLYVAL arguments.
_polyval_abi:    resb    48
%endif
; Keep these adjacent: SAFE_DATA clears both with one 64-byte store.
_polyval_hqp:    resb    48
_polyval_tag:    resb    16
_polyval_gpr:    resq    3
endstruc

; p_mgr is preserved by the initialization and keystream functions.
%macro ZUC_AUTH_INIT 2
%define %%COPY_NULL_IVS %1 ; [in] replicate first active IV into NULL lanes
%define %%FIRST_LANE    %2 ; [in] first active lane (flush) or unused (submit)

%if %%COPY_NULL_IVS
        mov     core_tmp, %%FIRST_LANE
        shl     core_tmp, 4
        vbroadcasti32x4 vec, [p_mgr + _zuc_args_IV + core_tmp]
        vpxorq  zmm2, zmm2, zmm2

        ; Expand null-job bits to all-ones qwords, then extract both dword
        ; sign bits to select the two qwords of each 16-byte IV.
%assign %%i 0
%rep 2
        vpcmpeqq k1, zmm2, [p_mgr + _zuc_job_in_lane + %%i*64]
        vpmovm2q zmm1, k1
        vpmovd2m k1, zmm1
        vmovdqu64 [p_mgr + _zuc_args_IV + %%i*128]{k1}, vec
        kshiftrw k1, k1, 8
        vmovdqu64 [p_mgr + _zuc_args_IV + %%i*128 + 64]{k1}, vec
%assign %%i (%%i + 1)
%endrep
%endif

        lea     arg1, [p_mgr + _zuc_args_keys]
        lea     arg2, [p_mgr + _zuc_args_IV]
        lea     arg3, [p_mgr + _zuc_state]
        mov     arg4, 0xFFFF
        call    ZUCNEA6_INIT_16

        lea     arg1, [p_mgr + _zuc_state]
        lea     arg2, [p_mgr + _zuc_args_KS]
        xor     DWORD(arg3), DWORD(arg3)
        mov     arg4, 12
        call    ZUC_KEYGEN_16
%endmacro

; Clear manager-owned ZUC state, generated keystream and scratch GPRs.
; Call only under SAFE_DATA; the POLYVAL function clears its own H/Q/P and tag.
%macro ZUC_AUTH_CLEAR 0
        vpxorq  vec, vec, vec
        xor     DWORD(core_tmp), DWORD(core_tmp)

align_loop
%%clear_state:
        ; 16 lanes x 4 bytes x (16 LFSR + 2 F + 4 bit-reorganization words).
        ; Clear two 64-byte state vectors per iteration (11 iterations total).
        vmovdqa64 [p_mgr + _zuc_state + core_tmp], vec
        vmovdqa64 [p_mgr + _zuc_state + core_tmp + 64], vec
        add     DWORD(core_tmp), 128
        cmp     DWORD(core_tmp), 16*4*22
        jb      %%clear_state

        xor     DWORD(core_tmp), DWORD(core_tmp)

align_loop
%%clear_keys:
        ; Clear 128 bytes per lane-sized chunk (16 iterations total).
        vmovdqa64 [p_mgr + _zuc_args_KS + core_tmp], vec
        vmovdqa64 [p_mgr + _zuc_args_KS + core_tmp + 64], vec
        add     DWORD(core_tmp), 128
        cmp     DWORD(core_tmp), 16*128
        jb      %%clear_keys
        clear_scratch_gps_asm
%endmacro

; Initialize ZUC, generate H/Q/P and authenticate each occupied NIA6 lane.
; Uses manager-owned state/keystream; the POLYVAL function owns its scratch frame.
%macro ZUC_NIA6_CORE 3
%define %%STATE         %1 ; [in] manager state pointer register
%define %%COPY_NULL_IVS %2 ; [in] replicate first active IV into NULL lanes
%define %%FIRST_LANE    %3 ; [in] first active lane (flush) or unused (submit)

%define p_mgr            r12
%define core_tmp         rax
%define vec              zmm0

        mov     p_mgr, %%STATE
%ifdef WIN_ABI
        ; The outer frame is already 16-byte aligned; only Windows shadow space
        ; is needed here, since manager state and POLYVAL scratch live elsewhere.
        sub     rsp, 32
%endif

        ZUC_AUTH_INIT %%COPY_NULL_IVS, %%FIRST_LANE
        mov     arg1, p_mgr
        lea     arg2, [p_mgr + _zuc_args_in]
        call    zuc_nia6_polyval
%ifdef SAFE_DATA
        ZUC_AUTH_CLEAR
%endif

%ifdef WIN_ABI
        add     rsp, 32
%endif
%endmacro

; Initialize ZUC, generate authentication keys, cipher the batch and authenticate.
; Copies isolate the cipher's in/out pointer and length updates from manager state.
%macro ZUC_NCA6_CORE 4
%define %%STATE %1 ; [in] manager state pointer register
%define %%DIR   %2 ; [in] cipher direction register
%define %%COPY_NULL_IVS %3 ; [in] replicate first active IV into NULL lanes
%define %%FIRST_LANE %4 ; [in] first active lane (flush) or unused (submit)

%define p_mgr            r12
%define core_tmp         rax
%define vec              zmm0
%define min_lo           xmm1
%define min_hi           xmm2

        mov     core_tmp, rsp
        sub     rsp, NCA6_STACK_size
        and     rsp, -64
        mov     [rsp + _nca6_rsp], core_tmp
        mov     [rsp + _nca6_dir], DWORD(%%DIR)
        mov     p_mgr, %%STATE

        ; Copy scheduler pointers and lengths for the common-prefix/tail cipher.
%assign %%i 0
%rep 2
        vmovdqa64 vec, [p_mgr + _zuc_args_in + %%i*64]
        vmovdqa64 [rsp + _nca6_in + %%i*64], vec
        vmovdqa64 vec, [p_mgr + _zuc_args_out + %%i*64]
        vmovdqa64 [rsp + _nca6_out + %%i*64], vec
%assign %%i (%%i + 1)
%endrep

        ; Find the shortest active message for the shared cipher prefix.
        ; A nonempty batch has at least one valid lane, and lengths are at most
        ; 65534, so the minimum cannot be the 0xFFFF invalid-lane sentinel.
        vmovdqa64 YWORD(vec), [p_mgr + _zuc_lens]
        vmovdqa64 [rsp + _nca6_lens], YWORD(vec)
        vextracti32x4 min_hi, YWORD(vec), 1
        vmovdqa64 min_lo, XWORD(vec)
        vphminposuw min_lo, min_lo
        vphminposuw min_hi, min_hi
        vpminuw min_lo, min_lo, min_hi
        vpextrw DWORD(core_tmp), min_lo, 0
        mov     [rsp + _nca6_min], core_tmp

        ZUC_AUTH_INIT %%COPY_NULL_IVS, %%FIRST_LANE

        ; Decryption authenticates input ciphertext before ciphering.
        cmp     dword [rsp + _nca6_dir], 1 ; IMB_DIR_ENCRYPT
        je      %%cipher
        mov     arg1, p_mgr
        lea     arg2, [p_mgr + _zuc_args_in]
        call    zuc_nca6_polyval

align_label
%%cipher:
        lea     arg1, [p_mgr + _zuc_state]
        lea     arg2, [rsp + _nca6_in]
        lea     arg3, [rsp + _nca6_out]
        lea     arg4, [rsp + _nca6_lens]
%ifdef LINUX
        mov     arg5, [rsp + _nca6_min]
%else
        mov     core_tmp, [rsp + _nca6_min]
        mov     arg5, core_tmp
%endif
        call    asm_ZucCipherComplete_16_gfni_avx512

        ; Encryption authenticates output ciphertext after ciphering.
        cmp     dword [rsp + _nca6_dir], 1
        jne     %%done
        mov     arg1, p_mgr
        lea     arg2, [p_mgr + _zuc_args_out]
        call    zuc_nca6_polyval

align_label
%%done:
%ifdef SAFE_DATA
        ZUC_AUTH_CLEAR
%endif
        mov     rsp, [rsp + _nca6_rsp]
%endmacro

%macro SUBMIT_JOB_ZUC_NCA6_16 0

%define len              rbp
%define idx              rbp

%define lane             r8
%define unused_lanes     rbx
%define tmp              r15
%define tmp2             r13
%define min_len          r14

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
        mov     [rsp + _state_save], state
        mov     [rsp + _job_save], job
        mov     [rsp + _rsp_save], rax  ; original SP

        mov     r10, arg3                    ; Save cipher direction

        mov     unused_lanes, [state + _zuc_unused_lanes]
        mov     lane, unused_lanes
        and     lane, 0xF               ;; just a nibble
        shr     unused_lanes, 4
        mov     tmp, [job + _iv]
        shl     lane, 4
        ; Read the 16 bytes of IV
        vmovdqu  xmm0, [tmp]
        vmovdqa  [state + _zuc_args_IV + lane], xmm0
        shr     lane, 4
        mov     [state + _zuc_unused_lanes], unused_lanes
        add     qword [state + _zuc_lanes_in_use], 1

        mov     [state + _zuc_job_in_lane + lane*8], job
        lea     tmp2, [rel index_to_mask]
        mov     DWORD(tmp), [tmp2 + lane*4]
        kmovd   k1, [tmp2 + lane*4]
        not     DWORD(tmp)
        and     [state + _zuc_unused_lane_bitmask], DWORD(tmp)
        mov     tmp, [job + _src]
        add     tmp, [job + _cipher_start_src_offset_in_bytes]
        mov     [state + _zuc_args_in + lane*8], tmp
        mov     tmp, [job + _enc_keys]
        mov     [state + _zuc_args_keys + lane*8], tmp
        mov     tmp, [job + _dst]
        mov     [state + _zuc_args_out + lane*8], tmp

        ;; insert len into proper lane
        mov     len, [job + _msg_len_to_cipher_in_bytes]

        vmovdqa64       ymm0, [state + _zuc_lens]
        vpbroadcastw    ymm1, WORD(len)
        vmovdqu16       ymm0{k1}, ymm1
        vmovdqa64       [state + _zuc_lens], ymm0

        cmp     qword [state + _zuc_lanes_in_use], 16
        jne     %%return_null_submit_nca6

        ;; Retrieve completed job
        mov     DWORD(tmp), [state + _zuc_completed_job_bitmask]
        bsf     DWORD(idx), DWORD(tmp)
        jnz     %%len_is_0_submit_nca6

        ZUC_NCA6_CORE state, r10, 0, 0

        mov     state, [rsp + _state_save]
        mov     job,   [rsp + _job_save]

        ;; Clear all lengths (function completes all buffers)
        vpxorq          ymm0, ymm0
        mov             dword [state + _zuc_completed_job_bitmask], 0xFFFF
        vmovdqa64       [state + _zuc_lens], ymm0
        xor     DWORD(idx), DWORD(idx) ; All jobs are completed, pick the first one to retrieve

align_label
%%len_is_0_submit_nca6:
        ; process completed job "idx"
        sub     qword [state + _zuc_lanes_in_use], 1
        mov     job_rax, [state + _zuc_job_in_lane + idx*8]
        mov     unused_lanes, [state + _zuc_unused_lanes]
        mov     qword [state + _zuc_job_in_lane + idx*8], 0
        or      dword [job_rax + _status], IMB_STATUS_COMPLETED
        mov     word [state + _zuc_lens + idx*2], 0xFFFF
        shl     unused_lanes, 4
        or      unused_lanes, idx
        mov     [state + _zuc_unused_lanes], unused_lanes
        lea     tmp2, [rel index_to_mask]
        mov     DWORD(tmp), [tmp2 + idx*4]
        or      [state + _zuc_unused_lane_bitmask], DWORD(tmp)
        not     DWORD(tmp)
        and     [state + _zuc_completed_job_bitmask], DWORD(tmp) ; Clear completed job bit

align_label
%%return_submit_nca6:
%ifdef SAFE_DATA
        clear_scratch_zmms_asm
%else
        vzeroupper
%endif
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

        jmp     %%exit_submit

align_label
%%return_null_submit_nca6:
        xor     job_rax, job_rax
        jmp     %%return_submit_nca6

align_label
%%exit_submit:
%endmacro

%macro FLUSH_JOB_ZUC_NCA6_16 0

%define unused_lanes     rbx
%define tmp1             rbx

%define tmp2             r13

%define tmp              rbp

%define tmp3             r8
%define tmp4             r15
%define idx              r14 ; Will be maintained after function calls
%define min_len          r15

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
        mov     [rsp + _state_save], state
        mov     [rsp + _rsp_save], rax  ; original SP

        mov     r13, arg2               ; Save cipher direction

        ; check for empty
        xor     job_rax, job_rax
        cmp     qword [state + _zuc_lanes_in_use], 0
        jz      %%return_flush_nca6

        ; find a lane with a null job
        vpxorq          zmm0, zmm0
        vmovdqu64       zmm1, [state + _zuc_job_in_lane]
        vmovdqu64       zmm2, [state + _zuc_job_in_lane + (8*8)]
        vpcmpq          k1, zmm1, zmm0, 0 ; EQ ; mask of null jobs (L8)
        vpcmpq          k2, zmm2, zmm0, 0 ; EQ ; mask of null jobs (H8)
        kshiftlw        k3, k2, 8
        korw            k3, k3, k1 ; mask of NULL jobs for all lanes
        ;; - Update lengths of NULL lanes to 0xFFFF, to find minimum
        vmovdqa64       ymm0, [state + _zuc_lens]
        mov             DWORD(tmp3), 0xFFFF
        vpbroadcastd    ymm1, DWORD(tmp3)
        vmovdqu16       ymm0{k3}, ymm1
        vmovdqa64       [state + _zuc_lens], ymm0

        ;; Retrieve completed job
        mov             DWORD(tmp), [state + _zuc_completed_job_bitmask]
        bsf             DWORD(idx), DWORD(tmp)
        jnz             %%len_is_0_flush_nca6

        knotw           k4, k3 ; mask of non-NULL jobs
        kmovw           DWORD(tmp), k4
        bsf             DWORD(idx), DWORD(tmp) ; idx of 1st non-null job (preserved after function call below)

        mov             [rsp + _init_mask_save], tmp ; Save mask of non-null job

        ;; copy good lane data into NULL lanes
        ;; - k1(L8)/k2(H8)/k3 - masks of NULL jobs
        ;; - idx - index of 1st non-null job

        ;; - in pointer
        mov             tmp3, [state + _zuc_args_in + idx*8]
        vpbroadcastq    zmm1, tmp3
        vmovdqu64       [state + _zuc_args_in + (0*PTR_SZ)]{k1}, zmm1
        vmovdqu64       [state + _zuc_args_in + (8*PTR_SZ)]{k2}, zmm1
        ;; - out pointer
        mov             tmp3, [state + _zuc_args_out + idx*8]
        vpbroadcastq    zmm1, tmp3
        vmovdqu64       [state + _zuc_args_out + (0*PTR_SZ)]{k1}, zmm1
        vmovdqu64       [state + _zuc_args_out + (8*PTR_SZ)]{k2}, zmm1
        ;; - key pointer
        mov             tmp3, [state + _zuc_args_keys + idx*8]
        vpbroadcastq    zmm1, tmp3
        vmovdqu64       [state + _zuc_args_keys + (0*PTR_SZ)]{k1}, zmm1
        vmovdqu64       [state + _zuc_args_keys + (8*PTR_SZ)]{k2}, zmm1

        ZUC_NCA6_CORE state, r13, 1, idx

        mov     state, [rsp + _state_save]
        mov     tmp, [rsp + _init_mask_save] ; Restore mask of non-null jobs

        ;; Clear all lengths (function completes all buffers)
        vpxorq          ymm0, ymm0
        vmovdqa64       [state + _zuc_lens], ymm0
        mov             [state + _zuc_completed_job_bitmask], DWORD(tmp)
        bsf             DWORD(idx), DWORD(tmp) ; idx of 1st non-null job

align_label
%%len_is_0_flush_nca6:
        ; process completed job "idx"
        sub     qword [state + _zuc_lanes_in_use], 1
        mov     job_rax, [state + _zuc_job_in_lane + idx*8]
        mov     unused_lanes, [state + _zuc_unused_lanes]
        mov     qword [state + _zuc_job_in_lane + idx*8], 0
        or      dword [job_rax + _status], IMB_STATUS_COMPLETED
        mov     word [state + _zuc_lens + idx*2], 0xFFFF
        shl     unused_lanes, 4
        or      unused_lanes, idx
        mov     [state + _zuc_unused_lanes], unused_lanes

        lea     tmp4, [rel index_to_mask]
        mov     DWORD(tmp3), [tmp4 + idx*4]
        or      [state + _zuc_unused_lane_bitmask], DWORD(tmp3)
        not     DWORD(tmp3)
        and     [state + _zuc_completed_job_bitmask], DWORD(tmp3)

align_label
%%return_flush_nca6:
%ifdef SAFE_DATA
        clear_scratch_zmms_asm
%else
        vzeroupper
%endif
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

        jmp     %%exit_flush

align_label
%%return_null_flush_nca6:
        xor     job_rax, job_rax
        jmp     %%return_flush_nca6

align_label
%%exit_flush:
%endmacro

mksection .rodata
default rel

align 64
index_to_mask:
        dd      0x0001, 0x0002, 0x0004, 0x0008, 0x0010, 0x0020, 0x0040, 0x0080
        dd      0x0100, 0x0200, 0x0400, 0x0800, 0x1000, 0x2000, 0x4000, 0x8000

align 16
zuc_auth_hqp_shuf_mask:
        db      3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12

;; 32 rounds * 4 bytes = 128 bytes
align 8
zuc128_init_round_bytes:
        dw      128, 128, 128, 128

;; 48 rounds * 4 bytes = 192 bytes
align 8
zuc5g_init_round_bytes:
        dw      192, 192, 192, 192

mksection .text

; Generate separate callable NIA6/NCA6 functions without a runtime mode branch.
%macro ZUC_AUTH_POLYVAL 1
%define %%NCA %1 ; [in] include AAD for NCA6, otherwise authenticate NIA6

%define p_mgr            r12
%define lane_idx         r13
%define p_data           r14
%define job_tmp          rax
%define addr_tmp         rdx
%define len_tmp          rcx
%define call_tmp         r10
%define hqp_tag          xmm0
%define tag_kmask        k1

        sub     rsp, ZUC_POLYVAL_STACK_size
        mov     [rsp + _polyval_gpr + 8*0], p_mgr
        mov     [rsp + _polyval_gpr + 8*1], lane_idx
        mov     [rsp + _polyval_gpr + 8*2], p_data
        mov     p_mgr, arg1
        mov     p_data, arg2
        xor     DWORD(lane_idx), DWORD(lane_idx)

align_loop
%%lane:
        mov     job_tmp, [p_mgr + _zuc_job_in_lane + lane_idx*8]
        test    job_tmp, job_tmp
        jz      %%next

        ; Extract and byte-swap this lane's interleaved H, Q and P values.
        mov     DWORD(addr_tmp), DWORD(lane_idx)
        and     DWORD(addr_tmp), 3
        shl     DWORD(addr_tmp), 9
        mov     DWORD(len_tmp), DWORD(lane_idx)
        shr     DWORD(len_tmp), 2
        shl     DWORD(len_tmp), 4
        add     DWORD(addr_tmp), DWORD(len_tmp)
%assign %%i 0
%rep 3
        vmovdqu64 hqp_tag, [p_mgr + _zuc_args_KS + addr_tmp + %%i*64]
        vpshufb hqp_tag, hqp_tag, [rel zuc_auth_hqp_shuf_mask]
        vmovdqa64 [rsp + _polyval_hqp + %%i*16], hqp_tag
%assign %%i (%%i + 1)
%endrep

        ; Authenticate the selected message and copy out the truncated tag.
        lea     arg1, [rsp + _polyval_tag]
        lea     arg2, [rsp + _polyval_hqp]
        mov     arg3, [p_data + lane_idx*8]
%if %%NCA
        mov     arg4, [job_tmp + _msg_len_to_cipher_in_bytes]
%ifdef LINUX
        mov     arg5, [job_tmp + _nca_aad]
        mov     arg6, [job_tmp + _nca_aad_len]
%else
        mov     call_tmp, [job_tmp + _nca_aad]
        mov     arg5, call_tmp
        mov     call_tmp, [job_tmp + _nca_aad_len]
        mov     arg6, call_tmp
%endif
        call    nca_vclmul_avx512
%else
        movzx   DWORD(arg4), word [p_mgr + _zuc_lens + lane_idx*2]
        call    nia_vclmul_avx512
%endif

        ; Write only the job's requested tag bytes.
        mov     job_tmp, [p_mgr + _zuc_job_in_lane + lane_idx*8]
        mov     DWORD(len_tmp), [job_tmp + _auth_tag_output_len_in_bytes]
        mov     addr_tmp, [job_tmp + _auth_tag_output]
        mov     DWORD(call_tmp), -1
        bzhi    DWORD(call_tmp), DWORD(call_tmp), DWORD(len_tmp)
        kmovw   tag_kmask, DWORD(call_tmp)
        vmovdqa64 hqp_tag, [rsp + _polyval_tag]
        vmovdqu8 [addr_tmp]{tag_kmask}, hqp_tag

align_label
%%next:
        inc     DWORD(lane_idx)
        cmp     DWORD(lane_idx), 16
        jb      %%lane
%ifdef SAFE_DATA
        vpxorq  ZWORD(hqp_tag), ZWORD(hqp_tag), ZWORD(hqp_tag)
        vmovdqu64 [rsp + _polyval_hqp], ZWORD(hqp_tag)
        clear_scratch_gps_asm
%endif
        mov     p_mgr, [rsp + _polyval_gpr + 8*0]
        mov     lane_idx, [rsp + _polyval_gpr + 8*1]
        mov     p_data, [rsp + _polyval_gpr + 8*2]
        add     rsp, ZUC_POLYVAL_STACK_size
%endmacro

; void zuc_nca6_polyval(MB_MGR_ZUC_OOO *state, const void *const ciphertext[16])
; arg 1 : state
; arg 2 : ciphertext pointer array
align_function
zuc_nca6_polyval:
        ZUC_AUTH_POLYVAL 1
        ret

; void zuc_nia6_polyval(MB_MGR_ZUC_OOO *state, const void *const message[16])
; arg 1 : state
; arg 2 : message pointer array
align_function
zuc_nia6_polyval:
        ZUC_AUTH_POLYVAL 0
        ret

; JOB* SUBMIT_JOB_ZUC128_EIA3(MB_MGR_ZUC_OOO *state, IMB_JOB *job)
; arg 1 : state
; arg 2 : job
MKGLOBAL(SUBMIT_JOB_ZUC128_EIA3,function,internal)
align_function
SUBMIT_JOB_ZUC128_EIA3:
        SUBMIT_JOB_ZUC_EIA3
        ret

; JOB* FLUSH_JOB_ZUC128_EIA3(MB_MGR_ZUC_OOO *state)
; arg 1 : state
MKGLOBAL(FLUSH_JOB_ZUC128_EIA3,function,internal)
align_function
FLUSH_JOB_ZUC128_EIA3:
        FLUSH_JOB_ZUC_EIA3
        ret

; JOB* SUBMIT_JOB_ZUC128_EEA3(MB_MGR_ZUC_OOO *state, IMB_JOB *job)
; arg 1 : state
; arg 2 : job
MKGLOBAL(SUBMIT_JOB_ZUC128_EEA3,function,internal)
align_function
SUBMIT_JOB_ZUC128_EEA3:
        SUBMIT_FLUSH_JOB_ZUC_EEA3 ZUC128, submit
        ret

; JOB* FLUSH_JOB_ZUC128_EEA3(MB_MGR_ZUC_OOO *state)
; arg 1 : state
MKGLOBAL(FLUSH_JOB_ZUC128_EEA3,function,internal)
align_function
FLUSH_JOB_ZUC128_EEA3:
        SUBMIT_FLUSH_JOB_ZUC_EEA3 ZUC128, flush
        ret

; JOB* SUBMIT_JOB_ZUC_NIA6(MB_MGR_ZUC_OOO *state, IMB_JOB *job)
; arg 1 : state
; arg 2 : job
MKGLOBAL(SUBMIT_JOB_ZUC_NIA6,function,internal)
align_function
SUBMIT_JOB_ZUC_NIA6:
        SUBMIT_JOB_ZUC_NIA6_16
        ret

; JOB* FLUSH_JOB_ZUC_NIA6(MB_MGR_ZUC_OOO *state)
; arg 1 : state
MKGLOBAL(FLUSH_JOB_ZUC_NIA6,function,internal)
align_function
FLUSH_JOB_ZUC_NIA6:
        FLUSH_JOB_ZUC_NIA6_16
        ret

; JOB* SUBMIT_JOB_ZUC_NEA6(MB_MGR_ZUC_OOO *state, IMB_JOB *job)
; arg 1 : state
; arg 2 : job
MKGLOBAL(SUBMIT_JOB_ZUC_NEA6,function,internal)
align_function
SUBMIT_JOB_ZUC_NEA6:
        SUBMIT_FLUSH_JOB_ZUC_EEA3 ZUCNEA6, submit
        ret

; JOB* FLUSH_JOB_ZUC_NEA6(MB_MGR_ZUC_OOO *state)
; arg 1 : state
MKGLOBAL(FLUSH_JOB_ZUC_NEA6,function,internal)
align_function
FLUSH_JOB_ZUC_NEA6:
        SUBMIT_FLUSH_JOB_ZUC_EEA3 ZUCNEA6, flush
        ret

; JOB* SUBMIT_JOB_ZUC_NCA6(MB_MGR_ZUC_OOO *state, IMB_JOB *job, IMB_CIPHER_DIRECTION cipher_dir)
; arg 1 : state
; arg 2 : job
; arg 3 : cipher direction
MKGLOBAL(SUBMIT_JOB_ZUC_NCA6,function,internal)
align_function
SUBMIT_JOB_ZUC_NCA6:
        SUBMIT_JOB_ZUC_NCA6_16
        ret

; JOB* FLUSH_JOB_ZUC_NCA6(MB_MGR_ZUC_OOO *state, IMB_CIPHER_DIRECTION cipher_dir)
; arg 1 : state
; arg 2 : cipher direction
MKGLOBAL(FLUSH_JOB_ZUC_NCA6,function,internal)
align_function
FLUSH_JOB_ZUC_NCA6:
        FLUSH_JOB_ZUC_NCA6_16
        ret

mksection stack-noexec
