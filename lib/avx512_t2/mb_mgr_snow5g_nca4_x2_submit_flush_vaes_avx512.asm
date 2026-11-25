;;
;; Copyright (c) 2026, Intel Corporation
;;
;; SPDX-License-Identifier: BSD-3-Clause
;;

;; SNOW5G-NCA4 2-buffer Submit/Flush functions for AVX512

%include "include/os.inc"
%include "include/imb_job.inc"
%include "include/mb_mgr_datastruct.inc"
%include "include/reg_sizes.inc"
%include "include/clear_regs.inc"
%include "include/cet.inc"
%include "include/align_avx512.inc"
%include "include/snow5g_x2_vaes_avx512.inc"
%include "include/polyval_vclmul_avx512.inc"

;; Per-lane phases.  POLYVAL runs over ciphertext (enc: output; dec: input).
;; Transitions:
;;   IDLE    -> STASHED   job arrives, inputs stashed
;;   STASHED -> CIPHER    SNOW5G init + AAD hash into POLYVAL accumulator;
;;                        dec also hashes+finalizes
;;                        the whole input -> tag in digest[] (before in-place cipher)
;;   CIPHER  -> IDLE      enc: fold output into polyval_acc, tail+finalize -> tag
;;                        dec: cipher-only, reload tag from digest[]
;;                        job retired, lane freed
;;
%define NCA4_PHASE_IDLE         0       ;; no job assigned
%define NCA4_PHASE_STASHED      1       ;; job inputs in OOO structure, awaiting init
%define NCA4_PHASE_CIPHER       2       ;; SNOW5G state initialized, cipher in progress

%define NCA4_HQP_SIZE           48      ;; HQP: H(16) | Q(16) | P(16) = 48 bytes per lane

;; A carried lane hides exactly NCA4_INIT_OVERLAP_ROUNDS fresh-lane init rounds
;; behind its own cipher rounds, so it must always hold that many full blocks.
;; A survivor with fewer bytes left is finished in the same call instead of
;; being carried, so the next job pair starts with both lanes STASHED and takes
;; the packed 2-lane init rather than a mostly 1-lane one.
%define NCA4_INIT_OVERLAP_ROUNDS 15
%define NCA4_CARRY_MIN_BYTES    (NCA4_INIT_OVERLAP_ROUNDS * 16)

%define NCA4_SCRATCH_HK4        1

;; Packed 2-lane key table in the OOO state (_snow5g_nca4_hkp): entry e (0..7) holds
;; HK^(8-e) as [lane 0 | lane 1] at e*32; the KK entries follow at NCA4_HKP_KK.
%define NCA4_HKP_KK             256

;; A joint chunk (8 blocks per lane) can only run for lanes with at least this many
;; message bytes, so only such lanes get their key table halves built at bring-up.
%define NCA4_JOINT_MIN_BYTES    128

;; Per-lane HK^4..HK^1 (64 B) and KK^4..KK^1 (64 B) in the stack frame: lane L at
;; L*NCA4_HK4_STRIDE, KK at + HKeyGap (the layout HASH_4_OR_8 expects).
%define NCA4_HK4_STRIDE         64
%define NCA4_HK4_SIZE           (HKeyGap + 2*NCA4_HK4_STRIDE)

;; Callee-saved GP register aliases
%define p_state         r12

;; Fixed register contract of nca4_polyval_absorb_bytes_vaes_avx512.
;; Fixed by the helper: do not change.
%define NCA4_ABSORB_PTR rax     ;; [in] byte pointer
%define NCA4_ABSORB_LEN rbx     ;; [in] byte length
%define NCA4_ABSORB_ACC xmm6    ;; [in/out] POLYVAL accumulator
%define NCA4_ABSORB_HK1 xmm9    ;; [in] HK^1
%define NCA4_ABSORB_KK1 xmm8    ;; [in] KK^1

;; Fixed return register of nca4_cipher_lane_x1_vaes_avx512: the zero-padded tail
;; ciphertext.  Fixed by that function: do not change.
%define NCA4_X1_TAIL_CT xmm5

;; Assembly-time check that the accumulator and key registers match the helper contract.
%macro NCA4_CHECK_ABSORB_REGS 3
%define %%ACC   %1      ;; [in] xmm: accumulator register passed by the caller
%define %%HK1   %2      ;; [in] xmm: HK^1 register passed by the caller
%define %%KK1   %3      ;; [in] xmm: KK^1 register passed by the caller
%ifnidni XWORD(%%ACC), NCA4_ABSORB_ACC
%error "absorb helper: accumulator must be NCA4_ABSORB_ACC"
%endif
%ifnidni XWORD(%%HK1), NCA4_ABSORB_HK1
%error "absorb helper: HK^1 must be NCA4_ABSORB_HK1"
%endif
%ifnidni XWORD(%%KK1), NCA4_ABSORB_KK1
%error "absorb helper: KK^1 must be NCA4_ABSORB_KK1"
%endif
%endmacro

;; HASH_SRC selects the bytes the stitched POLYVAL hashes: OUTPUT = written to dst, INPUT = read
;; from src (the ciphertext when encrypting and when decrypting, respectively).
;; Assembly-time check that it is exactly one of the two tokens.
%macro NCA4_CHECK_HASH_SRC 1
%define %%SEL   %1      ;; [in] INPUT or OUTPUT
%ifnidn %%SEL, INPUT
%ifnidn %%SEL, OUTPUT
%error "HASH_SRC must be INPUT or OUTPUT"
%endif
%endif
%endmacro

struc STACK_NCA4_WORK
_digest_nca4:    resb    (16 * 2)                        ; 2 x 16-byte digest output
_keystream_nca4: resy    1                               ; 32-byte keystream scratch
;; Per-lane HK^4..HK^1 and KK^4..KK^1 (decrypt and 1-lane POLYVAL), see NCA4_HK4_STRIDE
_hk_x2:          resb    (NCA4_HK4_SIZE)
_gpr_save_nca4: resq     8                               ; 6 used, padded to keep _xmm_save_nca4 16B-aligned
%ifndef LINUX
_xmm_save_nca4: reso     10
%endif
_rsp_save_nca4: resq     1
%ifdef SAFE_DATA
_scratch_used_nca4: resd 1
%endif
endstruc

mksection .text
default rel
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; POLYVAL final reduction for one lane:
;;     tag = ((ACC XOR len_block) * Q) XOR P
;; with len_block = (aad_len_bits << 64) | msg_len_bits.
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
%macro NCA4_POLYVAL_FINALIZE_LANE 11
%define %%ACC       %1  ;; [in/out]     xmm  -> tag
%define %%Q         %2  ;; [in]         xmm  Q key (HQP[16])
%define %%P         %3  ;; [in]         xmm  P key (HQP[32])
%define %%TMP0      %4  ;; [clobbered]  xmm
%define %%TMP1      %5  ;; [clobbered]  xmm
%define %%TMP2      %6  ;; [clobbered]  xmm
%define %%TMP3      %7  ;; [clobbered]  xmm
%define %%KKQ       %8  ;; [clobbered]  xmm  (built locally)
%define %%LBLK      %9  ;; [clobbered]  xmm  (len_block scratch)
%define %%AAD_BYTES %10 ;; [in]         gp   AAD length in bytes
%define %%MSG_BYTES %11 ;; [in]         gp   msg length in bytes

        ;; Build the HashKey_K helper for Q (needed by HASH_MUL2).
        HASHKEY_K_PRECOMPUTE %%KKQ, %%Q, %%TMP0

        ;; len_block = (aad_bits << 64) | msg_bits
        vmovq   %%LBLK, %%MSG_BYTES
        vpinsrq %%LBLK, %%LBLK, %%AAD_BYTES, 1
        vpsllq  %%LBLK, %%LBLK, 3

        ;; ACC ^= len_block; ACC = ACC * Q; ACC ^= P
        vpxorq          %%ACC, %%ACC, %%LBLK
        HASH_MUL2       %%ACC, %%Q, %%KKQ, %%TMP0, %%TMP1, %%TMP2, %%TMP3
        vpxorq          %%ACC, %%ACC, %%P
%endmacro

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Build HK^2..HK^4 + KK^1..KK^4 for one lane and store in _hk_x2[LANE].
;;
;; HK^3 = HK^2 * HK^1 and HK^4 = HK^2 * HK^2 each only depend on HK^1/HK^2 (not
;; on each other), so they are computed together with one ymm-width HASH_MUL2
;; (2 independent 128b lanes) instead of 2 serial xmm multiplies.
;;
;; On return: HK^4..HK^1 at HashKey_4..HashKey_1, KK^4..KK^1 at
;; HashKeyK_4..HashKeyK_1 in the lane's _hk_x2 slot.  %%HK1/%%KK1 preserved.
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
%macro NCA4_POLYVAL_BUILD_HK_POWERS 13
%define %%LANE    %1     ;; [in] immediate: 0 or 1
%define %%HK1     %2     ;; [in] xmm: HK^1 (preserved)
%define %%KK1     %3     ;; [in] xmm: KK^1 (preserved)
%define %%HKN     %4     ;; [clobbered] xmm/ymm: HK^2, then [HK^4:HK^3] pack result
%define %%HK2     %5     ;; [clobbered] xmm: saved HK^2
%define %%KK2     %6     ;; [clobbered] xmm: HashKey_K helper for HK^2
%define %%PAIR_HK %7     ;; [clobbered] xmm/ymm: [HK^2:HK^1] multiplier pack
%define %%PAIR_KK %8     ;; [clobbered] xmm/ymm: [KK^2:KK^1] multiplier pack
%define %%T0      %9     ;; [clobbered] xmm/ymm: HASH_MUL2 scratch
%define %%T1      %10    ;; [clobbered] xmm/ymm/zmm: HASH_MUL2 scratch + KK build
%define %%T2      %11    ;; [clobbered] xmm/ymm/zmm: HASH_MUL2 scratch + KK build
%define %%T3      %12    ;; [clobbered] xmm/ymm: HASH_MUL2 scratch
%define %%ZBUILD  %13    ;; [clobbered] zmm: HK^4:HK^3:HK^2:HK^1 assembly + KK output
%ifdef SAFE_DATA
        or      dword [rsp + _scratch_used_nca4], (NCA4_SCRATCH_HK4 << %%LANE)
%endif
        ;; Store HK^1 at HashKey_1.
        vmovdqa64       [rsp + _hk_x2 + %%LANE*NCA4_HK4_STRIDE + (HashKey_1 - HashKey_4)], %%HK1
        ;; HK^2 = HK^1 * HK^1.
        vmovdqa64       %%HKN, %%HK1
        HASH_MUL2       %%HKN, %%HK1, %%KK1, %%T0, %%T1, %%T2, %%T3
        vmovdqa64       [rsp + _hk_x2 + %%LANE*NCA4_HK4_STRIDE + (HashKey_2 - HashKey_4)], %%HKN
        vmovdqa64       %%HK2, %%HKN

        ;; HK^3 = HK^2 * HK^1, HK^4 = HK^2 * HK^2: pack both independent
        ;; multiplies into a single ymm-width HASH_MUL2 call.
        HASHKEY_K_PRECOMPUTE %%KK2, %%HK2, %%T0
        vmovdqa64       XWORD(%%HKN), %%HK2
        vinserti32x4    YWORD(%%HKN), YWORD(%%HKN), %%HK2, 1          ;; GH = [HK^2 | HK^2]
        vmovdqa64       XWORD(%%PAIR_HK), %%HK2
        vinserti32x4    YWORD(%%PAIR_HK), YWORD(%%PAIR_HK), %%HK1, 1  ;; HK = [HK^2 | HK^1]
        vmovdqa64       XWORD(%%PAIR_KK), %%KK2
        vinserti32x4    YWORD(%%PAIR_KK), YWORD(%%PAIR_KK), %%KK1, 1  ;; KK = [KK^2 | KK^1]
        HASH_MUL2       YWORD(%%HKN), YWORD(%%PAIR_HK), YWORD(%%PAIR_KK), \
                YWORD(%%T0), YWORD(%%T1), YWORD(%%T2), YWORD(%%T3)
        ;; %%HKN low 256b now hold HK^4 (lane 0) : HK^3 (lane 1).
        vmovdqa64       [rsp + _hk_x2 + %%LANE*NCA4_HK4_STRIDE], XWORD(%%HKN)
        vextracti32x4   [rsp + _hk_x2 + %%LANE*NCA4_HK4_STRIDE + (HashKey_3 - HashKey_4)], YWORD(%%HKN), 1

        ;; Assemble HK^4:HK^3:HK^2:HK^1 in-register (matches HashKey_4 layout);
        ;; a 64B reload here would incur a store-forward stall.
        vmovdqa64       YWORD(%%ZBUILD), YWORD(%%HKN)
        vinserti32x4    %%ZBUILD, %%ZBUILD, %%HK2, 2         ;; bits[383:256] = HK^2
        vinserti32x4    %%ZBUILD, %%ZBUILD, %%HK1, 3         ;; bits[511:384] = HK^1
        HASHKEY_K_PRECOMPUTE ZWORD(%%T1), %%ZBUILD, ZWORD(%%T2)
        vmovdqa64       [rsp + _hk_x2 + %%LANE*NCA4_HK4_STRIDE + HKeyGap], ZWORD(%%T1)
%endmacro

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Build one lane's AAD seed accumulator:
;;   acc = POLYVAL_H(AAD) with zero-padded final partial block,
;; then store acc to OOO for later message absorb/finalize.
;; Empty AAD stores zero.
;; Pre: p_state loaded; %%LANE OOO slots valid.
;; The byte-absorb helper's fixed register contract also applies.
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
%macro NCA4_HASH_AAD_LANE 8
%define %%LANE       %1  ;; [in] immediate: 0 or 1
%define %%JOB_GP     %2  ;; [clobbered] gp: job pointer
%define %%AAD_PTR_GP %3  ;; [clobbered] gp: AAD data pointer
%define %%AAD_LEN_GP %4  ;; [clobbered] gp: AAD length in bytes
%define %%HK1        %5  ;; [clobbered] xmm: HK^1
%define %%KK1        %6  ;; [clobbered] xmm: KK^1 (HashKey_K helper)
%define %%ACC        %7  ;; [clobbered] xmm: POLYVAL(AAD) accumulator
%define %%T0         %8  ;; [clobbered] xmm scratch
        NCA4_CHECK_ABSORB_REGS %%ACC, %%HK1, %%KK1
        ;; Load AAD ptr/len from this lane's job.
        mov     %%JOB_GP, [p_state + _snow5g_job_in_lane + %%LANE*8]
        mov     %%AAD_PTR_GP, [%%JOB_GP + _nca_aad]
        mov     %%AAD_LEN_GP, [%%JOB_GP + _nca_aad_len]

        ;; HK^1 = HQP[0] for this lane; build KK^1 (HashKey_K helper).
        vmovdqu64       %%HK1, [p_state + _snow5g_nca4_hqp + %%LANE*NCA4_HQP_SIZE + 0]
        HASHKEY_K_PRECOMPUTE %%KK1, %%HK1, %%T0

        ;; Hash AAD into ACC starting from zero.
        vpxorq          %%ACC, %%ACC, %%ACC
        mov     NCA4_ABSORB_PTR, %%AAD_PTR_GP
        mov     NCA4_ABSORB_LEN, %%AAD_LEN_GP
        ;; absorb helper: ptr=rax, len=rbx, acc=xmm6, HK^1=xmm9, KK^1=xmm8
        call    nca4_polyval_absorb_bytes_vaes_avx512

        ;; Store lane accumulator seed (POLYVAL(AAD)) for later message fold.
        vmovdqu64       [p_state + _snow5g_nca4_polyval_acc + %%LANE*16], %%ACC
%endmacro

;; Absorb one lane's message into its AAD-seeded POLYVAL accumulator and finalize the tag.
%macro NCA4_POLYVAL_LANE 25
%define %%LANE         %1  ;; [in] lane index (0 or 1)
%define %%DATA_FLD     %2  ;; [in] state field for msg pointer (_snow5g_args_in or _snow5g_args_out)
%define %%JOB_GP       %3  ;; [clobbered] gp: job pointer
%define %%MSG_PTR_GP   %4  ;; [clobbered] gp: message pointer (reused as AAD length at finalize)
%define %%MSG_LEN_GP   %5  ;; [clobbered] gp: bytes to absorb (whole msg, then tail)
%define %%GRP_CNT_GP   %6  ;; [clobbered] gp: 64B-group count
%define %%HK_PTR_GP    %7  ;; [clobbered] gp: HK^4 table pointer
%define %%HK1          %8  ;; [clobbered] xmm: HK^1
%define %%KK1          %9  ;; [clobbered] xmm: KK^1 (HashKey_K helper)
%define %%ACC          %10 ;; [clobbered] xmm/zmm: running POLYVAL accumulator
%define %%T0           %11 ;; [clobbered] xmm scratch
%define %%T1           %12 ;; [clobbered] xmm scratch (reused as Q key at finalize)
%define %%T2           %13 ;; [clobbered] xmm scratch (reused as P key at finalize)
%define %%T3           %14 ;; [clobbered] xmm scratch
%define %%T4           %15 ;; [clobbered] xmm scratch
%define %%T5           %16 ;; [clobbered] xmm scratch
%define %%HKN          %17 ;; [clobbered] xmm/zmm: rolling HK^n / HASH_4_OR_8 scratch
%define %%ZBUILD       %18 ;; [clobbered] zmm: HK powers assembly / HASH_4_OR_8 scratch
%define %%HASH4_T6     %19 ;; [clobbered] zmm: HASH_4_OR_8 extra scratch
%define %%ABSORB_T0    %20 ;; [clobbered] xmm: ABSORB_BYTES/FINALIZE_LANE scratch
%define %%ABSORB_T1    %21 ;; [clobbered] xmm: ABSORB_BYTES/FINALIZE_LANE scratch
%define %%ABSORB_T2    %22 ;; [clobbered] xmm: ABSORB_BYTES/FINALIZE_LANE scratch
%define %%ABSORB_T3    %23 ;; [clobbered] xmm: ABSORB_BYTES/FINALIZE_LANE scratch
%define %%ABSORB_T4    %24 ;; [clobbered] xmm: ABSORB_BYTES/FINALIZE_LANE scratch
%define %%FINALIZE_SCR %25 ;; [clobbered] xmm: FINALIZE_LANE len_block scratch

        NCA4_CHECK_ABSORB_REGS %%ACC, %%HK1, %%KK1
        mov     %%JOB_GP, [p_state + _snow5g_job_in_lane + %%LANE*8]

        ;; HK^1 = HQP[0], build KK^1 (L01 SNOW5G state regs preserved, unused).
        vmovdqu64       %%HK1,  [p_state + _snow5g_nca4_hqp + %%LANE * NCA4_HQP_SIZE + 0]
        HASHKEY_K_PRECOMPUTE %%KK1,  %%HK1, %%T0

        ;; Load running accumulator seeded with POLYVAL(AAD).
        vmovdqu64       %%ACC,  [p_state + _snow5g_nca4_polyval_acc + %%LANE*16]

        mov     %%MSG_PTR_GP,   [p_state + %%DATA_FLD + %%LANE*8]
        mov     %%MSG_LEN_GP, [%%JOB_GP + _msg_len_to_cipher_in_bytes]

        ;; Batched absorb (HASH_4_OR_8: 4 blocks/64B per reduction).  Only for
        ;; msg_len >= 128 B, to amortize the HK^2..^4 + KK build.
        cmp     %%MSG_LEN_GP, 128
        jb      %%absorb_1way_ %+ %%LANE

        NCA4_POLYVAL_BUILD_HK_POWERS %%LANE, %%HK1, %%KK1, %%HKN, %%T4, %%ABSORB_T0, %%ABSORB_T1, %%ABSORB_T2, \
                %%T0, %%T1, %%T2, %%T3, %%ZBUILD

        mov     %%GRP_CNT_GP, %%MSG_LEN_GP
        shr     %%GRP_CNT_GP, 6            ;; groups = msg_len / 64
        lea     %%HK_PTR_GP, [rsp + _hk_x2 + %%LANE*NCA4_HK4_STRIDE]
align_loop
%%hash4_loop_ %+ %%LANE:
        HASH_4_OR_8 hk_load, %%MSG_PTR_GP, %%HK_PTR_GP, ZWORD(%%ACC), 4, \
                ZWORD(%%T0), ZWORD(%%T1), ZWORD(%%T2), ZWORD(%%T3), ZWORD(%%T4), ZWORD(%%T5), %%HASH4_T6, ZWORD(%%HKN), %%ZBUILD
        add     %%MSG_PTR_GP, 64
        dec     %%GRP_CNT_GP
        jnz     %%hash4_loop_ %+ %%LANE

        and     %%MSG_LEN_GP, 63      ;; remaining tail bytes = msg_len & 63

align_label
%%absorb_1way_ %+ %%LANE:
        mov     NCA4_ABSORB_PTR, %%MSG_PTR_GP
        mov     NCA4_ABSORB_LEN, %%MSG_LEN_GP
        ;; absorb helper: ptr=rax, len=rbx, acc=xmm6, HK^1=xmm9, KK^1=xmm8
        call    nca4_polyval_absorb_bytes_vaes_avx512

        ;; Finalize: tag = ((acc ^ len_block) * Q) ^ P.  Reload job (ABSORB
        ;; clobbered %%JOB_GP); Q = HQP[16], P = HQP[32].
        mov     %%JOB_GP, [p_state + _snow5g_job_in_lane + %%LANE*8]
        vmovdqu64       %%T1,  [p_state + _snow5g_nca4_hqp + %%LANE * NCA4_HQP_SIZE + 16]
        vmovdqu64       %%T2,  [p_state + _snow5g_nca4_hqp + %%LANE * NCA4_HQP_SIZE + 32]
        mov     %%MSG_PTR_GP,  [%%JOB_GP + _nca_aad_len]
        mov     %%MSG_LEN_GP,  [%%JOB_GP + _msg_len_to_cipher_in_bytes]
        NCA4_POLYVAL_FINALIZE_LANE %%ACC, %%T1, %%T2, \
                %%ABSORB_T0, %%ABSORB_T1, %%ABSORB_T2, %%ABSORB_T3, %%ABSORB_T4, %%FINALIZE_SCR, %%MSG_PTR_GP, %%MSG_LEN_GP

        ;; Stash tag for NCA4_COPY_TAG.
        vmovdqa64       [rsp + _digest_nca4 + %%LANE*16], %%ACC
%endmacro

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Per-lane tag output: masked store of digest to auth_tag_output
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
%macro NCA4_COPY_TAG 7
%define %%LANE       %1  ;; [in] lane index (0 or 1)
%define %%TMP0       %2  ;; [clobbered] xmm
%define %%JOB_GP     %3  ;; [clobbered] gp: job pointer
%define %%LEN_GP     %4  ;; [clobbered] gp: tag length in bytes
%define %%PTR_GP     %5  ;; [clobbered] gp: auth_tag_output pointer
%define %%MASK_K     %6  ;; [clobbered] k register: tag byte mask
%define %%SRC        %7  ;; [in] 16 B memory operand: the lane's digest

        mov     %%JOB_GP, [p_state + _snow5g_job_in_lane + %%LANE*8]

        vmovdqu64 %%TMP0, %%SRC
        mov     DWORD(%%LEN_GP), [%%JOB_GP + _auth_tag_output_len_in_bytes]
        mov     %%PTR_GP, [%%JOB_GP + _auth_tag_output]
        ;; Build byte mask from tag length: MASK_K = (1 << LEN_GP) - 1
        mov     DWORD(%%JOB_GP), -1
        bzhi    DWORD(%%JOB_GP), DWORD(%%JOB_GP), DWORD(%%LEN_GP)
        kmovw   %%MASK_K, DWORD(%%JOB_GP)
        vmovdqu8 [%%PTR_GP]{%%MASK_K}, %%TMP0
%endmacro

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;
;; Single-lane cipher round with the R3X convention (see SNOW5G_FSM_CLOCK_2_R3X):
;; %%FSM_R3X = R3 ^ A_HDQ for the whole loop.
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
%macro NCA4_CIPHER_ROUND_X1_R3X 16
%define %%FSM_R1        %1      ;; [in/out] xmm: FSM R1
%define %%FSM_R2        %2      ;; [in/out] xmm: FSM R2
%define %%FSM_R3X       %3      ;; [in/out] xmm: R3 ^ A_HDQ
%define %%LFSR_A_LDQ    %4      ;; [in/out] xmm: LFSR A low dqword
%define %%LFSR_A_HDQ    %5      ;; [in/out] xmm: LFSR A high dqword
%define %%LFSR_B_LDQ    %6      ;; [in/out] xmm: LFSR B low dqword
%define %%LFSR_B_HDQ    %7      ;; [in/out] xmm: LFSR B high dqword
%define %%SRC           %8      ;; [in] gp: source pointer
%define %%DST           %9      ;; [in] gp: destination pointer
%define %%OFF           %10     ;; [in/out] gp: byte offset into SRC/DST, advanced by 16
%define %%T0            %11     ;; [clobbered] xmm scratch
%define %%T1            %12     ;; [clobbered] xmm scratch
%define %%T2            %13     ;; [clobbered] xmm scratch
%define %%T3            %14     ;; [clobbered] xmm scratch
%define %%TF            %15     ;; [clobbered] xmm scratch
%define %%ZERO          %16     ;; [in] xmm: all zero

        ;; Keystream = (%%LFSR_B_HDQ + %%FSM_R1) XOR %%FSM_R2.
        vpaddw          %%T0, %%LFSR_B_HDQ, %%FSM_R1
        vpxord          %%T0, %%T0, %%FSM_R2

        ;; XOR with source, write to destination
        vmovdqu32       %%T1, [%%SRC + %%OFF]
        vpxord          %%T1, %%T0, %%T1
        vmovdqu32       [%%DST + %%OFF], %%T1

        ;; Clock FSM (R3X form) around the LFSR update (cipher phase: no keystream feedback)
        vpaddw          %%TF, %%FSM_R3X, %%FSM_R2   ;; T = R3X + R2 (sigma input), before the LFSR update
        SNOW5G_LFSR_UPDATE %%LFSR_A_LDQ, %%LFSR_A_HDQ, %%LFSR_B_LDQ, %%LFSR_B_HDQ, \
                %%T2, %%T3, none, none, %%T0, %%T1
        SNOW5G_FSM_CLOCK_2_R3X %%FSM_R1, %%FSM_R2, %%FSM_R3X, %%T2, %%ZERO, %%TF
        add     %%OFF, 16
%endmacro

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;
;; Single-lane cipher tail round: like NCA4_CIPHER_ROUND_X1_R3X (with true R3) but masked
;; load/store for the final partial block using %%MASK_TAIL_K; does not advance %%OFF.
;; %%CT_OUT, unless 'none', receives the tail ciphertext with the bytes beyond the
;; tail zeroed (the zero-padded block to hash), so it need not be reloaded from dst.
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
%macro NCA4_CIPHER_ROUND_TAIL_X1 16
%define %%FSM_R1        %1      ;; [in/out] xmm: FSM R1
%define %%FSM_R2        %2      ;; [in/out] xmm: FSM R2
%define %%FSM_R3        %3      ;; [in/out] xmm: FSM R3
%define %%LFSR_A_LDQ    %4      ;; [in/out] xmm: LFSR A low dqword
%define %%LFSR_A_HDQ    %5      ;; [in/out] xmm: LFSR A high dqword
%define %%LFSR_B_LDQ    %6      ;; [in/out] xmm: LFSR B low dqword
%define %%LFSR_B_HDQ    %7      ;; [in/out] xmm: LFSR B high dqword
%define %%SRC           %8      ;; [in] gp: source pointer
%define %%DST           %9      ;; [in] gp: destination pointer
%define %%OFF           %10     ;; [in] gp: byte offset into SRC/DST
%define %%T0            %11     ;; [clobbered] xmm scratch
%define %%T1            %12     ;; [clobbered] xmm scratch
%define %%T2            %13     ;; [clobbered] xmm scratch
%define %%T3            %14     ;; [clobbered] xmm scratch
%define %%MASK_TAIL_K   %15     ;; [in] k register: tail byte mask
%define %%CT_OUT        %16     ;; [out] xmm: zero-padded tail ciphertext, or 'none'

        ;; Keystream = (%%LFSR_B_HDQ + %%FSM_R1) XOR %%FSM_R2.
        vpaddw          %%T0, %%LFSR_B_HDQ, %%FSM_R1
        vpxord          %%T0, %%T0, %%FSM_R2

        ;; Masked load, XOR, masked store (%%MASK_TAIL_K = tail byte mask, set by caller)
        vmovdqu8        %%T1{%%MASK_TAIL_K}{z}, [%%SRC + %%OFF]
        vpxord          %%T1, %%T0, %%T1
        vmovdqu8        [%%DST + %%OFF]{%%MASK_TAIL_K}, %%T1
%ifnidn %%CT_OUT, none
        vmovdqu8        %%CT_OUT{%%MASK_TAIL_K}{z}, %%T1
%endif

        ;; Clock FSM and update LFSR (cipher phase: no keystream feedback)
        SNOW5G_FSM_CLOCK_2 %%FSM_R1, %%FSM_R2, %%FSM_R3, %%LFSR_A_HDQ, %%T0, %%T1
        SNOW5G_LFSR_UPDATE %%LFSR_A_LDQ, %%LFSR_A_HDQ, %%LFSR_B_LDQ, %%LFSR_B_HDQ, \
                %%T2, %%T3, none, none, %%T0, %%T1
%endmacro

;; Single-lane SNOW5G init round (XMM): advances FSM/LFSR only, no output.
;; %%MASK_K = all-ones enables the init-phase LFSR feedback XOR.
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
%macro NCA4_INIT_ROUND_X1 12
%define %%FSM_R1        %1      ;; [in/out] xmm: FSM R1
%define %%FSM_R2        %2      ;; [in/out] xmm: FSM R2
%define %%FSM_R3        %3      ;; [in/out] xmm: FSM R3
%define %%LFSR_A_LDQ    %4      ;; [in/out] xmm: LFSR A low dqword
%define %%LFSR_A_HDQ    %5      ;; [in/out] xmm: LFSR A high dqword
%define %%LFSR_B_LDQ    %6      ;; [in/out] xmm: LFSR B low dqword
%define %%LFSR_B_HDQ    %7      ;; [in/out] xmm: LFSR B high dqword
%define %%T0            %8      ;; [clobbered] xmm scratch (holds the keystream)
%define %%T1            %9      ;; [clobbered] xmm scratch
%define %%T2            %10     ;; [clobbered] xmm scratch
%define %%T3            %11     ;; [clobbered] xmm scratch
%define %%MASK_K        %12     ;; [in] k register: LFSR feedback mask (all-ones = init phase)

        ;; Generate keystream (not output - just used for LFSR feedback)
        vpaddw          %%T0, %%LFSR_B_HDQ, %%FSM_R1
        vpxorq          %%T1, %%LFSR_A_HDQ, %%FSM_R3
        vpaddw          %%T1, %%T1, %%FSM_R2
        vpxord          %%T0, %%T0, %%FSM_R2

        ;; Clock FSM and update LFSR with the feedback XOR straight from T0
        vaesenc         %%FSM_R3, %%FSM_R2, [rel zero]
        vaesenc         %%FSM_R2, %%FSM_R1, [rel zero]
        vpshufb         %%FSM_R1, %%T1, [rel sigma]
        SNOW5G_LFSR_UPDATE %%LFSR_A_LDQ, %%LFSR_A_HDQ, %%LFSR_B_LDQ, %%LFSR_B_HDQ, \
                %%T2, %%T3, %%T0, %%MASK_K, %%T1, %%T0
%endmacro

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;
;; Single-lane SNOW5G init + HQP generation (XMM).  Reads key/IV from OOO,
;; writes the 48B HQP to OOO, leaves post-init state in the given registers.
;; Init: state = {FSM=0, LFSR_B_LDQ=0, LFSR_A_LDQ=IV, LFSR_A_HDQ=key[0:16],
;;   LFSR_B_HDQ=key[16:32]}; 15 fb rounds; ^=key[0:16]; 1 fb round; ^=key[16:32];
;;   3 no-fb rounds -> HQP[H,Q,P].
;; %%LANE 0/1; p_state = OOO base.
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
%macro NCA4_INIT_LANE_X1 16
%define %%LANE        %1      ;; [in] immediate: 0 or 1
%define %%FSM_R1      %2      ;; [in/out] xmm: this lane's FSM_R1 bank register
%define %%FSM_R2      %3      ;; [in/out] xmm: this lane's FSM_R2 bank register
%define %%FSM_R3      %4      ;; [in/out] xmm: this lane's FSM_R3 bank register
%define %%LFSR_A_LDQ  %5      ;; [in/out] xmm: this lane's LFSR_A_LDQ bank register
%define %%LFSR_A_HDQ  %6      ;; [in/out] xmm: this lane's LFSR_A_HDQ bank register
%define %%LFSR_B_LDQ  %7      ;; [in/out] xmm: this lane's LFSR_B_LDQ bank register
%define %%LFSR_B_HDQ  %8      ;; [in/out] xmm: this lane's LFSR_B_HDQ bank register
%define %%KEY_GP      %9      ;; [clobbered] gp: key pointer
%define %%LOOP_CNT_GP %10     ;; [clobbered] gp: feedback-round loop counter
%define %%MASK_FB_K   %11     ;; [clobbered] k register: LFSR feedback-enable mask (all-ones)
%define %%T0          %12     ;; [clobbered] xmm scratch
%define %%T1          %13     ;; [clobbered] xmm scratch
%define %%T2          %14     ;; [clobbered] xmm scratch
%define %%T3          %15     ;; [clobbered] xmm scratch
%define %%T4          %16     ;; [clobbered] xmm scratch: key-halves XOR scratch

        ;; --- Load key pointer + IV from this lane's OOO slots ----------------
        mov     %%KEY_GP, [p_state + _snow5g_args_keys + %%LANE*8]

        ;; --- INIT_STATE (single lane) ---------------------------------------
        vpxord          %%FSM_R1, %%FSM_R1, %%FSM_R1
        vmovdqa32       %%FSM_R2, %%FSM_R1
        vmovdqa32       %%FSM_R3, %%FSM_R1
        vmovdqa32       %%LFSR_B_LDQ, %%FSM_R1                     ;; LFSR_B_LDQ = 0
        vmovdqu32       %%LFSR_A_LDQ, [p_state + _snow5g_args_IV + %%LANE*16]  ;; LFSR_A_LDQ = IV
        vmovdqu32       %%LFSR_A_HDQ, [%%KEY_GP + 0]                ;; LFSR_A_HDQ = key[0:16]
        vmovdqu32       %%LFSR_B_HDQ, [%%KEY_GP + 16]               ;; LFSR_B_HDQ = key[16:32]

        ;; --- 15 feedback init rounds (MASK_FB_K = all-ones enables LFSR feedback) ---
        kxnord          %%MASK_FB_K, %%MASK_FB_K, %%MASK_FB_K
        mov             DWORD(%%LOOP_CNT_GP), 15
align_loop
%%init_lane_loop_ %+ %%LANE:
        NCA4_INIT_ROUND_X1 %%FSM_R1, %%FSM_R2, %%FSM_R3, %%LFSR_A_LDQ, %%LFSR_A_HDQ, %%LFSR_B_LDQ, %%LFSR_B_HDQ, \
                %%T0, %%T1, %%T2, %%T3, %%MASK_FB_K
        dec     DWORD(%%LOOP_CNT_GP)
        jnz     %%init_lane_loop_ %+ %%LANE

        ;; %%FSM_R1 ^= key[0:16]; 16th round; %%FSM_R1 ^= key[16:32]
        vmovdqu32       %%T4, [%%KEY_GP + 0]
        vpxord          %%FSM_R1, %%FSM_R1, %%T4
        NCA4_INIT_ROUND_X1 %%FSM_R1, %%FSM_R2, %%FSM_R3, %%LFSR_A_LDQ, %%LFSR_A_HDQ, %%LFSR_B_LDQ, %%LFSR_B_HDQ, \
                %%T0, %%T1, %%T2, %%T3, %%MASK_FB_K
        vmovdqu32       %%T4, [%%KEY_GP + 16]
        vpxord          %%FSM_R1, %%FSM_R1, %%T4

        ;; --- 3 no-feedback rounds: extract keystream -> HQP (H, Q, P) -------
%assign %%hi 0
%rep 3
        vpaddw          %%T0, %%LFSR_B_HDQ, %%FSM_R1               ;; keystream = LFSR_B_HDQ + FSM_R1
        vpxord          %%T0, %%T0, %%FSM_R2              ;;            XOR FSM_R2
        vmovdqu32       [p_state + _snow5g_nca4_hqp + %%LANE*NCA4_HQP_SIZE + %%hi], %%T0
        SNOW5G_FSM_CLOCK_2 %%FSM_R1, %%FSM_R2, %%FSM_R3, %%LFSR_A_HDQ, %%T0, %%T1
        SNOW5G_LFSR_UPDATE %%LFSR_A_LDQ, %%LFSR_A_HDQ, %%LFSR_B_LDQ, %%LFSR_B_HDQ, \
                %%T2, %%T3, none, none, %%T0, %%T1
%assign %%hi %%hi+16
%endrep
%endmacro

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;
;; Load one lane's SNOW5G state from OOO into the given lane-bank XMM registers.
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;
%macro NCA4_STATE_LOAD_X1 9
%define %%OOO         %1      ;; [in] GP reg: OOO base pointer
%define %%LANE        %2      ;; [in] immediate: 0 or 1
%define %%FSM_R1      %3      ;; [out] xmm: this lane's FSM_R1 bank register
%define %%FSM_R2      %4      ;; [out] xmm: this lane's FSM_R2 bank register
%define %%FSM_R3      %5      ;; [out] xmm: this lane's FSM_R3 bank register
%define %%LFSR_A_LDQ  %6      ;; [out] xmm: this lane's LFSR_A_LDQ bank register
%define %%LFSR_A_HDQ  %7      ;; [out] xmm: this lane's LFSR_A_HDQ bank register
%define %%LFSR_B_LDQ  %8      ;; [out] xmm: this lane's LFSR_B_LDQ bank register
%define %%LFSR_B_HDQ  %9      ;; [out] xmm: this lane's LFSR_B_HDQ bank register

        vmovdqu64       %%FSM_R1, [%%OOO + _snow5g_args_FSM_1 + %%LANE*16]
        vmovdqu64       %%FSM_R2, [%%OOO + _snow5g_args_FSM_2 + %%LANE*16]
        vmovdqu64       %%FSM_R3, [%%OOO + _snow5g_args_FSM_3 + %%LANE*16]
        vmovdqu64       %%LFSR_A_LDQ, [%%OOO + _snow5g_args_LFSRA_LO + %%LANE*16]
        vmovdqu64       %%LFSR_A_HDQ, [%%OOO + _snow5g_args_LFSRA_HI + %%LANE*16]
        vmovdqu64       %%LFSR_B_LDQ, [%%OOO + _snow5g_args_LFSRB_LO + %%LANE*16]
        vmovdqu64       %%LFSR_B_HDQ, [%%OOO + _snow5g_args_LFSRB_HI + %%LANE*16]
%endmacro

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;
;; Save one lane's SNOW5G state from XMM registers back to OOO.
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;
%macro NCA4_STATE_SAVE_X1 9
%define %%OOO         %1      ;; [in] GP reg: OOO base pointer
%define %%LANE        %2      ;; [in] immediate: 0 or 1
%define %%FSM_R1      %3      ;; [in] xmm: this lane's FSM_R1 bank register
%define %%FSM_R2      %4      ;; [in] xmm: this lane's FSM_R2 bank register
%define %%FSM_R3      %5      ;; [in] xmm: this lane's FSM_R3 bank register
%define %%LFSR_A_LDQ  %6      ;; [in] xmm: this lane's LFSR_A_LDQ bank register
%define %%LFSR_A_HDQ  %7      ;; [in] xmm: this lane's LFSR_A_HDQ bank register
%define %%LFSR_B_LDQ  %8      ;; [in] xmm: this lane's LFSR_B_LDQ bank register
%define %%LFSR_B_HDQ  %9      ;; [in] xmm: this lane's LFSR_B_HDQ bank register

        vmovdqu64       [%%OOO + _snow5g_args_FSM_1 + %%LANE*16],    %%FSM_R1
        vmovdqu64       [%%OOO + _snow5g_args_FSM_2 + %%LANE*16],    %%FSM_R2
        vmovdqu64       [%%OOO + _snow5g_args_FSM_3 + %%LANE*16],    %%FSM_R3
        vmovdqu64       [%%OOO + _snow5g_args_LFSRA_LO + %%LANE*16], %%LFSR_A_LDQ
        vmovdqu64       [%%OOO + _snow5g_args_LFSRA_HI + %%LANE*16], %%LFSR_A_HDQ
        vmovdqu64       [%%OOO + _snow5g_args_LFSRB_LO + %%LANE*16], %%LFSR_B_LDQ
        vmovdqu64       [%%OOO + _snow5g_args_LFSRB_HI + %%LANE*16], %%LFSR_B_HDQ
%endmacro

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;
;; SPLIT: Unpack a packed lane-pair YMM state (both lanes) into an independent
;; XMM register set for lane 1 (lane 0 already occupies the low half of each
;; packed register, so it needs no extraction).
;; Pre:  %%PAIR_* hold both lanes (low half = lane 0, high half = lane 1).
;; Post: %%FSM_R1/%%FSM_R2/%%FSM_R3/%%LFSR_A_LDQ/%%LFSR_A_HDQ/%%LFSR_B_LDQ/%%LFSR_B_HDQ
;;       hold lane 1's state (extracted high halves); %%PAIR_* are unchanged.
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;
%macro NCA4_STATE_SPLIT_X2 14
%define %%FSM_R1      %1      ;; [out] xmm: lane-1 FSM_R1 bank register
%define %%FSM_R2      %2      ;; [out] xmm: lane-1 FSM_R2 bank register
%define %%FSM_R3      %3      ;; [out] xmm: lane-1 FSM_R3 bank register
%define %%LFSR_A_LDQ  %4      ;; [out] xmm: lane-1 LFSR_A_LDQ bank register
%define %%LFSR_A_HDQ  %5      ;; [out] xmm: lane-1 LFSR_A_HDQ bank register
%define %%LFSR_B_LDQ  %6      ;; [out] xmm: lane-1 LFSR_B_LDQ bank register
%define %%LFSR_B_HDQ  %7      ;; [out] xmm: lane-1 LFSR_B_HDQ bank register
%define %%PAIR_R1  %8   ;; [in] ymm: packed lane-pair FSM_R1
%define %%PAIR_R2  %9   ;; [in] ymm: packed lane-pair FSM_R2
%define %%PAIR_R3  %10  ;; [in] ymm: packed lane-pair FSM_R3
%define %%PAIR_LA  %11  ;; [in] ymm: packed lane-pair LFSR_A_LDQ
%define %%PAIR_LB  %12  ;; [in] ymm: packed lane-pair LFSR_A_HDQ
%define %%PAIR_LC  %13  ;; [in] ymm: packed lane-pair LFSR_B_LDQ
%define %%PAIR_LD  %14  ;; [in] ymm: packed lane-pair LFSR_B_HDQ
        ;; Lane-1 destinations may require EVEX vextracti32x4 rather than vextracti128.
        vextracti32x4   %%FSM_R1, %%PAIR_R1, 1
        vextracti32x4   %%FSM_R2, %%PAIR_R2, 1
        vextracti32x4   %%FSM_R3, %%PAIR_R3, 1
        vextracti32x4   %%LFSR_A_LDQ, %%PAIR_LA, 1
        vextracti32x4   %%LFSR_A_HDQ, %%PAIR_LB, 1
        vextracti32x4   %%LFSR_B_LDQ, %%PAIR_LC, 1
        vextracti32x4   %%LFSR_B_HDQ, %%PAIR_LD, 1
%endmacro

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;
;; MERGE: pack an independent XMM lane-1 register set into the high half of a
;; packed lane-pair YMM state. Inverse of NCA4_STATE_SPLIT_X2. Lane 0 already
;; occupies the low half of each %%PAIR_* register, so only lane 1 is inserted.
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
%macro NCA4_STATE_MERGE_X2 14
%define %%FSM_R1      %1      ;; [in] xmm: lane-1 FSM_R1 bank register
%define %%FSM_R2      %2      ;; [in] xmm: lane-1 FSM_R2 bank register
%define %%FSM_R3      %3      ;; [in] xmm: lane-1 FSM_R3 bank register
%define %%LFSR_A_LDQ  %4      ;; [in] xmm: lane-1 LFSR_A_LDQ bank register
%define %%LFSR_A_HDQ  %5      ;; [in] xmm: lane-1 LFSR_A_HDQ bank register
%define %%LFSR_B_LDQ  %6      ;; [in] xmm: lane-1 LFSR_B_LDQ bank register
%define %%LFSR_B_HDQ  %7      ;; [in] xmm: lane-1 LFSR_B_HDQ bank register
%define %%PAIR_R1  %8   ;; [in/out] ymm: packed lane-pair FSM_R1
%define %%PAIR_R2  %9   ;; [in/out] ymm: packed lane-pair FSM_R2
%define %%PAIR_R3  %10  ;; [in/out] ymm: packed lane-pair FSM_R3
%define %%PAIR_LA  %11  ;; [in/out] ymm: packed lane-pair LFSR_A_LDQ
%define %%PAIR_LB  %12  ;; [in/out] ymm: packed lane-pair LFSR_A_HDQ
%define %%PAIR_LC  %13  ;; [in/out] ymm: packed lane-pair LFSR_B_LDQ
%define %%PAIR_LD  %14  ;; [in/out] ymm: packed lane-pair LFSR_B_HDQ
        vinserti32x4    %%PAIR_R1, %%PAIR_R1, %%FSM_R1, 1
        vinserti32x4    %%PAIR_R2, %%PAIR_R2, %%FSM_R2, 1
        vinserti32x4    %%PAIR_R3, %%PAIR_R3, %%FSM_R3, 1
        vinserti32x4    %%PAIR_LA, %%PAIR_LA, %%LFSR_A_LDQ, 1
        vinserti32x4    %%PAIR_LB, %%PAIR_LB, %%LFSR_A_HDQ, 1
        vinserti32x4    %%PAIR_LC, %%PAIR_LC, %%LFSR_B_LDQ, 1
        vinserti32x4    %%PAIR_LD, %%PAIR_LD, %%LFSR_B_HDQ, 1
%endmacro

%macro NCA4_CLEAR_LANE 1
%define %%LANE %1 ;; [in] immediate: lane index (0 or 1)
%ifdef SAFE_DATA
        vpxorq          xmm0, xmm0, xmm0
        vmovdqu64       [p_state + _snow5g_args_IV + %%LANE*16], xmm0
        vmovdqu64       [p_state + _snow5g_args_LFSRA_LO + %%LANE*16], xmm0
        vmovdqu64       [p_state + _snow5g_args_LFSRA_HI + %%LANE*16], xmm0
        vmovdqu64       [p_state + _snow5g_args_LFSRB_LO + %%LANE*16], xmm0
        vmovdqu64       [p_state + _snow5g_args_LFSRB_HI + %%LANE*16], xmm0
        vmovdqu64       [p_state + _snow5g_args_FSM_1 + %%LANE*16], xmm0
        vmovdqu64       [p_state + _snow5g_args_FSM_2 + %%LANE*16], xmm0
        vmovdqu64       [p_state + _snow5g_args_FSM_3 + %%LANE*16], xmm0
        vmovdqu64       [p_state + _snow5g_nca4_hqp + %%LANE*NCA4_HQP_SIZE], xmm0
        vmovdqu64       [p_state + _snow5g_nca4_hqp + %%LANE*NCA4_HQP_SIZE + 16], xmm0
        vmovdqu64       [p_state + _snow5g_nca4_hqp + %%LANE*NCA4_HQP_SIZE + 32], xmm0
        vmovdqu64       [p_state + _snow5g_nca4_polyval_acc + %%LANE*16], xmm0
        vmovdqu64       [p_state + _snow5g_nca4_digest + %%LANE*16], xmm0
%assign %%e 0
%rep 16
        vmovdqu64       [p_state + _snow5g_nca4_hkp + %%e*32 + %%LANE*16], xmm0
%assign %%e (%%e + 1)
%endrep
        vmovq   [p_state + _snow5g_args_in + %%LANE*8], xmm0
        vmovq   [p_state + _snow5g_args_out + %%LANE*8], xmm0
        vmovq   [p_state + _snow5g_args_keys + %%LANE*8], xmm0
        vmovq   [p_state + _snow5g_nca4_aad_len + %%LANE*8], xmm0
        vmovq   [p_state + _snow5g_nca4_msg_len + %%LANE*8], xmm0
        vmovq   [p_state + _snow5g_nca4_bytes_processed + %%LANE*8], xmm0
%endif
%endmacro

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Complete one lane: cipher all remaining bytes, then produce and copy the tag.
;; Encrypt streams the new output into the persisted accumulator; decrypt
;; reloads the digest that the lane init persisted in OOO.
;; p_state = OOO base.  Uses the cipher helper's fixed GP and SIMD registers.
;; Additional clobbers: zmm5, zmm8-9 (NCA4_X1_TAIL_CT carries the encrypt tail ciphertext).
;; The byte-absorb helper's fixed register contract also applies.
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
%macro NCA4_RUN_CIPHER_X1 22
%define %%LANE  %1            ;; [in] immediate: lane index (0 or 1)
%define %%DIR   %2            ;; [in] ENCRYPT or DECRYPT
%define %%OFF_GP      %3      ;; [clobbered] gp: byte offset within message
%define %%REM_GP      %4      ;; [clobbered] gp: remaining-bytes / full-rounds / mask-build scratch
%define %%START_OFF_GP %5     ;; [clobbered] gp: start offset, reused as msg_len at finalize
%define %%TAIL_GP     %6      ;; [clobbered] gp: tail bytes / tag-length-mask scratch
%define %%FOLD_PTR_GP %7      ;; [clobbered] gp: message pointer, reused as aad_len at finalize
%define %%FOLD_LEN_GP %8      ;; [clobbered] gp: bytes folded this call; must not be rax (helper pointer register)
%define %%MASK_CIPHER_K %9    ;; [clobbered] k register: tag byte mask (NCA4_COPY_TAG)
%define %%T0          %10     ;; [clobbered] xmm scratch
%define %%T1          %11     ;; [clobbered] xmm scratch (reused as Q key at finalize)
%define %%T2          %12     ;; [clobbered] xmm scratch (reused as P key at finalize)
%define %%T3          %13     ;; [clobbered] xmm scratch
%define %%ACC         %14     ;; [clobbered] xmm: POLYVAL accumulator
%define %%FIN0        %15     ;; [clobbered] xmm: POLYVAL finalize scratch
%define %%FIN1        %16     ;; [clobbered] xmm: POLYVAL finalize scratch
%define %%FIN2        %17     ;; [clobbered] xmm: POLYVAL finalize scratch
%define %%FIN3        %18     ;; [clobbered] xmm: POLYVAL finalize scratch
%define %%FIN4        %19     ;; [clobbered] xmm: POLYVAL finalize scratch
%define %%FIN5        %20     ;; [clobbered] xmm: POLYVAL finalize scratch
%define %%TAIL_CT     %21     ;; [out] xmm: zero-padded tail ciphertext (must be NCA4_X1_TAIL_CT)
%define %%HASH_SRC    %22     ;; [in] token INPUT or OUTPUT (see NCA4_CHECK_HASH_SRC): absorb the bytes read
                                ;; from src BEFORE the cipher, which may overwrite them in place (INPUT), or the
                                ;; bytes written to dst after it (OUTPUT)
        NCA4_CHECK_HASH_SRC %%HASH_SRC

%ifnidni %%TAIL_CT, NCA4_X1_TAIL_CT
%error "NCA4_RUN_CIPHER_X1: tail ciphertext register must be NCA4_X1_TAIL_CT"
%endif

%ifidn %%HASH_SRC, INPUT
        ;; Source-side hash: absorb all remaining bytes (full blocks and a zero-padded
        ;; tail) from the source before the cipher can overwrite them (src == dst).
        mov     %%FOLD_LEN_GP, [p_state + _snow5g_nca4_msg_len + %%LANE*8]
        mov     %%FOLD_PTR_GP, [p_state + _snow5g_nca4_bytes_processed + %%LANE*8]
        sub     %%FOLD_LEN_GP, %%FOLD_PTR_GP
        add     %%FOLD_PTR_GP, [p_state + _snow5g_args_in + %%LANE*8]
        NCA4_STREAM_ABSORB_LANE %%LANE, %%FOLD_PTR_GP, %%FOLD_LEN_GP, \
                %%ACC, NCA4_ABSORB_HK1, NCA4_ABSORB_KK1, %%T0
%endif
        lea     %%FOLD_PTR_GP, [p_state + %%LANE*8]
        lea     %%START_OFF_GP, [p_state + %%LANE*16]
        call    nca4_cipher_lane_x1_vaes_avx512
        cmp     %%OFF_GP, %%START_OFF_GP
        je      %%cipher_x1_done_ %+ %%LANE

%ifidn %%HASH_SRC, OUTPUT
%ifidn %%DIR, ENCRYPT
        ;; Stream-fold the ciphertext produced THIS call into the persisted acc
        ;; (keeps "acc hashed up to bytes_processed" so finalize needs no rehash).
        ;; Full blocks go through the helper; a partial tail block is folded from
        ;; %%TAIL_CT (kept by nca4_cipher_lane_x1, not clobbered by the helper) instead of
        ;; being reloaded from the masked store that just wrote it.
        mov     %%FOLD_PTR_GP, [p_state + _snow5g_args_out + %%LANE*8]
        add     %%FOLD_PTR_GP, %%START_OFF_GP                ;; &output[start_off]
        mov     %%FOLD_LEN_GP, %%OFF_GP
        sub     %%FOLD_LEN_GP, %%START_OFF_GP                ;; bytes ciphered this call
        and     %%FOLD_LEN_GP, -16                           ;; full blocks only
        NCA4_STREAM_ABSORB_LANE %%LANE, %%FOLD_PTR_GP, %%FOLD_LEN_GP, \
                %%ACC, NCA4_ABSORB_HK1, NCA4_ABSORB_KK1, %%T0
        mov     %%FOLD_PTR_GP, %%OFF_GP
        sub     %%FOLD_PTR_GP, %%START_OFF_GP
        test    DWORD(%%FOLD_PTR_GP), 15                     ;; partial tail block?
        jz      %%no_tail_fold_ %+ %%LANE
        vmovdqu64       %%ACC, [p_state + _snow5g_nca4_polyval_acc + %%LANE*16]
        vmovdqu64       NCA4_ABSORB_HK1, [p_state + _snow5g_nca4_hqp + %%LANE*NCA4_HQP_SIZE]
        HASHKEY_K_PRECOMPUTE NCA4_ABSORB_KK1, NCA4_ABSORB_HK1, %%T0
        vpxorq          %%ACC, %%ACC, %%TAIL_CT
        HASH_MUL2       %%ACC, NCA4_ABSORB_HK1, NCA4_ABSORB_KK1, %%T0, %%T1, %%T2, %%T3
        vmovdqu64       [p_state + _snow5g_nca4_polyval_acc + %%LANE*16], %%ACC
align_label
%%no_tail_fold_ %+ %%LANE:
%endif
%endif

align_label
%%cipher_x1_done_ %+ %%LANE:
        ;; All bytes ciphered - finalize tag.
%ifidn %%DIR, ENCRYPT
        ;; ENCRYPT: full message already streamed into the persisted acc - finalize only.
        vmovdqu64       %%ACC, [p_state + _snow5g_nca4_polyval_acc + %%LANE*16]
        vmovdqu64       %%T1, [p_state + _snow5g_nca4_hqp + %%LANE*NCA4_HQP_SIZE + 16]
        vmovdqu64       %%T2, [p_state + _snow5g_nca4_hqp + %%LANE*NCA4_HQP_SIZE + 32]
        mov     %%FOLD_PTR_GP, [p_state + _snow5g_nca4_aad_len + %%LANE*8]
        mov     %%START_OFF_GP, [p_state + _snow5g_nca4_msg_len + %%LANE*8]
        NCA4_POLYVAL_FINALIZE_LANE %%ACC, %%T1, %%T2, \
                %%FIN0, %%FIN1, %%FIN2, %%FIN3, %%FIN4, %%FIN5, %%FOLD_PTR_GP, %%START_OFF_GP
        vmovdqa64       [rsp + _digest_nca4 + %%LANE*16], %%ACC
        NCA4_COPY_TAG %%LANE, %%T0, %%REM_GP, %%OFF_GP, %%TAIL_GP, %%MASK_CIPHER_K, \
                [rsp + _digest_nca4 + %%LANE*16]
%else
        ;; DECRYPT: the persisted digest is the tag.
        NCA4_COPY_TAG %%LANE, %%T0, %%REM_GP, %%OFF_GP, %%TAIL_GP, %%MASK_CIPHER_K, \
                [p_state + _snow5g_nca4_digest + %%LANE*16]
%endif
%endmacro


;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Load SNOW5G LFSR/FSM state for BOTH lanes from OOO base into L01 YMM regs.
;; Each 32 B OOO field is loaded as two 16 B halves (lane 0 | lane 1); see the
;; store-forwarding note in the body before changing this to one ymm load.
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
%macro STATE_LOAD_NCA4_FROM_OOO 8
%define %%STATE_OOO     %1      ;; [in] GP reg: SNOW5G OOO base pointer
%define %%FSM_R1        %2      ;; [out] ymm: packed lane-pair FSM_R1
%define %%FSM_R2        %3      ;; [out] ymm: packed lane-pair FSM_R2
%define %%FSM_R3        %4      ;; [out] ymm: packed lane-pair FSM_R3
%define %%LFSR_A_LDQ    %5      ;; [out] ymm: packed lane-pair LFSR_A_LDQ
%define %%LFSR_A_HDQ    %6      ;; [out] ymm: packed lane-pair LFSR_A_HDQ
%define %%LFSR_B_LDQ    %7      ;; [out] ymm: packed lane-pair LFSR_B_LDQ
%define %%LFSR_B_HDQ    %8      ;; [out] ymm: packed lane-pair LFSR_B_HDQ
        ;; Each 32B field holds (lane0 | lane1).  On the one-fresh-lane path the
        ;; two halves are saved by separate 16B stores; loading the halves and
        ;; reassembling via vinserti32x4 avoids a store-forwarding stall.
        vmovdqu64       XWORD(%%FSM_R1),     [%%STATE_OOO + _snow5g_args_FSM_1]
        vinserti32x4    %%FSM_R1, %%FSM_R1, [%%STATE_OOO + _snow5g_args_FSM_1 + 16], 1
        vmovdqu64       XWORD(%%FSM_R2),     [%%STATE_OOO + _snow5g_args_FSM_2]
        vinserti32x4    %%FSM_R2, %%FSM_R2, [%%STATE_OOO + _snow5g_args_FSM_2 + 16], 1
        vmovdqu64       XWORD(%%FSM_R3),     [%%STATE_OOO + _snow5g_args_FSM_3]
        vinserti32x4    %%FSM_R3, %%FSM_R3, [%%STATE_OOO + _snow5g_args_FSM_3 + 16], 1
        vmovdqu64       XWORD(%%LFSR_A_LDQ), [%%STATE_OOO + _snow5g_args_LFSRA_LO]
        vinserti32x4    %%LFSR_A_LDQ, %%LFSR_A_LDQ, [%%STATE_OOO + _snow5g_args_LFSRA_LO + 16], 1
        vmovdqu64       XWORD(%%LFSR_A_HDQ), [%%STATE_OOO + _snow5g_args_LFSRA_HI]
        vinserti32x4    %%LFSR_A_HDQ, %%LFSR_A_HDQ, [%%STATE_OOO + _snow5g_args_LFSRA_HI + 16], 1
        vmovdqu64       XWORD(%%LFSR_B_LDQ), [%%STATE_OOO + _snow5g_args_LFSRB_LO]
        vinserti32x4    %%LFSR_B_LDQ, %%LFSR_B_LDQ, [%%STATE_OOO + _snow5g_args_LFSRB_LO + 16], 1
        vmovdqu64       XWORD(%%LFSR_B_HDQ), [%%STATE_OOO + _snow5g_args_LFSRB_HI]
        vinserti32x4    %%LFSR_B_HDQ, %%LFSR_B_HDQ, [%%STATE_OOO + _snow5g_args_LFSRB_HI + 16], 1
%endmacro

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Run SNOW5G init + HQP generation for BOTH lanes in one 2-lane pass.  Reads
;; keys/IVs from OOO, writes HQP + 7 state fields back to OOO, leaves post-init
;; state in L01.  Pre: both lanes' key/IV slots populated; p_state loaded.
;; Additional clobbers: rax, r10, r11.
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
%macro NCA4_INIT_BOTH_LANES 14
%define %%FSM_R1        %1      ;; [out] ymm: packed lane-pair FSM_R1
%define %%FSM_R2        %2      ;; [out] ymm: packed lane-pair FSM_R2
%define %%FSM_R3        %3      ;; [out] ymm: packed lane-pair FSM_R3
%define %%LFSR_A_LDQ    %4      ;; [out] ymm: packed lane-pair LFSR_A_LDQ
%define %%LFSR_A_HDQ    %5      ;; [out] ymm: packed lane-pair LFSR_A_HDQ
%define %%LFSR_B_LDQ    %6      ;; [out] ymm: packed lane-pair LFSR_B_LDQ
%define %%LFSR_B_HDQ    %7      ;; [out] ymm: packed lane-pair LFSR_B_HDQ
%define %%TEMP0         %8      ;; [clobbered] ymm scratch
%define %%TEMP1         %9      ;; [clobbered] ymm scratch
%define %%TEMP2         %10     ;; [clobbered] ymm scratch
%define %%TEMP3         %11     ;; [clobbered] ymm scratch
%define %%COUNTER_GP    %12     ;; [clobbered] gp: byte offset counter
%define %%MASK_K1       %13     ;; [clobbered] k register
%define %%MASK_K2       %14     ;; [clobbered] k register
        ;; 2-lane init + 3 HQP rounds reading keys/IV from OOO, writing HQP to
        ;; OOO.  STATE_OUT=0 keeps state in L01 (persisted by the stores below).
        lea     rax, [p_state + _snow5g_args_keys]
        SNOW5G_GENERATE_HQP_X2 rax, {p_state + _snow5g_args_IV}, \
                {p_state + _snow5g_nca4_hqp}, 0, _keystream_nca4, \
                %%FSM_R1, %%FSM_R2, %%FSM_R3, \
                %%LFSR_A_LDQ, %%LFSR_A_HDQ, %%LFSR_B_LDQ, %%LFSR_B_HDQ, \
                %%TEMP0, %%TEMP1, %%TEMP2, %%TEMP3, %%COUNTER_GP, %%MASK_K1, %%MASK_K2

        ;; Persist 2-lane state to OOO (one aligned ymm store per 32B field);
        ;; each 32B store forwards to the 16B half loads in STATE_LOAD_NCA4_FROM_OOO.
        vmovdqa64 [p_state + _snow5g_args_FSM_1   ], %%FSM_R1
        vmovdqa64 [p_state + _snow5g_args_FSM_2   ], %%FSM_R2
        vmovdqa64 [p_state + _snow5g_args_FSM_3   ], %%FSM_R3
        vmovdqa64 [p_state + _snow5g_args_LFSRA_LO], %%LFSR_A_LDQ
        vmovdqa64 [p_state + _snow5g_args_LFSRA_HI], %%LFSR_A_HDQ
        vmovdqa64 [p_state + _snow5g_args_LFSRB_LO], %%LFSR_B_LDQ
        vmovdqa64 [p_state + _snow5g_args_LFSRB_HI], %%LFSR_B_HDQ
%endmacro

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;
;; Stream-absorb ciphertext bytes into a lane's persisted POLYVAL accumulator
;; (encrypt) - for bytes ciphered outside the fused joint loop.
;; %%LEN bytes: N full blocks + optional zero-padded tail; %%PTR = first block.
;; Folded by the zmm byte-absorb helper (4 blocks per reduction from 128B).
;; Avoids the carried lane's per-lane bank registers, so safe before state save.
;; The byte-absorb helper's fixed register contract also applies.
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
%macro NCA4_STREAM_ABSORB_LANE 7
%define %%LANE  %1      ;; [in] immediate: 0 or 1
%define %%PTR   %2      ;; [in/clobbered] gp: ciphertext pointer
%define %%LEN   %3      ;; [in/clobbered] gp: any byte length; trailing partial block is zero-padded
%define %%ACC   %4      ;; [clobbered] xmm: running POLYVAL accumulator (must be NCA4_ABSORB_ACC)
%define %%HK1   %5      ;; [clobbered] xmm: HK^1 (must be NCA4_ABSORB_HK1)
%define %%KK1   %6      ;; [clobbered] xmm: KK^1 (must be NCA4_ABSORB_KK1)
%define %%T0    %7      ;; [clobbered] xmm scratch
        NCA4_CHECK_ABSORB_REGS %%ACC, %%HK1, %%KK1
        test    %%LEN, %%LEN
        jz      %%stream_absorb_skip
        vmovdqu64       %%ACC, [p_state + _snow5g_nca4_polyval_acc + %%LANE*16]
        vmovdqu64       %%HK1, [p_state + _snow5g_nca4_hqp + %%LANE*NCA4_HQP_SIZE]
        HASHKEY_K_PRECOMPUTE %%KK1, %%HK1, %%T0        ;; HK1=HK^1, KK1=KK^1

        mov     NCA4_ABSORB_PTR, %%PTR
        mov     NCA4_ABSORB_LEN, %%LEN
        ;; absorb helper: ptr=rax, len=rbx, acc=xmm6, HK^1=xmm9, KK^1=xmm8
        call    nca4_polyval_absorb_bytes_vaes_avx512
        vmovdqu64       [p_state + _snow5g_nca4_polyval_acc + %%LANE*16], %%ACC
align_label
%%stream_absorb_skip:
%endmacro

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;
;; Build HK^8..HK^1 + KK^8..KK^1 and store them in the OOO packed key table for the
;; joint chunk loop.  With ymm registers both lanes are built at once (%%LOFF 0);
;; with xmm registers one lane is built and %%LOFF = 16 * lane.
;; HK^2..HK^8 come from a serial HASH_MUL2 chain on HK^1.
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
%macro NCA4_BUILD_HK8 12
%define %%LOFF    %1  ;; [in] immediate: table byte offset of the lane half (0 or 16)
%define %%HK1     %2  ;; [in] xmm/ymm: HK^1 (preserved)
%define %%KK1     %3  ;; [in] xmm/ymm: KK^1 (preserved)
%define %%HKN     %4  ;; [clobbered] xmm/ymm: rolling HK^n
%define %%T0      %5  ;; [clobbered] xmm/ymm: HASH_MUL2 scratch
%define %%T1      %6  ;; [clobbered] xmm/ymm: HASH_MUL2 scratch
%define %%T2      %7  ;; [clobbered] xmm/ymm: HASH_MUL2 scratch
%define %%T3      %8  ;; [clobbered] xmm/ymm: HASH_MUL2 scratch
%define %%KKPROD  %9  ;; [clobbered] xmm/ymm: KK^k clmul product scratch
%define %%KKSHUF  %10 ;; [clobbered] xmm/ymm: KK^k pshufd scratch
%define %%PTR     %11 ;; [clobbered] gp: table entry pointer
%define %%CNT     %12 ;; [clobbered] gp: loop counter
        vmovdqu64       [p_state + _snow5g_nca4_hkp + 7*32 + %%LOFF], %%HK1
        vmovdqu64       [p_state + _snow5g_nca4_hkp + NCA4_HKP_KK + 7*32 + %%LOFF], %%KK1
        vmovdqa64       %%HKN, %%HK1
        lea     %%PTR, [p_state + _snow5g_nca4_hkp + 6*32 + %%LOFF]
        mov     DWORD(%%CNT), 7
align_loop
%%hk8_loop:
        HASH_MUL2       %%HKN, %%HK1, %%KK1, %%T0, %%T1, %%T2, %%T3
        vmovdqu64       [%%PTR], %%HKN
        HASHKEY_K_PRECOMPUTE %%KKPROD, %%HKN, %%KKSHUF
        vmovdqu64       [%%PTR + NCA4_HKP_KK], %%KKPROD
        sub     %%PTR, 32
        dec     DWORD(%%CNT)
        jnz     %%hk8_loop
%endmacro

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Multiply a packed [lane 0 | lane 1] block by one packed key power and add the
;; unreduced products to the running sums (same 4-CLMUL KK formulation as
;; HASH_4_OR_8).  The key entry is at [%%KPTR + %%KOFF] (KK at + NCA4_HKP_KK);
;; base-only addressing keeps the CLMUL load micro-fused.
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
%macro NCA4_POLYVAL_ROUND_X2 9
%define %%DATA    %1  ;; [in] ymm: packed [lane 0 | lane 1] block
%define %%KPTR    %2  ;; [in] gp: key table pointer (OOO packed table + 64 B per iteration)
%define %%KOFF    %3  ;; [in] immediate: byte offset of the entry from the pointer
%define %%LO      %4  ;; [in/out] ymm: unreduced low sum
%define %%HI      %5  ;; [in/out] ymm: unreduced high sum
%define %%P0      %6  ;; [clobbered] ymm: product
%define %%P1      %7  ;; [clobbered] ymm: product
%define %%P2      %8  ;; [clobbered] ymm: product
%define %%P3      %9  ;; [clobbered] ymm: product
        vpclmulqdq      %%P0, %%DATA, [%%KPTR + NCA4_HKP_KK + %%KOFF], 0x00
        vpclmulqdq      %%P1, %%DATA, [%%KPTR + NCA4_HKP_KK + %%KOFF], 0x10
        vpclmulqdq      %%P2, %%DATA, [%%KPTR + %%KOFF], 0x01
        vpclmulqdq      %%P3, %%DATA, [%%KPTR + %%KOFF], 0x11
        vpternlogq      %%LO, %%P2, %%P0, 0x96
        vpternlogq      %%HI, %%P3, %%P1, 0x96
%endmacro

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Reduce the unreduced packed sums of NCA4_POLYVAL_ROUND_X2 to the accumulator.
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
%macro NCA4_POLYVAL_REDUCE_X2 4
%define %%ACC     %1  ;; [out] ymm: reduced packed accumulator
%define %%LO      %2  ;; [in] ymm: unreduced low sum
%define %%HI      %3  ;; [in] ymm: unreduced high sum
%define %%TMP     %4  ;; [clobbered] ymm: scratch
        vpclmulqdq      %%ACC, %%LO, [rel polyval_poly_avx512], 0x10
        vpshufd         %%TMP, %%LO, 01001110b
        vpternlogq      %%ACC, %%HI, %%TMP, 0x96
%endmacro

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Fused 2-lane cipher + hash for N full 16B blocks (any N, 0 included).  Each
;; 8-block chunk is ciphered and hashed in one pass: the ciphertext of round r stays
;; in a packed ymm [lane 0 | lane 1] and is multiplied by the packed key power of
;; round r (OOO table entry r), so ciphertext is never reloaded.  Products are summed
;; unreduced and reduced once per chunk; each ymm half is its own lane, so no
;; horizontal fold.  The chunk is a loop of 4 iterations of 2 rounds:
;;   even round r:   hashed during the odd round that follows it (1-round lag),
;;                   with the accumulator added to it (ACC is zeroed after first use)
;;   odd round r+1:  hashed right after its own LFSR update, at the end of the body
;; so every round is hashed exactly once and the last odd round needs no tail slot.
;; Invariant: this macro only runs a chunk when min(remaining full blocks) >= 8 for
;; both lanes, so both lanes have msg_len >= NCA4_JOINT_MIN_BYTES; their key table
;; halves were built at bring-up (NCA4_INIT_BOTH_LANES / NCA4_INIT_OVERLAP_CIPHER).
;; msg_len is fixed and bytes_processed only grows, so this holds for carried lanes.
;; COUNTER must be a multiple of 128 on entry (it ends each chunk).
;; The N & 7 leftover blocks (all N blocks if N < 8) are ciphered one round at a time with
;; the ciphertext kept in a register and hashed unreduced, in groups with one reduction:
;;   table (both lanes msg_len >= NCA4_JOINT_MIN_BYTES): one group, block i of n is
;;     multiplied by HK^(n-i) (table entry 8-n+i), the accumulator joins block 0;
;;   no table: groups of 2, (ACC ^ b0) * HK^2 + b1 * HK^1 (HK^2/KK^2 computed once and
;;     stored with HK^1/KK^1 as table entries 6 and 7, the values a built table holds there),
;;     with a single leading block (ACC ^ b) * HK^1 when the count is odd.
;; The table exists for every lane with msg_len >= NCA4_JOINT_MIN_BYTES: it is built at
;; bring-up for both lanes if either has that length (NCA4_INIT_BOTH_LANES), or for the fresh
;; lane (NCA4_INIT_OVERLAP_CIPHER) when it has that length; a carried lane keeps its half.
;; So after a chunk, or when both msg_len >= NCA4_JOINT_MIN_BYTES, both halves are valid.
;; Pre: packed accumulator in memory (polyval_acc, lane 0 | lane 1).
;; [in]  %%NBLK = full 16B block count
;; [out] packed accumulator advanced %%NBLK and stored; %%COUNTER = %%NBLK*16
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
%macro NCA4_CIPHER_HASH8_BOTH_X2_JOINT 32
%define %%NBLK        %1  ;; [in, clobbered] gp: number of full 16-byte blocks (group counter of the leftover blocks)
%define %%NCHUNK      %2  ;; [clobbered] gp: number of 8-block chunks (%%NBLK / 8)
%define %%COUNTER     %3  ;; [in/out] gp: byte-offset counter (multiple of 128 on entry)
%define %%SRC0        %4  ;; [in] gp: lane 0 src pointer
%define %%DST0        %5  ;; [in] gp: lane 0 dst pointer
%define %%SRC1        %6  ;; [in] gp: lane 1 src pointer
%define %%DST1        %7  ;; [in] gp: lane 1 dst pointer
%define %%KPTR        %8  ;; [clobbered] gp: key table pointer, advanced 64 B per iteration
%define %%FSM_R1      %9  ;; [in/out] ymm: packed lane-pair FSM_R1
%define %%FSM_R2      %10 ;; [in/out] ymm: packed lane-pair FSM_R2
%define %%FSM_R3      %11 ;; [in/out] ymm: packed lane-pair FSM_R3
%define %%LFSR_A_LDQ  %12 ;; [in/out] ymm: packed lane-pair LFSR_A_LDQ
%define %%LFSR_A_HDQ  %13 ;; [in/out] ymm: packed lane-pair LFSR_A_HDQ
%define %%LFSR_B_LDQ  %14 ;; [in/out] ymm: packed lane-pair LFSR_B_LDQ
%define %%LFSR_B_HDQ  %15 ;; [in/out] ymm: packed lane-pair LFSR_B_HDQ
%define %%ACC         %16 ;; [clobbered] ymm: packed [lane 0 | lane 1] running POLYVAL accumulator
%define %%YTMP0       %17 ;; [clobbered] ymm: keystream / FSM and LFSR scratch
%define %%YTMP1       %18 ;; [clobbered] ymm: ciphertext of even rounds
%define %%YTMP2       %19 ;; [clobbered] ymm: ciphertext of odd rounds
%define %%YTMP3       %20 ;; [clobbered] ymm: FSM scratch
%define %%YTMP4       %21 ;; [clobbered] ymm: LFSR scratch
%define %%YTMP5       %22 ;; [clobbered] ymm: LFSR scratch
%define %%YTMP6       %23 ;; [clobbered] ymm: clmul product
%define %%YTMP7       %24 ;; [clobbered] ymm: clmul product
%define %%YTMP8       %25 ;; [clobbered] ymm: clmul product
%define %%YTMP9       %26 ;; [clobbered] ymm: clmul product
%define %%YTMP10      %27 ;; [clobbered] ymm: unreduced low sum
%define %%YTMP11      %28 ;; [clobbered] ymm: unreduced high sum
%define %%YTMP12      %29 ;; [clobbered] ymm: reduction scratch
%define %%YTMP13      %30 ;; [clobbered] ymm: even-round ciphertext XOR accumulator / remainder scratch
%define %%YZERO       %31 ;; [clobbered] ymm: all-zero AES round key for the FSM R2 update
%define %%HASH_SRC    %32 ;; [in] token INPUT or OUTPUT (see NCA4_CHECK_HASH_SRC): hash the block loaded
                        ;; from src (INPUT) or the XOR result stored to dst (OUTPUT)
                        ;; (decrypt: the ciphertext, XOR result kept in YTMP0 so no extra register)
        NCA4_CHECK_HASH_SRC %%HASH_SRC

        test    DWORD(%%NBLK), DWORD(%%NBLK)
        jz      %%j8_done

        ;; The cipher loops carry R3X = R3 ^ A_HDQ (SNOW5G_FSM_CLOCK_2_R3X); convert here
        ;; and back at %%joint_hash_done, the only way out of the loops.
        vpxorq          %%FSM_R3, %%FSM_R3, %%LFSR_A_HDQ
        vpxorq          %%YZERO, %%YZERO, %%YZERO

        ;; Packed accumulators: two 16B loads (a 32B load would hit a store-forward stall).
        vmovdqu64       XWORD(%%ACC), [p_state + _snow5g_nca4_polyval_acc]
        vinserti32x4    %%ACC, %%ACC, [p_state + _snow5g_nca4_polyval_acc + 16], 1

        mov     %%NCHUNK, %%NBLK
        shr     %%NCHUNK, 3             ;; %%NCHUNK = full 8-block (128B) chunks
        jz      %%j8_remainder          ;; nblk < 8 -> leftover blocks only

        vpxorq          %%YTMP10, %%YTMP10, %%YTMP10
        vpxorq          %%YTMP11, %%YTMP11, %%YTMP11
        lea     %%KPTR, [p_state + _snow5g_nca4_hkp]

align_loop
%%j8_pair_loop:
%assign %%u 0
%rep 2
%if %%u == 0
%define %%CT %%YTMP1
%else
%define %%CT %%YTMP2
%endif
%ifidn %%HASH_SRC, OUTPUT
%define %%OUT %%CT
%else
%define %%OUT %%YTMP0
%endif
        ;; Packed keystream [ks0 | ks1], packed plaintext, ciphertext to dst.
        vpaddw          %%YTMP0, %%LFSR_B_HDQ, %%FSM_R1
        vpxord          %%YTMP0, %%YTMP0, %%FSM_R2
        vmovdqu32       XWORD(%%CT), [%%SRC0 + %%COUNTER + 16*%%u]
        vinserti32x4    %%CT, %%CT, [%%SRC1 + %%COUNTER + 16*%%u], 1
        vpxord          %%OUT, %%CT, %%YTMP0
        vmovdqu32       [%%DST0 + %%COUNTER + 16*%%u], XWORD(%%OUT)
        vextracti32x4   [%%DST1 + %%COUNTER + 16*%%u], %%OUT, 1
        vpaddw          %%YTMP12, %%FSM_R3, %%FSM_R2   ;; T = R3X + R2 (sigma input), before the LFSR update
%if %%u == 1
        ;; Hash the even round's ciphertext; the accumulator joins the first block of
        ;; the chunk (ACC is zero from the second iteration on).
        vpxorq          %%YTMP13, %%YTMP1, %%ACC
        vpxorq          %%ACC, %%ACC, %%ACC
        NCA4_POLYVAL_ROUND_X2 %%YTMP13, %%KPTR, 0, %%YTMP10, %%YTMP11, \
                %%YTMP6, %%YTMP7, %%YTMP8, %%YTMP9
%endif
        SNOW5G_LFSR_UPDATE %%LFSR_A_LDQ, %%LFSR_A_HDQ, %%LFSR_B_LDQ, %%LFSR_B_HDQ, %%YTMP4, %%YTMP5, none, none, %%YTMP0, %%YTMP3
        SNOW5G_FSM_CLOCK_2_R3X %%FSM_R1, %%FSM_R2, %%FSM_R3, %%YTMP4, %%YZERO, %%YTMP12
%assign %%u (%%u + 1)
%endrep
        ;; Hash the odd round's ciphertext.
        NCA4_POLYVAL_ROUND_X2 %%YTMP2, %%KPTR, 32, %%YTMP10, %%YTMP11, \
                %%YTMP6, %%YTMP7, %%YTMP8, %%YTMP9
        add     %%COUNTER, 32
        add     %%KPTR, 64
        test    %%COUNTER, 127
        jnz     %%j8_pair_loop

        ;; One reduction per chunk; its result is the next chunk's accumulator.
        NCA4_POLYVAL_REDUCE_X2 %%ACC, %%YTMP10, %%YTMP11, %%YTMP12
        vpxorq          %%YTMP10, %%YTMP10, %%YTMP10
        vpxorq          %%YTMP11, %%YTMP11, %%YTMP11
        lea     %%KPTR, [p_state + _snow5g_nca4_hkp]
        sub     %%NCHUNK, 1
        jnz     %%j8_pair_loop

%define %%NBLK_TMP  %%NCHUNK ;; leftover blocks (0..7) below
        mov     %%NBLK_TMP, %%NBLK
        and     %%NBLK_TMP, 7
        jz      %%joint_hash_done
        jmp     %%j8_have_table        ;; chunks ran, so the key table exists

align_label
%%j8_remainder:
        vpxorq          %%YTMP10, %%YTMP10, %%YTMP10
        vpxorq          %%YTMP11, %%YTMP11, %%YTMP11
        mov     %%NBLK_TMP, %%NBLK
        ;; Without chunks the table exists iff BOTH lanes have msg_len >= NCA4_JOINT_MIN_BYTES
        ;; (see the header).
        mov     %%KPTR, [p_state + _snow5g_nca4_msg_len + 0]
        cmp     %%KPTR, NCA4_JOINT_MIN_BYTES
        jb      %%j8_no_table
        cmp     qword [p_state + _snow5g_nca4_msg_len + 8], NCA4_JOINT_MIN_BYTES
        jae     %%j8_have_table

align_label
%%j8_no_table:
        ;; No table: packed HK^1/KK^1 from HQP and HK^2/KK^2, stored as table entries 6 and 7
        ;; (the same values the table holds there, so a lane that has a table is unaffected).
        ;; Groups of 2 blocks: (ACC ^ b0) * HK^2 + b1 * HK^1, a single leading block
        ;; (odd count) is (ACC ^ b) * HK^1.
        vmovdqu64       XWORD(%%YTMP7), [p_state + _snow5g_nca4_hqp]
        vinserti32x4    %%YTMP7, %%YTMP7, [p_state + _snow5g_nca4_hqp + 1*NCA4_HQP_SIZE], 1
        HASHKEY_K_PRECOMPUTE %%YTMP8, %%YTMP7, %%YTMP0
        vmovdqa64       %%YTMP2, %%YTMP7
        HASH_MUL2       %%YTMP2, %%YTMP7, %%YTMP8, %%YTMP10, %%YTMP11, %%YTMP12, %%YTMP13
        HASHKEY_K_PRECOMPUTE %%YTMP9, %%YTMP2, %%YTMP0
        vmovdqu64       [p_state + _snow5g_nca4_hkp + 6*32], %%YTMP2
        vmovdqu64       [p_state + _snow5g_nca4_hkp + NCA4_HKP_KK + 6*32], %%YTMP9
        vmovdqu64       [p_state + _snow5g_nca4_hkp + 7*32], %%YTMP7
        vmovdqu64       [p_state + _snow5g_nca4_hkp + NCA4_HKP_KK + 7*32], %%YTMP8
        vpxorq          %%YTMP10, %%YTMP10, %%YTMP10
        vpxorq          %%YTMP11, %%YTMP11, %%YTMP11
        mov     DWORD(%%NBLK), 2
        bt      DWORD(%%NBLK_TMP), 0
        sbb     DWORD(%%NBLK), 0       ;; first group: 2 blocks, or 1 if the count is odd
        jmp     %%j8_set_kptr

align_label
%%j8_have_table:
        ;; The leftover blocks are one group, multiplied by HK^n .. HK^1 (table entries
        ;; 8-n .. 7) and reduced once.
        mov     DWORD(%%NBLK), DWORD(%%NBLK_TMP)

align_label
%%j8_set_kptr:
        ;; %%NBLK = blocks of the current group; %%KPTR -> entry 8 - group size.
        mov     DWORD(%%KPTR), DWORD(%%NBLK)
        shl     DWORD(%%KPTR), 5
        neg     %%KPTR
        lea     %%KPTR, [p_state + %%KPTR + _snow5g_nca4_hkp + 8*32]
align_loop
%%joint_hash_loop:
        ;; Round: packed ciphertext stays in a register (no reload from dst).
        vpaddw          %%YTMP0, %%LFSR_B_HDQ, %%FSM_R1
        vpxord          %%YTMP0, %%YTMP0, %%FSM_R2
        vmovdqu32       XWORD(%%YTMP1), [%%SRC0 + %%COUNTER]
        vinserti32x4    %%YTMP1, %%YTMP1, [%%SRC1 + %%COUNTER], 1
%ifidn %%HASH_SRC, OUTPUT
%define %%LOUT %%YTMP1
%else
%define %%LOUT %%YTMP0
%endif
        vpxord          %%LOUT, %%YTMP1, %%YTMP0
        vmovdqu32       [%%DST0 + %%COUNTER], XWORD(%%LOUT)
        vextracti32x4   [%%DST1 + %%COUNTER], %%LOUT, 1
        vpaddw          %%YTMP12, %%FSM_R3, %%FSM_R2   ;; T = R3X + R2 (sigma input), before the LFSR update
        SNOW5G_LFSR_UPDATE %%LFSR_A_LDQ, %%LFSR_A_HDQ, %%LFSR_B_LDQ, %%LFSR_B_HDQ, %%YTMP4, %%YTMP5, none, none, %%YTMP0, %%YTMP3
        SNOW5G_FSM_CLOCK_2_R3X %%FSM_R1, %%FSM_R2, %%FSM_R3, %%YTMP4, %%YZERO, %%YTMP12
        ;; The accumulator joins the first block of a group (it is zero afterwards).
        vpxorq          %%YTMP1, %%YTMP1, %%ACC
        vpxorq          %%ACC, %%ACC, %%ACC
        NCA4_POLYVAL_ROUND_X2 %%YTMP1, %%KPTR, 0, %%YTMP10, %%YTMP11, \
                %%YTMP6, %%YTMP7, %%YTMP8, %%YTMP9
        add     %%KPTR, 32
        add     %%COUNTER, 16
        dec     DWORD(%%NBLK)
        jnz     %%j8_same_group
        ;; Group end: one reduction; the next group (no-table case) is a pair.
        NCA4_POLYVAL_REDUCE_X2 %%ACC, %%YTMP10, %%YTMP11, %%YTMP12
        vpxorq          %%YTMP10, %%YTMP10, %%YTMP10
        vpxorq          %%YTMP11, %%YTMP11, %%YTMP11
        mov     DWORD(%%NBLK), 2
        sub     %%KPTR, 2*32
align_label
%%j8_same_group:
        dec     DWORD(%%NBLK_TMP)
        jnz     %%joint_hash_loop
align_label
%%joint_hash_done:
        vpxorq          %%FSM_R3, %%FSM_R3, %%LFSR_A_HDQ        ;; back to R3
        vmovdqu64       [p_state + _snow5g_nca4_polyval_acc], XWORD(%%ACC)
        vextracti32x4   [p_state + _snow5g_nca4_polyval_acc + 16], %%ACC, 1
align_label
%%j8_done:
%endmacro

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;
;; Save one lane's state from its half of the packed registers straight to OOO
;; (store-form vextracti32x4, no shuffle uop; index 0 is the low half).
;; Pre: p_state loaded.
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
%macro NCA4_STATE_SAVE_LANE_X2 8
%define %%LANE        %1      ;; [in] immediate: 0 or 1
%define %%FSM_R1      %2      ;; [in] ymm: packed lane-pair FSM_R1
%define %%FSM_R2      %3      ;; [in] ymm: packed lane-pair FSM_R2
%define %%FSM_R3      %4      ;; [in] ymm: packed lane-pair FSM_R3
%define %%LFSR_A_LDQ  %5      ;; [in] ymm: packed lane-pair LFSR_A_LDQ
%define %%LFSR_A_HDQ  %6      ;; [in] ymm: packed lane-pair LFSR_A_HDQ
%define %%LFSR_B_LDQ  %7      ;; [in] ymm: packed lane-pair LFSR_B_LDQ
%define %%LFSR_B_HDQ  %8      ;; [in] ymm: packed lane-pair LFSR_B_HDQ
        vextracti32x4   [p_state + _snow5g_args_FSM_1 + %%LANE*16], %%FSM_R1, %%LANE
        vextracti32x4   [p_state + _snow5g_args_FSM_2 + %%LANE*16], %%FSM_R2, %%LANE
        vextracti32x4   [p_state + _snow5g_args_FSM_3 + %%LANE*16], %%FSM_R3, %%LANE
        vextracti32x4   [p_state + _snow5g_args_LFSRA_LO + %%LANE*16], %%LFSR_A_LDQ, %%LANE
        vextracti32x4   [p_state + _snow5g_args_LFSRA_HI + %%LANE*16], %%LFSR_A_HDQ, %%LANE
        vextracti32x4   [p_state + _snow5g_args_LFSRB_LO + %%LANE*16], %%LFSR_B_LDQ, %%LANE
        vextracti32x4   [p_state + _snow5g_args_LFSRB_HI + %%LANE*16], %%LFSR_B_HDQ, %%LANE
%endmacro

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;
;; Retire one lane: mark its job completed, free the slot, return the job pointer.
;; Pre: p_state loaded.
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
%macro NCA4_RETIRE_LANE 2
%define %%LANE    %1  ;; [in] immediate: 0 or 1
%define %%JOB_GP  %2  ;; [out] gp: the lane's job pointer
        mov     %%JOB_GP, [p_state + _snow5g_job_in_lane + %%LANE*8]
        or      dword [%%JOB_GP + _status], IMB_STATUS_COMPLETED
        mov     qword [p_state + _snow5g_job_in_lane + %%LANE*8], 0
        mov     qword [p_state + _snow5g_nca4_phase + %%LANE*8], NCA4_PHASE_IDLE
        sub     qword [p_state + _snow5g_lanes_in_use], 1
        NCA4_CLEAR_LANE %%LANE
%endmacro

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;
;; Finish the lanes that are done after the joint run, from the packed L01 state.
;; A lane is done when it has < 16 bytes left (0..15, tails may differ); at least one
;; lane is always done.  One packed tail round, then (encrypt) the tail fold and the
;; POLYVAL finalize for both lanes in ymm, or (decrypt) the persisted digests, and the
;; tag copy of the done lanes.  A lane that is not done (survivor, >= 16 bytes left) gets
;; tail mask 0: nothing is loaded or stored, its accumulator is kept (ymm byte select)
;; and no tag is produced.  Nothing is clocked, so its state stays the packed state.
;; Per lane, bytes 0..tail-1 of the 16 B block are processed (mask bit 0 / 16 of %%KT).
;; A zero-tail lane keeps its accumulator as well, so only lanes with a tail are multiplied.
;; Digests are left in [rsp + _digest_nca4 + lane*16] for NCA4_COPY_TAG.
;; Completion bookkeeping and the survivor's state save are done by the caller.
;; Pre: p_state loaded; polyval_acc persisted by the joint loop (encrypt);
;;      SRC/DST pointers biased by each lane's bytes_processed, %%OFF = bytes done.
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
%macro NCA4_FINISH_DONE_X2 30
%define %%DIR     %1  ;; [in] ENCRYPT or DECRYPT
%define %%FSM_R1  %2  ;; [in] ymm: packed FSM_R1
%define %%FSM_R2  %3  ;; [in] ymm: packed FSM_R2
%define %%LFSR_B_HDQ %4 ;; [in] ymm: packed LFSR_B_HDQ
%define %%SRC0    %5  ;; [in] gp: lane 0 src pointer (biased)
%define %%DST0    %6  ;; [in] gp: lane 0 dst pointer (biased)
%define %%SRC1    %7  ;; [in] gp: lane 1 src pointer (biased)
%define %%DST1    %8  ;; [in] gp: lane 1 dst pointer (biased)
%define %%OFF     %9  ;; [in] gp: byte offset of the tail blocks
%define %%TAIL0   %10 ;; [in/clobbered] gp: lane 0 bytes left after the joint run, then scratch
%define %%TAIL1   %11 ;; [in/clobbered] gp: lane 1 bytes left after the joint run, then scratch
%define %%G0      %12 ;; [clobbered] gp scratch
%define %%G1      %13 ;; [clobbered] gp scratch
%define %%KT      %14 ;; [clobbered] k register: 32-bit tail byte mask (lane 0 low, lane 1 high)
%define %%K1      %15 ;; [clobbered] k register: lane 1 tail byte mask (16 bit)
%define %%KTAG    %16 ;; [clobbered] k register: tag byte mask
%define %%T0      %17 ;; [clobbered] ymm scratch
%define %%T1      %18 ;; [clobbered] ymm scratch
%define %%T2      %19 ;; [clobbered] ymm scratch
%define %%T3      %20 ;; [clobbered] ymm scratch
%define %%T4      %21 ;; [clobbered] ymm scratch
%define %%T5      %22 ;; [clobbered] ymm scratch
%define %%T6      %23 ;; [clobbered] ymm scratch
%define %%T7      %24 ;; [clobbered] ymm scratch
%define %%T8      %25 ;; [clobbered] ymm scratch
%define %%T9      %26 ;; [clobbered] ymm scratch
%define %%T10     %27 ;; [clobbered] ymm scratch
%define %%T11     %28 ;; [clobbered] ymm scratch
%define %%DONE    %29 ;; [in] gp: done lanes, bit L = lane L (preserved)
%define %%HASH_SRC %30 ;; [in] token INPUT or OUTPUT (see NCA4_CHECK_HASH_SRC): the tail fold hashes the
                        ;; loaded, zero-padded block (INPUT) or the XOR result (OUTPUT)
        NCA4_CHECK_HASH_SRC %%HASH_SRC

        ;; A lane with 16 or more bytes left is not done: its tail is 0.
        xor     DWORD(%%G0), DWORD(%%G0)
        cmp     %%TAIL0, 16
        cmovae  %%TAIL0, %%G0
        cmp     %%TAIL1, 16
        cmovae  %%TAIL1, %%G0

        ;; Tail byte masks: lane 0 in bits 0..15, lane 1 in bits 16..31.
        mov     DWORD(%%G0), -1
        bzhi    DWORD(%%G1), DWORD(%%G0), DWORD(%%TAIL0)
        bzhi    DWORD(%%G0), DWORD(%%G0), DWORD(%%TAIL1)
        kmovw   %%K1, DWORD(%%G0)
        shl     DWORD(%%G0), 16
        or      DWORD(%%G1), DWORD(%%G0)
        kmovd   %%KT, DWORD(%%G1)

        ;; Packed keystream [ks0 | ks1], zero-masked plaintext pair, ciphertext.
        vpaddw          %%T0, %%LFSR_B_HDQ, %%FSM_R1
        vpxord          %%T0, %%T0, %%FSM_R2
        vmovdqu8        XWORD(%%T1){%%KT}{z}, [%%SRC0 + %%OFF]
        vmovdqu8        XWORD(%%T2){%%K1}{z}, [%%SRC1 + %%OFF]
        vinserti32x4    %%T1, %%T1, XWORD(%%T2), 1
        ;; T1 = loaded block (zero beyond the tail); OUT = T1 ^ keystream.  The tail fold hashes
        ;; T1 (INPUT) or OUT (OUTPUT, zeroed beyond the tail).
%ifidn %%HASH_SRC, OUTPUT
%define %%OUT %%T1
%else
%define %%OUT %%T0
%endif
        vpxord          %%OUT, %%T1, %%T0
%ifidn %%HASH_SRC, OUTPUT
        vmovdqu8        %%T1{%%KT}{z}, %%T1                     ;; zero beyond each lane's tail
%endif
        vmovdqu8        [%%DST0 + %%OFF]{%%KT}, XWORD(%%OUT)
        vextracti32x4   XWORD(%%T2), %%OUT, 1
        vmovdqu8        [%%DST1 + %%OFF]{%%K1}, XWORD(%%T2)

%ifidn %%DIR, ENCRYPT
        ;; Fold the tail blocks into the packed accumulators (lanes with a tail only).
        vmovdqu64       XWORD(%%T3), [p_state + _snow5g_nca4_polyval_acc]
        vinserti32x4    %%T3, %%T3, [p_state + _snow5g_nca4_polyval_acc + 16], 1
        vmovdqu64       XWORD(%%T4), [p_state + _snow5g_nca4_hqp]
        vinserti32x4    %%T4, %%T4, [p_state + _snow5g_nca4_hqp + NCA4_HQP_SIZE], 1
        HASHKEY_K_PRECOMPUTE %%T5, %%T4, %%T6
        vpxorq          %%T6, %%T3, %%T1
        HASH_MUL2       %%T6, %%T4, %%T5, %%T7, %%T8, %%T9, %%T10
        vpmovm2b        %%T7, %%KT
        vpxorq          %%T8, %%T8, %%T8
        vpshufb         %%T7, %%T7, %%T8                        ;; byte 0 of each lane to the whole lane
        vpternlogq      %%T3, %%T7, %%T6, 0xB8                  ;; lane with tail ? folded : old

        ;; Finalize: tag = ((acc ^ len_block) * Q) ^ P, len_block = (aad_bits << 64) | msg_bits
        vmovdqu64       XWORD(%%T4), [p_state + _snow5g_nca4_hqp + 16]
        vinserti32x4    %%T4, %%T4, [p_state + _snow5g_nca4_hqp + NCA4_HQP_SIZE + 16], 1
        HASHKEY_K_PRECOMPUTE %%T5, %%T4, %%T9
        vmovdqu64       XWORD(%%T6), [p_state + _snow5g_nca4_hqp + 32]
        vinserti32x4    %%T6, %%T6, [p_state + _snow5g_nca4_hqp + NCA4_HQP_SIZE + 32], 1
        vmovdqu64       XWORD(%%T7), [p_state + _snow5g_nca4_msg_len]
        vmovdqu64       XWORD(%%T8), [p_state + _snow5g_nca4_aad_len]
        vpunpcklqdq     XWORD(%%T0), XWORD(%%T7), XWORD(%%T8)   ;; lane 0: [msg, aad]
        vpunpckhqdq     XWORD(%%T7), XWORD(%%T7), XWORD(%%T8)   ;; lane 1: [msg, aad]
        vinserti32x4    %%T0, %%T0, XWORD(%%T7), 1
        vpsllq          %%T0, %%T0, 3
        vpxorq          %%T3, %%T3, %%T0
        HASH_MUL2       %%T3, %%T4, %%T5, %%T9, %%T10, %%T11, %%T2
        vpxorq          %%T3, %%T3, %%T6
        vmovdqa64       [rsp + _digest_nca4], %%T3
%endif
        ;; Tag copy of the done lanes: encrypt digests are on the stack, decrypt ones
        ;; were persisted when the lanes were brought up.
%assign %%l 0
%rep 2
        test    DWORD(%%DONE), (1 << %%l)
        jz      %%no_tag_ %+ %%l
%ifidn %%DIR, ENCRYPT
        NCA4_COPY_TAG %%l, XWORD(%%T0), %%G0, %%G1, %%TAIL0, %%KTAG, [rsp + _digest_nca4 + %%l*16]
%else
        NCA4_COPY_TAG %%l, XWORD(%%T0), %%G0, %%G1, %%TAIL0, %%KTAG, [p_state + _snow5g_nca4_digest + %%l*16]
%endif
align_label
%%no_tag_ %+ %%l:
%assign %%l (%%l + 1)
%endrep
%endmacro

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;
;; Joint cipher + carry/retire.  Both lanes CIPHER (state in OOO, AAD-seeded accumulator,
;; dec digests persisted).  Runs min(remaining full blocks) for both lanes, then
;; finishes lane(s) with < 16 bytes left and carries the rest to the next call.
;; A survivor with < NCA4_CARRY_MIN_BYTES left is finished too (see define).
;; The lanes that end with < 16 bytes left are finished from the packed state
;; (NCA4_FINISH_DONE_X2); a survivor is saved as it is (not advanced) and carried or run.
;; Retired lanes get IMB_STATUS_COMPLETED, slot cleared, phase=IDLE, lanes_in_use--;
;; job_rax = one completed job (or NULL).
;; Additional clobbers: rax, rdx, r11, zmm0-11, zmm15-21, k2-k4, plus
;; the L01 state and lane-1 split bank arguments.
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
%macro NCA4_SCHED_JOINT_CARRY 24
%define %%DIR         %1  ;; [in] ENCRYPT or DECRYPT
%define %%REM_GP      %2  ;; [clobbered] gp: remaining-blocks scratch (both lanes), reused as byte-count checks
%define %%HK_PTR_GP   %3  ;; [clobbered] gp: lane-1 remaining-blocks scratch, reused as JOINT's HK table pointer
%define %%NBLK_GP     %4  ;; [clobbered] gp: min(remaining full blocks) for both lanes, then the done-lane mask (bit L = lane L done)
%define %%SRC0_GP     %5  ;; [clobbered] gp: lane 0 src pointer
%define %%DST0_GP     %6  ;; [clobbered] gp: lane 0 dst pointer
%define %%SRC1_GP     %7  ;; [clobbered] gp: lane 1 src pointer
%define %%DST1_GP     %8  ;; [clobbered] gp: lane 1 dst pointer, then the returned job (job_rax); must stay live across the survivor's NCA4_RUN_CIPHER_X1
%define %%COUNTER_GP  %9  ;; [clobbered] gp: shared byte-offset counter, reused as job-status scratch
%define %%MASK_CIPHER_K %10 ;; [clobbered] k register: cipher-phase LFSR feedback mask (always 0)
%define %%FSM_R1      %11 ;; [in/out] ymm: packed lane-pair FSM_R1 (L01 bank)
%define %%FSM_R2      %12 ;; [in/out] ymm: packed lane-pair FSM_R2 (L01 bank)
%define %%FSM_R3      %13 ;; [in/out] ymm: packed lane-pair FSM_R3 (L01 bank)
%define %%LFSR_A_LDQ  %14 ;; [in/out] ymm: packed lane-pair LFSR_A_LDQ (L01 bank)
%define %%LFSR_A_HDQ  %15 ;; [in/out] ymm: packed lane-pair LFSR_A_HDQ (L01 bank)
%define %%LFSR_B_LDQ  %16 ;; [in/out] ymm: packed lane-pair LFSR_B_LDQ (L01 bank)
%define %%LFSR_B_HDQ  %17 ;; [in/out] ymm: packed lane-pair LFSR_B_HDQ (L01 bank)
%define %%L1_FSM_R1   %18 ;; [out] xmm: lane-1 split FSM_R1 bank register
%define %%L1_FSM_R2   %19 ;; [out] xmm: lane-1 split FSM_R2 bank register
%define %%L1_FSM_R3   %20 ;; [out] xmm: lane-1 split FSM_R3 bank register
%define %%L1_LFSR_A_LDQ %21 ;; [out] xmm: lane-1 split LFSR_A_LDQ bank register
%define %%L1_LFSR_A_HDQ %22 ;; [out] xmm: lane-1 split LFSR_A_HDQ bank register
%define %%L1_LFSR_B_LDQ %23 ;; [out] xmm: lane-1 split LFSR_B_LDQ bank register
%define %%L1_LFSR_B_HDQ %24 ;; [out] xmm: lane-1 split LFSR_B_HDQ bank register

        ;; nblk = min( (msg_len0 - bp0) >> 4 , (msg_len1 - bp1) >> 4 )
        mov     %%REM_GP, [p_state + _snow5g_nca4_msg_len + 0]
        sub     %%REM_GP, [p_state + _snow5g_nca4_bytes_processed + 0]
        shr     %%REM_GP, 4
        mov     %%HK_PTR_GP, [p_state + _snow5g_nca4_msg_len + 8]
        sub     %%HK_PTR_GP, [p_state + _snow5g_nca4_bytes_processed + 8]
        shr     %%HK_PTR_GP, 4
        mov     %%NBLK_GP, %%REM_GP
        cmp     %%HK_PTR_GP, %%REM_GP
        cmovb   %%NBLK_GP, %%HK_PTR_GP                ;; NBLK_GP = nblk

        ;; Load both lanes' state and bias each lane's src/dst by its own
        ;; bytes_processed so a single shared offset advances both.
        STATE_LOAD_NCA4_FROM_OOO p_state, %%FSM_R1, %%FSM_R2, %%FSM_R3, %%LFSR_A_LDQ, %%LFSR_A_HDQ, %%LFSR_B_LDQ, %%LFSR_B_HDQ
        mov     %%SRC0_GP,  [p_state + _snow5g_args_in + 0]
        add     %%SRC0_GP,  [p_state + _snow5g_nca4_bytes_processed + 0]
        mov     %%DST0_GP,  [p_state + _snow5g_args_out + 0]
        add     %%DST0_GP,  [p_state + _snow5g_nca4_bytes_processed + 0]
        mov     %%SRC1_GP, [p_state + _snow5g_args_in + 8]
        add     %%SRC1_GP, [p_state + _snow5g_nca4_bytes_processed + 8]
        mov     %%DST1_GP, [p_state + _snow5g_args_out + 8]
        add     %%DST1_GP, [p_state + _snow5g_nca4_bytes_processed + 8]
        xor     %%COUNTER_GP, %%COUNTER_GP
        kxorq   %%MASK_CIPHER_K, %%MASK_CIPHER_K, %%MASK_CIPHER_K

%ifidn %%DIR, ENCRYPT
        ;; Encrypt: fuse the cipher with an 8-way batched POLYVAL; the (nblk & 7) leftover
        ;; blocks are hashed from the ciphertext register in groups with one reduction each
        ;; (see the macro header).
        NCA4_CIPHER_HASH8_BOTH_X2_JOINT %%NBLK_GP, r11, %%COUNTER_GP, \
                %%SRC0_GP, %%DST0_GP, %%SRC1_GP, %%DST1_GP, %%HK_PTR_GP, \
                %%FSM_R1, %%FSM_R2, %%FSM_R3, %%LFSR_A_LDQ, %%LFSR_A_HDQ, %%LFSR_B_LDQ, %%LFSR_B_HDQ, \
                ymm6, ymm0, ymm1, ymm2, ymm3, ymm4, ymm5, \
                ymm8, ymm9, ymm10, ymm11, ymm16, ymm17, ymm18, ymm19, ymm7, OUTPUT
%else ;; DECRYPT: cipher-only joint loop, the ciphertext was hashed up front
        test    DWORD(%%NBLK_GP), DWORD(%%NBLK_GP)
        jz      %%joint_done
        ;; R3X = R3 ^ A_HDQ for the loop (SNOW5G_FSM_CLOCK_2_R3X), converted back below.
        vpxorq  %%FSM_R3, %%FSM_R3, %%LFSR_A_HDQ
        vpxorq  ymm7, ymm7, ymm7
align_loop
%%joint_loop:
        ;; Keystream [ks0 | ks1], one 16 B block per lane.
        vpaddw          ymm1, %%LFSR_B_HDQ, %%FSM_R1
        vpxord          ymm1, ymm1, %%FSM_R2
        vmovdqu32       xmm2, [%%SRC0_GP + %%COUNTER_GP]
        vpxord          xmm2, xmm1, xmm2
        vmovdqu32       [%%DST0_GP + %%COUNTER_GP], xmm2
        vextracti32x4   xmm2, ymm1, 1
        vmovdqu32       xmm4, [%%SRC1_GP + %%COUNTER_GP]
        vpxord          xmm2, xmm2, xmm4
        vmovdqu32       [%%DST1_GP + %%COUNTER_GP], xmm2
        ;; FSM clock in R3X form, the LFSR update in between gives A_HDQ'.
        vpaddw          ymm3, %%FSM_R3, %%FSM_R2   ;; T = R3X + R2 (sigma input), before the LFSR update
        SNOW5G_LFSR_UPDATE %%LFSR_A_LDQ, %%LFSR_A_HDQ, %%LFSR_B_LDQ, %%LFSR_B_HDQ, ymm4, ymm5, none, none, ymm2, ymm1
        SNOW5G_FSM_CLOCK_2_R3X %%FSM_R1, %%FSM_R2, %%FSM_R3, ymm4, ymm7, ymm3
        add     %%COUNTER_GP, 16
        dec     DWORD(%%NBLK_GP)
        jnz     %%joint_loop
        vpxorq  %%FSM_R3, %%FSM_R3, %%LFSR_A_HDQ
align_label
%%joint_done:
%endif ;; %%DIR

        ;; Bytes left per lane after the joint run.  nblk is the smaller full-block count,
        ;; so at least one lane has < 16 left (done).  Finish the done lanes from the
        ;; packed state; a survivor (>= 16 left) is not advanced.
        mov     %%REM_GP, [p_state + _snow5g_nca4_msg_len + 0]
        sub     %%REM_GP, [p_state + _snow5g_nca4_bytes_processed + 0]
        sub     %%REM_GP, %%COUNTER_GP
        mov     %%HK_PTR_GP, [p_state + _snow5g_nca4_msg_len + 8]
        sub     %%HK_PTR_GP, [p_state + _snow5g_nca4_bytes_processed + 8]
        sub     %%HK_PTR_GP, %%COUNTER_GP
        xor     DWORD(%%NBLK_GP), DWORD(%%NBLK_GP)
        cmp     %%HK_PTR_GP, 16
        adc     DWORD(%%NBLK_GP), DWORD(%%NBLK_GP)
        cmp     %%REM_GP, 16
        adc     DWORD(%%NBLK_GP), DWORD(%%NBLK_GP)      ;; NBLK_GP: bit L set when lane L is done
        NCA4_FINISH_DONE_X2 %%DIR, %%FSM_R1, %%FSM_R2, %%LFSR_B_HDQ, \
                %%SRC0_GP, %%DST0_GP, %%SRC1_GP, %%DST1_GP, %%COUNTER_GP, \
                %%REM_GP, %%HK_PTR_GP, rdx, r11, k3, k4, %%MASK_CIPHER_K, \
                ymm0, ymm1, ymm2, ymm3, ymm4, ymm5, ymm6, ymm8, ymm9, ymm10, ymm11, ymm15, %%NBLK_GP, OUTPUT

        cmp     DWORD(%%NBLK_GP), 3
        jne     %%one_done
        ;; Both done: retire both lanes, lane 0's job is returned.
        mov     %%DST1_GP, [p_state + _snow5g_job_in_lane + 0]
        or      dword [%%DST1_GP + _status], IMB_STATUS_COMPLETED
        mov     rdx, [p_state + _snow5g_job_in_lane + 8]
        or      dword [rdx + _status], IMB_STATUS_COMPLETED
        mov     qword [p_state + _snow5g_job_in_lane + 0], 0
        mov     qword [p_state + _snow5g_job_in_lane + 8], 0
        mov     qword [p_state + _snow5g_nca4_phase + 0], NCA4_PHASE_IDLE
        mov     qword [p_state + _snow5g_nca4_phase + 8], NCA4_PHASE_IDLE
        sub     qword [p_state + _snow5g_lanes_in_use], 2
        NCA4_CLEAR_LANE 0
        NCA4_CLEAR_LANE 1
        jmp     %%carry_done

align_label
%%one_done:
        ;; Exactly one lane is done and returned; the other survives, un-advanced: save
        ;; its state and carry it unless it is too short to hide an init, in which case it
        ;; is run to completion.
        test    DWORD(%%NBLK_GP), 1
        jnz     %%survivor_1
%assign %%s 0
%rep 2
%if %%s == 1
align_label
%%survivor_1:
%endif
        NCA4_RETIRE_LANE (1 - %%s), %%DST1_GP
        NCA4_STATE_SAVE_LANE_X2 %%s, %%FSM_R1, %%FSM_R2, %%FSM_R3, %%LFSR_A_LDQ, %%LFSR_A_HDQ, %%LFSR_B_LDQ, %%LFSR_B_HDQ
        add     qword [p_state + _snow5g_nca4_bytes_processed + %%s*8], %%COUNTER_GP
        mov     %%REM_GP, [p_state + _snow5g_nca4_msg_len + %%s*8]
        sub     %%REM_GP, [p_state + _snow5g_nca4_bytes_processed + %%s*8]
        cmp     %%REM_GP, NCA4_CARRY_MIN_BYTES
        jae     %%carry_done
        NCA4_RUN_CIPHER_X1 %%s, %%DIR, \
                %%COUNTER_GP, %%REM_GP, r11, rdx, %%SRC1_GP, %%HK_PTR_GP, %%MASK_CIPHER_K, \
                xmm0, xmm1, xmm2, xmm3, xmm6, xmm16, xmm17, xmm18, xmm19, xmm20, xmm21, NCA4_X1_TAIL_CT, OUTPUT
        NCA4_RETIRE_LANE %%s, %%COUNTER_GP
%if %%s == 0
        jmp     %%carry_done
%endif
%assign %%s (%%s + 1)
%endrep

align_label
%%carry_done:
        mov     job_rax, %%DST1_GP
%endmacro

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Stage 3 - INIT||CIPHER interleave (one FRESH STASHED lane + one CARRIED CIPHER lane).
;;
;; State after macro call:
;; FRESH lane   = initialized + AAD-seeded, phase CIPHER (decrypt also has saved digest).
;; CARRIED lane = advanced by NCA4_INIT_OVERLAP_ROUNDS blocks, still phase CIPHER.
;;
;; Encrypt also hashes the carried lane's overlapped ciphertext into its persisted
;; accumulator (polyval_acc) straight from registers, using the lane's half of the
;; OOO key table; decrypt does not touch the accumulator here.
;; Additional clobbers: zmm5-11, xmm16-21 (encrypt overlap hash: xmm5-xmm11, xmm18-xmm20).
;; The byte-absorb helper's fixed register contract also applies (fresh lane AAD hash).
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
%macro NCA4_INIT_OVERLAP_CIPHER 30
%define %%FRESH         %1      ;; [in] immediate: fresh lane to initialise (0 or 1)
%assign %%CARRIED       (1 - %%FRESH) ;; opposite lane is always the carried CIPHER lane
%define %%DIR           %2      ;; [in] ENCRYPT or DECRYPT
%define %%FR1           %3      ;; [in/out] xmm: fresh lane's FSM_R1 bank register
%define %%FR2           %4      ;; [in/out] xmm: fresh lane's FSM_R2 bank register
%define %%FR3           %5      ;; [in/out] xmm: fresh lane's FSM_R3 bank register
%define %%FLA           %6      ;; [in/out] xmm: fresh lane's LFSR_A_LDQ bank register
%define %%FLB           %7      ;; [in/out] xmm: fresh lane's LFSR_A_HDQ bank register
%define %%FLC           %8      ;; [in/out] xmm: fresh lane's LFSR_B_LDQ bank register
%define %%FLD           %9      ;; [in/out] xmm: fresh lane's LFSR_B_HDQ bank register
%define %%CR1           %10     ;; [in/out] xmm: carried lane's FSM_R1 bank register
%define %%CR2           %11     ;; [in/out] xmm: carried lane's FSM_R2 bank register
%define %%CR3           %12     ;; [in/out] xmm: carried lane's FSM_R3 bank register
%define %%CLA           %13     ;; [in/out] xmm: carried lane's LFSR_A_LDQ bank register
%define %%CLB           %14     ;; [in/out] xmm: carried lane's LFSR_A_HDQ bank register
%define %%CLC           %15     ;; [in/out] xmm: carried lane's LFSR_B_LDQ bank register
%define %%CLD           %16     ;; [in/out] xmm: carried lane's LFSR_B_HDQ bank register
%define %%SRC_GP        %17     ;; [clobbered] gp: carried-lane src pointer
%define %%DST_GP        %18     ;; [clobbered] gp: carried-lane dst pointer
%define %%KEY_GP        %19     ;; [clobbered] gp: fresh-lane key pointer
%define %%REM_GP        %20     ;; [clobbered] gp: mask-build scratch, encrypt overlap key table pointer
%define %%OFF_GP        %21     ;; [clobbered] gp: carried-lane byte offset counter
%define %%INIT_ROUNDS_OVERLAP   %22 ;; [clobbered] gp: overlap round counter, POLYVAL scratch
%define %%MASK_INIT_FB_K %23    ;; [clobbered] k register: init-phase LFSR feedback-enable mask (all-ones)
%define %%MASK_FRESH_K  %24     ;; [clobbered] k register: fresh-lane-only feedback mask
%define %%T0            %25     ;; [clobbered] xmm/ymm scratch
%define %%T1            %26     ;; [clobbered] xmm/ymm scratch
%define %%T2            %27     ;; [clobbered] xmm/ymm scratch
%define %%T3            %28     ;; [clobbered] xmm scratch
%define %%T4            %29     ;; [clobbered] xmm/ymm scratch: key-halves XOR scratch
%define %%HASH_SRC      %30     ;; [in] token INPUT or OUTPUT (see NCA4_CHECK_HASH_SRC): hash the carried
                                ;; lane's block loaded from src (INPUT) or its XOR result (OUTPUT)
        NCA4_CHECK_HASH_SRC %%HASH_SRC

;; Packed state uses lane 0's register bank regardless of its FRESH/CARRIED role.
%if %%FRESH == 0
%define %%L0R1  %%FR1
%define %%L0R2  %%FR2
%define %%L0R3  %%FR3
%define %%L0LA  %%FLA
%define %%L0LB  %%FLB
%define %%L0LC  %%FLC
%define %%L0LD  %%FLD
%define %%L1R1  %%CR1
%define %%L1R2  %%CR2
%define %%L1R3  %%CR3
%define %%L1LA  %%CLA
%define %%L1LB  %%CLB
%define %%L1LC  %%CLC
%define %%L1LD  %%CLD
%else
%define %%L0R1  %%CR1
%define %%L0R2  %%CR2
%define %%L0R3  %%CR3
%define %%L0LA  %%CLA
%define %%L0LB  %%CLB
%define %%L0LC  %%CLC
%define %%L0LD  %%CLD
%define %%L1R1  %%FR1
%define %%L1R2  %%FR2
%define %%L1R3  %%FR3
%define %%L1LA  %%FLA
%define %%L1LB  %%FLB
%define %%L1LC  %%FLC
%define %%L1LD  %%FLD
%endif

        ;; ---- Carried lane: load state, pointers
        NCA4_STATE_LOAD_X1 p_state, %%CARRIED, %%CR1, %%CR2, %%CR3, %%CLA, %%CLB, %%CLC, %%CLD
        mov     %%SRC_GP, [p_state + _snow5g_args_in + %%CARRIED*8]
        add     %%SRC_GP, [p_state + _snow5g_nca4_bytes_processed + %%CARRIED*8]
        mov     %%DST_GP, [p_state + _snow5g_args_out + %%CARRIED*8]
        add     %%DST_GP, [p_state + _snow5g_nca4_bytes_processed + %%CARRIED*8]
        xor     %%OFF_GP, %%OFF_GP                ;; carried byte offset

        ;; ---- Fresh lane: build initial SNOW5G init state ----
        mov     %%KEY_GP, [p_state + _snow5g_args_keys + %%FRESH*8]
        vpxord          %%FR1, %%FR1, %%FR1
        vmovdqa32       %%FR2, %%FR1
        vmovdqa32       %%FR3, %%FR1
        vmovdqa32       %%FLC, %%FR1                  ;; LFSR_B_LDQ = 0
        vmovdqu32       %%FLA, [p_state + _snow5g_args_IV + %%FRESH*16] ;; LFSR_A_LDQ = IV
        vmovdqu32       %%FLB, [%%KEY_GP + 0]              ;; LFSR_A_HDQ = key[0:16]
        vmovdqu32       %%FLD, [%%KEY_GP + 16]             ;; LFSR_B_HDQ = key[16:32]
        kxnord          %%MASK_INIT_FB_K, %%MASK_INIT_FB_K, %%MASK_INIT_FB_K ;; init feedback enable
        ;; Fresh-lane feedback mask in MASK_FRESH_K (lane0: 0x3, lane1: 0xC).
        mov     DWORD(%%REM_GP), (0x3 << (2 * %%FRESH))
        kmovw   %%MASK_FRESH_K, DWORD(%%REM_GP)

        ;; ---- First NCA4_INIT_OVERLAP_ROUNDS feedback init rounds, packed with the
        ;; carried lane's cipher rounds (FRESH runs INIT with LFSR feedback, CARRIED
        ;; runs CIPHER without, both in the L01 YMM regs).  The carried lane holds
        ;; >= NCA4_CARRY_MIN_BYTES, i.e. a full block for every overlapped round.
        NCA4_STATE_MERGE_X2 %%L1R1, %%L1R2, %%L1R3, %%L1LA, %%L1LB, %%L1LC, %%L1LD, \
                YWORD(%%L0R1), YWORD(%%L0R2), YWORD(%%L0R3), YWORD(%%L0LA), YWORD(%%L0LB), YWORD(%%L0LC), YWORD(%%L0LD)
%ifidn %%DIR, ENCRYPT
        ;; Encrypt: hash the carried lane's ciphertext from registers while it is
        ;; produced, instead of reloading it from dst afterwards.  Round r's
        ;; ciphertext (OVL_CT) is hashed at the top of the next iteration (lag 1) with
        ;; the carried lane's half of the OOO key table.  Blocks 0..7 use HK^8..HK^1
        ;; and blocks 8..14 use HK^7..HK^1, each group followed by a reduction; the
        ;; accumulator joins the first block of each group.
        ;; Invariant: the carried lane has >= NCA4_CARRY_MIN_BYTES left, so its msg_len
        ;; is >= NCA4_JOINT_MIN_BYTES and its key table half was built at bring-up.
        ;; Registers: xmm5-xmm11 and xmm18-xmm20 are free here (see the clobber list).
        ;; REM_GP is the key pointer: the mask build above is done with it.
%define %%OVL_ACC       xmm6
%define %%OVL_LO        xmm7
%define %%OVL_HI        xmm8
%define %%OVL_P0        xmm9
%define %%OVL_P1        xmm10
%define %%OVL_P2        xmm11
%define %%OVL_P3        xmm5
%define %%OVL_D         xmm18
%define %%OVL_CT        xmm19
%define %%OVL_RED       xmm20
%ifidn %%HASH_SRC, OUTPUT
%define %%OVL_OUT       %%OVL_CT
%else
%define %%OVL_OUT       %%OVL_D        ;; OVL_D is dead here: the XOR result keeps OVL_CT = loaded block
%endif
        vmovdqu64       %%OVL_ACC, [p_state + _snow5g_nca4_polyval_acc + %%CARRIED*16]
        vpxorq          %%OVL_LO, %%OVL_LO, %%OVL_LO
        vpxorq          %%OVL_HI, %%OVL_HI, %%OVL_HI
        lea     %%REM_GP, [p_state + _snow5g_nca4_hkp]
        mov     DWORD(%%INIT_ROUNDS_OVERLAP), NCA4_INIT_OVERLAP_ROUNDS
        jmp     %%ovl_entry
align_loop
%%ovl_pair_loop:
        vpxorq          %%OVL_D, %%OVL_CT, %%OVL_ACC
        vpxorq          %%OVL_ACC, %%OVL_ACC, %%OVL_ACC
        NCA4_POLYVAL_ROUND_X2 %%OVL_D, %%REM_GP, %%CARRIED*16, %%OVL_LO, %%OVL_HI, \
                %%OVL_P0, %%OVL_P1, %%OVL_P2, %%OVL_P3
        add     %%REM_GP, 32
        cmp     DWORD(%%INIT_ROUNDS_OVERLAP), (NCA4_INIT_OVERLAP_ROUNDS - 8)
        je      %%ovl_group_end
align_label
%%ovl_entry:
        vpaddw          YWORD(%%T1), YWORD(%%L0LD), YWORD(%%L0R1)
        vpxord          YWORD(%%T1), YWORD(%%T1), YWORD(%%L0R2)
%if %%CARRIED == 0
        vmovdqu32       %%OVL_CT, [%%SRC_GP + %%OFF_GP]
        vpxord          %%OVL_OUT, XWORD(%%T1), %%OVL_CT
%elifidn %%HASH_SRC, OUTPUT
        vextracti32x4   %%OVL_CT, YWORD(%%T1), 1
        vpxord          %%OVL_CT, %%OVL_CT, [%%SRC_GP + %%OFF_GP]
%else
        vmovdqu32       %%OVL_CT, [%%SRC_GP + %%OFF_GP]
        vextracti32x4   %%OVL_OUT, YWORD(%%T1), 1
        vpxord          %%OVL_OUT, %%OVL_OUT, %%OVL_CT
%endif
        vmovdqu32       [%%DST_GP + %%OFF_GP], %%OVL_OUT
        SNOW5G_FSM_CLOCK_2 YWORD(%%L0R1), YWORD(%%L0R2), YWORD(%%L0R3), YWORD(%%L0LB), YWORD(%%T2), YWORD(%%T4)
        SNOW5G_LFSR_UPDATE YWORD(%%L0LA), YWORD(%%L0LB), YWORD(%%L0LC), YWORD(%%L0LD), \
                YWORD(%%T4), YWORD(%%T0), YWORD(%%T1), %%MASK_FRESH_K, YWORD(%%T2), YWORD(%%T1)
        add     %%OFF_GP, 16
        dec     DWORD(%%INIT_ROUNDS_OVERLAP)
        jnz     %%ovl_pair_loop
        ;; Last ciphertext (entry 7), final reduction, persist the carried accumulator.
        NCA4_POLYVAL_ROUND_X2 %%OVL_CT, %%REM_GP, %%CARRIED*16, %%OVL_LO, %%OVL_HI, \
                %%OVL_P0, %%OVL_P1, %%OVL_P2, %%OVL_P3
        vpclmulqdq      %%OVL_ACC, %%OVL_LO, [rel polyval_poly_avx512], 0x10
        vpshufd         %%OVL_RED, %%OVL_LO, 01001110b
        vpternlogq      %%OVL_ACC, %%OVL_HI, %%OVL_RED, 0x96
        vmovdqu64       [p_state + _snow5g_nca4_polyval_acc + %%CARRIED*16], %%OVL_ACC
        jmp     %%ovl_done
align_label
%%ovl_group_end:
        ;; Blocks 0..7 hashed: reduce, restart the sums and the key pointer at HK^7.
        vpclmulqdq      %%OVL_ACC, %%OVL_LO, [rel polyval_poly_avx512], 0x10
        vpshufd         %%OVL_RED, %%OVL_LO, 01001110b
        vpternlogq      %%OVL_ACC, %%OVL_HI, %%OVL_RED, 0x96
        vpxorq          %%OVL_LO, %%OVL_LO, %%OVL_LO
        vpxorq          %%OVL_HI, %%OVL_HI, %%OVL_HI
        lea     %%REM_GP, [p_state + _snow5g_nca4_hkp + 32]
        jmp     %%ovl_entry
align_label
%%ovl_done:
%else
        mov     DWORD(%%INIT_ROUNDS_OVERLAP), NCA4_INIT_OVERLAP_ROUNDS
align_loop
%%ovl_pair_loop:
%if %%FRESH == 0
        NCA4_CIPHER_LANE_PAIR YWORD(%%L0R1), YWORD(%%L0R2), YWORD(%%L0R3), \
                YWORD(%%L0LA), YWORD(%%L0LB), YWORD(%%L0LC), YWORD(%%L0LD), \
                YWORD(%%T1), YWORD(%%T2), %%SRC_GP, %%DST_GP, %%SRC_GP, %%DST_GP, %%OFF_GP, %%MASK_FRESH_K, LANE1_ONLY, \
                YWORD(%%T4), YWORD(%%T0)
%else
        NCA4_CIPHER_LANE_PAIR YWORD(%%L0R1), YWORD(%%L0R2), YWORD(%%L0R3), \
                YWORD(%%L0LA), YWORD(%%L0LB), YWORD(%%L0LC), YWORD(%%L0LD), \
                YWORD(%%T1), YWORD(%%T2), %%SRC_GP, %%DST_GP, %%SRC_GP, %%DST_GP, %%OFF_GP, %%MASK_FRESH_K, LANE0_ONLY, \
                YWORD(%%T4), YWORD(%%T0)
%endif
        add     %%OFF_GP, 16
        dec     DWORD(%%INIT_ROUNDS_OVERLAP)
        jnz     %%ovl_pair_loop
%endif
        ;; Split packed state back into per-lane X1 banks.
        NCA4_STATE_SPLIT_X2 %%L1R1, %%L1R2, %%L1R3, %%L1LA, %%L1LB, %%L1LC, %%L1LD, \
                YWORD(%%L0R1), YWORD(%%L0R2), YWORD(%%L0R3), YWORD(%%L0LA), YWORD(%%L0LB), YWORD(%%L0LC), YWORD(%%L0LD)

        ;; ---- 16th init round (FRESH-only): %%FR1 ^= key halves around the round
        vmovdqu32       %%T4, [%%KEY_GP + 0]
        vpxord          %%FR1, %%FR1, %%T4
        NCA4_INIT_ROUND_X1 %%FR1, %%FR2, %%FR3, %%FLA, %%FLB, %%FLC, %%FLD, \
                %%T0, %%T1, %%T2, %%T3, %%MASK_INIT_FB_K
        vmovdqu32       %%T4, [%%KEY_GP + 16]
        vpxord          %%FR1, %%FR1, %%T4

        ;; ---- 3 no-feedback rounds (FRESH-only): extract keystream -> HQP ----
        ;; KEY_GP, REM_GP and INIT_ROUNDS_OVERLAP are dead here: REM_GP = HQP store pointer.
        lea     %%REM_GP, [p_state + _snow5g_nca4_hqp + %%FRESH*NCA4_HQP_SIZE]
        mov     DWORD(%%INIT_ROUNDS_OVERLAP), 3
align_loop
%%hqp_loop:
        vpaddw          %%T0, %%FLD, %%FR1            ;; keystream = LFSR_B_HDQ + FSM_R1
        vpxord          %%T0, %%T0, %%FR2            ;;            XOR FSM_R2
        vmovdqu32       [%%REM_GP], %%T0
        SNOW5G_FSM_CLOCK_2 %%FR1, %%FR2, %%FR3, %%FLB, %%T0, %%T1
        SNOW5G_LFSR_UPDATE %%FLA, %%FLB, %%FLC, %%FLD, \
                %%T2, %%T3, none, none, %%T0, %%T1
        add     %%REM_GP, 16
        dec     DWORD(%%INIT_ROUNDS_OVERLAP)
        jnz     %%hqp_loop

        ;; ---- Persist carried advance ----
        NCA4_STATE_SAVE_X1 p_state, %%CARRIED, %%CR1, %%CR2, %%CR3, %%CLA, %%CLB, %%CLC, %%CLD
        add     qword [p_state + _snow5g_nca4_bytes_processed + %%CARRIED*8], NCA4_CARRY_MIN_BYTES

        ;; ---- Finalise fresh lane bring-up ----
        NCA4_STATE_SAVE_X1 p_state, %%FRESH, %%FR1, %%FR2, %%FR3, %%FLA, %%FLB, %%FLC, %%FLD
        ;; Fresh lane's half of the packed 8-power key table (both banks are saved, so
        ;; their registers are free).  Skipped when the lane can never run a chunk.
        cmp     qword [p_state + _snow5g_nca4_msg_len + %%FRESH*8], NCA4_JOINT_MIN_BYTES
        jb      %%no_hk8
        vmovdqu64       %%FR1, [p_state + _snow5g_nca4_hqp + %%FRESH*NCA4_HQP_SIZE]
        HASHKEY_K_PRECOMPUTE %%FR2, %%FR1, %%FR3
        NCA4_BUILD_HK8 (16 * %%FRESH), %%FR1, %%FR2, %%FR3, %%FLA, %%FLB, %%FLC, %%FLD, %%CR1, %%CR2, \
                %%SRC_GP, %%DST_GP
align_label
%%no_hk8:
        NCA4_HASH_AAD_LANE %%FRESH, %%REM_GP, %%KEY_GP, %%OFF_GP, NCA4_ABSORB_HK1, NCA4_ABSORB_KK1, NCA4_ABSORB_ACC, %%T0
        mov     qword [p_state + _snow5g_nca4_bytes_processed + %%FRESH*8], 0
        mov     qword [p_state + _snow5g_nca4_phase + %%FRESH*8], NCA4_PHASE_CIPHER
%ifidn %%DIR, DECRYPT
        NCA4_POLYVAL_LANE %%FRESH, _snow5g_args_in, \
                %%REM_GP, %%KEY_GP, %%OFF_GP, %%INIT_ROUNDS_OVERLAP, %%SRC_GP, NCA4_ABSORB_HK1, NCA4_ABSORB_KK1, NCA4_ABSORB_ACC, %%T0, %%T1, %%T2, %%T3, %%T4, xmm5, \
                xmm10, zmm11, zmm7, xmm16, xmm17, xmm18, xmm19, xmm20, xmm21
        vmovdqa64 %%T0, [rsp + _digest_nca4 + %%FRESH*16]
        vmovdqu64 [p_state + _snow5g_nca4_digest + %%FRESH*16], %%T0
%endif
%endmacro

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; NCA4_ABSORB_PTR/NCA4_ABSORB_LEN: pointer/length; NCA4_ABSORB_ACC: accumulator (upper zmm bits zero);
;; NCA4_ABSORB_HK1/NCA4_ABSORB_KK1: HK^1/KK^1.
;; Lengths >= 128 B are absorbed 4 blocks per reduction using an HK^4..HK^1 /
;; KK^4..KK^1 table built on a 64B-aligned local stack area.
;; Clobbers rax, rbx, rdx, zmm0-4, k2; updates xmm6; preserves all other registers.
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
align_function
nca4_polyval_absorb_bytes_vaes_avx512:
        cmp     rbx, 128
        jb      .bytes_check

        mov     rdx, rsp
        sub     rsp, 2*64
        and     rsp, -64
        ;; [rsp] = HK^4:HK^3:HK^2:HK^1, [rsp + 64] = KK^4:KK^3:KK^2:KK^1
        vmovdqa64       [rsp + 48], xmm9
        vmovdqa64       xmm4, xmm9
        HASH_MUL2       xmm4, xmm9, xmm8, xmm0, xmm1, xmm2, xmm3
        vmovdqa64       [rsp + 32], xmm4
        HASH_MUL2       xmm4, xmm9, xmm8, xmm0, xmm1, xmm2, xmm3
        vmovdqa64       [rsp + 16], xmm4
        HASH_MUL2       xmm4, xmm9, xmm8, xmm0, xmm1, xmm2, xmm3
        vinserti32x4    zmm4, zmm4, [rsp + 16], 1
        vinserti32x4    zmm4, zmm4, [rsp + 32], 2
        vinserti32x4    zmm4, zmm4, [rsp + 48], 3
        vmovdqa64       [rsp], zmm4
        HASHKEY_K_PRECOMPUTE zmm0, zmm4, zmm1
        vmovdqa64       [rsp + 64], zmm0
align_loop
.bytes_loop64:
        vpxorq          zmm4, zmm6, [rax]
        vpclmulqdq      zmm0, zmm4, [rsp + 64], 0x00    ; TLL = ML*KL
        vpclmulqdq      zmm1, zmm4, [rsp + 64], 0x10    ; TLH = ML*KH
        vpclmulqdq      zmm2, zmm4, [rsp], 0x01         ; THL = MH*HL
        vpclmulqdq      zmm3, zmm4, [rsp], 0x11         ; THH = MH*HH
        vpxorq          zmm0, zmm0, zmm2
        vpxorq          zmm1, zmm1, zmm3
        vpclmulqdq      zmm6, zmm0, [rel polyval_poly_avx512], 0x10
        vpshufd         zmm2, zmm0, 01001110b
        vpternlogq      zmm6, zmm1, zmm2, 0x96
        VHPXORI4x128    zmm6, zmm2
        add     rax, 64
        sub     rbx, 64
        cmp     rbx, 64
        jae     .bytes_loop64

%ifdef SAFE_DATA
        vpxorq          xmm0, xmm0, xmm0
        vmovdqa64       [rsp], zmm0
        vmovdqa64       [rsp + 64], zmm0
%endif
        mov     rsp, rdx

align_label
.bytes_check:
        test    rbx, rbx
        jz      .bytes_done
align_loop
.bytes_loop:
        cmp     rbx, 16
        jb      .bytes_partial
        vmovdqu64       xmm4, [rax]
        vpxorq          xmm6, xmm6, xmm4
        HASH_MUL2       xmm6, xmm9, xmm8, xmm0, xmm1, xmm2, xmm3
        add     rax, 16
        sub     rbx, 16
        jnz     .bytes_loop
        jmp     .bytes_done
align_label
.bytes_partial:
        mov     DWORD(rdx), -1
        bzhi    DWORD(rdx), DWORD(rdx), DWORD(rbx)
        kmovw   k2, DWORD(rdx)
        vmovdqu8        xmm4{k2}{z}, [rax]
        vpxorq          xmm6, xmm6, xmm4
        HASH_MUL2       xmm6, xmm9, xmm8, xmm0, xmm1, xmm2, xmm3
align_label
.bytes_done:
        ret

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Cipher one lane's remaining bytes and persist its state and byte offset, without hashing.
;; r10/r11 select the lane's GP/SIMD OOO fields; rcx/r11 return final/initial offsets.
;; Returns state in xmm12-14/xmm24-27; clobbers rax, rdx, r8-r9, xmm0-4, k2.
;; With a partial tail (rdx != 0 after the full blocks) NCA4_X1_TAIL_CT (xmm5)
;; returns the tail ciphertext zero-padded to 16 bytes; it holds zero inside the
;; full-block loop and is otherwise untouched.
align_function
nca4_cipher_lane_x1_vaes_avx512:
        NCA4_STATE_LOAD_X1 r11, 0, xmm12, xmm13, xmm14, xmm24, xmm25, xmm26, xmm27
        mov     rax, [r10 + _snow5g_nca4_msg_len]
        mov     rcx, [r10 + _snow5g_nca4_bytes_processed]
        sub     rax, rcx
        jz      .empty
        mov     rdx, rax
        and     DWORD(rdx), 15
        shr     rax, 4
        mov     r8, [r10 + _snow5g_args_in]
        mov     r9, [r10 + _snow5g_args_out]
        test    DWORD(rax), DWORD(rax)
        jz      .full_done
        ;; The loop carries R3X = R3 ^ A_HDQ; converted back after it.
        vpxorq  xmm14, xmm14, xmm25
        vpxorq  NCA4_X1_TAIL_CT, NCA4_X1_TAIL_CT, NCA4_X1_TAIL_CT
align_loop
.cipher_loop:
        NCA4_CIPHER_ROUND_X1_R3X xmm12, xmm13, xmm14, xmm24, xmm25, xmm26, xmm27, r8, r9, rcx, \
                xmm0, xmm1, xmm2, xmm3, xmm4, NCA4_X1_TAIL_CT
        dec     DWORD(rax)
        jnz     .cipher_loop
        vpxorq  xmm14, xmm14, xmm25
align_label
.full_done:
        test    DWORD(rdx), DWORD(rdx)
        jz      .save
        mov     DWORD(rax), -1
        bzhi    DWORD(rax), DWORD(rax), DWORD(rdx)
        kmovw   k2, DWORD(rax)
        NCA4_CIPHER_ROUND_TAIL_X1 xmm12, xmm13, xmm14, xmm24, xmm25, xmm26, xmm27, r8, r9, rcx, \
                xmm0, xmm1, xmm2, xmm3, k2, NCA4_X1_TAIL_CT
        add     rcx, rdx
align_label
.save:
        NCA4_STATE_SAVE_X1 r11, 0, xmm12, xmm13, xmm14, xmm24, xmm25, xmm26, xmm27
        mov     r11, [r10 + _snow5g_nca4_bytes_processed]
        mov     [r10 + _snow5g_nca4_bytes_processed], rcx
        ret
align_label
.empty:
        mov     r11, rcx
        ret

%ifdef LINUX
%define arg1    rdi
%define arg2    rsi
%define arg3    rdx
%define arg4    rcx
%define arg5    r8
%define arg6    r9
%else
%define arg1    rcx
%define arg2    rdx
%define arg3    r8
%define arg4    r9
%define arg5    qword [rsp + 32]
%define arg6    qword [rsp + 40]
%endif

%define state   arg1
%define job     arg2
%define job_rax rax

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Saves register contents and creates stack frame
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
%macro SNOW5G_NCA4_FUNC_START 0
        mov     rax, rsp
        sub     rsp, STACK_NCA4_WORK_size
        and     rsp, -64

        mov     [rsp + _gpr_save_nca4 + 8*0], rbx
        mov     [rsp + _gpr_save_nca4 + 8*1], rbp
        mov     [rsp + _gpr_save_nca4 + 8*2], r12
        mov     [rsp + _gpr_save_nca4 + 8*3], r15
%ifndef LINUX
        mov     [rsp + _gpr_save_nca4 + 8*4], rsi
        mov     [rsp + _gpr_save_nca4 + 8*5], rdi
        ;; Save XMM6-15 (Windows callee-saved)
        vmovdqa [rsp + _xmm_save_nca4 + 16 * 0], xmm6
        vmovdqa [rsp + _xmm_save_nca4 + 16 * 1], xmm7
        vmovdqa [rsp + _xmm_save_nca4 + 16 * 2], xmm8
        vmovdqa [rsp + _xmm_save_nca4 + 16 * 3], xmm9
        vmovdqa [rsp + _xmm_save_nca4 + 16 * 4], xmm10
        vmovdqa [rsp + _xmm_save_nca4 + 16 * 5], xmm11
        vmovdqa [rsp + _xmm_save_nca4 + 16 * 6], xmm12
        vmovdqa [rsp + _xmm_save_nca4 + 16 * 7], xmm13
        vmovdqa [rsp + _xmm_save_nca4 + 16 * 8], xmm14
        vmovdqa [rsp + _xmm_save_nca4 + 16 * 9], xmm15
%endif
        mov     [rsp + _rsp_save_nca4], rax
%ifdef SAFE_DATA
        mov     dword [rsp + _scratch_used_nca4], 0
%endif
%endmacro

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Restores register contents and removes the stack frame
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
%macro SNOW5G_NCA4_FUNC_END 1
%define %%ZERO %1 ;; [clobbered] zmm: zero for stack clearing
%ifdef SAFE_DATA
        vpxorq          %%ZERO, %%ZERO, %%ZERO
%assign %%lane 0
%rep 2
        test    dword [rsp + _scratch_used_nca4], (NCA4_SCRATCH_HK4 << %%lane)
        jz      %%hk4_cleared_ %+ %%lane
        vmovdqa32       [rsp + _hk_x2 + %%lane*NCA4_HK4_STRIDE], %%ZERO
        vmovdqa32       [rsp + _hk_x2 + %%lane*NCA4_HK4_STRIDE + HKeyGap], %%ZERO
align_label
%%hk4_cleared_ %+ %%lane:
%assign %%lane (%%lane + 1)
%endrep
        ;; Encrypt leaves the survivor's partial finalize (keyed with its Q/P) here.
        vmovdqa32       [rsp + _digest_nca4], YWORD(%%ZERO)
        vmovdqa32       [rsp + _keystream_nca4], YWORD(%%ZERO)
        clear_scratch_zmms_asm
%else
        vzeroupper
%endif
        mov     rbx, [rsp + _gpr_save_nca4 + 8*0]
        mov     rbp, [rsp + _gpr_save_nca4 + 8*1]
        mov     r12, [rsp + _gpr_save_nca4 + 8*2]
        mov     r15, [rsp + _gpr_save_nca4 + 8*3]
%ifndef LINUX
        mov     rsi, [rsp + _gpr_save_nca4 + 8*4]
        mov     rdi, [rsp + _gpr_save_nca4 + 8*5]
        vmovdqa xmm6,  [rsp + _xmm_save_nca4 + 16 * 0]
        vmovdqa xmm7,  [rsp + _xmm_save_nca4 + 16 * 1]
        vmovdqa xmm8,  [rsp + _xmm_save_nca4 + 16 * 2]
        vmovdqa xmm9,  [rsp + _xmm_save_nca4 + 16 * 3]
        vmovdqa xmm10, [rsp + _xmm_save_nca4 + 16 * 4]
        vmovdqa xmm11, [rsp + _xmm_save_nca4 + 16 * 5]
        vmovdqa xmm12, [rsp + _xmm_save_nca4 + 16 * 6]
        vmovdqa xmm13, [rsp + _xmm_save_nca4 + 16 * 7]
        vmovdqa xmm14, [rsp + _xmm_save_nca4 + 16 * 8]
        vmovdqa xmm15, [rsp + _xmm_save_nca4 + 16 * 9]
%endif
        mov     rsp, [rsp + _rsp_save_nca4]     ;; original SP
%endmacro

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Stash per-lane job inputs into OOO (slot LANE): args_in = src+offset,
;; args_out = dst, args_keys = enc_keys, args_IV = *iv, job_in_lane = job,
;; aad_len, msg_len.  Increments lanes_in_use.
;; Returns %%LANE_OUT = allocated (IDLE) lane.
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
%macro NCA4_STASH_LANE_FROM_JOB 5
%define %%LANE_OUT      %1      ;; [out] GP reg: allocated lane index (0 or 1)
%define %%TMP_GP        %2      ;; [clobbered] GP reg
%define %%JOB_REG       %3      ;; [in] GP reg holding the job pointer
%define %%OFF_GP        %4      ;; [clobbered] GP reg: IV byte-offset scratch
%define %%IV_SCR        %5      ;; [clobbered] xmm: IV load scratch

        ;; Pick the IDLE lane (carry scheduler frees 0 or 1, so lanes_in_use is
        ;; not a valid index).  A free lane always exists: every submit that fills
        ;; both lanes retires at least one before returning.
        xor     %%LANE_OUT, %%LANE_OUT
        cmp     qword [state + _snow5g_nca4_phase + 0], NCA4_PHASE_IDLE
        setne   BYTE(%%LANE_OUT)
        add     qword [state + _snow5g_lanes_in_use], 1

        mov     [state + _snow5g_job_in_lane + %%LANE_OUT*8], %%JOB_REG

        mov     %%TMP_GP, [%%JOB_REG + _src]
        add     %%TMP_GP, [%%JOB_REG + _cipher_start_src_offset_in_bytes]
        mov     [state + _snow5g_args_in   + %%LANE_OUT*8], %%TMP_GP

        mov     %%TMP_GP, [%%JOB_REG + _dst]
        mov     [state + _snow5g_args_out  + %%LANE_OUT*8], %%TMP_GP

        mov     %%TMP_GP, [%%JOB_REG + _enc_keys]
        mov     [state + _snow5g_args_keys + %%LANE_OUT*8], %%TMP_GP

        mov     %%TMP_GP, [%%JOB_REG + _iv]
        vmovdqu64 %%IV_SCR, [%%TMP_GP]
        ;; IV stride is 16 bytes per lane.  Use a separate scaled index so
        ;; LANE_OUT is preserved for subsequent uses.
        mov     %%OFF_GP, %%LANE_OUT
        shl     %%OFF_GP, 4
        vmovdqu64 [state + _snow5g_args_IV + %%OFF_GP], %%IV_SCR

        ;; NCA4 extension fields.
        mov     %%TMP_GP, [%%JOB_REG + _nca_aad_len]
        mov     [state + _snow5g_nca4_aad_len + %%LANE_OUT*8], %%TMP_GP

        mov     %%TMP_GP, [%%JOB_REG + _msg_len_to_cipher_in_bytes]
        mov     [state + _snow5g_nca4_msg_len + %%LANE_OUT*8], %%TMP_GP
%endmacro

%macro SUBMIT_JOB_SNOW5G_NCA4_X2 44
%define %%DIR            %1      ;; [in] ENCRYPT or DECRYPT
%define %%LANE_GP        %2      ;; [clobbered] gp: allocated lane index scratch
%define %%TMP_GP         %3      ;; [clobbered] gp: opposite-lane scratch
%define %%REM_GP         %4      ;; [clobbered] gp: general scratch (job ptr / mask build / msg len)
%define %%T0             %5      ;; [clobbered] ymm/xmm scratch
%define %%FSM_R1         %6      ;; [in/out] ymm: packed lane-pair FSM_R1 (L01 bank)
%define %%FSM_R2         %7      ;; [in/out] ymm: packed lane-pair FSM_R2 (L01 bank)
%define %%FSM_R3         %8      ;; [in/out] ymm: packed lane-pair FSM_R3 (L01 bank)
%define %%LFSR_A_LDQ     %9      ;; [in/out] ymm: packed lane-pair LFSR_A_LDQ (L01 bank)
%define %%LFSR_A_HDQ     %10     ;; [in/out] ymm: packed lane-pair LFSR_A_HDQ (L01 bank)
%define %%LFSR_B_LDQ     %11     ;; [in/out] ymm: packed lane-pair LFSR_B_LDQ (L01 bank)
%define %%LFSR_B_HDQ     %12     ;; [in/out] ymm: packed lane-pair LFSR_B_HDQ (L01 bank)
%define %%T1             %13     ;; [clobbered] ymm/xmm scratch
%define %%T4             %14     ;; [clobbered] ymm/xmm scratch
%define %%T5             %15     ;; [clobbered] ymm/xmm scratch
%define %%COUNTER_GP     %16     ;; [clobbered] gp: byte offset counter
%define %%MASK_K1        %17     ;; [clobbered] k register
%define %%MASK_K2        %18     ;; [clobbered] k register
%define %%FOLD_PTR_GP    %19     ;; [clobbered] gp: message pointer / AAD pointer scratch
%define %%MSG_LEN_GP     %20     ;; [clobbered] gp: AAD/message length scratch
%define %%HK1            %21     ;; [clobbered] xmm: HK^1
%define %%KK1            %22     ;; [clobbered] xmm: KK^1
%define %%ACC            %23     ;; [clobbered] xmm/zmm: POLYVAL accumulator
%define %%T2             %24     ;; [clobbered] xmm scratch
%define %%T3             %25     ;; [clobbered] xmm scratch
%define %%FOLD_LEN_GP    %26     ;; [clobbered] gp: 64B-group count
%define %%TAIL_GP        %27     ;; [clobbered] gp: HK table pointer / tail bytes
%define %%HKN            %28     ;; [clobbered] xmm/zmm: rolling HK^n
%define %%ZBUILD         %29     ;; [clobbered] zmm: HK powers assembly
%define %%HASH4_T6       %30     ;; [clobbered] zmm: HASH_4_OR_8 extra scratch
%define %%FIN0           %31     ;; [clobbered] xmm: finalize scratch / lane-1 split FSM_R2 bank
%define %%FIN1           %32     ;; [clobbered] xmm: finalize scratch / lane-1 split FSM_R3 bank
%define %%FIN2           %33     ;; [clobbered] xmm: finalize scratch
%define %%FIN3           %34     ;; [clobbered] xmm: finalize scratch
%define %%FIN4           %35     ;; [clobbered] xmm: finalize scratch
%define %%FIN5           %36     ;; [clobbered] xmm: finalize scratch
%define %%L1_FSM_R1      %37     ;; [out] xmm: lane-1 split FSM_R1 bank register
%define %%L1_LFSR_A_LDQ  %38     ;; [out] xmm: lane-1 split LFSR_A_LDQ bank register
%define %%L1_LFSR_A_HDQ  %39     ;; [out] xmm: lane-1 split LFSR_A_HDQ bank register
%define %%L1_LFSR_B_LDQ  %40     ;; [out] xmm: lane-1 split LFSR_B_LDQ bank register
%define %%L1_LFSR_B_HDQ  %41     ;; [out] xmm: lane-1 split LFSR_B_HDQ bank register
%define %%DST_GP         %42     ;; [clobbered] gp: lane 0 dst pointer / carried-lane dst scratch
%define %%MASK_FRESH_K   %43     ;; [clobbered] k register: fresh-lane-only feedback mask
%define %%DST1_GP        %44     ;; [clobbered] gp: lane 1 dst pointer

        SNOW5G_NCA4_FUNC_START

        NCA4_STASH_LANE_FROM_JOB %%LANE_GP, %%TMP_GP, job, %%REM_GP, XWORD(%%T0)
        mov     qword [state + _snow5g_nca4_phase + %%LANE_GP*8], NCA4_PHASE_STASHED

        ;; If only one lane busy, park: return NULL with NO init work done.
        cmp     qword [state + _snow5g_lanes_in_use], 2
        jne     %%return_null_submit

        ;; arg1 (rcx on Windows) is reused as scratch below.
        mov     p_state, state

        ;; Current lane is STASHED; check the opposite lane.
        mov     %%TMP_GP, %%LANE_GP
        xor     %%TMP_GP, 1
        cmp     qword [p_state + _snow5g_nca4_phase + %%TMP_GP*8], NCA4_PHASE_STASHED
        jne     %%one_fresh_lane

        ;; Both lanes fresh: 2-lane SNOW5G init + per-lane AAD seed build.
        NCA4_INIT_BOTH_LANES %%FSM_R1, %%FSM_R2, %%FSM_R3, %%LFSR_A_LDQ, %%LFSR_A_HDQ, %%LFSR_B_LDQ, %%LFSR_B_HDQ, %%T0, %%T1, \
                %%T4, %%T5, %%COUNTER_GP, %%MASK_K1, %%MASK_K2
        ;; Packed 8-power key table for the joint chunk loop, only if either lane
        ;; (hence possibly a later pairing) has at least one chunk.
        mov     %%REM_GP, [p_state + _snow5g_nca4_msg_len + 0]
        mov     %%FOLD_PTR_GP, [p_state + _snow5g_nca4_msg_len + 8]
        cmp     %%REM_GP, %%FOLD_PTR_GP
        cmovb   %%REM_GP, %%FOLD_PTR_GP
        cmp     %%REM_GP, NCA4_JOINT_MIN_BYTES
        jb      %%no_hk8
        vmovdqu64       XWORD(%%T0), [p_state + _snow5g_nca4_hqp]
        vinserti32x4    YWORD(%%T0), YWORD(%%T0), [p_state + _snow5g_nca4_hqp + 1*NCA4_HQP_SIZE], 1
        HASHKEY_K_PRECOMPUTE YWORD(%%T1), YWORD(%%T0), YWORD(%%T2)
        NCA4_BUILD_HK8 0, YWORD(%%T0), YWORD(%%T1), YWORD(%%HKN), YWORD(%%T2), YWORD(%%T3), YWORD(%%T4), YWORD(%%T5), \
                YWORD(%%HASH4_T6), YWORD(%%HK1), %%COUNTER_GP, %%TAIL_GP
align_label
%%no_hk8:
        NCA4_HASH_AAD_LANE 0, %%REM_GP, %%FOLD_PTR_GP, %%MSG_LEN_GP, %%HK1, %%KK1, %%ACC, XWORD(%%T0)
        NCA4_HASH_AAD_LANE 1, %%REM_GP, %%FOLD_PTR_GP, %%MSG_LEN_GP, %%HK1, %%KK1, %%ACC, XWORD(%%T0)

        mov     qword [p_state + _snow5g_nca4_bytes_processed + 0], 0
        mov     qword [p_state + _snow5g_nca4_bytes_processed + 8], 0
        mov     qword [p_state + _snow5g_nca4_phase + 0], NCA4_PHASE_CIPHER
        mov     qword [p_state + _snow5g_nca4_phase + 8], NCA4_PHASE_CIPHER
%ifidn %%DIR, DECRYPT
        NCA4_POLYVAL_LANE 0, _snow5g_args_in, \
                %%REM_GP, %%FOLD_PTR_GP, %%MSG_LEN_GP, %%COUNTER_GP, %%TAIL_GP, %%HK1, %%KK1, %%ACC, XWORD(%%T0), XWORD(%%T1), %%T2, %%T3, XWORD(%%T4), XWORD(%%T5), \
                %%HKN, %%ZBUILD, %%HASH4_T6, %%FIN0, %%FIN1, %%FIN2, %%FIN3, %%FIN4, %%FIN5
        vmovdqa64       XWORD(%%T0), [rsp + _digest_nca4 + 0*16]
        vmovdqu64       [p_state + _snow5g_nca4_digest + 0*16], XWORD(%%T0)
        NCA4_POLYVAL_LANE 1, _snow5g_args_in, \
                %%REM_GP, %%FOLD_PTR_GP, %%MSG_LEN_GP, %%COUNTER_GP, %%TAIL_GP, %%HK1, %%KK1, %%ACC, XWORD(%%T0), XWORD(%%T1), %%T2, %%T3, XWORD(%%T4), XWORD(%%T5), \
                %%HKN, %%ZBUILD, %%HASH4_T6, %%FIN0, %%FIN1, %%FIN2, %%FIN3, %%FIN4, %%FIN5
        vmovdqa64       XWORD(%%T0), [rsp + _digest_nca4 + 1*16]
        vmovdqu64       [p_state + _snow5g_nca4_digest + 1*16], XWORD(%%T0)
%endif
        jmp     %%do_joint_carry

align_label
%%one_fresh_lane:
        ;; One lane is a carried CIPHER stream; init ONLY the freshly STASHED
        ;; lane in its own XMM bank, overlapping the init with the carried lane's
        ;; bulk cipher rounds (Stage 3 INIT||CIPHER interleave) so the carried
        ;; lane's state is both preserved and advanced.
        test    %%LANE_GP, %%LANE_GP
        jnz     %%fresh_is_l1

        NCA4_INIT_OVERLAP_CIPHER 0, %%DIR, XWORD(%%FSM_R1), XWORD(%%FSM_R2), XWORD(%%FSM_R3), XWORD(%%LFSR_A_LDQ), XWORD(%%LFSR_A_HDQ), XWORD(%%LFSR_B_LDQ), XWORD(%%LFSR_B_HDQ), \
                %%L1_FSM_R1, %%FIN0, %%FIN1, %%L1_LFSR_A_LDQ, %%L1_LFSR_A_HDQ, %%L1_LFSR_B_LDQ, %%L1_LFSR_B_HDQ, \
                %%LANE_GP, %%DST_GP, %%FOLD_PTR_GP, %%REM_GP, %%COUNTER_GP, %%MSG_LEN_GP, %%MASK_K2, %%MASK_FRESH_K, XWORD(%%T0), XWORD(%%T1), %%T2, %%T3, XWORD(%%T4), OUTPUT
        jmp     %%do_joint_carry

align_label
%%fresh_is_l1:
        NCA4_INIT_OVERLAP_CIPHER 1, %%DIR, %%L1_FSM_R1, %%FIN0, %%FIN1, %%L1_LFSR_A_LDQ, %%L1_LFSR_A_HDQ, %%L1_LFSR_B_LDQ, %%L1_LFSR_B_HDQ, \
                XWORD(%%FSM_R1), XWORD(%%FSM_R2), XWORD(%%FSM_R3), XWORD(%%LFSR_A_LDQ), XWORD(%%LFSR_A_HDQ), XWORD(%%LFSR_B_LDQ), XWORD(%%LFSR_B_HDQ), \
                %%LANE_GP, %%DST_GP, %%FOLD_PTR_GP, %%REM_GP, %%COUNTER_GP, %%MSG_LEN_GP, %%MASK_K2, %%MASK_FRESH_K, XWORD(%%T0), XWORD(%%T1), %%T2, %%T3, XWORD(%%T4), OUTPUT

align_label
%%do_joint_carry:
        NCA4_SCHED_JOINT_CARRY %%DIR, %%REM_GP, %%FOLD_LEN_GP, %%TMP_GP, %%LANE_GP, %%DST_GP, %%FOLD_PTR_GP, %%DST1_GP, %%COUNTER_GP, %%MASK_K1, \
                %%FSM_R1, %%FSM_R2, %%FSM_R3, %%LFSR_A_LDQ, %%LFSR_A_HDQ, %%LFSR_B_LDQ, %%LFSR_B_HDQ, \
                %%L1_FSM_R1, %%FIN0, %%FIN1, %%L1_LFSR_A_LDQ, %%L1_LFSR_A_HDQ, %%L1_LFSR_B_LDQ, %%L1_LFSR_B_HDQ
        jmp     %%exit_submit

align_label
%%return_null_submit:
        xor     job_rax, job_rax

align_label
%%exit_submit:
        SNOW5G_NCA4_FUNC_END zmm0
%endmacro

%macro FLUSH_JOB_SNOW5G_NCA4_X2 35
%define %%DIR           %1      ;; [in] ENCRYPT or DECRYPT
%define %%KEY_GP        %2      ;; [clobbered] gp: key pointer scratch
%define %%LOOP_CNT_GP   %3      ;; [clobbered] gp: init-round loop counter
%define %%MASK_FB_K     %4      ;; [clobbered] k register: LFSR feedback-enable mask
%define %%MASK_NOFB_K   %5      ;; [clobbered] k register: LFSR feedback-disable mask / cipher-phase mask
%define %%T0            %6      ;; [clobbered] xmm scratch
%define %%T1            %7      ;; [clobbered] xmm scratch
%define %%T2            %8      ;; [clobbered] xmm scratch
%define %%T3            %9      ;; [clobbered] xmm scratch
%define %%T4            %10     ;; [clobbered] xmm scratch
%define %%FSM_R1_L0     %11     ;; [in/out] xmm: lane 0 FSM_R1 bank register
%define %%FSM_R2_L0     %12     ;; [in/out] xmm: lane 0 FSM_R2 bank register
%define %%FSM_R3_L0     %13     ;; [in/out] xmm: lane 0 FSM_R3 bank register
%define %%LFSR_A_LDQ_L0 %14     ;; [in/out] xmm: lane 0 LFSR_A_LDQ bank register
%define %%LFSR_A_HDQ_L0 %15     ;; [in/out] xmm: lane 0 LFSR_A_HDQ bank register
%define %%LFSR_B_LDQ_L0 %16     ;; [in/out] xmm: lane 0 LFSR_B_LDQ bank register
%define %%LFSR_B_HDQ_L0 %17     ;; [in/out] xmm: lane 0 LFSR_B_HDQ bank register
%define %%JOB_GP        %18     ;; [clobbered] gp: job pointer / remaining-bytes scratch
%define %%AAD_LEN_GP    %19     ;; [clobbered] gp: AAD length / start-offset scratch
%define %%HK1           %20     ;; [clobbered] xmm: HK^1
%define %%KK1           %21     ;; [clobbered] xmm: KK^1
%define %%ACC           %22     ;; [clobbered] xmm: POLYVAL accumulator
%define %%TAIL_GP       %23     ;; [clobbered] gp: tail-byte-mask build scratch
%define %%FOLD_LEN_GP   %24     ;; [clobbered] gp: rbx, absorb helper length argument
%define %%FIN0          %25     ;; [clobbered] xmm: finalize scratch / lane 1 FSM_R2 bank
%define %%FIN1          %26     ;; [clobbered] xmm: finalize scratch / lane 1 FSM_R3 bank
%define %%FIN2          %27     ;; [clobbered] xmm: finalize scratch
%define %%FIN3          %28     ;; [clobbered] xmm: finalize scratch
%define %%FIN4          %29     ;; [clobbered] xmm: finalize scratch
%define %%FIN5          %30     ;; [clobbered] xmm: finalize scratch
%define %%FSM_R1_L1     %31     ;; [in/out] xmm: lane 1 FSM_R1 bank register
%define %%LFSR_A_LDQ_L1 %32     ;; [in/out] xmm: lane 1 LFSR_A_LDQ bank register
%define %%LFSR_A_HDQ_L1 %33     ;; [in/out] xmm: lane 1 LFSR_A_HDQ bank register
%define %%LFSR_B_LDQ_L1 %34     ;; [in/out] xmm: lane 1 LFSR_B_LDQ bank register
%define %%LFSR_B_HDQ_L1 %35     ;; [in/out] xmm: lane 1 LFSR_B_HDQ bank register

        SNOW5G_NCA4_FUNC_START

        xor     job_rax, job_rax
        ;; There is 1 or 0 active lanes; if 0, return NULL (no work done)
        cmp     qword [state + _snow5g_lanes_in_use], 0
        jz      %%exit_flush

        ;; arg1 (rcx on Windows) is reused as scratch below.
        mov     p_state, state

        ;; --- Init any STASHED lanes (single-lane XMM init per lane) ---
        ;; Each stashed lane is brought up independently in its own X1 register
        ;; bank, leaving any already-CIPHER partner lane's OOO state untouched.
        ;; Check lane 0 phase.
        cmp     qword [p_state + _snow5g_nca4_phase + 0], NCA4_PHASE_STASHED
        jne     %%lane0_check_cipher
        ;; process lane 0 only - no job in lane 1.
        NCA4_INIT_LANE_X1 0, %%FSM_R1_L0, %%FSM_R2_L0, %%FSM_R3_L0, %%LFSR_A_LDQ_L0, %%LFSR_A_HDQ_L0, %%LFSR_B_LDQ_L0, %%LFSR_B_HDQ_L0, \
                %%KEY_GP, %%LOOP_CNT_GP, %%MASK_FB_K, %%T0, %%T1, %%T2, %%T3, %%T4
        NCA4_STATE_SAVE_X1 p_state, 0, %%FSM_R1_L0, %%FSM_R2_L0, %%FSM_R3_L0, %%LFSR_A_LDQ_L0, %%LFSR_A_HDQ_L0, %%LFSR_B_LDQ_L0, %%LFSR_B_HDQ_L0
        NCA4_HASH_AAD_LANE 0, %%JOB_GP, %%KEY_GP, %%AAD_LEN_GP, %%HK1, %%KK1, %%ACC, %%T0
        mov     qword [p_state + _snow5g_nca4_phase + 0], NCA4_PHASE_CIPHER
        mov     qword [p_state + _snow5g_nca4_bytes_processed + 0], 0
%ifidn %%DIR, DECRYPT
        ;; Hash + finalize the whole input before any in-place cipher; keep tag in OOO.
        NCA4_POLYVAL_LANE 0, _snow5g_args_in, \
                %%JOB_GP, %%KEY_GP, %%AAD_LEN_GP, %%LOOP_CNT_GP, %%TAIL_GP, %%HK1, %%KK1, %%ACC, %%T0, %%T1, %%T2, %%T3, xmm4, xmm5, \
                xmm10, zmm11, zmm7, %%FIN0, %%FIN1, %%FIN2, %%FIN3, %%FIN4, %%FIN5
        vmovdqa64 %%T0, [rsp + _digest_nca4 + 0*16]
        vmovdqu64 [p_state + _snow5g_nca4_digest + 0*16], %%T0
%endif
        jmp     %%lane0_cipher
align_label
%%lane0_check_cipher:
        cmp     qword [p_state + _snow5g_nca4_phase + 0], NCA4_PHASE_CIPHER
        jne     %%lane1_check_stashed

align_label
%%lane0_cipher:
        NCA4_RUN_CIPHER_X1 0, %%DIR, \
                %%LOOP_CNT_GP, %%JOB_GP, %%AAD_LEN_GP, %%TAIL_GP, %%KEY_GP, %%FOLD_LEN_GP, %%MASK_NOFB_K, \
                %%T0, %%T1, %%T2, %%T3, %%ACC, %%FIN0, %%FIN1, %%FIN2, %%FIN3, %%FIN4, %%FIN5, NCA4_X1_TAIL_CT, OUTPUT
        ;; lane 0 is done, retire it and return its job.
        mov     job_rax, [p_state + _snow5g_job_in_lane]
        or      dword [job_rax + _status], IMB_STATUS_COMPLETED
        mov     qword [p_state + _snow5g_job_in_lane], 0
        mov     qword [p_state + _snow5g_nca4_phase + 0], NCA4_PHASE_IDLE
        sub     qword [p_state + _snow5g_lanes_in_use], 1
        NCA4_CLEAR_LANE 0
        jmp     %%exit_flush

align_label
%%lane1_check_stashed:
        ;; no job at lane 0 - job must be at lane 1, check lane 1 phase.
        cmp     qword [p_state + _snow5g_nca4_phase + 8], NCA4_PHASE_STASHED
        jne     %%lane1_cipher
        NCA4_INIT_LANE_X1 1, %%FSM_R1_L1, %%FIN0, %%FIN1, %%LFSR_A_LDQ_L1, %%LFSR_A_HDQ_L1, %%LFSR_B_LDQ_L1, %%LFSR_B_HDQ_L1, \
                %%KEY_GP, %%LOOP_CNT_GP, %%MASK_FB_K, %%T0, %%T1, %%T2, %%T3, %%T4
        NCA4_STATE_SAVE_X1 p_state, 1, %%FSM_R1_L1, %%FIN0, %%FIN1, %%LFSR_A_LDQ_L1, %%LFSR_A_HDQ_L1, %%LFSR_B_LDQ_L1, %%LFSR_B_HDQ_L1
        NCA4_HASH_AAD_LANE 1, %%JOB_GP, %%KEY_GP, %%AAD_LEN_GP, %%HK1, %%KK1, %%ACC, %%T0
        mov     qword [p_state + _snow5g_nca4_phase + 8], NCA4_PHASE_CIPHER
        mov     qword [p_state + _snow5g_nca4_bytes_processed + 8], 0
%ifidn %%DIR, DECRYPT
        ;; Hash + finalize the whole input before any in-place cipher; keep tag in OOO.
        NCA4_POLYVAL_LANE 1, _snow5g_args_in, \
                %%JOB_GP, %%KEY_GP, %%AAD_LEN_GP, %%LOOP_CNT_GP, %%TAIL_GP, %%HK1, %%KK1, %%ACC, %%T0, %%T1, %%T2, %%T3, xmm4, xmm5, \
                xmm10, zmm11, zmm7, %%FIN0, %%FIN1, %%FIN2, %%FIN3, %%FIN4, %%FIN5
        vmovdqa64 %%T0, [rsp + _digest_nca4 + 1*16]
        vmovdqu64 [p_state + _snow5g_nca4_digest + 1*16], %%T0
%endif
align_label
%%lane1_cipher:
        NCA4_RUN_CIPHER_X1 1, %%DIR, \
                %%LOOP_CNT_GP, %%JOB_GP, %%AAD_LEN_GP, %%TAIL_GP, %%KEY_GP, %%FOLD_LEN_GP, %%MASK_NOFB_K, \
                %%T0, %%T1, %%T2, %%T3, %%ACC, %%FIN0, %%FIN1, %%FIN2, %%FIN3, %%FIN4, %%FIN5, NCA4_X1_TAIL_CT, OUTPUT

        ;; lane 1 is done
        mov     job_rax, [p_state + _snow5g_job_in_lane + 8]
        or      dword [job_rax + _status], IMB_STATUS_COMPLETED
        mov     qword [p_state + _snow5g_job_in_lane + 8], 0
        mov     qword [p_state + _snow5g_nca4_phase + 8], NCA4_PHASE_IDLE
        sub     qword [p_state + _snow5g_lanes_in_use], 1
        NCA4_CLEAR_LANE 1
        jmp     %%exit_flush

align_label
%%exit_flush:
        SNOW5G_NCA4_FUNC_END zmm0
%endmacro

;; submit_job_snow5g_nca4_enc_vaes_avx512(state, job) - encrypt queue
MKGLOBAL(submit_job_snow5g_nca4_enc_vaes_avx512,function,internal)
align_function
submit_job_snow5g_nca4_enc_vaes_avx512:
        SUBMIT_JOB_SNOW5G_NCA4_X2 ENCRYPT, r8, r15, rax, ymm0, ymm12, ymm13, ymm14, ymm24, ymm25, ymm26, ymm27, ymm1, ymm4, ymm5, rcx, k1, k2, \
                r10, r11, xmm9, xmm8, xmm6, xmm2, xmm3, rbx, rdx, xmm10, zmm11, zmm7, \
                xmm16, xmm17, xmm18, xmm19, xmm20, xmm21, xmm15, xmm28, xmm29, xmm30, xmm31, r9, k3, rbp
        ret

;; flush_job_snow5g_nca4_enc_vaes_avx512(state) - encrypt queue
MKGLOBAL(flush_job_snow5g_nca4_enc_vaes_avx512,function,internal)
align_function
flush_job_snow5g_nca4_enc_vaes_avx512:
        FLUSH_JOB_SNOW5G_NCA4_X2 ENCRYPT, r10, rcx, k2, k1, xmm0, xmm1, xmm2, xmm3, xmm4, \
                xmm12, xmm13, xmm14, xmm24, xmm25, xmm26, xmm27, rax, r11, xmm9, xmm8, xmm6, rdx, rbx, \
                xmm16, xmm17, xmm18, xmm19, xmm20, xmm21, xmm15, xmm28, xmm29, xmm30, xmm31
        ret

;; submit_job_snow5g_nca4_dec_vaes_avx512(state, job) - decrypt queue
MKGLOBAL(submit_job_snow5g_nca4_dec_vaes_avx512,function,internal)
align_function
submit_job_snow5g_nca4_dec_vaes_avx512:
        SUBMIT_JOB_SNOW5G_NCA4_X2 DECRYPT, r8, r15, rax, ymm0, ymm12, ymm13, ymm14, ymm24, ymm25, ymm26, ymm27, ymm1, ymm4, ymm5, rcx, k1, k2, \
                r10, r11, xmm9, xmm8, xmm6, xmm2, xmm3, rbx, rdx, xmm10, zmm11, zmm7, \
                xmm16, xmm17, xmm18, xmm19, xmm20, xmm21, xmm15, xmm28, xmm29, xmm30, xmm31, r9, k3, rbp
        ret

;; flush_job_snow5g_nca4_dec_vaes_avx512(state) - decrypt queue
MKGLOBAL(flush_job_snow5g_nca4_dec_vaes_avx512,function,internal)
align_function
flush_job_snow5g_nca4_dec_vaes_avx512:
        FLUSH_JOB_SNOW5G_NCA4_X2 DECRYPT, r10, rcx, k2, k1, xmm0, xmm1, xmm2, xmm3, xmm4, \
                xmm12, xmm13, xmm14, xmm24, xmm25, xmm26, xmm27, rax, r11, xmm9, xmm8, xmm6, rdx, rbx, \
                xmm16, xmm17, xmm18, xmm19, xmm20, xmm21, xmm15, xmm28, xmm29, xmm30, xmm31
        ret

mksection stack-noexec
