;;
;; Copyright (c) 2020-2026, Intel Corporation
;;
;; SPDX-License-Identifier: BSD-3-Clause
;;

%define CIPHER_16 asm_ZucCipher_16_gfni_avx512
%define CIPHER_INIT_16 asm_ZucCipherInit_16_gfni_avx512
%define ZUC128_INIT asm_ZucInitialization_16_gfni_avx512
%define ZUCNEA6_INIT asm_ZucNEA6Initialization_16_gfni_avx512
%define ZUC128_LFSR_LOAD asm_ZucLfsrLoad_gfni_avx512
%define ZUCNEA6_LFSR_LOAD asm_ZucNEA6LfsrLoad_gfni_avx512
%define ZUC128_REMAINDER_16 asm_Eia3RemainderAVX512_16_VPCLMUL
%define ZUC_KEYGEN64B_16 asm_ZucGenKeystream64B_16_gfni_avx512
%define ZUC_KEYGEN_16 asm_ZucGenKeystream_16_gfni_avx512
%define ZUC_KEYGEN64B_SKIP8_16 asm_ZucGenKeystream64B_16_skip8_gfni_avx512
%define ZUC_KEYGEN_SKIP8_16 asm_ZucGenKeystream_16_skip8_gfni_avx512
%define ZUC_ROUND64B_16 asm_Eia3Round64B_16_VPCLMUL
%define ZUC_EIA3_N64B asm_Eia3_Nx64B_AVX512_16_VPCLMUL

%include "include/os.inc"
%include "include/reg_sizes.inc"
%include "include/zuc_sbox.inc"
%include "include/transpose_avx512.inc"
%include "include/const.inc"
%include "include/mb_mgr_datastruct.inc"
%include "include/cet.inc"
%include "include/align_avx512.inc"
%include "include/clear_regs.inc"

%define APPEND(a,b) a %+ b
%define APPEND3(a,b,c) a %+ b %+ c

mksection .rodata
default rel

;; NONLIN_FUN16 constants
;; S0(x) = (S0_q_mat * q) ^ S0_r_tab[r], where q = x1 ^ P1[x2], r = x2 ^ P2[q]
;; - S0_q_mat:    affine matrix for Rotl5(q << 4) (ignores the high nibble of q)
;; - S0_r_tab[r] = Rotl5((P3[r] << 4) | r), replicated for vpermb
align 64
S0_r_tab:
times 4 db 0x04, 0x2c, 0x54, 0x6c, 0x80, 0xba, 0xd4, 0xfe, 0x07, 0x27, 0x5b, 0x6b, 0x81, 0xb3, 0xd9, 0xfb
align 64
S0_q_mat:
times 8 dq 0x0001020408000000

;; S1(x) = gf2p8affineinv(Aes_to_Zuc * x) with output matrix S1_out_mat and
;; constant 0x55 (S1_out_mat = CombMatrix * linear part of AES SubBytes)
align 64
S1_out_mat:
times 8 dq 0x6973993a7fb45c4d

;; Selects the odd bytes of each dword (S0 bytes of R1/R2) in vpternlogd
align 4
S0_bytes_dmask:
dd      0xFF00FF00
hi16_dmask:
dd      0xFFFF0000

;; Rotate each dword left by 8/16/24 bits
align 64
rotl8_shuf:
times 4 db 3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14
align 64
rotl16_shuf:
times 4 db 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13
align 64
rotl24_shuf:
times 4 db 1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12

align 64
EK_d64:
dd      0x0044D700, 0x0026BC00, 0x00626B00, 0x00135E00, 0x00578900, 0x0035E200, 0x00713500, 0x0009AF00
dd      0x004D7800, 0x002F1300, 0x006BC400, 0x001AF100, 0x005E2600, 0x003C4D00, 0x00789A00, 0x0047AC00

align 64
EK256_d64_NEA6:
dd      0x00640000, 0x00430000, 0x007b0000, 0x002A0000, 0x00110000, 0x00050000, 0x00510000, 0x00420000
dd      0x001a0000, 0x00310000, 0x00180000, 0x00660000, 0x00140000, 0x002e0000, 0x00010000, 0x005c0000

align 64
shuf_mask_key:
dd      0x00FFFFFF, 0x01FFFFFF, 0x02FFFFFF, 0x03FFFFFF, 0x04FFFFFF, 0x05FFFFFF, 0x06FFFFFF, 0x07FFFFFF,
dd      0x08FFFFFF, 0x09FFFFFF, 0x0AFFFFFF, 0x0BFFFFFF, 0x0CFFFFFF, 0x0DFFFFFF, 0x0EFFFFFF, 0x0FFFFFFF,

align 64
shuf_mask_key_16_31:
dd      0xFFFF0008, 0xFFFF0109, 0xFFFF020A, 0xFFFF030B, 0xFFFF040C, 0xFFFF050D, 0xFFFF060E, 0xFFFFFFFF,
dd      0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFF070F,

align 64
shuf_mask_iv:
dd      0xFFFFFF00, 0xFFFFFF01, 0xFFFFFF02, 0xFFFFFF03, 0xFFFFFF04, 0xFFFFFF05, 0xFFFFFF06, 0xFFFFFF07,
dd      0xFFFFFF08, 0xFFFFFF09, 0xFFFFFF0A, 0xFFFFFF0B, 0xFFFFFF0C, 0xFFFFFF0D, 0xFFFFFF0E, 0xFFFFFF0F

align 64
shuf_mask_iv_nea6:
dd      0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFF0008,
dd      0xFFFF0109, 0xFFFF020A, 0xFFFF030B, 0xFFFF040C, 0xFFFF050D, 0xFFFF060E, 0xFFFF070F, 0xFFFFFFFF

align 64
mask31:
dd      0x7FFFFFFF, 0x7FFFFFFF, 0x7FFFFFFF, 0x7FFFFFFF,
dd      0x7FFFFFFF, 0x7FFFFFFF, 0x7FFFFFFF, 0x7FFFFFFF,
dd      0x7FFFFFFF, 0x7FFFFFFF, 0x7FFFFFFF, 0x7FFFFFFF,
dd      0x7FFFFFFF, 0x7FFFFFFF, 0x7FFFFFFF, 0x7FFFFFFF,

align 64
swap_mask:
db      0x03, 0x02, 0x01, 0x00, 0x07, 0x06, 0x05, 0x04
db      0x0b, 0x0a, 0x09, 0x08, 0x0f, 0x0e, 0x0d, 0x0c
db      0x03, 0x02, 0x01, 0x00, 0x07, 0x06, 0x05, 0x04
db      0x0b, 0x0a, 0x09, 0x08, 0x0f, 0x0e, 0x0d, 0x0c
db      0x03, 0x02, 0x01, 0x00, 0x07, 0x06, 0x05, 0x04
db      0x0b, 0x0a, 0x09, 0x08, 0x0f, 0x0e, 0x0d, 0x0c
db      0x03, 0x02, 0x01, 0x00, 0x07, 0x06, 0x05, 0x04
db      0x0b, 0x0a, 0x09, 0x08, 0x0f, 0x0e, 0x0d, 0x0c

align 64
bit_reverse_table:
times 8 db      0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80

align 64
shuf_mask_4B_tags_0_1_2_3:
dd      0x01, 0x05, 0x09, 0x0D, 0x11, 0x15, 0x19, 0x1D, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
dd      0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01, 0x05, 0x09, 0x0D, 0x11, 0x15, 0x19, 0x1D

align 64
shuf_mask_4B_tags_0_4_8_12:
dd      0x01, 0x11, 0xFF, 0xFF, 0x05, 0x15, 0xFF, 0xFF, 0x09, 0x19, 0xFF, 0xFF, 0x0D, 0x1D, 0xFF, 0xFF
dd      0xFF, 0xFF, 0x01, 0x11, 0xFF, 0xFF, 0x05, 0x15, 0xFF, 0xFF, 0x09, 0x19, 0xFF, 0xFF, 0x0D, 0x1D

align 64
all_ffs:
dw      0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff
dw      0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff
dw      0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff
dw      0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff

align 64
all_threes:
dw      0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003
dw      0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003, 0x0003

align 64
all_fffcs:
dw      0xfffc, 0xfffc, 0xfffc, 0xfffc, 0xfffc, 0xfffc, 0xfffc, 0xfffc
dw      0xfffc, 0xfffc, 0xfffc, 0xfffc, 0xfffc, 0xfffc, 0xfffc, 0xfffc
dw      0xfffc, 0xfffc, 0xfffc, 0xfffc, 0xfffc, 0xfffc, 0xfffc, 0xfffc
dw      0xfffc, 0xfffc, 0xfffc, 0xfffc, 0xfffc, 0xfffc, 0xfffc, 0xfffc

align 64
all_3fs:
dw      0x003f, 0x003f, 0x003f, 0x003f, 0x003f, 0x003f, 0x003f, 0x003f
dw      0x003f, 0x003f, 0x003f, 0x003f, 0x003f, 0x003f, 0x003f, 0x003f

align 32
all_ffc0s:
dw      0xffc0, 0xffc0, 0xffc0, 0xffc0, 0xffc0, 0xffc0, 0xffc0, 0xffc0
dw      0xffc0, 0xffc0, 0xffc0, 0xffc0, 0xffc0, 0xffc0, 0xffc0, 0xffc0

byte64_len_to_mask_table:
        dq      0xffffffffffffffff, 0x0000000000000001
        dq      0x0000000000000003, 0x0000000000000007
        dq      0x000000000000000f, 0x000000000000001f
        dq      0x000000000000003f, 0x000000000000007f
        dq      0x00000000000000ff, 0x00000000000001ff
        dq      0x00000000000003ff, 0x00000000000007ff
        dq      0x0000000000000fff, 0x0000000000001fff
        dq      0x0000000000003fff, 0x0000000000007fff
        dq      0x000000000000ffff, 0x000000000001ffff
        dq      0x000000000003ffff, 0x000000000007ffff
        dq      0x00000000000fffff, 0x00000000001fffff
        dq      0x00000000003fffff, 0x00000000007fffff
        dq      0x0000000000ffffff, 0x0000000001ffffff
        dq      0x0000000003ffffff, 0x0000000007ffffff
        dq      0x000000000fffffff, 0x000000001fffffff
        dq      0x000000003fffffff, 0x000000007fffffff
        dq      0x00000000ffffffff, 0x00000001ffffffff
        dq      0x00000003ffffffff, 0x00000007ffffffff
        dq      0x0000000fffffffff, 0x0000001fffffffff
        dq      0x0000003fffffffff, 0x0000007fffffffff
        dq      0x000000ffffffffff, 0x000001ffffffffff
        dq      0x000003ffffffffff, 0x000007ffffffffff
        dq      0x00000fffffffffff, 0x00001fffffffffff
        dq      0x00003fffffffffff, 0x00007fffffffffff
        dq      0x0000ffffffffffff, 0x0001ffffffffffff
        dq      0x0003ffffffffffff, 0x0007ffffffffffff
        dq      0x000fffffffffffff, 0x001fffffffffffff
        dq      0x003fffffffffffff, 0x007fffffffffffff
        dq      0x00ffffffffffffff, 0x01ffffffffffffff
        dq      0x03ffffffffffffff, 0x07ffffffffffffff
        dq      0x0fffffffffffffff, 0x1fffffffffffffff
        dq      0x3fffffffffffffff, 0x7fffffffffffffff
        dq      0xffffffffffffffff

align 64
add_64:
dq      64, 64, 64, 64, 64, 64, 64, 64

align 32
all_64w:
dw      64, 64, 64, 64, 64, 64, 64, 64
dw      64, 64, 64, 64, 64, 64, 64, 64

extr_bits_0_4_8_12:
db      00010001b, 00010001b, 00000000b, 00000000b

extr_bits_1_5_9_13:
db      00100010b, 00100010b, 00000000b, 00000000b

extr_bits_2_6_10_14:
db      01000100b, 01000100b, 00000000b, 00000000b

extr_bits_3_7_11_15:
db      10001000b, 10001000b, 00000000b, 00000000b

alignr_mask:
dw      0xffff, 0xffff, 0xffff, 0xffff
dw      0x0000, 0xffff, 0xffff, 0xffff
dw      0xffff, 0x0000, 0xffff, 0xffff
dw      0x0000, 0x0000, 0xffff, 0xffff
dw      0xffff, 0xffff, 0x0000, 0xffff
dw      0x0000, 0xffff, 0x0000, 0xffff
dw      0xffff, 0x0000, 0x0000, 0xffff
dw      0x0000, 0x0000, 0x0000, 0xffff
dw      0xffff, 0xffff, 0xffff, 0x0000
dw      0x0000, 0xffff, 0xffff, 0x0000
dw      0xffff, 0x0000, 0xffff, 0x0000
dw      0x0000, 0x0000, 0xffff, 0x0000
dw      0xffff, 0xffff, 0x0000, 0x0000
dw      0x0000, 0xffff, 0x0000, 0x0000
dw      0xffff, 0x0000, 0x0000, 0x0000
dw      0x0000, 0x0000, 0x0000, 0x0000

mov_16B_mask:
dw      0000000000000000b, 0000000000001111b, 0000000011110000b, 0000000011111111b
dw      0000111100000000b, 0000111100001111b, 0000111111110000b, 0000111111111111b
dw      1111000000000000b, 1111000000001111b, 1111000011110000b, 1111000011111111b
dw      1111111100000000b, 1111111100001111b, 1111111111110000b, 1111111111111111b

mov_8B_mask:
dw      1100110011001100b, 1100110011001111b, 1100110011111100b, 1100110011111111b
dw      1100111111001100b, 1100111111001111b, 1100111111111100b, 1100111111111111b
dw      1111110011001100b, 1111110011001111b, 1111110011111100b, 1111110011111111b
dw      1111111111001100b, 1111111111001111b, 1111111111111100b, 1111111111111111b

mov_4B_mask:
dw      1110111011101110b, 1110111011101111b, 1110111011111110b, 1110111011111111b
dw      1110111111101110b, 1110111111101111b, 1110111111111110b, 1110111111111111b
dw      1111111011101110b, 1111111011101111b, 1111111011111110b, 1111111011111111b
dw      1111111111101110b, 1111111111101111b, 1111111111111110b, 1111111111111111b

;; Calculate address for next bytes of keystream (KS)
;; Memory for KS is laid out in the following way:
;; - There are 128 bytes of KS for each buffer spread in chunks of 16 bytes,
;;   interleaving with KS from other 3 buffers, every 512 bytes
;; - There are 16 bytes of KS every 64 bytes, for every buffer

;; - To access the 512-byte chunk, containing the 128 bytes of KS for the 4 buffers,
;;   lane4_idx
;; - To access the next 16 bytes of KS for a buffer, bytes16_idx is used
;; - To access a 16-byte chunk inside a 64-byte chunk, ks_idx is used
%define GET_KS(base, lane4_idx, bytes16_idx, ks_idx) (base + lane4_idx * 512 + bytes16_idx * 64 + ks_idx * 16)

; Define Stack Layout
START_FIELDS
;;;     name                    size            align
FIELD   _TEMP_DIGEST_SAVE,      16*64,          64
FIELD   _RSP,                   8,              8
%assign STACK_SPACE     _FIELD_OFFSET

mksection .text

%ifdef LINUX
%define arg1 rdi
%define arg2 rsi
%define arg3 rdx
%define arg4 rcx
%define arg5 r8
%define arg6 r9d
%define arg7 qword [rsp + 8]
%else
%define arg1 rcx
%define arg2 rdx
%define arg3 r8
%define arg4 r9
%define arg5 qword [rsp + 40]
%define arg6 qword [rsp + 48]
%define arg7 qword [rsp + 56]
%endif

%define OFS_R1  (16*(4*16))
%define OFS_R2  (OFS_R1 + (4*16))

%ifidn __OUTPUT_FORMAT__, win64
        %define XMM_STORAGE     16*10
        %define GP_STORAGE      9*8
%else
        %define XMM_STORAGE     0
        %define GP_STORAGE      7*8
%endif
%define LANE_STORAGE    64
%define KEYSTR_STORAGE  64*16

%define VARIABLE_OFFSET KEYSTR_STORAGE + XMM_STORAGE + LANE_STORAGE + GP_STORAGE
%define KEYSTR_OFFSET 0
%define XMM_OFFSET KEYSTR_STORAGE
%define LANE_OFFSET XMM_OFFSET + XMM_STORAGE
%define COMPLETE_OFFSET (LANE_OFFSET + 32)
%define GP_OFFSET LANE_OFFSET + LANE_STORAGE

%macro FUNC_SAVE 0
        mov     rax, rsp
        sub     rsp, VARIABLE_OFFSET
        and     rsp, ~63

%ifidn __OUTPUT_FORMAT__, win64
        ; xmm6:xmm15 need to be maintained for Windows
        vmovdqa [rsp + XMM_OFFSET + 0*16], xmm6
        vmovdqa [rsp + XMM_OFFSET + 1*16], xmm7
        vmovdqa [rsp + XMM_OFFSET + 2*16], xmm8
        vmovdqa [rsp + XMM_OFFSET + 3*16], xmm9
        vmovdqa [rsp + XMM_OFFSET + 4*16], xmm10
        vmovdqa [rsp + XMM_OFFSET + 5*16], xmm11
        vmovdqa [rsp + XMM_OFFSET + 6*16], xmm12
        vmovdqa [rsp + XMM_OFFSET + 7*16], xmm13
        vmovdqa [rsp + XMM_OFFSET + 8*16], xmm14
        vmovdqa [rsp + XMM_OFFSET + 9*16], xmm15
        mov     [rsp + GP_OFFSET + 56], rdi
        mov     [rsp + GP_OFFSET + 64], rsi
%endif
        mov     [rsp + GP_OFFSET],      r12
        mov     [rsp + GP_OFFSET + 8],  r13
        mov     [rsp + GP_OFFSET + 16], r14
        mov     [rsp + GP_OFFSET + 24], r15
        mov     [rsp + GP_OFFSET + 32], rbx
        mov     [rsp + GP_OFFSET + 40], rax ;; rsp pointer
        mov     [rsp + GP_OFFSET + 48], rbp
        ;; rbp is the frame base for the keystream and lane lengths, so the
        ;; shared cipher functions can address them at any call depth
        mov     rbp, rsp
%endmacro

%macro FUNC_RESTORE 0

%ifdef SAFE_DATA
        ; k7 is a temporary mask in ADD_MOD31 and can hold state-dependent bits
        kxorq   k7, k7, k7
%endif

%ifidn __OUTPUT_FORMAT__, win64
        vmovdqa xmm6,  [rsp + XMM_OFFSET + 0*16]
        vmovdqa xmm7,  [rsp + XMM_OFFSET + 1*16]
        vmovdqa xmm8,  [rsp + XMM_OFFSET + 2*16]
        vmovdqa xmm9,  [rsp + XMM_OFFSET + 3*16]
        vmovdqa xmm10, [rsp + XMM_OFFSET + 4*16]
        vmovdqa xmm11, [rsp + XMM_OFFSET + 5*16]
        vmovdqa xmm12, [rsp + XMM_OFFSET + 6*16]
        vmovdqa xmm13, [rsp + XMM_OFFSET + 7*16]
        vmovdqa xmm14, [rsp + XMM_OFFSET + 8*16]
        vmovdqa xmm15, [rsp + XMM_OFFSET + 9*16]
        mov     rdi, [rsp + GP_OFFSET + 56]
        mov     rsi, [rsp + GP_OFFSET + 64]
%endif
        mov     r12, [rsp + GP_OFFSET]
        mov     r13, [rsp + GP_OFFSET + 8]
        mov     r14, [rsp + GP_OFFSET + 16]
        mov     r15, [rsp + GP_OFFSET + 24]
        mov     rbx, [rsp + GP_OFFSET + 32]
        mov     rbp, [rsp + GP_OFFSET + 48]
        mov     rsp, [rsp + GP_OFFSET + 40]
%endmacro

; This macro reorder the LFSR registers
; after N rounds (1 <= N <= 15), since the registers
; are shifted every round
;
; The macro clobbers ZMM0-15
;
%macro REORDER_LFSR 3
%define %%STATE      %1 ; [in] Pointer to LFSR state
%define %%NUM_ROUNDS %2 ; [immediate] Number of key generation rounds
%define %%LANE_MASK  %3  ; [in] Mask register with lanes to update

%if %%NUM_ROUNDS != 16
%assign i 0
%rep 16
        vmovdqa32 APPEND(zmm,i){%%LANE_MASK}, [%%STATE + 64*i]
%assign i (i+1)
%endrep

%assign i 0
%assign j %%NUM_ROUNDS
%rep 16
        vmovdqa32 [%%STATE + 64*i]{%%LANE_MASK}, APPEND(zmm,j)
%assign i (i+1)
%assign j ((j+1) % 16)
%endrep
%endif ;; %%NUM_ROUNDS != 16

%endmacro

;
; Perform a partial 16x16 transpose (as opposed to a full 16x16 transpose),
; where the output is chunks of 16 bytes from 4 different buffers interleaved
; in each register (all ZMM registers)
;
; Input:
; a0 a1 a2 a3 a4 a5 a6 a7 .... a15
; b0 b1 b2 b3 b4 b5 b6 b7 .... b15
; c0 c1 c2 c3 c4 c5 c6 c7 .... c15
; d0 d1 d2 d3 d4 d5 d6 d7 .... d15
;
; Output:
; a0 b0 c0 d0 a4 b4 c4 d4 .... d12
; a1 b1 c1 d1 a5 b5 c5 d5 .... d13
; a2 b2 c2 d2 a6 b6 c6 d6 .... d14
; a3 b3 c3 d3 a7 b7 c7 d7 .... d15
;
%macro TRANSPOSE16_U32_INTERLEAVED 26
%define %%IN00  %1 ; [in/out] Bytes 0-3 for all buffers (in) / Bytes 0-15 for buffers 3,7,11,15 (out)
%define %%IN01  %2 ; [in/out] Bytes 4-7 for all buffers (in) / Bytes 16-31 for buffers 3,7,11,15 (out)
%define %%IN02  %3 ; [in/out] Bytes 8-11 for all buffers (in) / Bytes 32-47 for buffers 3,7,11,15 (out)
%define %%IN03  %4 ; [in/out] Bytes 12-15 for all buffers (in) / Bytes 48-63 for buffers 3,7,11,15 (out)
%define %%IN04  %5 ; [in/clobbered] Bytes 16-19 for all buffers (in)
%define %%IN05  %6 ; [in/clobbered] Bytes 20-23 for all buffers (in)
%define %%IN06  %7 ; [in/clobbered] Bytes 24-27 for all buffers (in)
%define %%IN07  %8 ; [in/clobbered] Bytes 28-31 for all buffers (in)
%define %%IN08  %9 ; [in/clobbered] Bytes 32-35 for all buffers (in)
%define %%IN09 %10 ; [in/clobbered] Bytes 36-39 for all buffers (in)
%define %%IN10 %11 ; [in/clobbered] Bytes 40-43 for all buffers (in)
%define %%IN11 %12 ; [in/clobbered] Bytes 44-47 for all buffers (in)
%define %%IN12 %13 ; [in/out] Bytes 48-51 for all buffers (in) / Bytes 0-15 for buffers 2,6,10,14 (out)
%define %%IN13 %14 ; [in/out] Bytes 52-55 for all buffers (in) / Bytes 16-31 for buffers 2,6,10,14 (out)
%define %%IN14 %15 ; [in/out] Bytes 56-59 for all buffers (in) / Bytes 32-47 for buffers 2,6,10,14 (out)
%define %%IN15 %16 ; [in/out] Bytes 60-63 for all buffers (in) / Bytes 48-63 for buffers 2,6,10,14 (out)
%define %%T0   %17 ; [out] Bytes 32-47 for buffers 1,5,9,13 (out)
%define %%T1   %18 ; [out] Bytes 48-63 for buffers 1,5,9,13 (out)
%define %%T2   %19 ; [out] Bytes 32-47 for buffers 0,4,8,12 (out)
%define %%T3   %20 ; [out] Bytes 48-63 for buffers 0,4,8,12 (out)
%define %%K0   %21 ; [out] Bytes 0-15 for buffers 1,5,9,13 (out)
%define %%K1   %22 ; [out] Bytes 16-31for buffers 1,5,9,13 (out)
%define %%K2   %23 ; [out] Bytes 0-15 for buffers 0,4,8,12 (out)
%define %%K3   %24 ; [out] Bytes 16-31 for buffers 0,4,8,12 (out)
%define %%K4   %25 ; [clobbered] Temporary register
%define %%K5   %26 ; [clobbered] Temporary register

        vpunpckldq      %%K0, %%IN00, %%IN01
        vpunpckhdq      %%K1, %%IN00, %%IN01
        vpunpckldq      %%T0, %%IN02, %%IN03
        vpunpckhdq      %%T1, %%IN02, %%IN03

        vpunpckldq      %%IN00, %%IN04, %%IN05
        vpunpckhdq      %%IN01, %%IN04, %%IN05
        vpunpckldq      %%IN02, %%IN06, %%IN07
        vpunpckhdq      %%IN03, %%IN06, %%IN07

        vpunpcklqdq     %%K2, %%K0, %%T0
        vpunpckhqdq     %%K3, %%K0, %%T0
        vpunpcklqdq     %%T2, %%K1, %%T1
        vpunpckhqdq     %%T3, %%K1, %%T1

        vpunpcklqdq     %%K0, %%IN00, %%IN02
        vpunpckhqdq     %%K1, %%IN00, %%IN02
        vpunpcklqdq     %%T0, %%IN01, %%IN03
        vpunpckhqdq     %%T1, %%IN01, %%IN03

        vpunpckldq      %%K4, %%IN08, %%IN09
        vpunpckhdq      %%K5, %%IN08, %%IN09
        vpunpckldq      %%IN04, %%IN10, %%IN11
        vpunpckhdq      %%IN05, %%IN10, %%IN11
        vpunpckldq      %%IN06, %%IN12, %%IN13
        vpunpckhdq      %%IN07, %%IN12, %%IN13
        vpunpckldq      %%IN10, %%IN14, %%IN15
        vpunpckhdq      %%IN11, %%IN14, %%IN15

        vpunpcklqdq     %%IN12, %%K4, %%IN04
        vpunpckhqdq     %%IN13, %%K4, %%IN04
        vpunpcklqdq     %%IN14, %%K5, %%IN05
        vpunpckhqdq     %%IN15, %%K5, %%IN05
        vpunpcklqdq     %%IN00, %%IN06, %%IN10
        vpunpckhqdq     %%IN01, %%IN06, %%IN10
        vpunpcklqdq     %%IN02, %%IN07, %%IN11
        vpunpckhqdq     %%IN03, %%IN07, %%IN11
%endmacro

;
; Perform a partial 4x16 transpose
; where the output is chunks of 16 bytes from 4 different buffers interleaved
; in each register (all ZMM registers)
;
; Input:
; a0 a1 a2 a3 a4 a5 a6 a7 .... a15
; b0 b1 b2 b3 b4 b5 b6 b7 .... b15
; c0 c1 c2 c3 c4 c5 c6 c7 .... c15
; d0 d1 d2 d3 d4 d5 d6 d7 .... d15
;
; Output:
; a0 b0 c0 d0 a4 b4 c4 d4 .... d12
; a1 b1 c1 d1 a5 b5 c5 d5 .... d13
; a2 b2 c2 d2 a6 b6 c6 d6 .... d14
; a3 b3 c3 d3 a7 b7 c7 d7 .... d15
;
%macro TRANSPOSE4_U32_INTERLEAVED 8
%define %%IN00  %1 ; [in/out] Bytes 0-3 for all buffers (in) / Bytes 0-15 for buffers 0,4,8,12 (out)
%define %%IN01  %2 ; [in/out] Bytes 4-7 for all buffers (in) / Bytes 0-15 for buffers 1,5,9,13 (out)
%define %%IN02  %3 ; [in/out] Bytes 8-11 for all buffers (in) / Bytes 0-15 for buffers 2,6,10,14 (out)
%define %%IN03  %4 ; [in/out] Bytes 12-15 for all buffers (in) / Bytes 0-15 for buffers 3,7,11,15 (out)
%define %%T0   %5 ; [clobbered] Temporary ZMM register
%define %%T1   %6 ; [clobbered] Temporary ZMM register
%define %%K0   %7 ; [clobbered] Temporary ZMM register
%define %%K1   %8 ; [clobbered] Temporary ZMM register

        vpunpckldq      %%K0, %%IN00, %%IN01
        vpunpckhdq      %%K1, %%IN00, %%IN01
        vpunpckldq      %%T0, %%IN02, %%IN03
        vpunpckhdq      %%T1, %%IN02, %%IN03

        vpunpcklqdq     %%IN00, %%K0, %%T0
        vpunpckhqdq     %%IN01, %%K0, %%T0
        vpunpcklqdq     %%IN02, %%K1, %%T1
        vpunpckhqdq     %%IN03, %%K1, %%T1
%endmacro

;
; Performs a 4x16 32-bit transpose
;
; Input (each item is a 32-bit word):
; A0 A1 .. A15
; B0 B1 .. B15
; C0 C1 .. C15
; D0 D1 .. D15
;
; Output (each item is a 32-bit word):
; A0  B0  C0  D0  A1  B1 ..  C3  D3
; A4  B4  C4  D4  A5  B5 ..  C7  D7
; A8  B8  C8  D8  A9  B9 ..  C11 D11
; A12 B12 C12 D12 A13 B13 .. C15 D15
;
%macro TRANSPOSE4_U32 16
%define %%IN00 %1  ; [in/out] Input row 0 / Output column 0
%define %%IN01 %2  ; [in/out] Input row 1 / Output column 1
%define %%IN02 %3  ; [in/out] Input row 2 / Output column 2
%define %%IN03 %4  ; [in/out] Input row 3 / Output column 3
%define %%T0   %5  ; [clobbered] Temporary ZMM register
%define %%T1   %6  ; [clobbered] Temporary ZMM register
%define %%T2   %7  ; [clobbered] Temporary ZMM register
%define %%T3   %8  ; [clobbered] Temporary ZMM register
%define %%K0   %9  ; [clobbered] Temporary ZMM register
%define %%K1   %10 ; [clobbered] Temporary ZMM register
%define %%K2   %11 ; [clobbered] Temporary ZMM register
%define %%K3   %12 ; [clobbered] Temporary ZMM register
%define %%H0   %13 ; [clobbered] Temporary ZMM register
%define %%H1   %14 ; [clobbered] Temporary ZMM register
%define %%H2   %15 ; [clobbered] Temporary ZMM register
%define %%H3   %16 ; [clobbered] Temporary ZMM register

        vpunpckldq      %%K0, %%IN00, %%IN01
        vpunpckhdq      %%K1, %%IN00, %%IN01
        vpunpckldq      %%T0, %%IN02, %%IN03
        vpunpckhdq      %%T1, %%IN02, %%IN03

        vpunpcklqdq     %%K2, %%K0, %%T0
        vpunpckhqdq     %%T2, %%K0, %%T0
        vpunpcklqdq     %%K3, %%K1, %%T1
        vpunpckhqdq     %%T3, %%K1, %%T1

        vshufi64x2      %%H0, %%K2, %%T2, 0x44
        vshufi64x2      %%H1, %%K2, %%T2, 0xee
        vshufi64x2      %%H2, %%K3, %%T3, 0x44
        vshufi64x2      %%H3, %%K3, %%T3, 0xee

        vshufi64x2      %%IN00, %%H0, %%H2, 0x88
        vshufi64x2      %%IN01, %%H0, %%H2, 0xdd
        vshufi64x2      %%IN02, %%H1, %%H3, 0x88
        vshufi64x2      %%IN03, %%H1, %%H3, 0xdd

%endmacro

;;
;; Load LFSR register from memory into XMM register
;;
%macro LOAD_LFSR 5
%define %%STATE     %1 ;; [in] ZUC state
%define %%ROUND_NUM %2 ;; [in] GP Register with Round number
%define %%REG_IDX   %3 ;; [in] Register index to load (immediate)
%define %%TMP       %4 ;; [clobbered] Temp GP reg
%define %%LFSR      %5 ;; [out] XMM register to contain LFSR

        lea     %%TMP, [%%ROUND_NUM + %%REG_IDX]
        and     %%TMP, 0xf
        shl     %%TMP, 6
        vmovdqa64  %%LFSR, [%%TMP + %%STATE]

%endmacro

;;
;; Store LFSR register to memory from XMM register
;;
%macro STORE_LFSR 6
%define %%STATE     %1 ;; [in] ZUC state
%define %%ROUND_NUM %2 ;; [in] GP Register with Round number
%define %%REG_IDX   %3 ;; [in] Register index to load (immediate)
%define %%TMP       %4 ;; [clobbered] Temp GP reg
%define %%LFSR      %5 ;; [in] XMM register to contain LFSR
%define %%LANE_MASK %6  ; [in] Mask register with lanes to update

        lea     %%TMP, [%%ROUND_NUM + %%REG_IDX]
        and     %%TMP, 0xf
        shl     %%TMP, 6
        vmovdqa32  [%%TMP + %%STATE]{%%LANE_MASK}, %%LFSR

%endmacro
;
; Calculates X0-X3 from LFSR registers
;
%macro  BITS_REORG16 16-17
%define %%STATE         %1  ; [in] ZUC state
%define %%ROUND_NUM     %2  ; [in] Round number (register or constant)
%define %%TMP           %3  ; [clobbered] Temporary GP register (used when ROUND_NUM is a register), or "no_reg"
%define %%LFSR_0        %4  ; [clobbered] LFSR_0
%define %%LFSR_2        %5  ; [clobbered] LFSR_2
%define %%LFSR_5        %6  ; [clobbered] LFSR_5
%define %%LFSR_7        %7  ; [clobbered] LFSR_7
%define %%LFSR_9        %8  ; [clobbered] LFSR_9
%define %%LFSR_11       %9  ; [clobbered] LFSR_11
%define %%LFSR_14       %10 ; [clobbered] LFSR_14
%define %%LFSR_15       %11 ; [clobbered] LFSR_15
%define %%ZTMP          %12 ; [clobbered] Temporary ZMM register
%define %%BLEND_KMASK   %13 ; [in] Blend K-mask
%define %%X0            %14 ; [out] ZMM register containing X0 of all lanes
%define %%X1            %15 ; [out] ZMM register containing X1 of all lanes
%define %%X2            %16 ; [out] ZMM register containing X2 of all lanes
%define %%X3            %17 ; [out] ZMM register containing X3 of all lanes (only for work mode)

%ifnum %%ROUND_NUM
        vmovdqa64   %%LFSR_15, [%%STATE + ((15 + %%ROUND_NUM) % 16)*64]
        vmovdqa64   %%LFSR_14, [%%STATE + ((14 + %%ROUND_NUM) % 16)*64]
        vmovdqa64   %%LFSR_11, [%%STATE + ((11 + %%ROUND_NUM) % 16)*64]
        vmovdqa64   %%LFSR_9,  [%%STATE + (( 9 + %%ROUND_NUM) % 16)*64]
        vmovdqa64   %%LFSR_7,  [%%STATE + (( 7 + %%ROUND_NUM) % 16)*64]
        vmovdqa64   %%LFSR_5,  [%%STATE + (( 5 + %%ROUND_NUM) % 16)*64]
%if (%0 == 17) ; Only needed when generating X3 (for "working" mode)
        vmovdqa64   %%LFSR_2,  [%%STATE + (( 2 + %%ROUND_NUM) % 16)*64]
        vmovdqa64   %%LFSR_0,  [%%STATE + (( 0 + %%ROUND_NUM) % 16)*64]
%endif
%else ; %%ROUND_NUM is num
        LOAD_LFSR %%STATE, %%ROUND_NUM, 15, %%TMP, %%LFSR_15
        LOAD_LFSR %%STATE, %%ROUND_NUM, 14, %%TMP, %%LFSR_14
        LOAD_LFSR %%STATE, %%ROUND_NUM, 11, %%TMP, %%LFSR_11
        LOAD_LFSR %%STATE, %%ROUND_NUM, 9, %%TMP, %%LFSR_9
        LOAD_LFSR %%STATE, %%ROUND_NUM, 7, %%TMP, %%LFSR_7
        LOAD_LFSR %%STATE, %%ROUND_NUM, 5, %%TMP, %%LFSR_5
%if (%0 == 17) ; Only needed when generating X3 (for "working" mode)
        LOAD_LFSR %%STATE, %%ROUND_NUM, 2, %%TMP, %%LFSR_2
        LOAD_LFSR %%STATE, %%ROUND_NUM, 0, %%TMP, %%LFSR_0
%endif
%endif

        vpsrld  %%LFSR_15, 15
        vpslld  %%LFSR_14, 16
        vpslld  %%LFSR_9, 1
        vpslld  %%LFSR_5, 1
        vpshldd %%X0, %%LFSR_15, %%LFSR_14, 16
        vpshldd %%X1, %%LFSR_11, %%LFSR_9, 16
        vpshldd %%X2, %%LFSR_7, %%LFSR_5, 16
%if (%0 == 17)
        vpslld  %%LFSR_0, 1
        vpshldd %%X3, %%LFSR_2, %%LFSR_0, 16
%endif
%endmacro

;
; Updates R1-R2, using X0-X3 and generates W (if needed)
;
%macro NONLIN_FUN16  12-13
%define %%STATE     %1  ; [in] ZUC state
%define %%X0        %2  ; [in] ZMM register containing X0 of all lanes
%define %%X1        %3  ; [in] ZMM register containing X1 of all lanes
%define %%X2        %4  ; [in] ZMM register containing X2 of all lanes
%define %%R1        %5  ; [in/out] ZMM register to contain R1 for all lanes
%define %%R2        %6  ; [in/out] ZMM register to contain R2 for all lanes
%define %%ZTMP1     %7  ; [clobbered] Temporary ZMM register
%define %%ZTMP2     %8  ; [clobbered] Temporary ZMM register
%define %%ZTMP3     %9  ; [clobbered] Temporary ZMM register
%define %%ZTMP4     %10 ; [clobbered] Temporary ZMM register
%define %%ZTMP5     %11 ; [clobbered] Temporary ZMM register
%define %%ZTMP6     %12 ; [clobbered] Temporary ZMM register
%define %%W         %13 ; [out] ZMM register to contain W for all lanes

%if (%0 == 13)
        vpxorq  %%W, %%X0, %%R1
        vpaddd  %%W, %%R2    ; W = (BRC_X0 ^ F_R1) + F_R2
%endif

        ; P = W1L || W2H and Q = W2L || W1H are only used by L1/L2.
        ; Since L1/L2 commute with rotations, rotate P/Q by 16 bits first:
        ; P' = rot16(P) and Q' = rot16(Q). These are direct word selects
        ; from W1/W2, avoiding vpshldd.
        ; (0xD8 selects C ? B : A; 0xE4 selects C ? A : B)
        vpaddd  %%ZTMP1, %%R1, %%X1             ; W1 = F_R1 + BRC_X1
        vpxorq  %%ZTMP2, %%R2, %%X2             ; W2 = F_R2 ^ BRC_X2
        vmovdqa64 %%ZTMP5, %%ZTMP1
        vpternlogd %%ZTMP1, %%ZTMP2, [rel hi16_dmask]{1to16}, 0xD8 ; P' = W2H:W1L
        vpternlogd %%ZTMP2, %%ZTMP5, [rel hi16_dmask]{1to16}, 0xD8 ; Q' = W1H:W2L

        ; U' = rot8(L1(P)) = rot24(L1(P'))
        ;    = rot16(P') ^ rot24(P') ^ rot2(P' ^ rot8(P') ^ rot24(P'))
        ; (rotated by 8 so that the S0 bytes of U' are the even bytes)
        vpshufb     %%ZTMP3, %%ZTMP1, [rel rotl8_shuf]
        vpshufb     %%ZTMP4, %%ZTMP1, [rel rotl24_shuf]
        vpternlogq  %%ZTMP3, %%ZTMP1, %%ZTMP4, 0x96 ; (A ^ B) ^ C
        vprold      %%ZTMP3, %%ZTMP3, 2
        vpshufb     %%ZTMP1, %%ZTMP1, [rel rotl16_shuf]
        vpternlogq  %%ZTMP1, %%ZTMP3, %%ZTMP4, 0x96 ; ZTMP1 = U'

        ; ZTMP2 = V = L2(Q) = rot16(L2(Q'))
        ;   = rot16(Q') ^ rot24(Q') ^ rot30(Q' ^ rot8(Q') ^ rot16(Q'))
        vpshufb     %%ZTMP3, %%ZTMP2, [rel rotl16_shuf]
        vpshufb     %%ZTMP4, %%ZTMP2, [rel rotl8_shuf]
        vpternlogq  %%ZTMP4, %%ZTMP2, %%ZTMP3, 0x96 ; (A ^ B) ^ C
        vprold      %%ZTMP4, %%ZTMP4, 30
        vpshufb     %%ZTMP2, %%ZTMP2, [rel rotl24_shuf]
        vpternlogq  %%ZTMP2, %%ZTMP3, %%ZTMP4, 0x96 ; ZTMP2 = V

        ; S-boxes: S0 on the odd bytes and S1 on the even bytes of U and V,
        ; i.e. on the even bytes of U' and the odd bytes of V for S0.
        ; A = U' even bytes + V odd bytes (all S0 inputs)
        ; B = U' odd bytes + V even bytes (all S1 inputs)
        vmovdqa64   %%ZTMP3, %%ZTMP1
        vpternlogd  %%ZTMP1, %%ZTMP2, [rel S0_bytes_dmask]{1to16}, 0xD8 ; A
        vpternlogd  %%ZTMP2, %%ZTMP3, [rel S0_bytes_dmask]{1to16}, 0xD8 ; B

        ; S0(A) = (S0_q_mat * q) ^ S0_r_tab[r]
        ; No nibble masking needed: vpermb only uses index bits 5:0 (tables
        ; are replicated 4x) and S0_q_mat ignores the high nibble of q.
        vpsrlq  %%ZTMP4, %%ZTMP1, 4                             ; x1
        vpermb  %%ZTMP5, %%ZTMP1, [rel P1]                      ; P1[x2]
        vpxorq  %%ZTMP4, %%ZTMP4, %%ZTMP5                       ; q
        vpermb  %%ZTMP5, %%ZTMP4, [rel P2]                      ; P2[q]
        vpxorq  %%ZTMP1, %%ZTMP1, %%ZTMP5                       ; r
        vpermb  %%ZTMP5, %%ZTMP1, [rel S0_r_tab]
        vgf2p8affineqb %%ZTMP4, %%ZTMP4, [rel S0_q_mat], 0x00
        vpxorq  %%ZTMP1, %%ZTMP4, %%ZTMP5                       ; S0(A)

        ; S1(B)
        vgf2p8affineqb    %%ZTMP2, %%ZTMP2, [rel Aes_to_Zuc], 0x00
        vgf2p8affineinvqb %%ZTMP2, %%ZTMP2, [rel S1_out_mat], 0x55 ; S1(B)

        ; R2 = S0(A) odd bytes + S1(B) even bytes
        ; R1 = rot24(S1(B) odd bytes + S0(A) even bytes), undoing the rot8
        vmovdqa64   %%R2, %%ZTMP1
        vpternlogd  %%R2, %%ZTMP2, [rel S0_bytes_dmask]{1to16}, 0xE4
        vpternlogd  %%ZTMP1, %%ZTMP2, [rel S0_bytes_dmask]{1to16}, 0xD8
        vpshufb     %%R1, %%ZTMP1, [rel rotl24_shuf]
%endmacro

;
; Function to store 64 bytes of keystream for 16 buffers
; Note: all the 64*16 bytes are not store contiguously,
;       the first 256 bytes (containing 64 bytes from 4 buffers)
;       are stored in the first half of the first 512 bytes,
;       then there is a gap of 256 bytes and then the next 256 bytes
;       are written, and so on.
;
%macro  STORE_KSTR16 18-25
%define %%KS          %1  ; [in] Pointer to keystream
%define %%DATA64B_L0  %2  ; [in] 64 bytes of keystream for lane 0
%define %%DATA64B_L1  %3  ; [in] 64 bytes of keystream for lane 1
%define %%DATA64B_L2  %4  ; [in] 64 bytes of keystream for lane 2
%define %%DATA64B_L3  %5  ; [in] 64 bytes of keystream for lane 3
%define %%DATA64B_L4  %6  ; [in] 64 bytes of keystream for lane 4
%define %%DATA64B_L5  %7  ; [in] 64 bytes of keystream for lane 5
%define %%DATA64B_L6  %8  ; [in] 64 bytes of keystream for lane 6
%define %%DATA64B_L7  %9  ; [in] 64 bytes of keystream for lane 7
%define %%DATA64B_L8  %10 ; [in] 64 bytes of keystream for lane 8
%define %%DATA64B_L9  %11 ; [in] 64 bytes of keystream for lane 9
%define %%DATA64B_L10 %12 ; [in] 64 bytes of keystream for lane 10
%define %%DATA64B_L11 %13 ; [in] 64 bytes of keystream for lane 11
%define %%DATA64B_L12 %14 ; [in] 64 bytes of keystream for lane 12
%define %%DATA64B_L13 %15 ; [in] 64 bytes of keystream for lane 13
%define %%DATA64B_L14 %16 ; [in] 64 bytes of keystream for lane 14
%define %%DATA64B_L15 %17 ; [in] 64 bytes of keystream for lane 15
%define %%KEY_OFF     %18 ; [in] Offset to start writing Keystream
%define %%LANE_MASK   %19 ; [in] Lane mask with lanes to generate all keystream words
%define %%ALIGN_MASK  %20 ; [in] Address with alignr masks
%define %%MOV_MASK    %21 ; [in] Address with move masks
%define %%TMP         %22 ; [in] Temporary GP register
%define %%KMASK1      %23 ; [clobbered] Temporary K mask
%define %%KMASK2      %24 ; [clobbered] Temporary K mask
%define %%SKIP_ROUNDS %25 ; [constant] Number of rounds to skip (1, 2 or 4)

%if (%0 == 18)
        vmovdqu64 [%%KS + %%KEY_OFF*4], %%DATA64B_L0
        vmovdqu64 [%%KS + %%KEY_OFF*4 + 64], %%DATA64B_L1
        vmovdqu64 [%%KS + %%KEY_OFF*4 + 2*64], %%DATA64B_L2
        vmovdqu64 [%%KS + %%KEY_OFF*4 + 3*64], %%DATA64B_L3

        vmovdqu64 [%%KS + %%KEY_OFF*4 + 512], %%DATA64B_L4
        vmovdqu64 [%%KS + %%KEY_OFF*4 + 512 + 64], %%DATA64B_L5
        vmovdqu64 [%%KS + %%KEY_OFF*4 + 512 + 2*64], %%DATA64B_L6
        vmovdqu64 [%%KS + %%KEY_OFF*4 + 512 + 3*64], %%DATA64B_L7

        vmovdqu64 [%%KS + %%KEY_OFF*4 + 512*2], %%DATA64B_L8
        vmovdqu64 [%%KS + %%KEY_OFF*4 + 512*2 + 64], %%DATA64B_L9
        vmovdqu64 [%%KS + %%KEY_OFF*4 + 512*2 + 64*2], %%DATA64B_L10
        vmovdqu64 [%%KS + %%KEY_OFF*4 + 512*2 + 64*3], %%DATA64B_L11

        vmovdqu64 [%%KS + %%KEY_OFF*4 + 512*3], %%DATA64B_L12
        vmovdqu64 [%%KS + %%KEY_OFF*4 + 512*3 + 64], %%DATA64B_L13
        vmovdqu64 [%%KS + %%KEY_OFF*4 + 512*3 + 64*2], %%DATA64B_L14
        vmovdqu64 [%%KS + %%KEY_OFF*4 + 512*3 + 64*3], %%DATA64B_L15
%else
        pext      DWORD(%%TMP), DWORD(%%LANE_MASK), [rel extr_bits_0_4_8_12]
        kmovq     %%KMASK1, [%%ALIGN_MASK + 8*%%TMP]
        kmovw     %%KMASK2, [%%MOV_MASK + 2*%%TMP]
        ; Shifting left 4/8/16 bytes of KS for lanes which first 4/8/16 bytes are skipped
%if %%SKIP_ROUNDS == 4
        vmovdqu8 %%DATA64B_L3{%%KMASK1}, %%DATA64B_L2
        vmovdqu8 %%DATA64B_L2{%%KMASK1}, %%DATA64B_L1
        vmovdqu8 %%DATA64B_L1{%%KMASK1}, %%DATA64B_L0
%else
        vpalignr  %%DATA64B_L3{%%KMASK1}, %%DATA64B_L3, %%DATA64B_L2, (16 - %%SKIP_ROUNDS * 4)
        vpalignr  %%DATA64B_L2{%%KMASK1}, %%DATA64B_L2, %%DATA64B_L1, (16 - %%SKIP_ROUNDS * 4)
        vpalignr  %%DATA64B_L1{%%KMASK1}, %%DATA64B_L1, %%DATA64B_L0, (16 - %%SKIP_ROUNDS * 4)
        vpalignr  %%DATA64B_L0{%%KMASK1}, %%DATA64B_L0, %%DATA64B_L3, (16 - %%SKIP_ROUNDS * 4)
%endif
        vmovdqu32 [%%KS + %%KEY_OFF*4]{%%KMASK2}, %%DATA64B_L0
        vmovdqu32 [%%KS + %%KEY_OFF*4 + 64], %%DATA64B_L1
        vmovdqu32 [%%KS + %%KEY_OFF*4 + 2*64], %%DATA64B_L2
        vmovdqu32 [%%KS + %%KEY_OFF*4 + 3*64], %%DATA64B_L3

        pext      DWORD(%%TMP), DWORD(%%LANE_MASK), [rel extr_bits_1_5_9_13]
        kmovq     %%KMASK1, [%%ALIGN_MASK + 8*%%TMP]
        kmovw     %%KMASK2, [%%MOV_MASK + 2*%%TMP]
%if %%SKIP_ROUNDS == 4
        vmovdqu8 %%DATA64B_L7{%%KMASK1}, %%DATA64B_L6
        vmovdqu8 %%DATA64B_L6{%%KMASK1}, %%DATA64B_L5
        vmovdqu8 %%DATA64B_L5{%%KMASK1}, %%DATA64B_L4
%else
        vpalignr  %%DATA64B_L7{%%KMASK1}, %%DATA64B_L7, %%DATA64B_L6, (16 - %%SKIP_ROUNDS * 4)
        vpalignr  %%DATA64B_L6{%%KMASK1}, %%DATA64B_L6, %%DATA64B_L5, (16 - %%SKIP_ROUNDS * 4)
        vpalignr  %%DATA64B_L5{%%KMASK1}, %%DATA64B_L5, %%DATA64B_L4, (16 - %%SKIP_ROUNDS * 4)
        vpalignr  %%DATA64B_L4{%%KMASK1}, %%DATA64B_L4, %%DATA64B_L7, (16 - %%SKIP_ROUNDS * 4)
%endif
        vmovdqu32 [%%KS + %%KEY_OFF*4 + 512]{%%KMASK2}, %%DATA64B_L4
        vmovdqu32 [%%KS + %%KEY_OFF*4 + 512 + 64], %%DATA64B_L5
        vmovdqu32 [%%KS + %%KEY_OFF*4 + 512 + 64*2], %%DATA64B_L6
        vmovdqu32 [%%KS + %%KEY_OFF*4 + 512 + 64*3], %%DATA64B_L7

        pext      DWORD(%%TMP), DWORD(%%LANE_MASK), [rel extr_bits_2_6_10_14]
        kmovq     %%KMASK1, [%%ALIGN_MASK + 8*%%TMP]
        kmovw     %%KMASK2, [%%MOV_MASK + 2*%%TMP]
%if %%SKIP_ROUNDS == 4
        vmovdqu8 %%DATA64B_L11{%%KMASK1}, %%DATA64B_L10
        vmovdqu8 %%DATA64B_L10{%%KMASK1}, %%DATA64B_L9
        vmovdqu8 %%DATA64B_L9{%%KMASK1}, %%DATA64B_L8
%else
        vpalignr  %%DATA64B_L11{%%KMASK1}, %%DATA64B_L11, %%DATA64B_L10, (16 - %%SKIP_ROUNDS * 4)
        vpalignr  %%DATA64B_L10{%%KMASK1}, %%DATA64B_L10, %%DATA64B_L9, (16 - %%SKIP_ROUNDS * 4)
        vpalignr  %%DATA64B_L9{%%KMASK1}, %%DATA64B_L9, %%DATA64B_L8, (16 - %%SKIP_ROUNDS * 4)
        vpalignr  %%DATA64B_L8{%%KMASK1}, %%DATA64B_L8, %%DATA64B_L11, (16 - %%SKIP_ROUNDS * 4)
%endif
        vmovdqu32 [%%KS + %%KEY_OFF*4 + 512*2]{%%KMASK2}, %%DATA64B_L8
        vmovdqu32 [%%KS + %%KEY_OFF*4 + 512*2 + 64], %%DATA64B_L9
        vmovdqu32 [%%KS + %%KEY_OFF*4 + 512*2 + 64*2], %%DATA64B_L10
        vmovdqu32 [%%KS + %%KEY_OFF*4 + 512*2 + 64*3], %%DATA64B_L11

        pext      DWORD(%%TMP), DWORD(%%LANE_MASK), [rel extr_bits_3_7_11_15]
        kmovq     %%KMASK1, [%%ALIGN_MASK + 8*%%TMP]
        kmovw     %%KMASK2, [%%MOV_MASK + 2*%%TMP]
%if %%SKIP_ROUNDS == 4
        vmovdqu8 %%DATA64B_L15{%%KMASK1}, %%DATA64B_L14
        vmovdqu8 %%DATA64B_L14{%%KMASK1}, %%DATA64B_L13
        vmovdqu8 %%DATA64B_L13{%%KMASK1}, %%DATA64B_L12
%else
        vpalignr  %%DATA64B_L15{%%KMASK1}, %%DATA64B_L15, %%DATA64B_L14, (16 - %%SKIP_ROUNDS * 4)
        vpalignr  %%DATA64B_L14{%%KMASK1}, %%DATA64B_L14, %%DATA64B_L13, (16 - %%SKIP_ROUNDS * 4)
        vpalignr  %%DATA64B_L13{%%KMASK1}, %%DATA64B_L13, %%DATA64B_L12, (16 - %%SKIP_ROUNDS * 4)
        vpalignr  %%DATA64B_L12{%%KMASK1}, %%DATA64B_L12, %%DATA64B_L15, (16 - %%SKIP_ROUNDS * 4)
%endif
        vmovdqu32 [%%KS + %%KEY_OFF*4 + 512*3]{%%KMASK2}, %%DATA64B_L12
        vmovdqu32 [%%KS + %%KEY_OFF*4 + 512*3 + 64], %%DATA64B_L13
        vmovdqu32 [%%KS + %%KEY_OFF*4 + 512*3 + 64*2], %%DATA64B_L14
        vmovdqu32 [%%KS + %%KEY_OFF*4 + 512*3 + 64*3], %%DATA64B_L15
%endif
%endmacro

;
; Function to store 64 bytes of keystream for 4 buffers
; Note: all the 64*4 bytes are not store contiguously.
;       Each 64 bytes are stored every 512 bytes, being written in
;       qword index 0, 1, 2 or 3 inside the 512 bytes, depending on the lane.
%macro  STORE_KSTR4 7
%define %%KS          %1  ; [in] Pointer to keystream
%define %%DATA64B_L0  %2  ; [in] 64 bytes of keystream for lane 0
%define %%DATA64B_L1  %3  ; [in] 64 bytes of keystream for lane 1
%define %%DATA64B_L2  %4  ; [in] 64 bytes of keystream for lane 2
%define %%DATA64B_L3  %5  ; [in] 64 bytes of keystream for lane 3
%define %%KEY_OFF     %6  ; [in] Offset to start writing Keystream
%define %%LANE_GROUP  %7  ; [immediate] 0, 1, 2 or 3

        vmovdqu64 [%%KS + %%KEY_OFF*4 + 64*%%LANE_GROUP], %%DATA64B_L0
        vmovdqu64 [%%KS + %%KEY_OFF*4 + 64*%%LANE_GROUP + 512], %%DATA64B_L1
        vmovdqu64 [%%KS + %%KEY_OFF*4 + 64*%%LANE_GROUP + 512*2], %%DATA64B_L2
        vmovdqu64 [%%KS + %%KEY_OFF*4 + 64*%%LANE_GROUP + 512*3], %%DATA64B_L3
%endmacro

;
; Add two 32-bit args and reduce mod (2^31-1)
;
%macro  ADD_MOD31 3
%define %%IN_OUT        %1 ; [in/out] ZMM register with first input and output
%define %%IN2           %2 ; [in] ZMM register with second input
%define %%MASK31        %3 ; [in] ZMM register containing 0x7FFFFFFF's in all dwords

        ; Inputs are at most 2^31 - 1, so subtracting 2^31 - 1 once when the
        ; sum is larger is enough. Clobbers k7 (free in all callers).
        vpaddd  %%IN_OUT, %%IN2
        vpcmpud k7, %%IN_OUT, %%MASK31, 6       ; sum > 2^31 - 1
        vpsubd  %%IN_OUT{k7}, %%IN_OUT, %%MASK31
%endmacro

;
; Rotate (mult by pow of 2) 32-bit arg and reduce mod (2^31-1)
;
%macro  ROT_MOD31   4
%define %%IN_OUT        %1 ; [in/out] ZMM register with input and output
%define %%ZTMP          %2 ; [clobbered] Temporary ZMM register
%define %%MASK31        %3 ; [in] ZMM register containing 0x7FFFFFFF's in all dwords
%define %%N_BITS        %4 ; [immediate] Number of bits to rotate for each dword

        vpslld     %%ZTMP, %%IN_OUT, %%N_BITS
        vpsrld     %%IN_OUT, %%IN_OUT, (31 - %%N_BITS)
        vpternlogq %%IN_OUT, %%ZTMP, %%MASK31, 0xA8 ; (A | B) & C
%endmacro

;
; Update LFSR registers, calculating S_16
;
; S_16 = [ 2^15*S_15 + 2^17*S_13 + 2^21*S_10 + 2^20*S_4 + (1 + 2^8)*S_0 ] mod (2^31 - 1)
; If init mode, add W to the calculation above.
; S_16 -> S_15 for next round
;
%macro  LFSR_UPDT16  13
%define %%STATE     %1  ; [in] ZUC state
%define %%ROUND_NUM %2  ; [in] Round number (register or constant)
%define %%TMP       %3  ; [clobbered] Temporary GP register (used when ROUND_NUM is a register) or "no_reg"
%define %%LANE_MASK %4  ; [in] Mask register with lanes to update
%define %%LFSR_0    %5  ; [clobbered] LFSR_0
%define %%LFSR_4    %6  ; [clobbered] LFSR_4
%define %%LFSR_10   %7  ; [clobbered] LFSR_10
%define %%LFSR_13   %8  ; [clobbered] LFSR_13
%define %%LFSR_15   %9  ; [clobbered] LFSR_15
%define %%ZTMP      %10 ; [clobbered] Temporary ZMM register
%define %%MASK_31   %11 ; [in] Mask_31
%define %%W         %12 ; [in/clobbered] In init mode, contains W for all 16 lanes
%define %%MODE      %13 ; [constant] "init" / "work" mode

%ifnum %%ROUND_NUM
        vmovdqa64 %%LFSR_0,  [%%STATE + (( 0 + %%ROUND_NUM) % 16)*64]
        vmovdqa64 %%LFSR_4,  [%%STATE + (( 4 + %%ROUND_NUM) % 16)*64]
        vmovdqa64 %%LFSR_10, [%%STATE + ((10 + %%ROUND_NUM) % 16)*64]
        vmovdqa64 %%LFSR_13, [%%STATE + ((13 + %%ROUND_NUM) % 16)*64]
        vmovdqa64 %%LFSR_15, [%%STATE + ((15 + %%ROUND_NUM) % 16)*64]
%else
        LOAD_LFSR %%STATE, %%ROUND_NUM, 0, %%TMP, %%LFSR_0
        LOAD_LFSR %%STATE, %%ROUND_NUM, 4, %%TMP, %%LFSR_4
        LOAD_LFSR %%STATE, %%ROUND_NUM, 10, %%TMP, %%LFSR_10
        LOAD_LFSR %%STATE, %%ROUND_NUM, 13, %%TMP, %%LFSR_13
        LOAD_LFSR %%STATE, %%ROUND_NUM, 15, %%TMP, %%LFSR_15
%endif

        ; Calculate LFSR feedback (S_16)

        ; The terms are summed as a tree with lazy reduction (ADD_MOD31_LAZY,
        ; results in [0, 2^31 - 1]). s15 (s16 of the previous round) is added
        ; last with the canonical addition, so only that rotation and one
        ; addition depend on the previous round, and s16 is in [1, 2^31 - 1].
        ROT_MOD31 %%LFSR_4, %%ZTMP, %%MASK_31, 20       ; 2^20 * s4
        ROT_MOD31 %%LFSR_10, %%ZTMP, %%MASK_31, 21      ; 2^21 * s10
        ROT_MOD31 %%LFSR_13, %%ZTMP, %%MASK_31, 17      ; 2^17 * s13
%ifidn %%MODE, init
        ; In Init mode, W (W >> 1 from the caller) is added to the S_16 calculation
        ADD_MOD31_LAZY %%W, %%LFSR_0, %%ZTMP, %%MASK_31         ; W + s0
        ROT_MOD31 %%LFSR_0, %%ZTMP, %%MASK_31, 8                ; 2^8 * s0
        ADD_MOD31_LAZY %%LFSR_0, %%LFSR_4, %%ZTMP, %%MASK_31    ; 2^8*s0 + 2^20*s4
        ADD_MOD31_LAZY %%LFSR_10, %%LFSR_13, %%ZTMP, %%MASK_31  ; 2^21*s10 + 2^17*s13
        ADD_MOD31_LAZY %%W, %%LFSR_0, %%ZTMP, %%MASK_31
        ADD_MOD31_LAZY %%W, %%LFSR_10, %%ZTMP, %%MASK_31
%else
        ROT_MOD31_TO %%W, %%LFSR_0, %%ZTMP, %%MASK_31, 8        ; 2^8 * s0
        ADD_MOD31_LAZY %%W, %%LFSR_0, %%ZTMP, %%MASK_31         ; + s0
        ADD_MOD31_LAZY %%LFSR_4, %%LFSR_10, %%ZTMP, %%MASK_31   ; 2^20*s4 + 2^21*s10
        ADD_MOD31_LAZY %%W, %%LFSR_4, %%ZTMP, %%MASK_31
        ADD_MOD31_LAZY %%W, %%LFSR_13, %%ZTMP, %%MASK_31        ; + 2^17*s13
%endif
        ROT_MOD31 %%LFSR_15, %%ZTMP, %%MASK_31, 15      ; 2^15 * s15
        ADD_MOD31 %%W, %%LFSR_15, %%MASK_31

        ; LFSR_S16 = (LFSR_S15++) = eax
%ifnum %%ROUND_NUM
        vmovdqa32 [%%STATE + (( 0 + %%ROUND_NUM) % 16)*64]{%%LANE_MASK}, %%W
%else
        STORE_LFSR %%STATE, %%ROUND_NUM, 0, %%TMP, %%W, %%LANE_MASK
%endif
%endmacro

;
; Add two 32-bit args mod (2^31-1), without a k-register, for intermediate sums
;
; The result may be 0 instead of 2^31 - 1 (both represent 0 mod 2^31 - 1), so it
; can only be used as input to other additions/rotations, not as an LFSR value.
; For sum = IN_OUT + IN2: if sum > 2^31 - 1, sum - (2^31 - 1) is smaller than
; sum; otherwise it wraps to a value above sum, so the unsigned minimum of the
; two is the reduced sum.
;
%macro ADD_MOD31_LAZY 4
%define %%IN_OUT        %1 ; [in/out] ZMM register with first input and output
%define %%IN2           %2 ; [in] ZMM register with second input
%define %%ZTMP          %3 ; [clobbered] Temporary ZMM register
%define %%MASK31        %4 ; [in] ZMM register containing 0x7FFFFFFF's in all dwords

        vpaddd  %%IN_OUT, %%IN_OUT, %%IN2       ; sum (at most 2^32 - 2, no overflow)
        vpsubd  %%ZTMP, %%IN_OUT, %%MASK31      ; sum - (2^31 - 1), wraps if sum < 2^31 - 1
        vpminud %%IN_OUT, %%IN_OUT, %%ZTMP
%endmacro

;
; Rotate (mult by pow of 2) 32-bit arg and reduce mod (2^31-1), input preserved
;
; As ROT_MOD31, but writes the result to a separate register, so the input
; (an LFSR register in the unrolled rounds) is not overwritten.
;
%macro ROT_MOD31_TO 5
%define %%OUT           %1 ; [out] ZMM register with the rotated dwords
%define %%IN            %2 ; [in] ZMM register with the input dwords
%define %%ZTMP          %3 ; [clobbered] Temporary ZMM register
%define %%MASK31        %4 ; [in] ZMM register containing 0x7FFFFFFF's in all dwords
%define %%N_BITS        %5 ; [immediate] Number of bits to rotate for each dword

        ; One shift instead of two (vector shifts and rotates have a single
        ; port): (IN << N) | (2*IN >> (32 - N)), with 2*IN from an addition
        vpaddd     %%ZTMP, %%IN, %%IN
        vpshldd    %%OUT, %%IN, %%ZTMP, %%N_BITS
        vpandd     %%OUT, %%OUT, %%MASK31
%endmacro

;
; Add two 32-bit args mod (2^31-1) to a separate output register
;
; As ADD_MOD31, but non-destructive. With IN2 never 0, the result is in
; [1, 2^31 - 1], so it can be used as an LFSR value even when IN1 comes from
; ADD_MOD31_LAZY (and may be 0). Clobbers k7 (free in all callers).
;
%macro ADD_MOD31_TO 4
%define %%OUT           %1 ; [out] ZMM register with the sum
%define %%IN1           %2 ; [in] ZMM register with first input
%define %%IN2           %3 ; [in] ZMM register with second input
%define %%MASK31        %4 ; [in] ZMM register containing 0x7FFFFFFF's in all dwords

        vpaddd  %%OUT, %%IN1, %%IN2
        vpcmpud k7, %%OUT, %%MASK31, 6          ; sum > 2^31 - 1
        vpsubd  %%OUT{k7}, %%OUT, %%MASK31
%endmacro

;; In the unrolled cipher cores the LFSR words of the current round are kept in
;; ZMM registers named LFSR_0 - LFSR_15 (zmm8 and zmm17-31 are free during the
;; rounds). LFSR_i holds s_i; after each round the names are rotated, so the
;; round code uses fixed names and no row index arithmetic.

;; Names for round 1, where s_i is physical state row (i + 1) % 16
;; (the rolled loop's mapping). Physical row p is loaded into / stored from
;; zmm17 + p (rows 0-14) or zmm8 (row 15). A cipher core runs 16 rounds, and so
;; 16 rotations, which restores these names for the next instance.
%xdefine LFSR_0  zmm18
%xdefine LFSR_1  zmm19
%xdefine LFSR_2  zmm20
%xdefine LFSR_3  zmm21
%xdefine LFSR_4  zmm22
%xdefine LFSR_5  zmm23
%xdefine LFSR_6  zmm24
%xdefine LFSR_7  zmm25
%xdefine LFSR_8  zmm26
%xdefine LFSR_9  zmm27
%xdefine LFSR_10 zmm28
%xdefine LFSR_11 zmm29
%xdefine LFSR_12 zmm30
%xdefine LFSR_13 zmm31
%xdefine LFSR_14 zmm8
%xdefine LFSR_15 zmm17

;; s16 replaced s0 in LFSR_0's register: that register becomes LFSR_15 and the
;; other names move down by one. 16 rotations restore the initial names.
%macro LFSR_NAMES_ROTATE 0
%xdefine %%T LFSR_0
%xdefine LFSR_0  LFSR_1
%xdefine LFSR_1  LFSR_2
%xdefine LFSR_2  LFSR_3
%xdefine LFSR_3  LFSR_4
%xdefine LFSR_4  LFSR_5
%xdefine LFSR_5  LFSR_6
%xdefine LFSR_6  LFSR_7
%xdefine LFSR_7  LFSR_8
%xdefine LFSR_8  LFSR_9
%xdefine LFSR_9  LFSR_10
%xdefine LFSR_10 LFSR_11
%xdefine LFSR_11 LFSR_12
%xdefine LFSR_12 LFSR_13
%xdefine LFSR_13 LFSR_14
%xdefine LFSR_14 LFSR_15
%xdefine LFSR_15 %%T
%endmacro

;
; One ZUC round for 16 lanes, with the LFSR in registers LFSR_0 - LFSR_15
;
; - Bit reorganization: X0-X3 from the LFSR registers
; - F function (NONLIN_FUN16): W from X0-X2, R1 and R2 updated
; - Keystream word Z = X3 ^ W, byte swapped and stored to
;   [rbp + KEYSTR_OFFSET + (R - 1)*64]
; - LFSR update: s16 written to LFSR_0's register (s0 is no longer needed).
;   The caller then rotates the register names (LFSR_NAMES_ROTATE).
;
; Clobbers zmm1-zmm7, zmm9, zmm16 and k7.
;
%macro ZUC_ROUND16_REG 10
%define %%R          %1  ; [constant] Round number 1..16 (selects the keystream slot)
%define %%MODE       %2  ; [constant] "init": add W >> 1 to the LFSR feedback / "work": no W
%define %%STATE      %3  ; [in] ZUC state pointer (passed to NONLIN_FUN16)
%define %%MASK_31    %4  ; [in] ZMM register containing 0x7FFFFFFF's in all dwords
%define %%X0         %5  ; [clobbered] ZMM register for X0
%define %%X1         %6  ; [clobbered] ZMM register for X1
%define %%X2         %7  ; [clobbered] ZMM register for X2
%define %%R1         %8  ; [in/out] ZMM register with R1 of all lanes
%define %%R2         %9  ; [in/out] ZMM register with R2 of all lanes
%define %%INIT_KMASK %10 ; [in] k-register with init lanes ("init" mode only, else no_reg)

        ;; Bit reorganization (X3 to zmm16), "H" = bits 30:15, "L" = bits 15:0
        ;; X0 = s15H || s14L
        ;; Shifts by 1 done as additions (vector shifts and rotates have a
        ;; single port). X0 = (2*s15 & 0xFFFF0000) | (s14 & 0xFFFF)
        vpaddd  %%X0, LFSR_15, LFSR_15
        vpternlogd %%X0, LFSR_14, [rel hi16_dmask]{1to16}, 0xE4 ; C ? A : B
        ;; X1 = s11L || s9H
        vpaddd  %%X1, LFSR_9, LFSR_9
        vpshldd %%X1, LFSR_11, %%X1, 16
        ;; X2 = s7L || s5H
        vpaddd  %%X2, LFSR_5, LFSR_5
        vpshldd %%X2, LFSR_7, %%X2, 16
        ;; X3 = s2L || s0H
        vpaddd  zmm16, LFSR_0, LFSR_0
        vpshldd zmm16, LFSR_2, zmm16, 16

        ;; W = (X0 ^ R1) + R2 (zmm7), R1/R2 updated from X1/X2
        NONLIN_FUN16 %%STATE, %%X0, %%X1, %%X2, %%R1, %%R2, \
                        zmm1, zmm2, zmm3, zmm4, zmm5, zmm6, zmm7

        ;; Keystream word Z = X3 ^ W, bytes swapped to XOR with data later
        vpxorq  zmm16, zmm7
        vpshufb zmm16, [rel swap_mask]
        vmovdqa64 [rbp + KEYSTR_OFFSET + (%%R - 1)*64], zmm16

        ;; LFSR update:
        ;; s16 = (2^15*s15 + 2^17*s13 + 2^21*s10 + 2^20*s4 + (1 + 2^8)*s0 [+ W >> 1])
        ;;       mod (2^31 - 1)
%ifidn %%MODE, init
        ;; W >> 1 for init lanes, 0 for work lanes (gives the work mode result)
        vpsrld  zmm7{%%INIT_KMASK}{z}, zmm7, 1
%endif
        ;; Terms that do not depend on the previous round
        ROT_MOD31_TO zmm1, LFSR_0, zmm2, %%MASK_31, 8   ; 2^8 * s0
        ROT_MOD31_TO zmm3, LFSR_4, zmm4, %%MASK_31, 20  ; 2^20 * s4
        ROT_MOD31_TO zmm5, LFSR_10, zmm6, %%MASK_31, 21 ; 2^21 * s10
        ROT_MOD31_TO zmm9, LFSR_13, zmm2, %%MASK_31, 17 ; 2^17 * s13

        ;; Sum them as a tree, with lazy reduction (results in [0, 2^31 - 1])
%ifidn %%MODE, init
        ADD_MOD31_LAZY zmm7, LFSR_0, zmm2, %%MASK_31    ; W >> 1 + s0
        ADD_MOD31_LAZY zmm1, zmm3, zmm4, %%MASK_31      ; 2^8*s0 + 2^20*s4
        ADD_MOD31_LAZY zmm5, zmm9, zmm6, %%MASK_31      ; 2^21*s10 + 2^17*s13
        ADD_MOD31_LAZY zmm7, zmm1, zmm2, %%MASK_31
        ADD_MOD31_LAZY zmm7, zmm5, zmm4, %%MASK_31
%else
        ;; s0 + 2^8*s0 (as ADD_MOD31_LAZY, with the sum written to zmm7)
        vpaddd  zmm7, LFSR_0, zmm1
        vpsubd  zmm2, zmm7, %%MASK_31
        vpminud zmm7, zmm7, zmm2
        ADD_MOD31_LAZY zmm3, zmm5, zmm4, %%MASK_31      ; 2^20*s4 + 2^21*s10
        ADD_MOD31_LAZY zmm7, zmm3, zmm2, %%MASK_31
        ADD_MOD31_LAZY zmm7, zmm9, zmm4, %%MASK_31      ; + 2^17*s13
%endif

        ;; s15 (s16 of the previous round) is added last, so only this
        ;; rotation and one addition depend on the previous round.
        ;; 2^15*s15 is never 0, so the canonical add gives s16 in [1, 2^31 - 1].
        ROT_MOD31_TO zmm1, LFSR_15, zmm2, %%MASK_31, 15
        ADD_MOD31_TO LFSR_0, zmm7, zmm1, %%MASK_31
%endmacro

;
; Initialize LFSR registers for a single lane, for ZUC-128
;
; From spec, s_i (LFSR) registers need to be loaded as follows:
;
; For 0 <= i <= 15, let s_i= k_i || d_i || iv_i.
; Where k_i is each byte of the key, d_i is a 15-bit constant
; and iv_i is each byte of the IV.
;
%macro INIT_LFSR_128 4
%define %%KEY  %1 ;; [in] Key pointer
%define %%IV   %2 ;; [in] IV pointer
%define %%LFSR %3 ;; [out] ZMM register to contain initialized LFSR regs
%define %%ZTMP %4 ;; [clobbered] ZMM temporary register

        vbroadcasti64x2 %%LFSR, [%%KEY]
        vbroadcasti64x2 %%ZTMP, [%%IV]
        vpshufb         %%LFSR, [rel shuf_mask_key]
        vpsrld          %%LFSR, 1
        vpshufb         %%ZTMP, [rel shuf_mask_iv]
        vpternlogq      %%LFSR, %%ZTMP, [rel EK_d64], 0xFE ; A OR B OR C

%endmacro

;
; Initialize LFSR registers for a single lane, for ZUC-NEA6
;
%macro INIT_LFSR_NEA6 4
%define %%KEY  %1 ;; [in] Key pointer
%define %%IV   %2 ;; [in] IV pointer
%define %%LFSR %3 ;; [out] ZMM register to contain initialized LFSR regs
%define %%ZTMP %4 ;; [clobbered] ZMM temporary register

        vbroadcasti64x2 %%LFSR, [%%KEY]
        vbroadcasti64x2 %%ZTMP, [%%IV]
        vpshufb         %%LFSR, [rel shuf_mask_key]
        vpsrld          %%LFSR, 1
        vpshufb         %%ZTMP, [rel shuf_mask_iv_nea6]
        vpternlogq      %%LFSR, %%ZTMP, [rel EK256_d64_NEA6], 0xFE ; A OR B OR C
        vbroadcasti64x2 %%ZTMP, [%%KEY + 16]
        vpshufb         %%ZTMP, [rel shuf_mask_key_16_31]
        vpxorq          %%LFSR, %%LFSR, %%ZTMP

%endmacro

;

%macro INIT_16_AVX512 7
%define %%KEY           %1 ; [in] Array of 16 key pointers
%define %%IV            %2 ; [in] Array of 16 IV pointers
%define %%STATE         %3 ; [in] State
%define %%LANE_MASK     %4 ; [in] Mask register with lanes to update
%define %%TMP           %5 ; [clobbered] Temporary GP register
%define %%TMP2          %6 ; [clobbered] Temporary GP register
%define %%ALGO          %7 ; [constant] Algorithm (ZUC128, ZUC256 or ZUCNEA6)

%define %%ZTMP1  zmm0
%define %%ZTMP2  zmm1
%define %%ZTMP3  zmm2
%define %%ZTMP4  zmm3
%define %%ZTMP5  zmm4
%define %%ZTMP6  zmm5
%define %%ZTMP7  zmm6
%define %%ZTMP8  zmm7
%define %%ZTMP9  zmm8
%define %%ZTMP10 zmm9
%define %%ZTMP11 zmm10
%define %%ZTMP12 zmm11
%define %%ZTMP13 zmm12
%define %%ZTMP14 zmm13
%define %%ZTMP15 zmm14
%define %%ZTMP16 zmm15

%define %%LFSR1  zmm16
%define %%LFSR2  zmm17
%define %%LFSR3  zmm18
%define %%LFSR4  zmm19
%define %%LFSR5  zmm20
%define %%LFSR6  zmm21
%define %%LFSR7  zmm22
%define %%LFSR8  zmm23
%define %%LFSR9  zmm24
%define %%LFSR10 zmm25
%define %%LFSR11 zmm26
%define %%LFSR12 zmm27
%define %%LFSR13 zmm28
%define %%LFSR14 zmm29
%define %%LFSR15 zmm30
%define %%LFSR16 zmm31

%define %%X0     %%ZTMP10
%define %%X1     %%ZTMP11
%define %%X2     %%ZTMP12
%define %%W      %%ZTMP13
%define %%R1     %%ZTMP14
%define %%R2     %%ZTMP15
%define %%MASK31 %%ZTMP16

%define %%KSTR1 zmm16
%define %%KSTR2 zmm17
%define %%KSTR3 zmm18
%define %%KSTR4 zmm19

%define %%BLEND_KMASK     k1 ; Mask to blend LFSRs 14&15
%define %%INIT_LANE_KMASK k2 ; Mask containing lanes to initialize
%define %%SHIFT_KMASK     k3 ; Mask to shift 4 bytes only in the 15th dword
%define %%IV_KMASK        k4 ; Mask to read 10 bytes of IV

%define %%TMP_KMASK1      k3
%define %%TMP_KMASK2      k4
%define %%TMP_KMASK3      k5
%define %%TMP_KMASK4      k6

        kmovw   %%INIT_LANE_KMASK, DWORD(%%LANE_MASK)

        ; Set LFSR registers for Packets 1-16
%assign %%IDX 0
%assign %%LFSR_IDX 1
%rep 16
        mov     %%TMP, [pKe + 8*%%IDX]  ; Load Key N pointer
        lea     %%TMP2, [pIv + 16*%%IDX] ; Load IV N pointer
%ifidn %%ALGO, ZUC128
        INIT_LFSR_128 %%TMP, %%TMP2, APPEND(%%LFSR, %%LFSR_IDX), %%ZTMP1
%else ; %%ALGO == ZUCNEA6
        INIT_LFSR_NEA6 %%TMP, %%TMP2, APPEND(%%LFSR, %%LFSR_IDX), %%ZTMP1
%endif
%assign %%IDX (%%IDX + 1)
%assign %%LFSR_IDX (%%LFSR_IDX + 1)
%endrep

        ; Store LFSR registers in memory (reordering first, so all S0 regs
        ; are together, then all S1 regs... until S15)
        TRANSPOSE16_U32 %%LFSR1, %%LFSR2, %%LFSR3, %%LFSR4, %%LFSR5, %%LFSR6, %%LFSR7, %%LFSR8, \
                        %%LFSR9, %%LFSR10, %%LFSR11, %%LFSR12, %%LFSR13, %%LFSR14, %%LFSR15, %%LFSR16, \
                        %%ZTMP1, %%ZTMP2, %%ZTMP3, %%ZTMP4, %%ZTMP5, %%ZTMP6, %%ZTMP7, %%ZTMP8, \
                        %%ZTMP9, %%ZTMP10, %%ZTMP11, %%ZTMP12, %%ZTMP13, %%ZTMP14

%assign %%IDX 0
%assign %%LFSR_IDX 1
%rep 16
        vmovdqa32 [pState + 64*%%IDX]{%%INIT_LANE_KMASK}, APPEND(%%LFSR, %%LFSR_IDX)
%assign %%IDX (%%IDX+1)
%assign %%LFSR_IDX (%%LFSR_IDX+1)
%endrep

        ; Load read-only registers
        vmovdqa64  %%MASK31, [rel mask31]
        mov        DWORD(%%TMP), 0xAAAAAAAA
        kmovd      %%BLEND_KMASK, DWORD(%%TMP)

        ; Zero out R1, R2
        vpxorq  %%R1, %%R1
        vpxorq  %%R2, %%R2

        ; Shift LFSR 32-times, update state variables
        xor     %%TMP, %%TMP

align_loop
%%start_loop_init:
        BITS_REORG16 %%STATE, %%TMP, %%TMP2, %%ZTMP1, %%ZTMP2, %%ZTMP3, %%ZTMP4, %%ZTMP5, %%ZTMP6, \
                        %%ZTMP7, %%ZTMP8, %%ZTMP9, %%BLEND_KMASK, %%X0, %%X1, %%X2
        NONLIN_FUN16 %%STATE, %%X0, %%X1, %%X2, %%R1, %%R2, \
                        %%ZTMP1, %%ZTMP2, %%ZTMP3, %%ZTMP4, %%ZTMP5, %%ZTMP6, %%W
        vpsrld  %%W, 1         ; Shift out LSB of W

        LFSR_UPDT16  %%STATE, %%TMP, %%TMP2, %%INIT_LANE_KMASK, %%ZTMP1, %%ZTMP2, %%ZTMP3, %%ZTMP4, %%ZTMP5, \
                        %%ZTMP6, %%MASK31, %%W, init  ; W used in LFSR update
        inc     %%TMP
%ifidn %%ALGO, ZUCNEA6
        cmp     %%TMP, 48
%else
        cmp     %%TMP, 32
%endif
        jne     %%start_loop_init

align_label
%%exit_loop_init:

        ; And once more, initial round from keygen phase = 33 times
        BITS_REORG16 %%STATE, 0, no_reg, %%ZTMP1, %%ZTMP2, %%ZTMP3, %%ZTMP4, %%ZTMP5, %%ZTMP6, %%ZTMP7, \
                        %%ZTMP8, %%ZTMP9, %%BLEND_KMASK, %%X0, %%X1, %%X2
        NONLIN_FUN16 %%STATE, %%X0, %%X1, %%X2, %%R1, %%R2, \
                        %%ZTMP1, %%ZTMP2, %%ZTMP3, %%ZTMP4, %%ZTMP5, %%ZTMP6

        LFSR_UPDT16  %%STATE, 0, no_reg, %%INIT_LANE_KMASK, %%ZTMP1, %%ZTMP2, %%ZTMP3, %%ZTMP4, %%ZTMP5, \
                        %%ZTMP6, %%MASK31, %%W, work

        ; Update R1, R2
        vmovdqa32   [%%STATE + OFS_R1]{%%INIT_LANE_KMASK}, %%R1
        vmovdqa32   [%%STATE + OFS_R2]{%%INIT_LANE_KMASK}, %%R2

%endmacro ; INIT_16_AVX512

;;
;; void asm_ZucInitialization_16_gfni_avx512(ZucKey16_t *pKeys, ZucIv16_t *pIvs,
;;                                      ZucState16_t *pState,
;;                                      const uint64_t lane_mask)
;;
align_function
MKGLOBAL(ZUC128_INIT,function,internal)
align_function
ZUC128_INIT:
%define pKe             arg1
%define pIv             arg2
%define pState          arg3
%define lane_mask       arg4

        endbranch64

        FUNC_SAVE

        INIT_16_AVX512 pKe, pIv, pState, lane_mask, r12, r13, ZUC128

        FUNC_RESTORE

        ret

;;
;; void asm_ZucNEA6Initialization_16_gfni_avx512(ZucKey16_t *pKeys, ZucIv16_t *pIvs,
;;                                          ZucState16_t *pState,
;;                                          const uint64_t lane_mask)
;;
align_function
MKGLOBAL(ZUCNEA6_INIT,function,internal)
ZUCNEA6_INIT:
%define pKe             arg1
%define pIv             arg2
%define pState          arg3
%define lane_mask       arg4

        endbranch64

        FUNC_SAVE

        INIT_16_AVX512 pKe, pIv, pState, lane_mask, r12, r13, ZUCNEA6

        FUNC_RESTORE

        ret

;
; Generate N*4 bytes of keystream
; for 16 buffers (where N is number of rounds)
;
%macro KEYGEN_16_AVX512 3-4
%define %%NUM_ROUNDS    %1 ; [in] Number of 4-byte rounds
%define %%KEY_OFF       %2 ; [in] Offset to start writing Keystream
%define %%SKIP_ROUNDS   %3 ; [constant] Number of rounds to skip (1, 2 or 4)
%define %%LANE_MASK     %4 ; [in] Lane mask with lanes to generate all keystream words

%define pState  arg1
%define pKS     arg2

%define %%TMP1  r10
%define %%TMP2  r12
%define %%TMP3  r13

%define %%ZTMP1  zmm0
%define %%ZTMP2  zmm1
%define %%ZTMP3  zmm2
%define %%ZTMP4  zmm3
%define %%ZTMP5  zmm4
%define %%ZTMP6  zmm5
%define %%ZTMP7  zmm6
%define %%ZTMP8  zmm7
%define %%ZTMP9  zmm8
%define %%ZTMP10 zmm9
%define %%ZTMP11 zmm10
%define %%ZTMP12 zmm11
%define %%ZTMP13 zmm12
%define %%ZTMP14 zmm13
%define %%ZTMP15 zmm14
%define %%ZTMP16 zmm15

%define %%KSTR1  zmm16
%define %%KSTR2  zmm17
%define %%KSTR3  zmm18
%define %%KSTR4  zmm19
%define %%KSTR5  zmm20
%define %%KSTR6  zmm21
%define %%KSTR7  zmm22
%define %%KSTR8  zmm23
%define %%KSTR9  zmm24
%define %%KSTR10 zmm25
%define %%KSTR11 zmm26
%define %%KSTR12 zmm27
%define %%KSTR13 zmm28
%define %%KSTR14 zmm29
%define %%KSTR15 zmm30
%define %%KSTR16 zmm31

%define %%X0     %%ZTMP10
%define %%X1     %%ZTMP11
%define %%X2     %%ZTMP12
%define %%W      %%ZTMP13
%define %%R1     %%ZTMP14
%define %%R2     %%ZTMP15
%define %%MASK31 %%ZTMP16

%define %%BLEND_KMASK     k1 ; Mask to blend LFSRs 14&15
%define %%FULL_LANE_KMASK k2 ; Mask with lanes to generate all keystream words
%define %%ALL_KMASK       k3 ; Mask with all 1's
%define %%SKIP_LANE_KMASK k4 ; Mask with lanes to skip some keystream words
%define %%TMP_KMASK1      k5
%define %%TMP_KMASK2      k6

        ; Load read-only registers
        vmovdqa64   %%MASK31, [rel mask31]
        mov         DWORD(%%TMP1), 0xAAAAAAAA
        kmovd       %%BLEND_KMASK, DWORD(%%TMP1)

%if (%0 == 4)
        kmovd       %%FULL_LANE_KMASK, DWORD(%%LANE_MASK)
        knotd       %%SKIP_LANE_KMASK, %%FULL_LANE_KMASK
        mov         DWORD(%%TMP1), 0x0000FFFF
        kmovd       %%ALL_KMASK, DWORD(%%TMP1)
%else
        mov         DWORD(%%TMP1), 0x0000FFFF
        kmovd       %%FULL_LANE_KMASK, DWORD(%%TMP1)
        kmovd       %%ALL_KMASK, %%FULL_LANE_KMASK
%endif

        ; Read R1/R2
        vmovdqa32   %%R1, [pState + OFS_R1]
        vmovdqa32   %%R2, [pState + OFS_R2]

        ; Store all 4 bytes of keystream in a single 64-byte buffer
%if (%%NUM_ROUNDS <= %%SKIP_ROUNDS)
        BITS_REORG16 pState, 1, no_reg, %%ZTMP1, %%ZTMP2, %%ZTMP3, %%ZTMP4, %%ZTMP5, %%ZTMP6, \
                        %%ZTMP7, %%ZTMP8, %%ZTMP9, %%BLEND_KMASK, %%X0, %%X1, %%X2, %%KSTR1
        NONLIN_FUN16 pState, %%X0, %%X1, %%X2, %%R1, %%R2, \
                        %%ZTMP1, %%ZTMP2, %%ZTMP3, %%ZTMP4, %%ZTMP5, %%ZTMP6, %%W
        ; OFS_X3 XOR W
        vpxorq  %%KSTR1, %%W
        LFSR_UPDT16  pState, 1, no_reg, %%FULL_LANE_KMASK, %%ZTMP1, %%ZTMP2, %%ZTMP3, %%ZTMP4, %%ZTMP5, \
                        %%ZTMP6, %%MASK31, %%ZTMP7, work
        vmovdqa32    [pState + OFS_R1]{%%FULL_LANE_KMASK}, %%R1
        vmovdqa32    [pState + OFS_R2]{%%FULL_LANE_KMASK}, %%R2
%else ;; %%NUM_ROUNDS > %%SKIP_ROUNDS
        ; Generate N*4B of keystream in N rounds
        ; Generate first bytes of KS for all lanes

        xor     r15, r15
align_loop
%%start_loop_kstr:
        inc     r15
        BITS_REORG16 pState, r15, r14, %%ZTMP1, %%ZTMP2, %%ZTMP3, %%ZTMP4, %%ZTMP5, %%ZTMP6, \
                        %%ZTMP7, %%ZTMP8, %%ZTMP9, %%BLEND_KMASK, %%X0, %%X1, %%X2, %%KSTR1
        NONLIN_FUN16 pState, %%X0, %%X1, %%X2, %%R1, %%R2, \
                        %%ZTMP1, %%ZTMP2, %%ZTMP3, %%ZTMP4, %%ZTMP5, %%ZTMP6, %%W
        ; OFS_X3 XOR W (zmm7)
        vpxorq      %%KSTR1, %%W
        LFSR_UPDT16  pState, r15, r14, %%ALL_KMASK, %%ZTMP1, %%ZTMP2, %%ZTMP3, %%ZTMP4, %%ZTMP5, \
                        %%ZTMP6, %%MASK31, %%ZTMP7, work

        mov     r14, r15
        dec     r14
        shl     r14, 6
        vmovdqa64 [rsp + KEYSTR_OFFSET + r14], %%KSTR1

        cmp     r15, (%%NUM_ROUNDS-%%SKIP_ROUNDS)
        jne     %%start_loop_kstr
%if (%%NUM_ROUNDS > %%SKIP_ROUNDS)
        vmovdqa32   [pState + OFS_R1]{%%ALL_KMASK}, %%R1
        vmovdqa32   [pState + OFS_R2]{%%ALL_KMASK}, %%R2
%endif

        ; Generate rest of the KS bytes (last 8 bytes) for selected lanes
align_loop
%%start_loop_kstr_skip_rounds:
        cmp     r15, %%NUM_ROUNDS
        je      %%exit_loop_kstr_skip_rounds

        inc     r15
        BITS_REORG16 pState, r15, r14, %%ZTMP1, %%ZTMP2, %%ZTMP3, %%ZTMP4, %%ZTMP5, %%ZTMP6, \
                        %%ZTMP7, %%ZTMP8, %%ZTMP9, %%BLEND_KMASK, %%X0, %%X1, %%X2, %%KSTR1
        NONLIN_FUN16 pState, %%X0, %%X1, %%X2, %%R1, %%R2, \
                        %%ZTMP1, %%ZTMP2, %%ZTMP3, %%ZTMP4, %%ZTMP5, %%ZTMP6, %%W
        ; OFS_X3 XOR W
        vpxorq       %%KSTR1, %%W
        LFSR_UPDT16  pState, r15, r14, %%FULL_LANE_KMASK, %%ZTMP1, %%ZTMP2, %%ZTMP3, %%ZTMP4, %%ZTMP5, \
                        %%ZTMP6, %%MASK31, %%ZTMP7, work
        mov     r14, r15
        dec     r14
        shl     r14, 6
        vmovdqa64 [rsp + KEYSTR_OFFSET + r14], %%KSTR1

        jmp     %%start_loop_kstr_skip_rounds

align_label
%%exit_loop_kstr_skip_rounds:
        vmovdqa32   [pState + OFS_R1]{%%FULL_LANE_KMASK}, %%R1
        vmovdqa32   [pState + OFS_R2]{%%FULL_LANE_KMASK}, %%R2

%assign %%I 0
%assign %%IDX 1
%rep 16
        vmovdqa64 %%KSTR %+ %%IDX, [rsp + KEYSTR_OFFSET + %%I*64]
%assign %%I (%%I + 1)
%assign %%IDX (%%IDX + 1)
%endrep
%endif ;; (%%NUM_ROUNDS <= %%SKIP_ROUNDS)

        ; Perform a 32-bit 16x16 transpose to have up to 64 bytes
        ; (NUM_ROUNDS * 4B) of each lane in a different register
        TRANSPOSE16_U32_INTERLEAVED %%KSTR1, %%KSTR2, %%KSTR3, %%KSTR4, %%KSTR5, %%KSTR6, %%KSTR7, %%KSTR8, \
                        %%KSTR9, %%KSTR10, %%KSTR11, %%KSTR12, %%KSTR13, %%KSTR14, %%KSTR15, %%KSTR16, \
                        %%ZTMP1, %%ZTMP2, %%ZTMP3, %%ZTMP4, %%ZTMP5, %%ZTMP6, %%ZTMP7, %%ZTMP8, \
                        %%ZTMP9, %%ZTMP10

%if (%0 == 4)
        lea         %%TMP1, [rel alignr_mask]
%if %%SKIP_ROUNDS == 1
        lea         %%TMP2, [rel mov_4B_mask]
%elif %%SKIP_ROUNDS == 2
        lea         %%TMP2, [rel mov_8B_mask]
%else ; %%SKIP_ROUNDS == 4
        lea         %%TMP2, [rel mov_16B_mask]
%endif
        STORE_KSTR16 pKS, %%ZTMP7, %%ZTMP5, %%KSTR13, %%KSTR1, %%ZTMP8, %%ZTMP6, %%KSTR14, %%KSTR2, \
                        %%ZTMP3, %%ZTMP1, %%KSTR15, %%KSTR3, %%ZTMP4, %%ZTMP2, %%KSTR16, %%KSTR4, %%KEY_OFF, \
                        %%LANE_MASK, %%TMP1, %%TMP2, %%TMP3, %%TMP_KMASK1, %%TMP_KMASK2, %%SKIP_ROUNDS
%else
        STORE_KSTR16 pKS, %%ZTMP7, %%ZTMP5, %%KSTR13, %%KSTR1, %%ZTMP8, %%ZTMP6, %%KSTR14, %%KSTR2, \
                        %%ZTMP3, %%ZTMP1, %%KSTR15, %%KSTR3, %%ZTMP4, %%ZTMP2, %%KSTR16, %%KSTR4, %%KEY_OFF
%endif

        ; Reorder LFSR registers
%if (%0 == 4)
        REORDER_LFSR pState, %%NUM_ROUNDS, %%FULL_LANE_KMASK
%if (%%NUM_ROUNDS >= %%SKIP_ROUNDS)
        REORDER_LFSR pState, (%%NUM_ROUNDS - %%SKIP_ROUNDS), %%SKIP_LANE_KMASK ; 1/2/4 less rounds for "old" buffers
%endif
%else
        REORDER_LFSR pState, %%NUM_ROUNDS, %%FULL_LANE_KMASK
%endif

        ; Clear keystream from stack
%ifdef SAFE_DATA
        vpxorq          %%ZTMP1, %%ZTMP1
%assign %%I 0
%rep 16
        vmovdqa64       [rsp + KEYSTR_OFFSET + %%I*64], %%ZTMP1
%assign %%I (%%I + 1)
%endrep
%endif
%endmacro ; KEYGEN_16_AVX512

;;
;; Set up data and KS bytes and use PCLMUL to digest data,
;; then the result gets XOR'ed with the previous digest.
;; This macro can be used with XMM (for 1 buffer),
;; YMM (for 2 buffers) or ZMM registers (for 4 buffers).
;; To use it with YMM and ZMM registers, VPCMULQDQ must be
;; supported.
;;
%macro DIGEST_DATA 13
%define %%DATA          %1  ; [in] Input data (16 bytes) per buffer
%define %%KS_L          %2  ; [in/clobbered] Lower 16 bytes of KS per buffer
%define %%KS_H          %3  ; [in/clobbered] Higher 16 bytes of KS per buffer
%define %%KS_M1         %4  ; [clobbered] Temporary XMM/YMM/ZMM register
%define %%KS_M2         %5  ; [cloberred] Temporary XMM/YMM/ZMM register
%define %%IN_OUT        %6  ; [in/out] Accumulated digest
%define %%KMASK         %7  ; [in] Shuffle mask register
%define %%TMP1          %8  ; [clobbered] Temporary XMM/YMM/ZMM register
%define %%TMP2          %9  ; [clobbered] Temporary XMM/YMM/ZMM register
%define %%TMP3          %10 ; [clobbered] Temporary XMM/YMM/ZMM register
%define %%TMP4          %11 ; [clobbered] Temporary XMM/YMM/ZMM register
%define %%TMP5          %12 ; [clobbered] Temporary XMM/YMM/ZMM register
%define %%TMP6          %13 ; [clobbered] Temporary XMM/YMM/ZMM register

        ;; Set up KS
        ;;
        ;; KS_L contains bytes 15:0 of KS (for 1, 2 or 4 buffers)
        ;; KS_H contains bytes 31:16 of KS (for 1, 2 or 4 buffers)
        ;; TMP1 to contain bytes in the following order [7:4 11:8 3:0 7:4]
        ;; TMP2 to contain bytes in the following order [15:12 19:16 11:8 15:12]
        vpalignr        %%TMP1, %%KS_H, %%KS_L, 8
        vpshufd         %%KS_L, %%KS_L, 0x61
        vpshufd         %%KS_M1, %%TMP1, 0x61

        ;; Set up DATA
        ;;
        ;; DATA contains 16 bytes of input data (for 1, 2 or 4 buffers)
        ;; TMP3 to contain bytes in the following order [4*0's 7:4 4*0's 3:0]
        ;; TMP3 to contain bytes in the following order [4*0's 15:12 4*0's 11:8]
        vpshufd         %%TMP1{%%KMASK}{z}, %%DATA, 0x10
        vpshufd         %%TMP2{%%KMASK}{z}, %%DATA, 0x32

        ;; PCMUL the KS's with the DATA
        ;; XOR the results from 4 32-bit words together
        vpclmulqdq      %%TMP3, %%TMP1, %%KS_L, 0x00
        vpclmulqdq      %%TMP4, %%TMP1, %%KS_L, 0x11
        vpclmulqdq      %%TMP5, %%TMP2, %%KS_M1, 0x00
        vpclmulqdq      %%TMP6, %%TMP2, %%KS_M1, 0x11
        vpternlogq      %%TMP5, %%TMP3, %%TMP4, 0x96
        vpternlogq      %%IN_OUT, %%TMP5, %%TMP6, 0x96
%endmacro

%macro UPDATE_TAGS 12
%define %%T                  %1 ; [in] Pointer to digests
%define %%ORDER_TAGS         %2 ; [constant] Order of tags (order_0_4_8_12 or order_0_1_2_3)
%define %%TMP                %3 ; [clobbered] Temporary GP register
%define %%PERM_DIGEST_KMASK1 %4 ; [clobbered] Permutation mask for digests
%define %%PERM_DIGEST_KMASK2 %5 ; [clobbered] Permulation mask for digests
%define %%DIGEST_0           %6  ; [in/clobbered] Digests for lanes 0,4,8,12 or 0,1,2,3
%define %%DIGEST_1           %7  ; [in] Digests for lanes 1,5,9,13 or 4,5,6,7
%define %%DIGEST_2           %8  ; [in/clobbered] Digests for lanes 2,6,10,14 or 8,9,10,11
%define %%DIGEST_3           %9 ; [in] Digests for lanes 3,7,11,15 or 12,13,14,15
%define %%ZTMP1              %10 ; [clobbered] Temporary ZMM register
%define %%ZTMP2              %11 ; [clobbered] Temporary ZMM register
%define %%ZTMP3              %12 ; [clobbered] Temporary ZMM register

%ifidn %%ORDER_TAGS, order_0_4_8_12
        mov             DWORD(%%TMP), 0x3333
        kmovd           %%PERM_DIGEST_KMASK1, DWORD(%%TMP)
        kshiftld        %%PERM_DIGEST_KMASK2, %%PERM_DIGEST_KMASK1, 2
        vmovdqa64       %%ZTMP2, [rel shuf_mask_4B_tags_0_4_8_12]
        vmovdqa64       %%ZTMP3, [rel shuf_mask_4B_tags_0_4_8_12 + 64]
%else
        mov             DWORD(%%TMP), 0x00FF
        kmovd           %%PERM_DIGEST_KMASK1, DWORD(%%TMP)
        kshiftld        %%PERM_DIGEST_KMASK2, %%PERM_DIGEST_KMASK1, 8
        vmovdqa64       %%ZTMP2, [rel shuf_mask_4B_tags_0_1_2_3]
        vmovdqa64       %%ZTMP3, [rel shuf_mask_4B_tags_0_1_2_3 + 64]
%endif
        ; Get result tags for 16 buffers in different position in each lane
        ; and blend these tags into an ZMM register.
        ; Then, XOR the results with the previous tags and write out the result.
        vpermt2d        %%DIGEST_0{%%PERM_DIGEST_KMASK1}{z}, %%ZTMP2, %%DIGEST_1
        vpermt2d        %%DIGEST_2{%%PERM_DIGEST_KMASK2}{z}, %%ZTMP3, %%DIGEST_3
        vpternlogq      %%DIGEST_0, %%DIGEST_2, [%%T], 0x96 ; A XOR B XOR C
        vmovdqu64       [%%T], %%DIGEST_0
%endmacro
;
; Generate 64 bytes of keystream
; for 16 buffers and authenticate 64 bytes of data
;
%macro ZUC_EIA3_16_64B_AVX512 6
%define %%STATE         %1 ; [in] ZUC state
%define %%KS            %2 ; [in] Pointer to keystream (128x16 bytes)
%define %%T             %3 ; [in] Pointer to digests
%define %%DATA          %4 ; [in] Pointer to array of pointers to data buffers
%define %%LEN           %5 ; [in] Pointer to array of remaining length to digest
%define %%NROUNDS       %6 ; [in/clobbered] Number of rounds of 64 bytes of data to digest

%define %%TMP           r12
%define %%DATA_ADDR0    rbx
%define %%DATA_ADDR1    r12
%define %%DATA_ADDR2    r13
%define %%DATA_ADDR3    r14
%define %%OFFSET        r15

%define %%DIGEST_0      zmm28
%define %%DIGEST_1      zmm29
%define %%DIGEST_2      zmm30
%define %%DIGEST_3      zmm31

%define %%ZTMP1         zmm1
%define %%ZTMP2         zmm2
%define %%ZTMP3         zmm3
%define %%ZTMP4         zmm4
%define %%ZTMP5         zmm5
%define %%ZTMP6         zmm6
%define %%ZTMP7         zmm7
%define %%ZTMP8         zmm8
%define %%ZTMP9         zmm9
%define %%ZTMP10        zmm0

%define %%ZKS_L         %%ZTMP9
%define %%ZKS_H         zmm21

%define %%XTMP1         xmm1
%define %%XTMP2         xmm2
%define %%XTMP3         xmm3
%define %%XTMP4         xmm4
%define %%XTMP5         xmm5
%define %%XTMP6         xmm6
%define %%XTMP7         xmm7
%define %%XTMP8         xmm8
%define %%XTMP9         xmm9
%define %%XTMP10        xmm0
%define %%KS_L          %%XTMP9
%define %%KS_H          xmm15

; Defines used in KEYGEN
%define %%MASK31        zmm0

%define %%X0            zmm10
%define %%X1            zmm11
%define %%X2            zmm12
%define %%R1            zmm22
%define %%R2            zmm23

%define %%KS_0          zmm24
%define %%KS_1          zmm25
%define %%KS_2          zmm26
%define %%KS_3          zmm27

%define %%BLEND_KMASK        k1 ; Mask to blend LFSRs 14&15
%define %%ALL_KMASK          k2 ; Mask with all 1's
%define %%SHUF_DATA_KMASK    k3 ; Mask to shuffle data
%define %%TMP_KMASK1         k4
%define %%TMP_KMASK2         k5

        xor     %%OFFSET, %%OFFSET

        mov     DWORD(%%TMP), 0xAAAAAAAA
        kmovd   %%BLEND_KMASK, DWORD(%%TMP)

        mov     DWORD(%%TMP), 0x0000FFFF
        kmovd   %%ALL_KMASK, DWORD(%%TMP)

        mov     DWORD(%%TMP), 0x55555555
        kmovd   %%SHUF_DATA_KMASK, DWORD(%%TMP)

        vpxorq     %%DIGEST_0, %%DIGEST_0
        vpxorq     %%DIGEST_1, %%DIGEST_1
        vpxorq     %%DIGEST_2, %%DIGEST_2
        vpxorq     %%DIGEST_3, %%DIGEST_3

        ; Read R1/R2
        vmovdqa32   %%R1, [%%STATE + OFS_R1]
        vmovdqa32   %%R2, [%%STATE + OFS_R2]

        ;;
        ;; Generate keystream and digest 64 bytes on each iteration
        ;;
align_loop
%%_loop:
        ;; Generate 64B of keystream in 16 (4x4) rounds
        ;; N goes from 1 to 16, within two nested reps of 4 iterations
        ;; The outer "rep" loop iterates through 4 groups of lanes (4 buffers each),
        ;; the inner "rep" loop iterates through the data for each group:
        ;; each iteration digests 16 bytes of data (in case of having VPCLMUL
        ;; data from the 4 buffers is digested in one go (using ZMM registers), otherwise,
        ;; data is digested in 4 iterations (using XMM registers)
%assign %%N 1
%assign %%LANE_GROUP 0
%rep 4
        mov             %%DATA_ADDR0, [%%DATA + %%LANE_GROUP*8 + 0*32]
        mov             %%DATA_ADDR1, [%%DATA + %%LANE_GROUP*8 + 1*32]
        mov             %%DATA_ADDR2, [%%DATA + %%LANE_GROUP*8 + 2*32]
        mov             %%DATA_ADDR3, [%%DATA + %%LANE_GROUP*8 + 3*32]

%assign %%idx 0
%rep 4
        ; Load read-only registers
        vmovdqa64   %%MASK31, [rel mask31]

        BITS_REORG16 %%STATE, %%N, no_reg, %%ZTMP1, %%ZTMP2, %%ZTMP3, %%ZTMP4, %%ZTMP5, %%ZTMP6, \
                        %%ZTMP7, %%ZTMP8, %%ZTMP9, %%BLEND_KMASK, %%X0, %%X1, %%X2, APPEND(%%KS_, %%idx)
        NONLIN_FUN16 %%STATE, %%X0, %%X1, %%X2, %%R1, %%R2, \
                        %%ZTMP1, %%ZTMP2, %%ZTMP3, %%ZTMP4, %%ZTMP5, %%ZTMP6, %%ZTMP7
        ; OFS_X3 XOR W (%%ZTMP7)
        vpxorq  APPEND(%%KS_, %%idx), %%ZTMP7
        LFSR_UPDT16  %%STATE, %%N, no_reg, %%ALL_KMASK, %%ZTMP1, %%ZTMP2, %%ZTMP3, %%ZTMP4, %%ZTMP5, \
                        %%ZTMP6, %%MASK31, %%ZTMP7, work

        ;; Transpose and store KS every 16 bytes
%if %%idx == 3
        TRANSPOSE4_U32_INTERLEAVED %%KS_0, %%KS_1, %%KS_2, %%KS_3, %%ZTMP1, %%ZTMP2, %%ZTMP3, %%ZTMP4

        STORE_KSTR4 %%KS, %%KS_0, %%KS_1, %%KS_2, %%KS_3, 64, %%LANE_GROUP
%endif

        ;; Digest next 16 bytes of data for 4 buffers
        ;; If VPCMUL is available, read chunks of 16x4 bytes of data
        ;; and digest them with 24x4 bytes of KS, then XOR their digest
        ;; with previous digest (with DIGEST_DATA)

        ; Read 4 blocks of 16 bytes of data and put them in a register
        vmovdqu64       %%XTMP1, [%%DATA_ADDR0 + 16*%%idx + %%OFFSET]
        vinserti32x4    %%ZTMP1, [%%DATA_ADDR1 + 16*%%idx + %%OFFSET], 1
        vinserti32x4    %%ZTMP1, [%%DATA_ADDR2 + 16*%%idx + %%OFFSET], 2
        vinserti32x4    %%ZTMP1, [%%DATA_ADDR3 + 16*%%idx + %%OFFSET], 3

        ; Read 8 blocks of 16 bytes of KS
        vmovdqa64       %%ZKS_L, [GET_KS(%%KS, %%LANE_GROUP, %%idx, 0)]
        vmovdqa64       %%ZKS_H, [GET_KS(%%KS, %%LANE_GROUP, (%%idx + 1), 0)]

        ; Reverse bits of next 16 bytes from all 4 buffers
        vgf2p8affineqb  %%ZTMP7, %%ZTMP1, [rel bit_reverse_table], 0x00

        ; Digest 16 bytes of data with 24 bytes of KS, for 4 buffers
        DIGEST_DATA %%ZTMP7, %%ZKS_L, %%ZKS_H, %%ZTMP8, %%ZTMP10, \
                        APPEND(%%DIGEST_, %%LANE_GROUP), %%SHUF_DATA_KMASK, \
                        %%ZTMP1, %%ZTMP2, %%ZTMP3, %%ZTMP4, %%ZTMP5, %%ZTMP6

%assign %%idx (%%idx + 1)
%assign %%N %%N+1
%endrep ; %rep 4 %%idx

%assign %%LANE_GROUP (%%LANE_GROUP + 1)
%endrep ; %rep 4 %%LANE_GROUP

%assign %%LANE_GROUP 0
%rep 4
        ; Memcpy KS 64-127 bytes to 0-63 bytes
        vmovdqa64       %%ZTMP3, [%%KS + %%LANE_GROUP*512 + 64*4]
        vmovdqa64       %%ZTMP4, [%%KS + %%LANE_GROUP*512 + 64*5]
        vmovdqa64       %%ZTMP5, [%%KS + %%LANE_GROUP*512 + 64*6]
        vmovdqa64       %%ZTMP6, [%%KS + %%LANE_GROUP*512 + 64*7]
        vmovdqa64       [%%KS + %%LANE_GROUP*512], %%ZTMP3
        vmovdqa64       [%%KS + %%LANE_GROUP*512 + 64], %%ZTMP4
        vmovdqa64       [%%KS + %%LANE_GROUP*512 + 64*2], %%ZTMP5
        vmovdqa64       [%%KS + %%LANE_GROUP*512 + 64*3], %%ZTMP6
%assign %%LANE_GROUP (%%LANE_GROUP + 1)
%endrep ; %rep 4 %%LANE_GROUP

        add     %%OFFSET, 64

        dec     %%NROUNDS
        jnz     %%_loop

        UPDATE_TAGS %%T, order_0_4_8_12, %%TMP, %%TMP_KMASK1, %%TMP_KMASK2, \
                        %%DIGEST_0, %%DIGEST_1, %%DIGEST_2, %%DIGEST_3, \
                        %%ZTMP1, %%ZTMP2, %%ZTMP3

        ; Update R1/R2
        vmovdqa64   [%%STATE + OFS_R1], %%R1
        vmovdqa64   [%%STATE + OFS_R2], %%R2

        ; Update data pointers
        vmovdqu64       %%ZTMP1, [%%DATA]
        vmovdqu64       %%ZTMP2, [%%DATA + 64]
        vpbroadcastq    %%ZTMP3, %%OFFSET
        vpaddq          %%ZTMP1, %%ZTMP3
        vpaddq          %%ZTMP2, %%ZTMP3
        vmovdqu64       [%%DATA], %%ZTMP1
        vmovdqu64       [%%DATA + 64], %%ZTMP2

        ; Update array of lengths (if lane is valid, so length < UINT16_MAX)
        vmovdqa64       YWORD(%%ZTMP2), [%%LEN]
        vpcmpw          %%TMP_KMASK1, YWORD(%%ZTMP2), [rel all_ffs], 4 ; valid lanes
        vpbroadcastw    YWORD(%%ZTMP1), DWORD(%%OFFSET)
        vpsubw          YWORD(%%ZTMP2){%%TMP_KMASK1}, YWORD(%%ZTMP1)
        vmovdqa64       [%%LEN], YWORD(%%ZTMP2)
%endmacro

;;
;; void asm_ZucGenKeystream64B_16_gfni_avx512(state16_t *pSta, u32* pKeyStr[16],
;;                                       const u32 key_off)
;;
align_function
MKGLOBAL(ZUC_KEYGEN64B_16,function,internal)
align_function
ZUC_KEYGEN64B_16:
        endbranch64

        FUNC_SAVE

        KEYGEN_16_AVX512 16, arg3, 0

        FUNC_RESTORE

        ret
;;
;; void asm_Eia3_Nx64B_AVX512_16_VPCLMUL(ZucState16_t *pState,
;;                               uint32_t *pKeyStr,
;;                               uint32_t *T,
;;                               const void **data,
;;                               uint16_t *len,
;;                               const uint64_t numRounds)
MKGLOBAL(ZUC_EIA3_N64B,function,internal)
align_function
ZUC_EIA3_N64B:
%define STATE         arg1
%define KS            arg2
%define T             arg3
%define DATA          arg4

%ifdef LINUX
%define LEN           arg5
%define NROUNDS       arg6
%else
%define LEN           r10
%define NROUNDS       r11
%endif

        endbranch64

%ifndef LINUX
        mov     LEN, arg5
        mov     NROUNDS, arg6
%endif

        FUNC_SAVE

        ZUC_EIA3_16_64B_AVX512 STATE, KS, T, DATA, LEN, NROUNDS

        FUNC_RESTORE

        ret

;
;; void asm_ZucGenKeystream64B_16_skip8_avx512(state16_t *pSta, u32* pKeyStr[16],
;;                                             const u32 key_off,
;;                                             const u16 lane_mask)
;;
align_function
MKGLOBAL(ZUC_KEYGEN64B_SKIP8_16,function,internal)
align_function
ZUC_KEYGEN64B_SKIP8_16:
        endbranch64

        FUNC_SAVE

        KEYGEN_16_AVX512 16, arg3, 2, arg4

        FUNC_RESTORE

        ret

%macro KEYGEN_VAR_16_AVX512 3-4
%define %%NUM_ROUNDS    %1 ; [in] Number of 4-byte rounds (GP dowrd register)
%define %%KEY_OFF       %2 ; [in] Offset to start writing Keystream
%define %%SKIP_ROUNDS   %3 ; [constant] Number of rounds to skip (1, 2 or 4)
%define %%LANE_MASK     %4 ; [in] Lane mask with lanes to generate full keystream (rest 1-2 words less)

        cmp     %%NUM_ROUNDS, 16
        je      %%_num_rounds_is_16
        cmp     %%NUM_ROUNDS, 8
        je      %%_num_rounds_is_8
        jb      %%_rounds_is_1_7

        ; Final blocks 9-16
        cmp     %%NUM_ROUNDS, 12
        je      %%_num_rounds_is_12
        jb      %%_rounds_is_9_11

        ; Final blocks 13-15
        cmp     %%NUM_ROUNDS, 14
        je      %%_num_rounds_is_14
        ja      %%_num_rounds_is_15
        jb      %%_num_rounds_is_13

align_label
%%_rounds_is_9_11:
        cmp     %%NUM_ROUNDS, 10
        je      %%_num_rounds_is_10
        ja      %%_num_rounds_is_11
        jb      %%_num_rounds_is_9

align_label
%%_rounds_is_1_7:
        cmp     %%NUM_ROUNDS, 4
        je      %%_num_rounds_is_4
        jb      %%_rounds_is_1_3

        ; Final blocks 5-7
        cmp     %%NUM_ROUNDS, 6
        je      %%_num_rounds_is_6
        ja      %%_num_rounds_is_7
        jb      %%_num_rounds_is_5

align_label
%%_rounds_is_1_3:
        cmp     %%NUM_ROUNDS, 2
        je      %%_num_rounds_is_2
        ja      %%_num_rounds_is_3

        ; Rounds = 1 if fall-through
%assign %%I 1
%rep 16
APPEND(%%_num_rounds_is_,%%I):
%if (%0 == 4)
        KEYGEN_16_AVX512 %%I, %%KEY_OFF, %%SKIP_ROUNDS, %%LANE_MASK
%else
        KEYGEN_16_AVX512 %%I, %%KEY_OFF, 0
%endif
        jmp     %%_done

%assign %%I (%%I + 1)
%endrep

align_label
%%_done:
%endmacro

;;
;; void asm_ZucGenKeystream_16_gfni_avx512(state16_t *pSta, u32* pKeyStr[16],
;;                                    const u32 key_off,
;;                                    const u32 numRounds)
;;
align_function
MKGLOBAL(ZUC_KEYGEN_16,function,internal)
align_function
ZUC_KEYGEN_16:
        endbranch64

        FUNC_SAVE

        KEYGEN_VAR_16_AVX512 arg4, arg3, 0

        FUNC_RESTORE

        ret

;;
;; void asm_ZucGenKeystream_16_skip8_avx512(state16_t *pSta, u32* pKeyStr[16],
;;                                          const u32 key_off,
;;                                          const u16 lane_mask,
;;                                          u32 numRounds)
;;
align_function
MKGLOBAL(ZUC_KEYGEN_SKIP8_16,function,internal)
align_function
ZUC_KEYGEN_SKIP8_16:
        endbranch64

        mov     r10, arg5

        FUNC_SAVE

        KEYGEN_VAR_16_AVX512 r10d, arg3, 2, arg4

        FUNC_RESTORE

        ret

;;
;; Encrypts up to 64 bytes of data, in two parts:
;;
;; CIPHER64B_CORE (emitted once per mode, as cipher64b_core_work and
;; cipher64b_core_init, and called from CIPHER64B):
;; 1 - Reads R1 & R2 and loads the 16 LFSR rows into ZMM registers (LFSR_0-15)
;; 2 - Generates 64 bytes of keystream per lane in 16 unrolled rounds of 4 bytes
;;     (ZUC_ROUND16_REG); the LFSR stays in registers, the register names rotate
;;     after each round, and each round's keystream word goes to the stack
;; 3 - Writes the LFSR rows and R1 & R2 back (all 16 lanes)
;;
;; CIPHER64B (inlined at each use, after a call to the work or the init core):
;; 4 - Transposes the registers containing chunks of 4 bytes of KS for each buffer
;; 5 - ZMM16-31 will contain 64 bytes of KS for each buffer
;; 6 - Reads 64 bytes of data for each buffer, XOR with KS and writes the ciphertext
;;
;; Always 16 rounds: the LFSR register names (see LFSR_NAMES_ROTATE) are back to
;; their initial mapping only after 16 rounds.
;;
;; Init mode (CIPHER64B with mode init, init lanes in k4): each round
;; runs in init mode: init lanes add W >> 1 to the LFSR feedback, while W is
;; zeroed for work lanes, which gives the work mode result (no W feedback).
;; This allows init and cipher to run in parallel. Work-only calls use the
;; work core, which skips the extra init-mode feedback term in every round.
;;
%macro CIPHER64B_CORE 1
%define %%MODE         %1  ; init or work

%define %%MASK_31      zmm0
%define %%X0           zmm10
%define %%X1           zmm11
%define %%X2           zmm12
%define %%R1           zmm14
%define %%R2           zmm15
%define %%STATE        rax
%define %%INIT_KMASK   k4

        vmovdqa64   %%MASK_31, [rel mask31]

        ; Read R1/R2
        vmovdqa32   %%R1, [%%STATE + OFS_R1]
        vmovdqa32   %%R2, [%%STATE + OFS_R2]

        ; Load the LFSR: s_i of round 1 is state row (i + 1) % 16
%assign %%I 0
%rep 16
        vmovdqa64 LFSR_ %+ %%I, [%%STATE + ((%%I + 1) % 16)*64]
%assign %%I (%%I + 1)
%endrep

        ; Generate 16*4B of keystream in 16 unrolled rounds. Each round writes
        ; s16 to LFSR_0's register; the rotation then names it LFSR_15.
%assign %%RND 1
%rep 16
%ifidn %%MODE, init
        ZUC_ROUND16_REG %%RND, init, %%STATE, %%MASK_31, \
                        %%X0, %%X1, %%X2, %%R1, %%R2, %%INIT_KMASK
%else
        ZUC_ROUND16_REG %%RND, work, %%STATE, %%MASK_31, \
                        %%X0, %%X1, %%X2, %%R1, %%R2, no_reg
%endif
        LFSR_NAMES_ROTATE
%assign %%RND (%%RND + 1)
%endrep
        ; 16 rotations restored the initial names, so the rows go back to the
        ; rows they were loaded from. All 16 lanes are updated, so the state is
        ; stored unmasked: the next block reloads it with full loads, and
        ; those can only be forwarded from unmasked stores.
%assign %%I 0
%rep 16
        vmovdqa64 [%%STATE + ((%%I + 1) % 16)*64], LFSR_ %+ %%I
%assign %%I (%%I + 1)
%endrep

        vmovdqa64   [%%STATE + OFS_R1], %%R1
        vmovdqa64   [%%STATE + OFS_R2], %%R2
%endmacro

;;
;; Shared 16-round ZUC cores, called from CIPHER64B: one for work-only
;; calls and one for calls that mix init and work lanes.
;;   in:  rax = state pointer, rbp = FUNC_SAVE frame base,
;;        k4 = init lanes (init core only)
;;   out: keystream at [rbp + KEYSTR_OFFSET + i*64]
;;   clobbers: zmm0-zmm12, zmm14-zmm31, k7
;; The keystream is addressed through rbp (the frame base set by FUNC_SAVE), so
;; the cores work at any call depth.
;;
align_function
cipher64b_core_work:
        CIPHER64B_CORE work
        ret

align_function
cipher64b_core_init:
        CIPHER64B_CORE init
        ret

;;
;; One 64-byte block of the cipher for 16 lanes: calls the work or the init
;; core, then transposes the keystream and XORs it with the input.
;;   in:  rax = state pointer, rbp = FUNC_SAVE frame base,
;;        buf_idx = offset into the buffers,
;;        k2 = byte mask register (clobbered),
;;        k4 = init lanes (init only, they skip the output writes; clobbers rdi)
;; Parameter 1 selects byte masking: 0 = full blocks, 1 = last block, with
;; literal per-lane byte counts 0 through 64 read from [rbp + LANE_OFFSET].
;; Parameter 2 is the mode, work or init: init selects the init core, and the
;; init lanes (k4) skip the output writes.
;; The keystream and lane lengths are addressed through rbp (see FUNC_SAVE).
;;
%macro CIPHER64B 2
%define %%LAST_ROUND   %1
%define %%MODE         %2   ; work or init
%define %%BYTE_MASK    k2
%define %%OFFSET       buf_idx
%define %%INIT_KMASK   k4

        call    cipher64b_core_ %+ %%MODE

%assign %%I 0
%assign %%IDX 16
%rep 16
        vmovdqa64 zmm %+ %%IDX, [rbp + KEYSTR_OFFSET + %%I*64]
%assign %%I (%%I + 1)
%assign %%IDX (%%IDX + 1)
%endrep

        ; ZMM16-31 contain the keystreams for each round
        ; Perform a 32-bit 16x16 transpose to have the 64 bytes
        ; of each lane in a different register
        TRANSPOSE16_U32 zmm16, zmm17, zmm18, zmm19, zmm20, zmm21, zmm22, zmm23, \
                        zmm24, zmm25, zmm26, zmm27, zmm28, zmm29, zmm30, zmm31, \
                        zmm0, zmm1, zmm2, zmm3, zmm4, zmm5, zmm6, zmm7, \
                        zmm8, zmm9, zmm10, zmm11, zmm12, zmm13

        ;; XOR Input buffer with keystream
%if %%LAST_ROUND == 1
        mov     rbx, -1
%endif
        ;; Read all 16 streams using registers r12-15 into registers zmm0-15
%assign i 0
%assign j 0
%assign k 12
%rep 16
%if %%LAST_ROUND != 0
        ;; Read number of bytes left to encrypt for the lane stored in stack
        ;; and construct byte mask to read from input pointer
        movzx   r12d, word [rbp + LANE_OFFSET + j*2]
        bzhi    r12, rbx, r12
        kmovq   %%BYTE_MASK, r12
%endif
        mov     APPEND(r, k), [pIn + i]
%if %%LAST_ROUND == 0
        ; Full block: all 64 bytes of every lane (BYTE_MASK is all ones), so
        ; no masked load is needed
        vmovdqu64 APPEND(zmm, j), [APPEND(r, k) + %%OFFSET]
%else
        vmovdqu8 APPEND(zmm, j){%%BYTE_MASK}{z}, [APPEND(r, k) + %%OFFSET]
%endif
%assign k 12 + ((j + 1) % 3)
%assign j (j + 1)
%assign i (i + 8)
%endrep

        ;; XOR Input (zmm0-15) with Keystreams (zmm16-31)
%assign i 0
%assign j 16
%rep 16
        vpxorq zmm %+j, zmm %+i
%assign i (i + 1)
%assign j (j + 1)
%endrep

        ;; Write output for all 16 buffers (zmm16-31) using registers r12-15
%ifidn %%MODE, init
        kmovw   edi, %%INIT_KMASK
%endif

%assign i 0
%assign j 16
%assign k 12
%rep 16
%ifidn %%MODE, init
        bt      edi, (j - 16)
        jc      %%skip_output_ %+ j     ;; init lanes: skip movzx + kmovq + write (masked and full blocks)
%endif
%if %%LAST_ROUND != 0
        ;; Read length to encrypt for the lane stored in stack
        ;; and construct byte mask to write to output pointer
        movzx   r12d, word [rbp + LANE_OFFSET + (j-16)*2]
        bzhi    r12, rbx, r12
        kmovq   %%BYTE_MASK, r12
%endif
        mov     APPEND(r, k), [pOut + i]
%if %%LAST_ROUND == 0
        ; Full block: unmasked store (see the loads above)
        vmovdqu64 [APPEND(r, k) + %%OFFSET], APPEND(zmm, j)
%else
        vmovdqu8 [APPEND(r, k) + %%OFFSET]{%%BYTE_MASK}, APPEND(zmm, j)
%endif
%ifidn %%MODE, init
%%skip_output_ %+ j:
%endif
%assign k 12 + ((j + 1) % 3)
%assign j (j + 1)
%assign i (i + 8)
%endrep

%endmacro

%define pState     arg1
%define pIn        arg2
%define pOut       arg3
%define lengths    arg4

%define min_length r10
%define buf_idx    r11

; Shared cipher body; r11d selects whether to complete tails.
align_function
cipher_common:
        mov     min_length, arg5

        FUNC_SAVE

        mov     dword [rsp + COMPLETE_OFFSET], r11d

        ; Convert all lengths set to UINT16_MAX (indicating that lane is not valid) to min length
        vpbroadcastw ymm0, min_length
        vmovdqa ymm1, [lengths]
        vpcmpw k1, ymm1, [rel all_ffs], 0
        vmovdqu16 ymm1{k1}, ymm0 ; YMM1 contain updated lengths

        ; The shared prefix is the whole 64-byte blocks of the shortest lane.
        ; The remaining bytes go through tail_block, which runs 16-round blocks
        ; with per-lane byte counts, so the LFSR never needs reordering.
        vpand   ymm0, ymm0, [rel all_ffc0s]
        vpsubw  ymm1, ymm1, ymm0
        vmovdqa [lengths], ymm1 ; lengths after the prefix (none below 0)

        ; Load state pointer in RAX
        mov     rax, pState

        ; Load read-only registers
        mov     r12d, 0xAAAAAAAA
        kmovd   k1, r12d
        mov     r12, 0xFFFFFFFFFFFFFFFF
        kmovq   k2, r12
        mov     r12d, 0x0000FFFF
        kmovd   k3, r12d

        xor     buf_idx, buf_idx

        ;; Perform rounds of 64 bytes, where LFSR reordering is not needed
align_loop
loop:
        cmp     min_length, 64
        jl      exit_loop

        CIPHER64B 0, work

        sub     min_length, 64
        add     buf_idx, 64
        jmp     loop

align_label
exit_loop:
        ;; update in/out pointers
        vpbroadcastq    zmm0, buf_idx
        vpaddq          zmm1, zmm0, [pIn]
        vpaddq          zmm2, zmm0, [pIn + 64]
        vmovdqa64       [pIn], zmm1
        vmovdqa64       [pIn + 64], zmm2
        vpaddq          zmm1, zmm0, [pOut]
        vpaddq          zmm2, zmm0, [pOut + 64]
        vmovdqa64       [pOut], zmm1
        vmovdqa64       [pOut + 64], zmm2

        ;; NCA6 completes all tails. Otherwise, if the shortest lane has 1-63
        ;; bytes left, run one tail block: lanes with up to 64 bytes left
        ;; complete, all other lanes advance by 64 bytes.
        cmp     dword [rsp + COMPLETE_OFFSET], 0
        jne     cipher_complete_tails
        or      min_length, min_length
        jnz     cipher_complete_tails

align_label
cipher_cleanup:
        ; Clear keystream from stack and registers holding plaintext/ciphertext data
%ifdef SAFE_DATA
        vpxorq          zmm0, zmm0
%assign I 0
%rep 16
        vmovdqa64       [rsp + KEYSTR_OFFSET + I*64], zmm0
%assign I (I + 1)
%endrep
        clear_zmms_avx512 zmm16, zmm17, zmm18, zmm19, zmm20, zmm21, zmm22, zmm23, \
                        zmm24, zmm25, zmm26, zmm27, zmm28, zmm29, zmm30, zmm31
%endif
        ; Avoid AVX-SSE transition penalties in the caller (e.g. C code)
        vzeroupper

        FUNC_RESTORE

        ret

;;
;; Keep residual packets in their original lanes. Each iteration consumes up to
;; 64 bytes per active lane; finished lanes have zero byte masks. The state of all
;; 16 lanes is updated (finished lanes' state is not used again), so the tail block
;; keeps all lanes in register-based 16-round processing without state reordering.
;; Always generate 16 rounds so surviving lanes need no LFSR reordering.
;; Tails may span many blocks: they are the bytes beyond the common prefix.
;; NCA6 (COMPLETE_OFFSET != 0) completes the batch synchronously; finished lanes
;; are not refilled here. Otherwise a single iteration runs, for the last 1-63
;; bytes of the shortest lane.
;;
align_label
cipher_complete_tails:
align_loop
tail_block:
        ; k4 = lanes with bytes remaining. k3 keeps all 16 lanes (set on entry), so
        ; the state of every lane is updated (see above).
        vmovdqa ymm1, [lengths]
        vpxorq  ymm0, ymm0
        vpcmpuw k4, ymm1, ymm0, 4
        kortestw k4, k4
        jz      cipher_cleanup
        ; Literal byte counts 0-64 give finished lanes zero-access masks.
        mov     r12d, 64
        vpbroadcastw ymm0, r12d
        vpminuw ymm2, ymm1, ymm0
        vmovdqa [rsp + LANE_OFFSET], ymm2

        ; k1 (0xAAAAAAAA) and rax (state pointer) keep their values from entry
        xor     buf_idx, buf_idx
        CIPHER64B 1, work

        ; Advance each pointer by its own consumed byte count, not a shared offset.
        vmovdqa ymm0, [rsp + LANE_OFFSET]
        vmovdqa ymm1, [lengths]
        vpsubusw ymm1, ymm1, ymm0
        vmovdqa [lengths], ymm1
        vpmovzxwq zmm1, xmm0
        vextracti128 xmm0, ymm0, 1
        vpmovzxwq zmm2, xmm0
        vpaddq zmm3, zmm1, [pIn]
        vmovdqa64 [pIn], zmm3
        vpaddq zmm3, zmm2, [pIn + 64]
        vmovdqa64 [pIn + 64], zmm3
        vpaddq zmm3, zmm1, [pOut]
        vmovdqa64 [pOut], zmm3
        vpaddq zmm3, zmm2, [pOut + 64]
        vmovdqa64 [pOut + 64], zmm3
        cmp     dword [rsp + COMPLETE_OFFSET], 0
        jne     tail_block
        jmp     cipher_cleanup

;;
;; void CIPHER_16(state16_t *pSta, u64 *pIn[16],
;;                u64 *pOut[16], u16 lengths[16], u64 min_length);
;; Process the common prefix and return with per-lane remainders.
;;
MKGLOBAL(CIPHER_16,function,internal)
align_function
CIPHER_16:
        xor     r11d, r11d
        jmp     cipher_common

;;
;; void asm_ZucCipherComplete_16_gfni_avx512(state16_t *pSta, u64 *pIn[16],
;;                                         u64 *pOut[16], u16 lengths[16],
;;                                         u64 min_length);
;; NCA6: process the common prefix and complete all tails before returning.
;;
MKGLOBAL(asm_ZucCipherComplete_16_gfni_avx512,function,internal)
align_function
asm_ZucCipherComplete_16_gfni_avx512:
        mov     r11d, 1
        jmp     cipher_common

;;
;; void CIPHER_INIT_16(state16_t *pSta, u64 *pIn[16],
;;                     u64 *pOut[16], u16 lengths[16],
;;                     u64 min_length, u64 init_mask);
;;
;; Combined cipher function that processes init and working lanes in parallel.
;; Init lanes (identified by init_mask) use LFSR_UPDT in init mode (W feedback)
;; while working lanes use work mode. This allows ZUC initialization rounds and
;; cipher operations to execute simultaneously across different lanes.
;;
align_function
MKGLOBAL(CIPHER_INIT_16,function,internal)
align_function
CIPHER_INIT_16:

%define pState     arg1
%define pIn        arg2
%define pOut       arg3
%define lengths    arg4

%define min_length r10
%define buf_idx    r11

        mov     min_length, arg5

        ; Load init_mask into k4 before FUNC_SAVE adjusts stack
%ifdef LINUX
        kmovw   k4, arg6
%else
        mov     r11d, [rsp + 48]
        kmovw   k4, r11d
%endif

        FUNC_SAVE

        ; Convert all lengths set to UINT16_MAX (indicating that lane is not valid) to min length
        vpbroadcastw ymm0, min_length
        vmovdqa ymm1, [lengths]
        vpcmpw k1, ymm1, [rel all_ffs], 0
        vmovdqu16 ymm1{k1}, ymm0 ; YMM1 contain updated lengths

        ; All lanes advance by min length rounded up to whole 64-byte blocks, so
        ; the LFSR never needs reordering. Lanes with fewer bytes left complete in
        ; the last block (their extra keystream is discarded).
        ; Calculate remaining bytes to encrypt after function call:
        ; max(length - min length - pad, 0), pad = -min length mod 64, with two
        ; unsigned saturating subtractions (lengths can be above 32767 and the
        ; rounded-up min length can exceed 16 bits)
        vpbroadcastw ymm4, min_length
        vpsubusw ymm2, ymm1, ymm4
        mov     r12d, DWORD(min_length)
        neg     r12d
        and     r12d, 63
        vpbroadcastw ymm4, r12d
        vpsubusw ymm2, ymm2, ymm4 ; YMM2 contain final lengths
        vmovdqa [lengths], ymm2 ; Update in memory the final updated lengths

        ; Calculate number of bytes to encrypt in the last block (0 means 64),
        ; for each lane, and store it in stack to be used in the last block
        vpsubw  ymm1, ymm2 ; Bytes to encrypt in all lanes
        ; Literal count 1..64 (0 means 64): ((x - 1) & 63) + 1
        vpcmpeqd ymm3, ymm3, ymm3 ; -1
        vpaddw  ymm1, ymm1, ymm3
        vpandq  ymm1, [rel all_3fs]
        vpsubw  ymm1, ymm1, ymm3 ; Number of final bytes for each lane
        vmovdqa [rsp + LANE_OFFSET], ymm1

        ; Load state pointer in RAX
        mov     rax, pState

        ; Load read-only registers
        mov     r12d, 0xAAAAAAAA
        kmovd   k1, r12d
        mov     r12, 0xFFFFFFFFFFFFFFFF
        kmovq   k2, r12
        mov     r12d, 0x0000FFFF
        kmovd   k3, r12d

        xor     buf_idx, buf_idx

        ;; Perform rounds of 64 bytes, where LFSR reordering is not needed
align_loop
ci_loop:
        cmp     min_length, 64
        jl      ci_exit_loop

        CIPHER64B 0, init

        sub     min_length, 64
        add     buf_idx, 64
        jmp     ci_loop

align_label
ci_exit_loop:
        ;; Last block (1-63 bytes left in the shortest lane): 16 rounds, with
        ;; byte masks from the per-lane lengths in LANE_OFFSET
        or      min_length, min_length
        jz      ci_no_final_rounds

        CIPHER64B 1, init
        add     buf_idx, 64

align_label
ci_no_final_rounds:
        ;; update in/out pointers only for work lanes (not init lanes)
        knotw           k5, k4          ; k5 = work lane mask (inverted init mask)
        kmovb           k6, k5          ; bits 0-7 for low 8 lanes' pointers
        kshiftrw        k7, k5, 8       ; bits 8-15 shifted to 0-7 for high 8 lanes
        vpbroadcastq    zmm0, buf_idx
        vpaddq          zmm1, zmm0, [pIn]
        vpaddq          zmm2, zmm0, [pIn + 64]
        vmovdqu64       [pIn]{k6}, zmm1
        vmovdqu64       [pIn + 64]{k7}, zmm2
        vpaddq          zmm1, zmm0, [pOut]
        vpaddq          zmm2, zmm0, [pOut + 64]
        vmovdqu64       [pOut]{k6}, zmm1
        vmovdqu64       [pOut + 64]{k7}, zmm2

        ;; Auto-discard: for any init lane (k4) that just reached len=0, run
        ;; one work-mode ZUC round so the OOO caller can transition the lane
        ;; directly to work mode without a separate 4-byte discard call.
        vmovdqa64       ymm0, [lengths]            ; reload final lengths (ymm0 clobbered above)
        vpxorq          ymm1, ymm1, ymm1
        vpcmpw          k5, ymm0, ymm1, 0          ; k5 = lanes at len=0
        kandw           k5, k4, k5                 ; k5 = init lanes just finishing
        kortestw        k5, k5
        jz              ci_skip_auto_discard

        ;; Reload mask31 (zmm0 was clobbered by the buf_idx broadcast above)
        vmovdqa64       zmm0, [rel mask31]

        ;; Load R1/R2 from state
        vmovdqa32       zmm13, [rax + OFS_R1]
        vmovdqa32       zmm14, [rax + OFS_R2]

        ;; BITS_REORG16 at ROUND_NUM=1 (constant; no TMP register needed)
        BITS_REORG16 rax, 1, no_reg, zmm1, zmm2, zmm3, zmm4, zmm5, zmm6, \
                        zmm7, zmm8, zmm9, k1, zmm10, zmm11, zmm12

        ;; NONLIN_FUN16: update R1/R2; 12-param form (no W output needed)
        NONLIN_FUN16 rax, zmm10, zmm11, zmm12, zmm13, zmm14, \
                        zmm1, zmm2, zmm3, zmm4, zmm5, zmm6

        ;; LFSR_UPDT16: update LFSR for discard lanes only (ROUND_NUM=1, work mode)
        LFSR_UPDT16  rax, 1, no_reg, k5, zmm1, zmm2, zmm3, zmm4, zmm5, \
                        zmm6, zmm0, zmm7, work

        ;; Write back updated R1/R2 for discard lanes only
        vmovdqa32       [rax + OFS_R1]{k5}, zmm13
        vmovdqa32       [rax + OFS_R2]{k5}, zmm14

        ;; Rotate LFSR by 1 for discard lanes so next CIPHER_INIT starts at ROUND_NUM=1
        REORDER_LFSR    rax, 1, k5

align_label
ci_skip_auto_discard:

        ; Clear keystream from stack and registers holding plaintext/ciphertext data
%ifdef SAFE_DATA
        vpxorq          zmm0, zmm0
%assign I 0
%rep 16
        vmovdqa64       [rsp + KEYSTR_OFFSET + I*64], zmm0
%assign I (I + 1)
%endrep
        clear_zmms_avx512 zmm16, zmm17, zmm18, zmm19, zmm20, zmm21, zmm22, zmm23, \
                        zmm24, zmm25, zmm26, zmm27, zmm28, zmm29, zmm30, zmm31
%endif
        FUNC_RESTORE

        ret

;;
;; Per-lane LFSR load from key/IV for ZUC-128.
;; Initializes LFSR registers for a single lane and zeros R1/R2.
;;
;; void ZUC128_LFSR_LOAD(state16_t *pState, u8 *pKey, u8 *pIv, u64 lane)
;;
align_function
MKGLOBAL(ZUC128_LFSR_LOAD,function,internal)
align_function
ZUC128_LFSR_LOAD:

        INIT_LFSR_128 arg2, arg3, zmm0, zmm1

        ;; Build a write mask k1 with a single bit set at position `lane` (= arg4).
        xor     eax, eax
        bts     eax, DWORD(arg4)                  ; eax = 1 << lane
        kmovw   k1, eax
        shl     arg4, 2                           ; arg4 = lane * 4 (byte offset, for R1/R2)

        ;; Scatter LFSR registers to transposed state with +1 rotation.
        ;; S_i stored at position (i+1)%16 so cipher round 1 correctly
        ;; reads S_j from position (1+j)%16 = (j+1)%16.
        ;;
        ;; Use full-width masked stores (vmovdqu32{k1}) instead of 4-byte vpextrd stores.
        ;; Each masked store does a read-merge-write at 64-byte granularity, so subsequent
        ;; ZMM row loads in ZUC_CIPHER/ZUC_CIPHER_INIT can forward from the store buffer
        ;; instead of stalling on narrow (4-byte) store-to-load forwarding.
        vpbroadcastd    zmm1, xmm0                ; S0 broadcast
        vmovdqu32       [arg1 + 1*64]{k1}, zmm1   ; S0 -> row 1
        vpextrd         eax, xmm0, 1
        vpbroadcastd    zmm1, eax
        vmovdqu32       [arg1 + 2*64]{k1}, zmm1   ; S1 -> row 2
        vpextrd         eax, xmm0, 2
        vpbroadcastd    zmm1, eax
        vmovdqu32       [arg1 + 3*64]{k1}, zmm1   ; S2 -> row 3
        vpextrd         eax, xmm0, 3
        vpbroadcastd    zmm1, eax
        vmovdqu32       [arg1 + 4*64]{k1}, zmm1   ; S3 -> row 4

        vextracti128    xmm2, ymm0, 1             ; xmm2 = S4..S7
        vpbroadcastd    zmm1, xmm2                ; S4 broadcast
        vmovdqu32       [arg1 + 5*64]{k1}, zmm1   ; S4 -> row 5
        vpextrd         eax, xmm2, 1
        vpbroadcastd    zmm1, eax
        vmovdqu32       [arg1 + 6*64]{k1}, zmm1   ; S5 -> row 6
        vpextrd         eax, xmm2, 2
        vpbroadcastd    zmm1, eax
        vmovdqu32       [arg1 + 7*64]{k1}, zmm1   ; S6 -> row 7
        vpextrd         eax, xmm2, 3
        vpbroadcastd    zmm1, eax
        vmovdqu32       [arg1 + 8*64]{k1}, zmm1   ; S7 -> row 8

        vextracti64x2   xmm2, zmm0, 2             ; xmm2 = S8..S11
        vpbroadcastd    zmm1, xmm2                ; S8 broadcast
        vmovdqu32       [arg1 + 9*64]{k1}, zmm1   ; S8 -> row 9
        vpextrd         eax, xmm2, 1
        vpbroadcastd    zmm1, eax
        vmovdqu32       [arg1 + 10*64]{k1}, zmm1  ; S9 -> row 10
        vpextrd         eax, xmm2, 2
        vpbroadcastd    zmm1, eax
        vmovdqu32       [arg1 + 11*64]{k1}, zmm1  ; S10 -> row 11
        vpextrd         eax, xmm2, 3
        vpbroadcastd    zmm1, eax
        vmovdqu32       [arg1 + 12*64]{k1}, zmm1  ; S11 -> row 12

        vextracti64x2   xmm2, zmm0, 3             ; xmm2 = S12..S15
        vpbroadcastd    zmm1, xmm2                ; S12 broadcast
        vmovdqu32       [arg1 + 13*64]{k1}, zmm1  ; S12 -> row 13
        vpextrd         eax, xmm2, 1
        vpbroadcastd    zmm1, eax
        vmovdqu32       [arg1 + 14*64]{k1}, zmm1  ; S13 -> row 14
        vpextrd         eax, xmm2, 2
        vpbroadcastd    zmm1, eax
        vmovdqu32       [arg1 + 15*64]{k1}, zmm1  ; S14 -> row 15
        vpextrd         eax, xmm2, 3
        vpbroadcastd    zmm1, eax
        vmovdqu32       [arg1 + 0*64]{k1}, zmm1   ; S15 -> row 0

        ; Zero R1/R2 for this lane
        xor     eax, eax
        mov     [arg1 + OFS_R1 + arg4], eax
        mov     [arg1 + OFS_R2 + arg4], eax

        ret

;;
;; Per-lane LFSR load from key/IV for ZUC-NEA6.
;; Initializes LFSR registers for a single lane and zeros R1/R2.
;;
;; void ZUCNEA6_LFSR_LOAD(state16_t *pState, u8 *pKey, u8 *pIv, u64 lane)
;;
align_function
MKGLOBAL(ZUCNEA6_LFSR_LOAD,function,internal)
align_function
ZUCNEA6_LFSR_LOAD:

        INIT_LFSR_NEA6 arg2, arg3, zmm0, zmm1

        ;; Build a write mask k1 with a single bit set at position `lane` (= arg4).
        xor     eax, eax
        bts     eax, DWORD(arg4)                  ; eax = 1 << lane
        kmovw   k1, eax
        shl     arg4, 2                           ; arg4 = lane * 4 (byte offset, for R1/R2)

        ;; Scatter LFSR registers to transposed state with +1 rotation.
        ;; Use full-width masked stores (vmovdqu32{k1}) instead of 4-byte vpextrd stores.
        ;; Each masked store does a read-merge-write at 64-byte granularity, so subsequent
        ;; ZMM row loads in ZUC_CIPHER/ZUC_CIPHER_INIT can forward from the store buffer
        ;; instead of stalling on narrow (4-byte) store-to-load forwarding.
        vpbroadcastd    zmm1, xmm0                ; S0 broadcast
        vmovdqu32       [arg1 + 1*64]{k1}, zmm1   ; S0 -> row 1
        vpextrd         eax, xmm0, 1
        vpbroadcastd    zmm1, eax
        vmovdqu32       [arg1 + 2*64]{k1}, zmm1   ; S1 -> row 2
        vpextrd         eax, xmm0, 2
        vpbroadcastd    zmm1, eax
        vmovdqu32       [arg1 + 3*64]{k1}, zmm1   ; S2 -> row 3
        vpextrd         eax, xmm0, 3
        vpbroadcastd    zmm1, eax
        vmovdqu32       [arg1 + 4*64]{k1}, zmm1   ; S3 -> row 4

        vextracti128    xmm2, ymm0, 1             ; xmm2 = S4..S7
        vpbroadcastd    zmm1, xmm2                ; S4 broadcast
        vmovdqu32       [arg1 + 5*64]{k1}, zmm1   ; S4 -> row 5
        vpextrd         eax, xmm2, 1
        vpbroadcastd    zmm1, eax
        vmovdqu32       [arg1 + 6*64]{k1}, zmm1   ; S5 -> row 6
        vpextrd         eax, xmm2, 2
        vpbroadcastd    zmm1, eax
        vmovdqu32       [arg1 + 7*64]{k1}, zmm1   ; S6 -> row 7
        vpextrd         eax, xmm2, 3
        vpbroadcastd    zmm1, eax
        vmovdqu32       [arg1 + 8*64]{k1}, zmm1   ; S7 -> row 8

        vextracti64x2   xmm2, zmm0, 2             ; xmm2 = S8..S11
        vpbroadcastd    zmm1, xmm2                ; S8 broadcast
        vmovdqu32       [arg1 + 9*64]{k1}, zmm1   ; S8 -> row 9
        vpextrd         eax, xmm2, 1
        vpbroadcastd    zmm1, eax
        vmovdqu32       [arg1 + 10*64]{k1}, zmm1  ; S9 -> row 10
        vpextrd         eax, xmm2, 2
        vpbroadcastd    zmm1, eax
        vmovdqu32       [arg1 + 11*64]{k1}, zmm1  ; S10 -> row 11
        vpextrd         eax, xmm2, 3
        vpbroadcastd    zmm1, eax
        vmovdqu32       [arg1 + 12*64]{k1}, zmm1  ; S11 -> row 12

        vextracti64x2   xmm2, zmm0, 3             ; xmm2 = S12..S15
        vpbroadcastd    zmm1, xmm2                ; S12 broadcast
        vmovdqu32       [arg1 + 13*64]{k1}, zmm1  ; S12 -> row 13
        vpextrd         eax, xmm2, 1
        vpbroadcastd    zmm1, eax
        vmovdqu32       [arg1 + 14*64]{k1}, zmm1  ; S13 -> row 14
        vpextrd         eax, xmm2, 2
        vpbroadcastd    zmm1, eax
        vmovdqu32       [arg1 + 15*64]{k1}, zmm1  ; S14 -> row 15
        vpextrd         eax, xmm2, 3
        vpbroadcastd    zmm1, eax
        vmovdqu32       [arg1 + 0*64]{k1}, zmm1   ; S15 -> row 0

        ; Zero R1/R2 for this lane
        xor     eax, eax
        mov     [arg1 + OFS_R1 + arg4], eax
        mov     [arg1 + OFS_R2 + arg4], eax

        ret

;;
;; Updates authentication tag T of 16 buffers based on keystream KS and DATA
;; (GFNI/VAES/VPCLMULQDQ version)
;;
%macro ROUND64B_16_GFNI 10
%define %%T             %1  ; [in] Pointer to digests
%define %%KS            %2  ; [in] Pointer to keystream (128x16 bytes)
%define %%DATA          %3  ; [in] Pointer to array of pointers to data buffers
%define %%LEN           %4  ; [in] Pointer to array of remaining length to digest
%define %%TMP1          %5  ; [clobbered] Temporary GP register
%define %%TMP2          %6  ; [clobbered] Temporary GP register
%define %%TMP3          %7  ; [clobbered] Temporary GP register
%define %%TMP4          %8  ; [clobbered] Temporary GP register
%define %%TMP5          %9  ; [clobbered] Temporary GP register
%define %%TMP6          %10 ; [clobbered] Temporary GP register

%define %%SHUF_DATA_KMASK    k1 ; Mask to shuffle data
%define %%TMP_KMASK1         k2
%define %%TMP_KMASK2         k3

%define %%DATA_ADDR0    %%TMP3
%define %%DATA_ADDR1    %%TMP4
%define %%DATA_ADDR2    %%TMP5
%define %%DATA_ADDR3    %%TMP6

%define %%DATA_TRANS0   zmm19
%define %%DATA_TRANS1   zmm20
%define %%DATA_TRANS2   zmm21
%define %%DATA_TRANS3   zmm22
%define %%DATA_TRANS0x  xmm19
%define %%DATA_TRANS1x  xmm20
%define %%DATA_TRANS2x  xmm21
%define %%DATA_TRANS3x  xmm22

%define %%KS_TRANS0     zmm23
%define %%KS_TRANS1     zmm24
%define %%KS_TRANS2     zmm25
%define %%KS_TRANS3     zmm26
%define %%KS_TRANS4     zmm27
%define %%KS_TRANS0x    xmm23
%define %%KS_TRANS1x    xmm24
%define %%KS_TRANS2x    xmm25
%define %%KS_TRANS3x    xmm26
%define %%KS_TRANS4x    xmm27

%define %%DIGEST_0      zmm28
%define %%DIGEST_1      zmm29
%define %%DIGEST_2      zmm30
%define %%DIGEST_3      zmm31

%define %%ZTMP1         zmm0
%define %%ZTMP2         zmm1
%define %%ZTMP3         zmm2
%define %%ZTMP4         zmm3
%define %%ZTMP5         zmm4
%define %%ZTMP6         zmm5
%define %%ZTMP7         zmm6
%define %%ZTMP8         zmm7
%define %%ZTMP9         zmm8

%define %%YTMP1         YWORD(%%ZTMP1)

        mov             DWORD(%%TMP1), 0x55555555
        kmovd           %%SHUF_DATA_KMASK, DWORD(%%TMP1)
        ;; Read first buffers 0,4,8,12; then 1,5,9,13, and so on,
        ;; since the keystream is laid out this way, with chunks of
        ;; 16 bytes interleaved. First the 128 bytes for
        ;; buffers 0,4,8,12 (total of 512 bytes), then the 128 bytes
        ;; for buffers 1,5,9,13, and so on.
%assign %%IDX 0
%rep 4
        vpxorq          APPEND(%%DIGEST_, %%IDX), APPEND(%%DIGEST_, %%IDX)
        mov             %%DATA_ADDR0, [%%DATA + %%IDX*8 + 0*32]
        mov             %%DATA_ADDR1, [%%DATA + %%IDX*8 + 1*32]
        mov             %%DATA_ADDR2, [%%DATA + %%IDX*8 + 2*32]
        mov             %%DATA_ADDR3, [%%DATA + %%IDX*8 + 3*32]

%assign %%I 0
%assign %%J 1
%rep 4
        vmovdqu64       XWORD(APPEND(%%DATA_TRANS, %%I)), [%%DATA_ADDR0 + 16*%%I]
        vinserti32x4    APPEND(%%DATA_TRANS, %%I), [%%DATA_ADDR1 + 16*%%I], 1
        vinserti32x4    APPEND(%%DATA_TRANS, %%I), [%%DATA_ADDR2 + 16*%%I], 2
        vinserti32x4    APPEND(%%DATA_TRANS, %%I), [%%DATA_ADDR3 + 16*%%I], 3

        vmovdqu64       APPEND(%%KS_TRANS, %%I), [%%KS + %%IDX*64*2*4 + 64*%%I]
        vmovdqu64       APPEND(%%KS_TRANS, %%J), [%%KS + %%IDX*64*2*4 + 64*%%J]

        ;; Reverse bits of next 16 bytes from all 4 buffers
        vgf2p8affineqb  %%ZTMP1, APPEND(%%DATA_TRANS,%%I), [rel bit_reverse_table], 0x00

        ; Digest 16 bytes of data with 24 bytes of KS, for 4 buffers
        DIGEST_DATA %%ZTMP1, APPEND(%%KS_TRANS, %%I), APPEND(%%KS_TRANS, %%J), \
                        %%ZTMP8, %%ZTMP9, APPEND(%%DIGEST_, %%IDX), %%SHUF_DATA_KMASK, \
                        %%ZTMP2, %%ZTMP3, %%ZTMP4, %%ZTMP5, \
                        %%ZTMP6, %%ZTMP7

%assign %%J (%%J + 1)
%assign %%I (%%I + 1)
%endrep

        ; Memcpy KS 64-127 bytes to 0-63 bytes
        vmovdqa64       %%ZTMP4, [%%KS + %%IDX*4*64*2 + 64*4]
        vmovdqa64       %%ZTMP1, [%%KS + %%IDX*4*64*2 + 64*5]
        vmovdqa64       %%ZTMP2, [%%KS + %%IDX*4*64*2 + 64*6]
        vmovdqa64       %%ZTMP3, [%%KS + %%IDX*4*64*2 + 64*7]
        vmovdqa64       [%%KS + %%IDX*4*64*2], %%ZTMP4
        vmovdqa64       [%%KS + %%IDX*4*64*2 + 64], %%ZTMP1
        vmovdqa64       [%%KS + %%IDX*4*64*2 + 64*2], %%ZTMP2
        vmovdqa64       [%%KS + %%IDX*4*64*2 + 64*3], %%ZTMP3

%assign %%IDX (%%IDX + 1)
%endrep

        UPDATE_TAGS %%T, order_0_4_8_12, %%TMP1, %%TMP_KMASK1, %%TMP_KMASK2, \
                        %%DIGEST_0, %%DIGEST_1,  %%DIGEST_2, %%DIGEST_3, \
                        %%ZTMP1, %%ZTMP2, %%ZTMP3

        ; Update data pointers
        vmovdqu64       %%ZTMP1, [%%DATA]
        vmovdqu64       %%ZTMP2, [%%DATA + 64]
        vpaddq          %%ZTMP1, [rel add_64]
        vpaddq          %%ZTMP2, [rel add_64]
        vmovdqu64       [%%DATA], %%ZTMP1
        vmovdqu64       [%%DATA + 64], %%ZTMP2

        ; Update array of lengths (subtract 64 bytes from all lengths if valid lane)
        vmovdqa64       %%YTMP1, [LEN]
        vpcmpw          %%TMP_KMASK1, %%YTMP1, [rel all_ffs], 4
        vpsubw          %%YTMP1{%%TMP_KMASK1}, [rel all_64w]
        vmovdqa64       [%%LEN], %%YTMP1

%endmacro

;;
;;extern void asm_Eia3Round64B_16(void *T, const void *KS,
;;                                const void **DATA, uint16_t *LEN);
;;
;; Updates authentication tag T of 16 buffers based on keystream KS and DATA.
;; - it processes 64 bytes of DATA of buffers
;; - reads data in 16 byte chunks from different buffers
;;   (first buffers 0,4,8,12; then 1,5,9,13; etc) and bit reverses them
;; - reads KS (when utilizing VPCLMUL instructions, it reads 64 bytes directly,
;;   containing 16 bytes of KS for 4 different buffers)
;; - employs clmul for the XOR & ROL part
;; - copies top 64 bytes of KS to bottom (for the next round)
;; - Updates Data pointers for next rounds
;; - Updates array of lengths
;;
;;  @param [in] T: Array of digests for all 16 buffers
;;  @param [in] KS: Pointer to 128 bytes of keystream for all 16 buffers (2048 bytes in total)
;;  @param [in] DATA: Array of pointers to data for all 16 buffers
;;  @param [in] LEN: Array of lengths for all 16 buffers
;;
align_function
MKGLOBAL(ZUC_ROUND64B_16,function,internal)
ZUC_ROUND64B_16:
%define T         arg1
%define KS        arg2
%define DATA      arg3
%define LEN       arg4

        endbranch64

        FUNC_SAVE

        ROUND64B_16_GFNI T, KS, DATA, LEN, rbx, r10, r11, r12, r13, r14

        FUNC_RESTORE

        ret

;
; Reads a qword of KS, rotates it by LEN % 32, and store the results as a single dword
;
%macro READ_AND_ROTATE_KS_DWORD 4
%define %%KS_ADDR          %1 ; [in] Base address of KS to read
%define %%LEN_BUF          %2 ; [in] Remaining bytes of data
%define %%IN_OFFSET_OUT_KS %3 ; [in/out] Offset to read qwords of KS
%define %%TMP1             %4 ; [clobbered] Temporary GP register

        mov     %%TMP1, %%IN_OFFSET_OUT_KS
        and     %%TMP1, 0xf
        ; Read last two dwords of KS, which can be scattered or contiguous
        ; (First dword can be at the end of a 16-byte chunk)
        cmp     %%TMP1, 12
        je      %%_read_2dwords
        mov     %%IN_OFFSET_OUT_KS, [%%KS_ADDR + %%IN_OFFSET_OUT_KS]
        jmp     %%_ks_qword_read

        ;; The 8 bytes of %%KS are separated
align_label
%%_read_2dwords:
        mov     DWORD(%%TMP1), [%%KS_ADDR + %%IN_OFFSET_OUT_KS]
        mov     DWORD(%%IN_OFFSET_OUT_KS), [%%KS_ADDR + %%IN_OFFSET_OUT_KS + (4+48)]
        shl     %%IN_OFFSET_OUT_KS, 32
        or      %%IN_OFFSET_OUT_KS, %%TMP1
align_label
%%_ks_qword_read:
        ; Rotate left by (LEN_BUF % 4) * 8 bits
        mov     %%TMP1, rcx
        mov     rcx, %%LEN_BUF
        and     rcx, 0x3
        shl     rcx, 3
        rol     %%IN_OFFSET_OUT_KS, cl
        mov     rcx, %%TMP1
%endmacro
;
; Reads two qwords of KS, overlapped by 4 bytes (e.g. KS[0-7] and KS[4-11]),
; rotates both qwords by LEN % 32, and store the results as a single qword,
; where lower dword is the result of rotation on first qword, and upper dword
; is the rotation on second dword.
;
%macro READ_AND_ROTATE_KS_QWORD 5
%define %%KS_ADDR          %1 ; [in] Base address of KS to read
%define %%LEN_BUF          %2 ; [in] Remaining bytes of data
%define %%IN_OFFSET_OUT_KS %3 ; [in/out] Offset to read qwords of KS
%define %%TMP1             %4 ; [clobbered] Temporary GP register
%define %%TMP2             %5 ; [clobbered] Temporary GP register

        mov     %%TMP2, %%IN_OFFSET_OUT_KS
        and     %%TMP2, 0xf
        ; Read last three dwords of KS, which can be scattered or contiguous
        ; (First dword can be at the end of a 16-byte chunk and the other
        ;  two dwords in the next chunk; first two dwords can be at the end of
        ;  a 16-byte chunk and the other dword in the next chunk; or all three
        ;  dwords can be in the same 16-byte chunk)
        cmp     %%TMP2, 8
        je      %%_read_8B_4B
        cmp     %%TMP2, 12
        je      %%_read_4B_8B

        ;; All 12 bytes of KS are contiguous
align_label
%%_read_12B:
        mov     %%TMP1, [%%KS_ADDR + %%IN_OFFSET_OUT_KS]
        mov     %%IN_OFFSET_OUT_KS, [%%KS_ADDR + %%IN_OFFSET_OUT_KS + 4]
        jmp     %%_ks_qwords_read

        ;; The first 8 bytes of KS are contiguous, the other 4 are separated
align_label
%%_read_8B_4B:
        mov     %%TMP1, [%%KS_ADDR + %%IN_OFFSET_OUT_KS]
        ; Read last 4 bytes of first segment and first 4 bytes of second segment
        mov     DWORD(%%TMP2), [%%KS_ADDR + %%IN_OFFSET_OUT_KS + 4]
        mov     DWORD(%%IN_OFFSET_OUT_KS), [%%KS_ADDR + %%IN_OFFSET_OUT_KS + (8+48)]
        shl     %%IN_OFFSET_OUT_KS, 32
        or      %%IN_OFFSET_OUT_KS, %%TMP2

        jmp     %%_ks_qwords_read
        ;; The first 8 bytes of KS are separated, the other 8 are contiguous
align_label
%%_read_4B_8B:
        mov     DWORD(%%TMP1), [%%KS_ADDR + %%IN_OFFSET_OUT_KS]
        mov     DWORD(%%TMP2), [%%KS_ADDR + %%IN_OFFSET_OUT_KS + (4+48)]
        shl     %%TMP2, 32
        or      %%TMP1, %%TMP2
        mov     %%IN_OFFSET_OUT_KS, [%%KS_ADDR + %%IN_OFFSET_OUT_KS + (4+48)]
align_label
%%_ks_qwords_read:
        ; Rotate left by (LEN_BUF % 4) * 8 bits
        mov     %%TMP2, rcx
        mov     rcx, %%LEN_BUF
        and     rcx, 0x3
        shl     rcx, 3
        rol     %%TMP1, cl
        rol     %%IN_OFFSET_OUT_KS, cl
        mov     rcx, %%TMP2

        shl     %%IN_OFFSET_OUT_KS, 32
        mov     DWORD(%%TMP1), DWORD(%%TMP1) ; Clear top 32 bits
        or      %%IN_OFFSET_OUT_KS, %%TMP1
%endmacro

%macro REMAINDER_16 12
%define %%T             %1 ; [in] Pointer to digests
%define %%KS            %2 ; [in] Pointer to keystream (128x16 bytes)
%define %%DATA          %3 ; [in] Pointer to array of pointers to data buffers
%define %%LEN           %4 ; [in] Pointer to array of remaining length to digest
%define %%MIN_LEN       %5 ; [in] Minimum common length
%define %%TMP1          %6 ; [clobbered] Temporary GP register
%define %%TMP2          %7 ; [clobbered] Temporary GP register
%define %%TMP3          %8 ; [clobbered] Temporary GP register
%define %%TMP4          %9 ; [clobbered] Temporary GP register
%define %%TMP5          %10 ; [clobbered] Temporary GP register
%define %%TMP6          %11 ; [clobbered] Temporary GP register
%define %%TMP7          %12 ; [clobbered] Temporary GP register

%define %%DIGEST_0     zmm28
%define %%DIGEST_1     zmm29
%define %%DIGEST_2     zmm30
%define %%DIGEST_3     zmm31

;;
;; There are two main parts in this code:
;;   - 1st part: digest data
;;   - 2nd part: reading final KS words and XOR'ing with digest
;;
%define %%DATA_ADDR    %%TMP2 ; %%DATA_ADDR only used in 1st part / %%TMP2 only used in 2nd part
%define %%OFFSET       %%TMP3 ; %%OFFSET only used in 1st part / %%TMP3 only used in 2nd part
%define %%KS_ADDR      %%TMP7 ; %%KS_ADDR used in all code
%define %%N_BYTES      %%TMP6 ; %%N_BYTES only  used in 1st part

%define %%LEN_BUF      %%TMP4 ; %%LEN_BUF only used in 2nd part
%define %%IDX          %%TMP5 ; %%IDX Only used in 2nd part
%define %%DIGEST       %%TMP6 ; %%DIGEST only used in 2nd part

%define %%YTMP1         ymm7
%define %%YTMP2         ymm8
%define %%YTMP3         ymm9
%define %%YTMP4         ymm10

%define %%TEMP_DIGEST   xmm3
%define %%KS_L          xmm4
%define %%KS_H          xmm5
%define %%XDATA         xmm6
%define %%XTMP1         xmm7
%define %%XTMP2         xmm8
%define %%XTMP3         xmm9
%define %%XTMP4         xmm10
%define %%XTMP5         xmm11
%define %%XTMP6         xmm12
%define %%XTMP7         xmm13
%define %%XTMP8         xmm14

%define %%ZTMP1         zmm7
%define %%ZTMP2         zmm8
%define %%ZTMP3         zmm9
%define %%ZTMP4         zmm10

%define %%VALID_KMASK        k1 ; Mask with valid lanes
%define %%SHUF_DATA_KMASK    k2 ; Mask to shuffle data
%define %%TMP_KMASK1         k3
%define %%TMP_KMASK2         k4

        vpbroadcastw %%YTMP1, DWORD(%%MIN_LEN)
        ; Get mask of non-NULL lanes (lengths not set to UINT16_MAX, indicating that lane is not valid)
        vmovdqa %%YTMP2, [%%LEN]
        vpcmpw %%VALID_KMASK, %%YTMP2, [rel all_ffs], 4 ; NEQ

        ; Round up to nearest multiple of 4 bytes
        vpaddw  %%YTMP1{%%VALID_KMASK}, [rel all_threes]
        vpandq  %%YTMP1, [rel all_fffcs]

        ; Calculate remaining bytes to authenticate after function call
        vpcmpuw %%TMP_KMASK1, %%YTMP2, %%YTMP1, 1 ; Get mask of lengths that will be < 0 after subtracting
        vpsubw  %%YTMP3{%%VALID_KMASK}, %%YTMP2, %%YTMP1
        vpxorq  %%YTMP4, %%YTMP4
        ; Set to zero the lengths of the lanes which are going to be completed
        vmovdqu16 %%YTMP3{%%TMP_KMASK1}, %%YTMP4 ; YMM2 contain final lengths
        vmovdqu16 [%%LEN]{%%VALID_KMASK}, %%YTMP3 ; Update in memory the final updated lengths

        ; Calculate number of bytes to authenticate (up to 63 bytes),
        ; for each lane, and store it in stack to be used later
        vpsubw  %%YTMP2{%%VALID_KMASK}{z}, %%YTMP3 ; Bytes to authenticate in all lanes (zero out length of NULL lanes)
        sub     rsp, 32
        vmovdqu [rsp], %%YTMP2

        xor     %%OFFSET, %%OFFSET

        mov             r12d, 0x55555555
        kmovd           %%SHUF_DATA_KMASK, r12d

        ;; Read first buffers 0,4,8,12; then 1,5,9,13, and so on,
        ;; since the keystream is laid out this way, which chunks of
        ;; 16 bytes interleved. First the 128 bytes for
        ;; buffers 0,4,8,12 (total of 512 bytes), then the 128 bytes
        ;; for buffers 1,5,9,13, and so on
%assign I 0
%rep 4
%assign J 0
%rep 4

        ; Read  length to authenticate for each buffer
        movzx   %%LEN_BUF, word [rsp + 2*(I*4 + J)]

        vpxor   %%TEMP_DIGEST, %%TEMP_DIGEST

        xor     %%OFFSET, %%OFFSET
        mov     %%DATA_ADDR, [%%DATA + 8*(I*4 + J)]

%assign K 0
%rep 4
        cmp     %%LEN_BUF, 16
        jb      APPEND3(%%Eia3RoundsAVX512_dq_end,I,J)

        ;; read 16 bytes and reverse bits
        vmovdqu %%XTMP1, [%%DATA_ADDR + %%OFFSET]
        vgf2p8affineqb  %%XDATA, %%XTMP1, [rel bit_reverse_table], 0x00
        ; %%XDATA - bit reversed data bytes

        ; Read the next 2 blocks of 16 bytes of %%KS
        vmovdqu  %%KS_L, [%%KS + (16*I + J*512) + %%OFFSET*4]
        vmovdqu  %%KS_H, [%%KS + (16*I + J*512) + %%OFFSET*4 + (16*4)]
        ; Digest 16 bytes of data with 24 bytes of KS, for 4 buffers
        DIGEST_DATA %%XDATA, %%KS_L, %%KS_H, %%XTMP7, %%XTMP8, %%TEMP_DIGEST, %%SHUF_DATA_KMASK, \
                        %%XTMP1, %%XTMP2, %%XTMP3, %%XTMP4, %%XTMP5, %%XTMP6
        add     %%OFFSET, 16
        sub     %%LEN_BUF, 16
%assign K (K + 1)
%endrep
APPEND3(%%Eia3RoundsAVX512_dq_end,I,J):

        or      %%LEN_BUF, %%LEN_BUF
        jz      APPEND3(%%Eia3RoundsAVX_end,I,J)

        mov     %%N_BYTES, %%LEN_BUF

        lea     %%TMP1, [rel byte64_len_to_mask_table]
        kmovq   %%TMP_KMASK1, [%%TMP1 + %%N_BYTES*8]

        ;; read up to 16 bytes of data and bit-reverse (lengths always byte-aligned)
        vmovdqu8 %%XTMP1{%%TMP_KMASK1}{z}, [%%DATA_ADDR + %%OFFSET]

        vgf2p8affineqb  %%XDATA, %%XTMP1, [rel bit_reverse_table], 0x00

        ; Read the next 2 blocks of 16 bytes of KS
        shl     %%OFFSET, 2
        vmovdqu %%KS_L, [%%KS + (16*I + J*512) + %%OFFSET]
        vmovdqu %%KS_H, [%%KS + (16*I + J*512) + %%OFFSET + 16*4]
        shr     %%OFFSET, 2

        ; Digest 16 bytes of data with 24 bytes of KS, for 4 buffers
        DIGEST_DATA %%XDATA, %%KS_L, %%KS_H, %%XTMP7, %%XTMP8, %%TEMP_DIGEST, %%SHUF_DATA_KMASK, \
                        %%XTMP1, %%XTMP2, %%XTMP3, %%XTMP4, %%XTMP5, %%XTMP6
APPEND3(%%Eia3RoundsAVX_end,I,J):
        vinserti32x4 APPEND(%%DIGEST_, I), %%TEMP_DIGEST, J
%assign J (J + 1)
%endrep
%assign I (I + 1)
%endrep

        UPDATE_TAGS %%T, order_0_1_2_3, %%TMP1, %%TMP_KMASK1, %%TMP_KMASK2, \
                        %%DIGEST_0, %%DIGEST_1,  %%DIGEST_2, %%DIGEST_3, \
                        %%ZTMP1, %%ZTMP2, %%ZTMP3

        ; These last steps should be done only for the buffers that
        ; have no more data to authenticate
        xor     %%IDX, %%IDX
align_loop
%%start_loop:
        ; Update data pointer
        movzx   DWORD(%%TMP1), word [rsp + %%IDX*2]
        add     [%%DATA + %%IDX*8], %%TMP1

        cmp     word [%%LEN + 2*%%IDX], 0
        jnz     %%skip_comput

        ; Load base address of keystream for lane %%IDX
        ; Fist, find the offset for the 512-byte set (containing the 128-byte KS for 4 lanes)
        mov     %%TMP1, %%IDX
        and     %%TMP1, 0x3
        shl     %%TMP1, 9 ; * 512

        ; Then, find the offset within the 512-byte set, based on the lane,
        ; and add to the previous offset
        mov     %%TMP2, %%IDX
        shr     %%TMP2, 2
        shl     %%TMP2, 4 ; * 16
        add     %%TMP1, %%TMP2
        ;; Load pointer to the base address of keystream for lane %%IDX
        lea     %%KS_ADDR, [%%KS + %%TMP1]

        ; Read keyStr[LEN_BUF / 4] (last dwords of KS, based on tag_size)
        movzx   %%LEN_BUF, word [rsp + 2*%%IDX]
        mov     %%TMP2, %%LEN_BUF
        shr     %%TMP2, 2
        mov     %%TMP3, %%TMP2
        shr     %%TMP2, 2
        shl     %%TMP2, (4+2)
        and     %%TMP3, 0x3
        shl     %%TMP3, 2
        add     %%TMP2, %%TMP3 ;; Offset to last dwords of KS, from base address
        ; Read 4-byte digest
        mov     DWORD(%%DIGEST), [%%T + 4*%%IDX]

        READ_AND_ROTATE_KS_DWORD %%KS_ADDR, %%LEN_BUF, %%TMP2, %%TMP1
        ; XOR with current digest
        xor     DWORD(%%DIGEST), DWORD(%%TMP2)

        ; Read keystr[L - 1] (last dword of keyStr)
        add     %%LEN_BUF, 7
        shr     %%LEN_BUF, 2 ; L - 1
        mov     %%TMP2, %%LEN_BUF
        shr     %%TMP2, 2
        shl     %%TMP2, (4+2)
        and     %%LEN_BUF, 0x3
        shl     %%LEN_BUF, 2
        add     %%LEN_BUF, %%TMP2
        mov     DWORD(%%TMP2), [%%KS_ADDR + %%LEN_BUF]
        ; XOR with current digest
        xor     DWORD(%%DIGEST), DWORD(%%TMP2)

        ; byte swap and write digest out
        bswap   DWORD(%%DIGEST)
        mov     [%%T + 4*%%IDX], DWORD(%%DIGEST)

align_label
%%skip_comput:
        inc     %%IDX
        cmp     %%IDX, 16
        jne     %%start_loop

        add     rsp, 32

        add     DWORD(%%MIN_LEN), 3
        shr     DWORD(%%MIN_LEN), 2
        shl     DWORD(%%MIN_LEN), 2 ; Offset where to copy the last 4/8 bytes from

%define %%KS_WORDS_TO_COPY 2

        mov     DWORD(%%TMP1), DWORD(%%MIN_LEN)
        shr     DWORD(%%MIN_LEN), 4
        shl     DWORD(%%MIN_LEN), (4+2)
        and     DWORD(%%TMP1), 0xf
        add     DWORD(%%MIN_LEN), DWORD(%%TMP1)

        ; Memcpy last 8 bytes of KS into start
        cmp     DWORD(%%TMP1), 12
        je      %%_copy_2dwords

%assign %%i 0
%rep 4
%assign %%j 0
%rep 4
        mov     %%TMP1, [%%KS + 512*%%i + 16*%%j + %%MIN_LEN]
        mov     [%%KS + 512*%%i + 16*%%j], %%TMP1
%assign %%j (%%j + 1)
%endrep
%assign %%i (%%i + 1)
%endrep
        jmp     %%_ks_copied

        ;; The 8 bytes of %%KS are separated
align_label
%%_copy_2dwords:
%assign %%i 0
%rep 4
%assign %%j 0
%rep 4
        mov     DWORD(%%TMP1), [%%KS + 512*%%i + 16*%%j + %%MIN_LEN]
        mov     [%%KS + 512*%%i + 16*%%j], DWORD(%%TMP1)
        mov     DWORD(%%TMP1), [%%KS + 512*%%i + 16*%%j + (48+4) + %%MIN_LEN]
        mov     [%%KS + 512*%%i + 16*%%j + 4], DWORD(%%TMP1)
%assign %%j (%%j + 1)
%endrep
%assign %%i (%%i + 1)
%endrep

align_label
%%_ks_copied:
        vzeroupper
%endmacro ; REMAINDER_16

;;
;; extern void asm_Eia3RemainderAVX512_16(uint32_t *T, const void **ks,
;;                                        const void **data, uint16_t *len,
;;                                        const uint64_t n_bytes)
;;
;;  @param [in] T: Array of digests for all 16 buffers
;;  @param [in] KS : Array of pointers to key stream for all 16 buffers
;;  @param [in] DATA : Array of pointers to data for all 16 buffers
;;  @param [in] N_BYTES : Number of common data bytes to process
;;
align_function
MKGLOBAL(ZUC128_REMAINDER_16,function,internal)
ZUC128_REMAINDER_16:

%define T       arg1
%define KS      arg2
%define DATA    arg3
%define LEN     arg4

%define N_BYTES r10

        endbranch64

        mov     N_BYTES, arg5

        FUNC_SAVE

        REMAINDER_16 T, KS, DATA, LEN, N_BYTES, rax, rbx, r11, r12, r13, r14, r15

        FUNC_RESTORE

        ret

mksection stack-noexec
