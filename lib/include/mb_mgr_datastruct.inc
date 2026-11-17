;;
;; Copyright (c) 2012-2026, Intel Corporation
;;
;; SPDX-License-Identifier: BSD-3-Clause
;;

%include "include/datastruct.inc"
%include "include/constants.inc"

%ifndef MB_MGR_DATASTRUCT_INC_INCLUDED
%define MB_MGR_DATASTRUCT_INC_INCLUDED

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;; Define constants
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

%define MAX_AES_JOBS            128

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;; Define AES_ARGS and AES Out of Order Data Structures
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

START_FIELDS    ; AES_ARGS
;;      name            size      align
FIELD   _aesarg_in,     8*16,     8     ; array of 16 pointers to in text
FIELD   _aesarg_out,    8*16,     8     ; array of 16 pointers to out text
FIELD   _aesarg_keys,   8*16,     8     ; array of 16 pointers to keys
FIELD   _aesarg_IV,     16*16,    64    ; array of 16 128-bit IV's
FIELD   _aesarg_key_tab,16*16*15, 64    ; array of 128-bit round keys
END_FIELDS
%assign _AES_ARGS_size  _FIELD_OFFSET
%assign _AES_ARGS_align _STRUCT_ALIGN

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

START_FIELDS    ; MB_MGR_AES_OOO
;;      name            size    align
FIELD   _aes_args,      _AES_ARGS_size, _AES_ARGS_align
FIELD   _aes_lens,      16*2,   16
FIELD   _aes_unused_lanes, 8,   8
FIELD   _aes_job_in_lane, 16*8, 8
FIELD   _aes_lanes_in_use, 8,   8
FIELD   _aes_lens_64,    16*8, 64
FIELD   _aes_total_num_lanes, 4,     4
FIELD   _aes_road_block, 8, 8
END_FIELDS
%assign _MB_MGR_AES_OOO_size    _FIELD_OFFSET
%assign _MB_MGR_AES_OOO_align   _STRUCT_ALIGN

_aes_args_in    equ     _aes_args + _aesarg_in
_aes_args_out   equ     _aes_args + _aesarg_out
_aes_args_keys  equ     _aes_args + _aesarg_keys
_aes_args_IV    equ     _aes_args + _aesarg_IV
_aes_args_key_tab       equ     _aes_args + _aesarg_key_tab

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;; Build on top of AES args and AES OOO - it needs to be compatible

START_FIELDS    ; MB_MGR_DOCSIS_AES_OOO
;;      name                      size            align
FIELD   _docsis_aes_args,         _AES_ARGS_size, _AES_ARGS_align
FIELD   _docsis_aes_lens,         16*2,           16
FIELD   _docsis_aes_unused_lanes, 8,              8
FIELD   _docsis_aes_job_in_lane,  16*8,           8
FIELD   _docsis_aes_lanes_in_use, 8,              8
FIELD   _docsis_crc_init,         16*16,          64
FIELD   _docsis_crc_len,          16*2,           16
FIELD   _docsis_crc_done,         16*1,           16
FIELD   _docsis_crc_road_block,   8,              8
END_FIELDS
%assign _MB_MGR_DOCSIS_AES_OOO_size     _FIELD_OFFSET
%assign _MB_MGR_DOCSIS_AES_OOO_align    _STRUCT_ALIGN

_docsis_aes_args_in      equ   _docsis_aes_args + _aesarg_in
_docsis_aes_args_out     equ   _docsis_aes_args + _aesarg_out
_docsis_aes_args_keys    equ   _docsis_aes_args + _aesarg_keys
_docsis_aes_args_IV      equ   _docsis_aes_args + _aesarg_IV
_docsis_aes_args_key_tab equ   _docsis_aes_args + _aesarg_key_tab
_docsis_crc_args_init    equ   _docsis_aes_args + _docsis_crc_init
_docsis_crc_args_len     equ   _docsis_aes_args + _docsis_crc_len
_docsis_crc_args_done    equ   _docsis_aes_args + _docsis_crc_done

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;; Define XCBC Out of Order Data Structures
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

START_FIELDS    ; AES_XCBC_ARGS_X16
;;      name                    size    align
FIELD   _aesxcbcarg_in,         16*8,   8       ; array of 16 pointers to in text
FIELD   _aesxcbcarg_keys,       16*8,   8       ; array of 16 pointers to keys
FIELD   _aesxcbcarg_ICV,        16*16,  32      ; array of 16 128-bit ICV's
FIELD   _aesxcbcarg_key_tab,    16*16*11, 64    ; array of 128-bit round keys
END_FIELDS
%assign _AES_XCBC_ARGS_X16_size _FIELD_OFFSET
%assign _AES_XCBC_ARGS_X16_align _STRUCT_ALIGN

START_FIELDS    ; XCBC_LANE_DATA
;;;     name            size    align
FIELD   _xcbc_final_block,      2*16,   32      ; final block with padding
FIELD   _xcbc_job_in_lane,      8,      8       ; pointer to job object
FIELD   _xcbc_final_done,       8,      8       ; offset to start of data
END_FIELDS
%assign _XCBC_LANE_DATA_size    _FIELD_OFFSET
%assign _XCBC_LANE_DATA_align   _STRUCT_ALIGN

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

START_FIELDS    ; MB_MGR_AES_XCBC_OOO
;;      name            size    align
FIELD   _aes_xcbc_args, _AES_XCBC_ARGS_X16_size, _AES_XCBC_ARGS_X16_align
FIELD   _aes_xcbc_lens,         16*2,   32
FIELD   _aes_xcbc_unused_lanes, 8,      8
FIELD   _aes_xcbc_ldata, _XCBC_LANE_DATA_size*16, _XCBC_LANE_DATA_align
FIELD   _aes_xcbc_num_lanes_inuse, 8,   8
FIELD   _aes_xcbc_road_block,   8,      8
END_FIELDS
%assign _MB_MGR_AES_XCBC_OOO_size       _FIELD_OFFSET
%assign _MB_MGR_AES_XCBC_OOO_align      _STRUCT_ALIGN

_aes_xcbc_args_in       equ     _aes_xcbc_args + _aesxcbcarg_in
_aes_xcbc_args_keys     equ     _aes_xcbc_args + _aesxcbcarg_keys
_aes_xcbc_args_ICV      equ     _aes_xcbc_args + _aesxcbcarg_ICV
_aes_xcbc_args_key_tab  equ     _aes_xcbc_args + _aesxcbcarg_key_tab

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;; Define CMAC Out of Order Data Structures
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

START_FIELDS    ; MB_MGR_CMAC_OOO
;;      name            size    align
FIELD   _aes_cmac_args, _AES_ARGS_size, _AES_ARGS_align
FIELD   _aes_cmac_lens, 16*2,   32
FIELD   _aes_cmac_init_done,    16*2,   32
FIELD   _aes_cmac_unused_lanes, 8,      8
FIELD   _aes_cmac_job_in_lane,  16*8,   16
FIELD   _aes_cmac_num_lanes_inuse, 8,   8
FIELD   _aes_cmac_scratch,  16*16,   32
FIELD   _aes_cmac_road_block,   8,      8
END_FIELDS
%assign _MB_MGR_CMAC_OOO_size   _FIELD_OFFSET
%assign _MB_MGR_CMAC_OOO_align  _STRUCT_ALIGN

_aes_cmac_args_in       equ     _aes_cmac_args + _aesarg_in
_aes_cmac_args_keys     equ     _aes_cmac_args + _aesarg_keys
_aes_cmac_args_IV       equ     _aes_cmac_args + _aesarg_IV
_aes_cmac_args_key_tab  equ     _aes_cmac_args + _aesarg_key_tab

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;; Define CCM Out of Order Data Structures
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

START_FIELDS    ; MB_MGR_CCM_OOO
;;      name            size    align
FIELD   _aes_ccm_args,  _AES_ARGS_size, _AES_ARGS_align
FIELD   _aes_ccm_lens, 16*2,    32
FIELD   _aes_ccm_init_done,    16*2,    32
FIELD   _aes_ccm_unused_lanes, 8,      8
FIELD   _aes_ccm_job_in_lane,  16*8,    16
FIELD   _aes_ccm_num_lanes_inuse, 8,   8
FIELD   _aes_ccm_init_blocks,  16*4*16,   64
FIELD   _aes_ccm_total_num_lanes, 4,     4
FIELD   _aes_ccm_road_block,   8,      8
END_FIELDS
%assign _MB_MGR_CCM_OOO_size    _FIELD_OFFSET
%assign _MB_MGR_CCM_OOO_align   _STRUCT_ALIGN

_aes_ccm_args_in        equ     _aes_ccm_args + _aesarg_in
_aes_ccm_args_keys      equ     _aes_ccm_args + _aesarg_keys
_aes_ccm_args_IV        equ     _aes_ccm_args + _aesarg_IV
_aes_ccm_args_key_tab   equ     _aes_ccm_args + _aesarg_key_tab

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;; Define DES Out of Order Data Structures
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

START_FIELDS    ; DES_ARGS_X16
;;      name            size    align
FIELD   _desarg_in,     16*8,   8       ; array of 16 pointers to in text
FIELD   _desarg_out,    16*8,   8       ; array of 16 pointers to out text
FIELD   _desarg_keys,   16*8,   8       ; array of 16 pointers to keys
FIELD   _desarg_IV,     16*8,   32      ; array of 16 64-bit IV's
FIELD   _desarg_plen,   16*4,   32      ; array of 16 32-bit partial lens
FIELD   _desarg_blen,   16*4,   32      ; array of 16 32-bit block lens
FIELD   _desarg_lin,    16*8,   8       ; array of 16 pointers to last (block) in text
FIELD   _desarg_lout,   16*8,   8       ; array of 16 pointers to last (block) out text
END_FIELDS
%assign _DES_ARGS_X16_size      _FIELD_OFFSET
%assign _DES_ARGS_X16_align     _STRUCT_ALIGN

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

START_FIELDS    ; MB_MGR_DES_OOO
;;      name            size    align
FIELD   _des_args,      _DES_ARGS_X16_size, _DES_ARGS_X16_align
FIELD   _des_lens,      16*2,   16
FIELD   _des_unused_lanes, 8,   8
FIELD   _des_job_in_lane, 16*8, 8
FIELD   _des_lanes_in_use, 8,   8
FIELD   _des_road_block,   8,   8
END_FIELDS
%assign _MB_MGR_DES_OOO_size    _FIELD_OFFSET
%assign _MB_MGR_DES_OOO_align   _STRUCT_ALIGN

_des_args_in    equ     _des_args + _desarg_in
_des_args_out   equ     _des_args + _desarg_out
_des_args_keys  equ     _des_args + _desarg_keys
_des_args_IV    equ     _des_args + _desarg_IV
_des_args_PLen  equ     _des_args + _desarg_plen
_des_args_BLen  equ     _des_args + _desarg_blen
_des_args_LIn   equ     _des_args + _desarg_lin
_des_args_LOut  equ     _des_args + _desarg_lout

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;; Define ZUC Out of Order Data Structures
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

START_FIELDS    ; ZUC_ARGS_X16
;;      name            size    align
FIELD   _zucarg_in,     16*8,   64      ; array of 16 pointers to in text
FIELD   _zucarg_out,    16*8,   64      ; array of 16 pointers to out text
FIELD   _zucarg_keys,   16*8,   8       ; array of 16 pointers to keys
FIELD   _zucarg_IV,     16*16,  16      ; array of IVs (16 bytes each)
FIELD   _zucarg_digest, 16*16,  64      ; array of 16 digests
FIELD   _zucarg_KS,     16*128, 64      ; array of 128-byte keystream of 16 buffers
END_FIELDS
%assign _ZUC_ARGS_X16_size      _FIELD_OFFSET
%assign _ZUC_ARGS_X16_align     _STRUCT_ALIGN

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

START_FIELDS    ; MB_MGR_ZUC_OOO
;;      name            size    align
FIELD   _zuc_args,      _ZUC_ARGS_X16_size, _ZUC_ARGS_X16_align
FIELD   _zuc_lens,      16*2,   32
FIELD   _zuc_unused_lanes, 8,   8
FIELD   _zuc_job_in_lane, 16*8, 8
FIELD   _zuc_lanes_in_use, 8,   8
FIELD   _zuc_state, 16*4*22, 64
FIELD   _zuc_init_not_done , 4, 4
FIELD   _zuc_unused_lane_bitmask, 4, 4
FIELD   _zuc_completed_job_bitmask, 4, 4
FIELD   _zuc_fresh_init, 4, 4
FIELD   _zuc_road_block,   8,   8
END_FIELDS
%assign _MB_MGR_ZUC_OOO_size    _FIELD_OFFSET
%assign _MB_MGR_ZUC_OOO_align   _STRUCT_ALIGN

_zuc_args_in     equ    _zuc_args + _zucarg_in
_zuc_args_out    equ    _zuc_args + _zucarg_out
_zuc_args_keys   equ    _zuc_args + _zucarg_keys
_zuc_args_IV     equ    _zuc_args + _zucarg_IV
_zuc_args_digest equ    _zuc_args + _zucarg_digest
_zuc_args_KS     equ    _zuc_args + _zucarg_KS

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;; Define SNOW5G Out of Order Data Structures
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

START_FIELDS    ; SNOW5G_ARGS
;;      name                    size    align
FIELD   _snow5g_arg_IV,          2*16,   32      ; array of 2 x 128-bit IVs
FIELD   _snow5g_arg_LFSRA_LO,    2*16,   32      ; 2*128-bit LFSR A lower registers
FIELD   _snow5g_arg_LFSRA_HI,    2*16,   32      ; 2*128-bit LFSR A higher registers
FIELD   _snow5g_arg_LFSRB_LO,    2*16,   32      ; 2*128-bit LFSR B lower registers
FIELD   _snow5g_arg_LFSRB_HI,    2*16,   32      ; 2*128-bit LFSR B higher registers
FIELD   _snow5g_arg_FSM_1,       2*16,   32      ; 2*128-bit FSM 1 registers
FIELD   _snow5g_arg_FSM_2,       2*16,   32      ; 2*128-bit FSM 2 registers
FIELD   _snow5g_arg_FSM_3,       2*16,   32      ; 2*128-bit FSM 3 registers
FIELD   _snow5g_arg_byte_length, 2*8,    8       ; array of 2 x 64-bit original lengths (in bytes)
FIELD   _snow5g_arg_in,          2*8,    8       ; array of 2 pointers to in text
FIELD   _snow5g_arg_out,         2*8,    8       ; array of 2 pointers to out text
FIELD   _snow5g_arg_keys,        2*8,    8       ; array of 2 pointers to keys
FIELD   _snow5g_arg_LP_INIT_MASK, 1*1,    4       ; 1 x 8-bit init phase flag (1 lane pair)
FIELD   _snow5g_arg_LD_ST_MASK,  2*2,    4       ; array of 2 x 16-bit load/store byte masks
END_FIELDS
%assign _SNOW5G_ARGS_size       _FIELD_OFFSET
%assign _SNOW5G_ARGS_align      _STRUCT_ALIGN

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

START_FIELDS    ; MB_MGR_SNOW5G_OOO
;;      name                    size                    align
FIELD   _snow5g_args,           _SNOW5G_ARGS_size,      _SNOW5G_ARGS_align
FIELD   _snow5g_lens_dqw,       2*4,                    4       ; 2 x 32-bit (NEA4: dqword count, NIA4: byte length)
FIELD   _snow5g_job_in_lane,    2*8,                    8       ; 2 x 64-bit job pointers
FIELD   _snow5g_INIT_MASK,      8,                      8       ; 64-bit initialization mask
FIELD   _snow5g_unused_lanes,   8,                      8       ; 64-bit unused lanes queue
FIELD   _snow5g_lanes_in_use,   8,                      8       ; 64-bit number of lanes in use
FIELD   _snow5g_road_block,     8,                      8       ; sentinel for IMB_OOO_ROAD_BLOCK
END_FIELDS
%assign _MB_MGR_SNOW5G_OOO_size     _FIELD_OFFSET
%assign _MB_MGR_SNOW5G_OOO_align    _STRUCT_ALIGN

; SNOW5G aliases
_snow5g_args_in         equ    _snow5g_args + _snow5g_arg_in
_snow5g_args_out        equ    _snow5g_args + _snow5g_arg_out
_snow5g_args_keys       equ    _snow5g_args + _snow5g_arg_keys
_snow5g_args_IV         equ    _snow5g_args + _snow5g_arg_IV
_snow5g_args_LFSRA_LO   equ    _snow5g_args + _snow5g_arg_LFSRA_LO
_snow5g_args_LFSRA_HI   equ    _snow5g_args + _snow5g_arg_LFSRA_HI
_snow5g_args_LFSRB_LO   equ    _snow5g_args + _snow5g_arg_LFSRB_LO
_snow5g_args_LFSRB_HI   equ    _snow5g_args + _snow5g_arg_LFSRB_HI
_snow5g_args_FSM_1      equ    _snow5g_args + _snow5g_arg_FSM_1
_snow5g_args_FSM_2      equ    _snow5g_args + _snow5g_arg_FSM_2
_snow5g_args_FSM_3      equ    _snow5g_args + _snow5g_arg_FSM_3
_snow5g_args_LD_ST_MASK equ    _snow5g_args + _snow5g_arg_LD_ST_MASK
_snow5g_args_byte_length equ   _snow5g_args + _snow5g_arg_byte_length

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; MB_MGR_SNOW5G_NCA4_OOO - state
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
START_FIELDS    ; MB_MGR_SNOW5G_NCA4_OOO extension
;;      name                    size                    align
FIELD   _nca4_hqp,              2*48,                   16      ; H|Q|P per lane
FIELD   _nca4_polyval_acc,      2*16,                   16      ; persisted POLYVAL accumulator
FIELD   _nca4_aad_len,          2*8,                    8       ; original AAD length per lane
FIELD   _nca4_msg_len,          2*8,                    8       ; original message length per lane
FIELD   _nca4_bytes_processed,  2*8,                    8       ; msg bytes already done
FIELD   _nca4_digest,           2*16,                   16      ; persisted POLYVAL digest per lane
FIELD   _nca4_phase,            2*8,                    8       ; per-lane state machine phase
FIELD   _nca4_hkp,              16*32,                  32      ; packed HK^8..HK^1, KK^8..KK^1: entry*32 + lane*16
FIELD   _nca4_road_block,       8,                      8       ; sentinel for IMB_OOO_ROAD_BLOCK
END_FIELDS
%assign _MB_MGR_SNOW5G_NCA4_EXT_size    _FIELD_OFFSET

; NCA4 absolute offsets from base of MB_MGR_SNOW5G_NCA4_OOO
_snow5g_nca4_hqp           equ    _MB_MGR_SNOW5G_OOO_size + _nca4_hqp
_snow5g_nca4_polyval_acc   equ    _MB_MGR_SNOW5G_OOO_size + _nca4_polyval_acc
_snow5g_nca4_aad_len       equ    _MB_MGR_SNOW5G_OOO_size + _nca4_aad_len
_snow5g_nca4_msg_len       equ    _MB_MGR_SNOW5G_OOO_size + _nca4_msg_len
_snow5g_nca4_bytes_processed equ  _MB_MGR_SNOW5G_OOO_size + _nca4_bytes_processed
_snow5g_nca4_digest        equ    _MB_MGR_SNOW5G_OOO_size + _nca4_digest
_snow5g_nca4_phase         equ    _MB_MGR_SNOW5G_OOO_size + _nca4_phase
_snow5g_nca4_hkp           equ    _MB_MGR_SNOW5G_OOO_size + _nca4_hkp
_snow5g_nca4_road_block    equ    _MB_MGR_SNOW5G_OOO_size + _nca4_road_block

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;; Define HMAC Out Of Order Data Structures
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

START_FIELDS    ; HMAC_SHA1_LANE_DATA
;;;     name            size    align
FIELD   _extra_block,   2*64+8, 32      ; final block with padding
FIELD   _job_in_lane,   8,      8       ; pointer to job object
FIELD   _outer_block,   64,     1       ; block containing hash
FIELD   _outer_done,    4,      4       ; boolean flag
FIELD   _extra_blocks,  4,      4       ; num extra blocks (1 or 2)
FIELD   _size_offset,   4,      4       ; offset in extra_block to start of size
FIELD   _start_offset,  4,      4       ; offset to start of data
END_FIELDS

%assign _HMAC_SHA1_LANE_DATA_size       _FIELD_OFFSET
%assign _HMAC_SHA1_LANE_DATA_align      _STRUCT_ALIGN

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

START_FIELDS    ; SHA512_LANE_DATA
;;;     name            size    align
FIELD   _extra_block_sha512,    2* SHA512_BLK_SZ + 16,  32      ; final block with padding, alignment 16 to read in XMM chunks
FIELD   _outer_block_sha512,    SHA512_BLK_SZ,          1       ; block containing hash
FIELD   _job_in_lane_sha512,    8,                      8       ; pointer to job object
FIELD   _outer_done_sha512,     4,                      4       ; boolean flag
FIELD   _extra_blocks_sha512,   4,                      4       ; num extra blocks (1 or 2)
FIELD   _size_offset_sha512,    4,                      4       ; offset in extra_block to start of size
FIELD   _start_offset_sha512,   4,                      4       ; offset to start of data
END_FIELDS
%assign _SHA512_LANE_DATA_size  _FIELD_OFFSET
%assign _SHA512_LANE_DATA_align _STRUCT_ALIGN

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

START_FIELDS    ; SHA1_ARGS
;;;     name            size                    align
FIELD   _digest,        SHA1_DIGEST_SIZE,       32      ; transposed digest
FIELD   _data_ptr_sha1, PTR_SZ*MAX_SHA1_LANES,  8       ; array of pointers to data
END_FIELDS
%assign _SHA1_ARGS_size         _FIELD_OFFSET
%assign _SHA1_ARGS_align        _STRUCT_ALIGN

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

START_FIELDS    ; MB_MGR_HMAC_SHA_1_OOO
;;;     name            size    align
FIELD   _args,          _SHA1_ARGS_size, _SHA1_ARGS_align
FIELD   _lens,          32,     32
FIELD   _unused_lanes,  8,      8
FIELD   _ldata,         _HMAC_SHA1_LANE_DATA_size*MAX_SHA1_LANES, _HMAC_SHA1_LANE_DATA_align
FIELD   _job_in_lane_sha1, 8*MAX_SHA1_LANES, 64
FIELD   _num_lanes_inuse_sha1, 4,     4
FIELD   _total_num_lanes_sha1, 4,     4
FIELD   _road_block_sha1,      8,     8
END_FIELDS
%assign _MB_MGR_HMAC_SHA_1_OOO_size     _FIELD_OFFSET
%assign _MB_MGR_HMAC_SHA_1_OOO_align    _STRUCT_ALIGN

_args_digest    equ     _args + _digest
_args_data_ptr  equ     _args + _data_ptr_sha1

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

START_FIELDS    ; SHA256_ARGS
;;;     name                    size                            align
FIELD   _digest_sha256,         SHA256_DIGEST_SIZE,             32      ; transposed digest
FIELD   _data_ptr_sha256,       PTR_SZ*MAX_SHA256_LANES,        8       ; array of pointers to data
END_FIELDS
%assign _SHA256_ARGS_size       _FIELD_OFFSET
%assign _SHA256_ARGS_align      _STRUCT_ALIGN

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

START_FIELDS    ; MB_MGR_HMAC_SHA_256_OOO
;;;     name            size    align
FIELD   _args_sha256,            _SHA256_ARGS_size, _SHA256_ARGS_align
FIELD   _lens_sha256,            16*2,  16
FIELD   _unused_lanes_sha256,    8,     8
FIELD   _ldata_sha256,           _HMAC_SHA1_LANE_DATA_size * MAX_SHA256_LANES, _HMAC_SHA1_LANE_DATA_align
FIELD   _job_in_lane_sha256, 8*MAX_SHA256_LANES, 64
FIELD   _num_lanes_inuse_sha256, 4,     4
FIELD   _total_num_lanes_sha256, 4,     4
FIELD   _road_block_sha256,      8,     8
END_FIELDS
%assign _MB_MGR_HMAC_SHA_256_OOO_size   _FIELD_OFFSET
%assign _MB_MGR_HMAC_SHA_256_OOO_align  _STRUCT_ALIGN

_args_digest_sha256     equ     _args_sha256 + _digest_sha256
_args_data_ptr_sha256   equ     _args_sha256 + _data_ptr_sha256

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;; Define HMAC SHA512 Out Of Order Data Structures
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

START_FIELDS    ; SHA512_ARGS
;;;     name                    size                            align
FIELD   _digest_sha512,         SHA512_DIGEST_SIZE,             32      ; transposed digest. 2 lanes, 8 digest words, each 8 bytes long
FIELD   _data_ptr_sha512,       MAX_SHA512_LANES * PTR_SZ,      8       ; array of pointers to data
END_FIELDS
%assign _SHA512_ARGS_size       _FIELD_OFFSET
%assign _SHA512_ARGS_align      _STRUCT_ALIGN

;; ---------------------------------------
START_FIELDS    ; MB_MGR_HMAC_SHA512_OOO
;;;     name                    size                    align
FIELD   _args_sha512,           _SHA512_ARGS_size,  _SHA512_ARGS_align
FIELD   _lens_sha512,           16,     16
FIELD   _unused_lanes_sha512,   8,                      8
FIELD   _ldata_sha512,          _SHA512_LANE_DATA_size * MAX_SHA512_LANES, _SHA512_LANE_DATA_align
FIELD   _total_num_lanes_sha512, 4,      4
FIELD   _road_block_sha512,     8,      8
END_FIELDS
%assign _MB_MGR_HMAC_SHA_512_OOO_size   _FIELD_OFFSET
%assign _MB_MGR_HMAC_SHA_512_OOO_align  _STRUCT_ALIGN

_args_digest_sha512     equ     _args_sha512 + _digest_sha512
_args_data_ptr_sha512   equ     _args_sha512 + _data_ptr_sha512

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;; Define HMAC MD5 Out Of Order Data Structures
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

START_FIELDS    ; MD5_ARGS
;;;     name            size                    align
FIELD   _digest_md5,    MD5_DIGEST_SIZE,        32      ; transposed digest
FIELD   _data_ptr_md5,  MAX_MD5_LANES*PTR_SZ,   8       ; array of pointers to data
END_FIELDS
%assign _MD5_ARGS_size  _FIELD_OFFSET
%assign _MD5_ARGS_align _STRUCT_ALIGN

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

START_FIELDS    ; MB_MGR_HMAC_MD5_OOO
;;;     name            size    align
FIELD   _args_md5,      _MD5_ARGS_size, _MD5_ARGS_align
FIELD   _lens_md5,      MAX_MD5_LANES*2,        16
FIELD   _unused_lanes_md5, 8,   8
FIELD   _ldata_md5,     _HMAC_SHA1_LANE_DATA_size * MAX_MD5_LANES, _HMAC_SHA1_LANE_DATA_align
FIELD   _num_lanes_inuse_md5, 4,     8
FIELD   _total_num_lanes_md5, 4,     4
FIELD   _road_block_md5,   8,   8
END_FIELDS
%assign _MB_MGR_HMAC_MD5_OOO_size       _FIELD_OFFSET
%assign _MB_MGR_HMAC_MD5_OOO_align      _STRUCT_ALIGN

_args_digest_md5        equ     _args_md5 + _digest_md5
_args_data_ptr_md5      equ     _args_md5 + _data_ptr_md5

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;; Define Snow3G Out of Order Data Structures
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

START_FIELDS    ; SNOW3G_ARGS
;;      name                    size    align
FIELD   __snow3g_arg_in,        16*8,   64  ; array of 16 pointers to in text
FIELD   __snow3g_arg_out,       16*8,   64  ; array of 16 pointers to out text
FIELD   __snow3g_arg_keys,      16*8,   64  ; array of 16 pointers to keys
FIELD   __snow3g_arg_IV,        16*8,   64  ; array of 16 pointers to IVs
FIELD   __snow3g_arg_LFSR_0,    16*4,   64  ; 16 x 32-bit LFSR 0 register
FIELD   __snow3g_arg_LFSR_1,    16*4,   64  ; 16 x 32-bit LFSR 1 register
FIELD   __snow3g_arg_LFSR_2,    16*4,   64  ; 16 x 32-bit LFSR 2 register
FIELD   __snow3g_arg_LFSR_3,    16*4,   64  ; 16 x 32-bit LFSR 3 register
FIELD   __snow3g_arg_LFSR_4,    16*4,   64  ; 16 x 32-bit LFSR 4 register
FIELD   __snow3g_arg_LFSR_5,    16*4,   64  ; 16 x 32-bit LFSR 5 register
FIELD   __snow3g_arg_LFSR_6,    16*4,   64  ; 16 x 32-bit LFSR 6 register
FIELD   __snow3g_arg_LFSR_7,    16*4,   64  ; 16 x 32-bit LFSR 7 register
FIELD   __snow3g_arg_LFSR_8,    16*4,   64  ; 16 x 32-bit LFSR 8 register
FIELD   __snow3g_arg_LFSR_9,    16*4,   64  ; 16 x 32-bit LFSR 9 register
FIELD   __snow3g_arg_LFSR_10,   16*4,   64  ; 16 x 32-bit LFSR 10 register
FIELD   __snow3g_arg_LFSR_11,   16*4,   64  ; 16 x 32-bit LFSR 11 register
FIELD   __snow3g_arg_LFSR_12,   16*4,   64  ; 16 x 32-bit LFSR 12 register
FIELD   __snow3g_arg_LFSR_13,   16*4,   64  ; 16 x 32-bit LFSR 13 register
FIELD   __snow3g_arg_LFSR_14,   16*4,   64  ; 16 x 32-bit LFSR 14 register
FIELD   __snow3g_arg_LFSR_15,   16*4,   64  ; 16 x 32-bit LFSR 15 register
FIELD   __snow3g_arg_FSM_1,     16*4,   64  ; 16 x 32-bit FSM 1 register
FIELD   __snow3g_arg_FSM_2,     16*4,   64  ; 16 x 32-bit FSM 2 register
FIELD   __snow3g_arg_FSM_3,     16*4,   64  ; 16 x 32-bit FSM 3 register
FIELD   __snow3g_arg_LD_ST_MASK,16*8,   64  ; array of 64-bit load/store byte mask
FIELD   __snow3g_arg_byte_length,16*8,  64 ; array of 64-bit original lengths (in bytes)
END_FIELDS
%assign _SNOW3G_ARGS_size       _FIELD_OFFSET
%assign _SNOW3G_ARGS_align      _STRUCT_ALIGN

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

START_FIELDS    ; MB_MGR_SNOW3G_OOO
;;      name                    size               align
FIELD   _snow3g_args,           _SNOW3G_ARGS_size, _SNOW3G_ARGS_align
FIELD   _snow3g_lens,           16*4,              64 ; 16 x 32-bit vector
FIELD   _snow3g_job_in_lane,    16*8,              64 ; read with vmovdqa64 / pcmpeqq
FIELD   _snow3g_INIT_MASK,      8,                 8
FIELD   _snow3g_unused_lanes,   8,                 8
FIELD   _snow3g_lanes_in_use,   8,                 8
FIELD   _snow3g_init_done,      8,                 8
FIELD   _snow3g_ks,             16*4*8,            32 ; reserve space to store keystream for 16 buffers
FIELD   _snow3g_road_block,     8,                 8
END_FIELDS
%assign _MB_MGR_SNOW3G_OOO_size     _FIELD_OFFSET
%assign _MB_MGR_SNOW3G_OOO_align    _STRUCT_ALIGN

_snow3g_lens_dw      equ _snow3g_lens
_snow3g_args_in      equ _snow3g_args + __snow3g_arg_in
_snow3g_args_out     equ _snow3g_args + __snow3g_arg_out
_snow3g_args_keys    equ _snow3g_args + __snow3g_arg_keys
_snow3g_args_IV      equ _snow3g_args + __snow3g_arg_IV
_snow3g_args_LFSR_0  equ _snow3g_args + __snow3g_arg_LFSR_0
_snow3g_args_LFSR_1  equ _snow3g_args + __snow3g_arg_LFSR_1
_snow3g_args_LFSR_2  equ _snow3g_args + __snow3g_arg_LFSR_2
_snow3g_args_LFSR_3  equ _snow3g_args + __snow3g_arg_LFSR_3
_snow3g_args_LFSR_4  equ _snow3g_args + __snow3g_arg_LFSR_4
_snow3g_args_LFSR_5  equ _snow3g_args + __snow3g_arg_LFSR_5
_snow3g_args_LFSR_6  equ _snow3g_args + __snow3g_arg_LFSR_6
_snow3g_args_LFSR_7  equ _snow3g_args + __snow3g_arg_LFSR_7
_snow3g_args_LFSR_8  equ _snow3g_args + __snow3g_arg_LFSR_8
_snow3g_args_LFSR_9  equ _snow3g_args + __snow3g_arg_LFSR_9
_snow3g_args_LFSR_10 equ _snow3g_args + __snow3g_arg_LFSR_10
_snow3g_args_LFSR_11 equ _snow3g_args + __snow3g_arg_LFSR_11
_snow3g_args_LFSR_12 equ _snow3g_args + __snow3g_arg_LFSR_12
_snow3g_args_LFSR_13 equ _snow3g_args + __snow3g_arg_LFSR_13
_snow3g_args_LFSR_14 equ _snow3g_args + __snow3g_arg_LFSR_14
_snow3g_args_LFSR_15 equ _snow3g_args + __snow3g_arg_LFSR_15
_snow3g_args_FSM_1   equ _snow3g_args + __snow3g_arg_FSM_1
_snow3g_args_FSM_2   equ _snow3g_args + __snow3g_arg_FSM_2
_snow3g_args_FSM_3   equ _snow3g_args + __snow3g_arg_FSM_3

_snow3g_args_LD_ST_MASK       equ _snow3g_args + __snow3g_arg_LD_ST_MASK
_snow3g_args_byte_length      equ _snow3g_args + __snow3g_arg_byte_length

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;;;; Define SHA3 Out Of Order Data Structures
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

START_FIELDS    ; SHA3_ARGS
;;      name                    size                            align
FIELD   _sha3_kstate,           25*MAX_SHA3_LANES*8,            32      ; 4-lane interleaved keccak state (25 x 4 qwords)
FIELD   _sha3_data_ptr,         MAX_SHA3_LANES*8,               32      ; array of 4 pointers to input data
                                                                        ; 32B aligned: flush paths access the
                                                                        ; whole array with aligned YMM moves
FIELD   _sha3_rate,             MAX_SHA3_LANES*8,               32      ; per-lane sponge rate in bytes
FIELD   _sha3_pad,              MAX_SHA3_LANES*8,               32      ; per-lane domain separation byte
END_FIELDS
%assign _SHA3_ARGS_size         _FIELD_OFFSET
%assign _SHA3_ARGS_align        _STRUCT_ALIGN

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

START_FIELDS    ; SHA3_LANE_DATA
;;      name                    size    align
FIELD   _sha3_extra_block,      168,    8       ; padded message block buffer (max SHA3 rate = SHAKE-128 = 168 B)
FIELD   _sha3_job_in_lane,      8,      8       ; pointer to IMB_JOB
FIELD   _sha3_finalized,        4,      4       ; 1 until padding has been applied
END_FIELDS
%assign _SHA3_LANE_DATA_size    _FIELD_OFFSET
%assign _SHA3_LANE_DATA_align   _STRUCT_ALIGN

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

START_FIELDS    ; MB_MGR_SHA3_OOO
;;      name                        size                                        align
FIELD   _sha3_args,                 _SHA3_ARGS_size,                            _SHA3_ARGS_align
FIELD   _sha3_ldata,                _SHA3_LANE_DATA_size*MAX_SHA3_LANES,        _SHA3_LANE_DATA_align
FIELD   _sha3_lens,                 MAX_SHA3_LANES*8,                           32      ; 4 x u64 byte lengths
FIELD   _sha3_blocks,               MAX_SHA3_LANES*8,                           32      ; 4 x u64 whole rate-blocks left
FIELD   _sha3_unused_lanes,         8,                                          8
FIELD   _sha3_num_lanes_inuse,      4,                                          4
END_FIELDS
%assign _MB_MGR_SHA3_OOO_size   _FIELD_OFFSET
%assign _MB_MGR_SHA3_OOO_align  _STRUCT_ALIGN

_sha3_args_kstate       equ     _sha3_args + _sha3_kstate
_sha3_args_data_ptr     equ     _sha3_args + _sha3_data_ptr
_sha3_args_rate         equ     _sha3_args + _sha3_rate
_sha3_args_pad          equ     _sha3_args + _sha3_pad

%endif ;; MB_MGR_DATASTRUCT_INC_INCLUDED
