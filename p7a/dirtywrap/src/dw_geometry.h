/*
 * DirtyWrap pure logic: no syscalls, no globals, so a host test can check it
 * without a device. exp_dw.c and dw_netd_root_full.c include this; keep it
 * header-only and free of Android-only types.
 */
#ifndef DW_GEOMETRY_H
#define DW_GEOMETRY_H

#include <stdint.h>
#include <stddef.h>

/* A TLS 1.2 AES-GCM record is 5 header + 8 explicit IV + 16 tag bytes, and
 * the 16 spliced filler bytes occupy the tag's room. All of them have to
 * share a page with the spliced target range. */
#define DW_TLS_HEADER   5
#define DW_TLS_IV       8
#define DW_TLS_TAG      16
#define DW_FILLER_LEN   16
#define DW_RECORD_OVERHEAD (DW_TLS_HEADER + DW_TLS_IV + DW_TLS_TAG + DW_FILLER_LEN)

/* How many payload bytes one record may carry at this file offset: never past
 * the end of the page, and never past what the record overhead leaves. */
static inline size_t dw_chunk_limit(size_t page, size_t off) {
    size_t max_chunk, pageleft;

    if (page < 2) return 1;
    max_chunk = page > DW_RECORD_OVERHEAD ? page - DW_RECORD_OVERHEAD : 1;
    pageleft = page - (off & (page - 1));
    return pageleft < max_chunk ? pageleft : max_chunk;
}

/* An instruction that encodes an address relative to its own PC cannot be
 * copied verbatim to another address: B/BL, B.cond, CBZ/CBNZ, TBZ/TBNZ,
 * ADR/ADRP, LDR (literal), BR/BLR/RET and SVC all break when relocated. */
static inline int dw_insn_relocatable(uint32_t insn) {
    if ((insn & 0x7C000000u) == 0x14000000u) return 0;  /* B / BL        */
    if ((insn & 0xFF000000u) == 0x54000000u) return 0;  /* B.cond        */
    if ((insn & 0x7E000000u) == 0x34000000u) return 0;  /* CBZ / CBNZ    */
    if ((insn & 0x7E000000u) == 0x36000000u) return 0;  /* TBZ / TBNZ    */
    if ((insn & 0x1F000000u) == 0x10000000u) return 0;  /* ADR / ADRP    */
    if ((insn & 0x3B000000u) == 0x18000000u) return 0;  /* LDR (literal) */
    if ((insn & 0xFE000000u) == 0xD6000000u) return 0;  /* BR/BLR/RET    */
    if ((insn & 0xFF000000u) == 0xD4000000u) return 0;  /* SVC/HVC/SMC   */
    return 1;
}

/* Encode a B from `from` to `to`; refuse unaligned sites and anything more
 * than 128 MiB away instead of masking the immediate. */
static inline int dw_encode_branch(uint64_t from, uint64_t to, uint32_t *out) {
    int64_t delta;

    if ((from & 3) || (to & 3)) return -1;
    delta = (int64_t)to - (int64_t)from;
    if (delta & 3) return -1;
    delta >>= 2;
    if (delta < -(1LL << 25) || delta >= (1LL << 25)) return -1;
    *out = 0x14000000u | ((uint32_t)delta & 0x03FFFFFFu);
    return 0;
}

#endif /* DW_GEOMETRY_H */
