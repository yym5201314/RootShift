/* arm64 指令解码/编码（只覆盖转换流程用到的少量指令） */
#ifndef AXS_RS_ARM64_H
#define AXS_RS_ARM64_H

#include <stdint.h>

#define AXS_ARM64_RET 0xD65F03C0u

static inline int64_t axs_arm64_sext(uint64_t value, int bits) {
    if (bits <= 0 || bits >= 64) return (int64_t)value;
    uint64_t sign = 1ULL << (bits - 1);
    if (value & sign) return (int64_t)(value | (~0ULL << bits));
    return (int64_t)value;
}

static inline int axs_arm64_is_adrp(uint32_t ins) {
    return (ins & 0x9F000000u) == 0x90000000u;
}

/* 返回 Rd，target 为页基址 */
static inline uint32_t axs_arm64_adrp_dec(uint32_t ins, uint64_t pc, uint64_t *target) {
    uint32_t rd = ins & 0x1Fu;
    uint32_t immlo = (ins >> 29) & 3u;
    uint32_t immhi = (ins >> 5) & 0x7FFFFu;
    int64_t imm = axs_arm64_sext(((uint64_t)immhi << 2) | immlo, 21);
    if (target) *target = (pc & ~0xFFFULL) + (uint64_t)(imm << 12);
    return rd;
}

/* 保持 Rd 不变，把目标页改成 target */
static inline int axs_arm64_adrp_enc(uint32_t ins, uint64_t pc, uint64_t target, uint32_t *out) {
    int64_t delta = ((int64_t)target - (int64_t)(pc & ~0xFFFULL)) >> 12;
    if (delta < -(1 << 20) || delta >= (1 << 20)) return -1;
    uint32_t imm21 = (uint32_t)delta & 0x1FFFFFu;
    uint32_t immlo = imm21 & 3u;
    uint32_t immhi = (imm21 >> 2) & 0x7FFFFu;
    *out = (ins & 0x9F00001Fu) | (immlo << 29) | (immhi << 5);
    return 0;
}

static inline int axs_arm64_is_add_imm(uint32_t ins) {
    return (ins & 0xFF000000u) == 0x91000000u;
}

static inline int axs_arm64_is_sub_imm(uint32_t ins) {
    return (ins & 0xFF000000u) == 0xD1000000u;
}

/* 返回 rd/rn/value（value 已按 shift 展开） */
static inline void axs_arm64_addsub_dec(uint32_t ins, uint32_t *rd, uint32_t *rn, uint32_t *value) {
    uint32_t shift = (ins >> 22) & 3u;
    uint32_t imm12 = (ins >> 10) & 0xFFFu;
    if (rn) *rn = (ins >> 5) & 0x1Fu;
    if (rd) *rd = ins & 0x1Fu;
    if (value) *value = imm12 << (12 * shift);
}

/* 重新编码 ADD/SUB imm 的立即数（只支持 shift=0 的 12 位范围） */
static inline int axs_arm64_add_imm_enc(uint32_t ins, uint32_t value, uint32_t *out) {
    if (value > 0xFFFu) return -1;
    *out = (ins & ~(0xFFFu << 10)) | (value << 10);
    return 0;
}

static inline int axs_arm64_is_ldr_uoff(uint32_t ins) {
    return (ins & 0xFFC00000u) == 0xF9400000u;
}

static inline void axs_arm64_ldr_uoff_dec(uint32_t ins, uint32_t *rt, uint32_t *rn, uint32_t *imm) {
    if (rt) *rt = ins & 0x1Fu;
    if (rn) *rn = (ins >> 5) & 0x1Fu;
    if (imm) *imm = ((ins >> 10) & 0xFFFu) * 8u;
}

static inline int axs_arm64_is_ldr_literal(uint32_t ins) {
    return (ins & 0xFF000000u) == 0x58000000u;
}

static inline void axs_arm64_ldr_literal_dec(uint32_t ins, uint64_t pc, uint32_t *rt, uint64_t *target) {
    if (rt) *rt = ins & 0x1Fu;
    int64_t off = axs_arm64_sext((ins >> 5) & 0x7FFFFu, 19) << 2;
    if (target) *target = pc + (uint64_t)off;
}

static inline int axs_arm64_is_bl(uint32_t ins) {
    return (ins & 0xFC000000u) == 0x94000000u;
}

static inline uint64_t axs_arm64_bl_dec(uint32_t ins, uint64_t pc) {
    return pc + (uint64_t)(axs_arm64_sext(ins & 0x3FFFFFFu, 26) << 2);
}

static inline int axs_arm64_is_ret(uint32_t ins) {
    return (ins & 0xFFFFFC1Fu) == 0xD65F0000u;
}

#endif
