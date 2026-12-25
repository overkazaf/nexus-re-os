#include "cross_arch.h"
#include "re_core.h"
#include "klibc.h"

// ============================================================================
// NEXUS-RE OS v4.0 OMEGA // Multi-Arch Disassembler Engine (ARM64 & RISC-V64)
// Pure integer Ring-0 implementation (-mno-sse, zero FPU, tiny stack frames)
// ============================================================================

namespace {

inline int64_t sign_ext64(uint64_t val, unsigned bits) {
    const uint64_t mask     = (bits >= 64U) ? ~0ULL : ((1ULL << bits) - 1ULL);
    const uint64_t sign_bit = 1ULL << (bits - 1U);
    val &= mask;
    return (int64_t)((val ^ sign_bit) - sign_bit);
}

int emit_fallback_db(const uint8_t *buf, uint64_t vaddr, nexus_insn_t *insn) {
    kmemset(insn, 0, sizeof(*insn));
    insn->addr     = vaddr;
    insn->len      = 1;
    insn->bytes[0] = buf[0];
    kstrcpy(insn->mnemonic, "db");
    ksnprintf(insn->operands, sizeof(insn->operands), "0x%02x", (unsigned)buf[0]);
    return 1;
}

// ============================================================================
// ARM64 (AArch64 A64) Register Tables & Helpers
// ============================================================================

const char *const kArmXZr[32] = {
    "x0",  "x1",  "x2",  "x3",  "x4",  "x5",  "x6",  "x7",
    "x8",  "x9",  "x10", "x11", "x12", "x13", "x14", "x15",
    "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23",
    "x24", "x25", "x26", "x27", "x28", "x29", "x30", "xzr"
};

const char *const kArmWZr[32] = {
    "w0",  "w1",  "w2",  "w3",  "w4",  "w5",  "w6",  "w7",
    "w8",  "w9",  "w10", "w11", "w12", "w13", "w14", "w15",
    "w16", "w17", "w18", "w19", "w20", "w21", "w22", "w23",
    "w24", "w25", "w26", "w27", "w28", "w29", "w30", "wzr"
};

const char *const kArmCond[16] = {
    "eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc",
    "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"
};

const char *const kArmShifts[4] = {
    "lsl", "lsr", "asr", "ror"
};

const char *const kArmExtends[8] = {
    "uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx"
};

inline const char *arm_reg_zr(uint32_t idx, uint32_t sf) {
    idx &= 31U;
    return sf ? kArmXZr[idx] : kArmWZr[idx];
}

inline const char *arm_reg_sp(uint32_t idx, uint32_t sf) {
    idx &= 31U;
    if (idx == 31U) {
        return sf ? "sp" : "wsp";
    }
    return sf ? kArmXZr[idx] : kArmWZr[idx];
}

void arm_fmt_uimm(char *dst, size_t cap, uint64_t val) {
    if (val < 10ULL) {
        ksnprintf(dst, cap, "#%llu", (unsigned long long)val);
    } else {
        ksnprintf(dst, cap, "#0x%llx", (unsigned long long)val);
    }
}

void arm_fmt_simm(char *dst, size_t cap, int64_t val) {
    if (val < 0) {
        const uint64_t mag = 0ULL - (uint64_t)val;
        if (mag < 10ULL) {
            ksnprintf(dst, cap, "#-%llu", (unsigned long long)mag);
        } else {
            ksnprintf(dst, cap, "#-0x%llx", (unsigned long long)mag);
        }
    } else {
        arm_fmt_uimm(dst, cap, (uint64_t)val);
    }
}

// ARMv8 DecodeBitMasks(N, imms, immr) for Logical (immediate) instructions
bool arm_decode_bitmask_imm(uint32_t sf, uint32_t n_bit, uint32_t imms, uint32_t immr, uint64_t *out_imm) {
    if (sf == 0U && n_bit != 0U) {
        return false;
    }
    const uint32_t combined = (n_bit << 6) | (~imms & 0x3FU);
    int len = -1;
    for (int b = 6; b >= 1; --b) {
        if ((combined & (1U << b)) != 0U) {
            len = b;
            break;
        }
    }
    if (len < 1) {
        return false;
    }

    const uint32_t esize  = 1U << (unsigned)len;
    const uint32_t levels = esize - 1U;
    const uint32_t s      = imms & levels;
    if (s == levels) {
        return false;
    }
    const uint32_t r = immr & levels;

    uint64_t welem = (s + 1U >= 64U) ? ~0ULL : ((1ULL << (s + 1U)) - 1ULL);
    const uint32_t rot = r % esize;
    if (rot != 0U) {
        if (esize == 64U) {
            welem = (welem >> rot) | (welem << (64U - rot));
        } else {
            const uint64_t emask = (1ULL << esize) - 1ULL;
            welem = ((welem >> rot) | (welem << (esize - rot))) & emask;
        }
    }

    const uint32_t total_bits = sf ? 64U : 32U;
    uint64_t wmask = 0ULL;
    for (uint32_t pos = 0U; pos < total_bits; pos += esize) {
        wmask |= (welem << pos);
    }
    *out_imm = wmask;
    return true;
}

bool arm_decode_ldst_single_mnem(uint32_t size, uint32_t opc, bool unscaled,
                                 const char **out_mnem, uint32_t *out_rt_sf) {
    if (size == 0U) {
        if (opc == 0U) { *out_mnem = unscaled ? "sturb"  : "strb";  *out_rt_sf = 0U; return true; }
        if (opc == 1U) { *out_mnem = unscaled ? "ldurb"  : "ldrb";  *out_rt_sf = 0U; return true; }
        if (opc == 2U) { *out_mnem = unscaled ? "ldursb" : "ldrsb"; *out_rt_sf = 1U; return true; }
        if (opc == 3U) { *out_mnem = unscaled ? "ldursb" : "ldrsb"; *out_rt_sf = 0U; return true; }
    } else if (size == 1U) {
        if (opc == 0U) { *out_mnem = unscaled ? "sturh"  : "strh";  *out_rt_sf = 0U; return true; }
        if (opc == 1U) { *out_mnem = unscaled ? "ldurh"  : "ldrh";  *out_rt_sf = 0U; return true; }
        if (opc == 2U) { *out_mnem = unscaled ? "ldursh" : "ldrsh"; *out_rt_sf = 1U; return true; }
        if (opc == 3U) { *out_mnem = unscaled ? "ldursh" : "ldrsh"; *out_rt_sf = 0U; return true; }
    } else if (size == 2U) {
        if (opc == 0U) { *out_mnem = unscaled ? "stur"   : "str";   *out_rt_sf = 0U; return true; }
        if (opc == 1U) { *out_mnem = unscaled ? "ldur"   : "ldr";   *out_rt_sf = 0U; return true; }
        if (opc == 2U) { *out_mnem = unscaled ? "ldursw" : "ldrsw"; *out_rt_sf = 1U; return true; }
    } else if (size == 3U) {
        if (opc == 0U) { *out_mnem = unscaled ? "stur"   : "str";   *out_rt_sf = 1U; return true; }
        if (opc == 1U) { *out_mnem = unscaled ? "ldur"   : "ldr";   *out_rt_sf = 1U; return true; }
    }
    return false;
}

bool decode_arm64_word(uint32_t w, uint64_t vaddr, nexus_insn_t *insn) {
    // ------------------------------------------------------------------------
    // Group 1: Branches, Exception Generating & System (op0 = 101x)
    // ------------------------------------------------------------------------
    if ((w & 0x1C000000U) == 0x14000000U) {
        // Unconditional B / BL imm26
        if ((w & 0x7C000000U) == 0x14000000U) {
            const bool     is_bl  = ((w >> 31) & 1U) != 0U;
            const int64_t  off    = sign_ext64(w & 0x03FFFFFFU, 26) * 4;
            const uint64_t target = (uint64_t)((int64_t)vaddr + off);
            kstrcpy(insn->mnemonic, is_bl ? "bl" : "b");
            ksnprintf(insn->operands, sizeof(insn->operands), "0x%llx", (unsigned long long)target);
            if (is_bl) {
                insn->is_call = true;
            } else {
                insn->is_branch = true;
            }
            insn->has_target  = true;
            insn->target_addr = target;
            return true;
        }

        // Compare & Branch: CBZ / CBNZ
        if ((w & 0x7E000000U) == 0x34000000U) {
            const uint32_t sf     = (w >> 31) & 1U;
            const uint32_t op     = (w >> 24) & 1U;
            const uint32_t rt     = w & 31U;
            const int64_t  off    = sign_ext64((w >> 5) & 0x7FFFFU, 19) * 4;
            const uint64_t target = (uint64_t)((int64_t)vaddr + off);
            kstrcpy(insn->mnemonic, op ? "cbnz" : "cbz");
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, 0x%llx",
                      arm_reg_zr(rt, sf), (unsigned long long)target);
            insn->is_branch      = true;
            insn->is_cond_branch = true;
            insn->has_target     = true;
            insn->target_addr    = target;
            return true;
        }

        // Test & Branch: TBZ / TBNZ
        if ((w & 0x7E000000U) == 0x36000000U) {
            const uint32_t b5      = (w >> 31) & 1U;
            const uint32_t op      = (w >> 24) & 1U;
            const uint32_t b40     = (w >> 19) & 31U;
            const uint32_t bit_pos = (b5 << 5) | b40;
            const uint32_t rt      = w & 31U;
            const int64_t  off     = sign_ext64((w >> 5) & 0x3FFFU, 14) * 4;
            const uint64_t target  = (uint64_t)((int64_t)vaddr + off);
            kstrcpy(insn->mnemonic, op ? "tbnz" : "tbz");
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, #%u, 0x%llx",
                      arm_reg_zr(rt, b5), (unsigned)bit_pos, (unsigned long long)target);
            insn->is_branch      = true;
            insn->is_cond_branch = true;
            insn->has_target     = true;
            insn->target_addr    = target;
            return true;
        }

        // Conditional Branch: B.<cond> imm19
        if ((w & 0xFF000010U) == 0x54000000U) {
            const uint32_t cond   = w & 0xFU;
            const int64_t  off    = sign_ext64((w >> 5) & 0x7FFFFU, 19) * 4;
            const uint64_t target = (uint64_t)((int64_t)vaddr + off);
            ksnprintf(insn->mnemonic, sizeof(insn->mnemonic), "b.%s", kArmCond[cond]);
            ksnprintf(insn->operands, sizeof(insn->operands), "0x%llx", (unsigned long long)target);
            insn->is_branch      = true;
            insn->is_cond_branch = true;
            insn->has_target     = true;
            insn->target_addr    = target;
            return true;
        }

        // Exception generation: SVC / HVC / SMC / BRK / HLT #imm16
        if ((w & 0xFF000000U) == 0xD4000000U) {
            const uint32_t imm16 = (w >> 5) & 0xFFFFU;
            const char *mnem = nullptr;
            if ((w & 0xFFE0001FU) == 0xD4000001U)      mnem = "svc";
            else if ((w & 0xFFE0001FU) == 0xD4000002U) mnem = "hvc";
            else if ((w & 0xFFE0001FU) == 0xD4000003U) mnem = "smc";
            else if ((w & 0xFFE0001FU) == 0xD4200000U) mnem = "brk";
            else if ((w & 0xFFE0001FU) == 0xD4400000U) mnem = "hlt";

            if (mnem != nullptr) {
                kstrcpy(insn->mnemonic, mnem);
                arm_fmt_uimm(insn->operands, sizeof(insn->operands), imm16);
                insn->is_trap_or_priv = true;
                return true;
            }
        }

        // System Hints: NOP / YIELD / WFE / WFI / SEV / BTI
        if ((w & 0xFFFFF01FU) == 0xD503201FU) {
            const uint32_t hint_op = (w >> 5) & 0x7FU;
            switch (hint_op) {
                case 0U:  kstrcpy(insn->mnemonic, "nop");   return true;
                case 1U:  kstrcpy(insn->mnemonic, "yield"); return true;
                case 2U:  kstrcpy(insn->mnemonic, "wfe");   return true;
                case 3U:  kstrcpy(insn->mnemonic, "wfi");   return true;
                case 4U:  kstrcpy(insn->mnemonic, "sev");   return true;
                case 32U: kstrcpy(insn->mnemonic, "bti");   return true;
                case 34U: kstrcpy(insn->mnemonic, "bti"); kstrcpy(insn->operands, "c"); return true;
                case 36U: kstrcpy(insn->mnemonic, "bti"); kstrcpy(insn->operands, "j"); return true;
                case 38U: kstrcpy(insn->mnemonic, "bti"); kstrcpy(insn->operands, "jc"); return true;
                default:
                    kstrcpy(insn->mnemonic, "hint");
                    arm_fmt_uimm(insn->operands, sizeof(insn->operands), hint_op);
                    return true;
            }
        }

        // Memory Barriers: CLREX / DSB / DMB / ISB
        if ((w & 0xFFFFF01FU) == 0xD503301FU) {
            const uint32_t op2 = (w >> 5) & 7U;
            if (op2 == 2U) { kstrcpy(insn->mnemonic, "clrex"); return true; }
            if (op2 == 4U) { kstrcpy(insn->mnemonic, "dsb"); kstrcpy(insn->operands, "sy"); return true; }
            if (op2 == 5U) { kstrcpy(insn->mnemonic, "dmb"); kstrcpy(insn->operands, "sy"); return true; }
            if (op2 == 6U) { kstrcpy(insn->mnemonic, "isb"); return true; }
        }

        // Unconditional Branch (register): BR / BLR / RET / ERET
        if ((w & 0xFFFFFC1FU) == 0xD61F0000U) {
            const uint32_t rn = (w >> 5) & 31U;
            kstrcpy(insn->mnemonic, "br");
            ksnprintf(insn->operands, sizeof(insn->operands), "%s", arm_reg_zr(rn, 1U));
            insn->is_branch = true;
            return true;
        }
        if ((w & 0xFFFFFC1FU) == 0xD63F0000U) {
            const uint32_t rn = (w >> 5) & 31U;
            kstrcpy(insn->mnemonic, "blr");
            ksnprintf(insn->operands, sizeof(insn->operands), "%s", arm_reg_zr(rn, 1U));
            insn->is_call = true;
            return true;
        }
        if ((w & 0xFFFFFC1FU) == 0xD65F0000U) {
            const uint32_t rn = (w >> 5) & 31U;
            kstrcpy(insn->mnemonic, "ret");
            if (rn != 30U) {
                ksnprintf(insn->operands, sizeof(insn->operands), "%s", arm_reg_zr(rn, 1U));
            }
            insn->is_ret = true;
            return true;
        }
        if (w == 0xD69F03E0U) {
            kstrcpy(insn->mnemonic, "eret");
            insn->is_ret          = true;
            insn->is_trap_or_priv = true;
            return true;
        }
    }

    // ------------------------------------------------------------------------
    // Group 2: Data-Processing (Immediate) (op0 = 100x)
    // ------------------------------------------------------------------------
    if ((w & 0x1C000000U) == 0x10000000U) {
        // PC-relative ADR / ADRP
        if ((w & 0x1F000000U) == 0x10000000U) {
            const uint32_t is_adrp = (w >> 31) & 1U;
            const uint32_t immlo   = (w >> 29) & 3U;
            const uint32_t immhi   = (w >> 5) & 0x7FFFFU;
            const uint32_t rd      = w & 31U;
            const int64_t  simm21  = sign_ext64((immhi << 2) | immlo, 21);
            uint64_t target = 0ULL;
            if (is_adrp) {
                target = (uint64_t)((int64_t)(vaddr & ~0xFFFULL) + (simm21 * 4096));
                kstrcpy(insn->mnemonic, "adrp");
            } else {
                target = (uint64_t)((int64_t)vaddr + simm21);
                kstrcpy(insn->mnemonic, "adr");
            }
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, 0x%llx",
                      arm_reg_zr(rd, 1U), (unsigned long long)target);
            insn->has_target  = true;
            insn->target_addr = target;
            return true;
        }

        // Add/subtract (immediate): ADD / ADDS (CMN) / SUB / SUBS (CMP)
        if ((w & 0x1F800000U) == 0x11000000U) {
            const uint32_t sf    = (w >> 31) & 1U;
            const uint32_t op    = (w >> 30) & 1U;
            const uint32_t s_bit = (w >> 29) & 1U;
            const uint32_t sh    = (w >> 22) & 1U;
            const uint32_t imm12 = (w >> 10) & 0xFFFU;
            const uint32_t rn    = (w >> 5) & 31U;
            const uint32_t rd    = w & 31U;

            char imm_buf[24];
            arm_fmt_uimm(imm_buf, sizeof(imm_buf), imm12);

            if (s_bit == 0U) {
                if (op == 0U && sh == 0U && imm12 == 0U && (rd == 31U || rn == 31U)) {
                    kstrcpy(insn->mnemonic, "mov");
                    ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                              arm_reg_sp(rd, sf), arm_reg_sp(rn, sf));
                    return true;
                }
                kstrcpy(insn->mnemonic, op ? "sub" : "add");
                if (sh != 0U) {
                    ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, %s, lsl #12",
                              arm_reg_sp(rd, sf), arm_reg_sp(rn, sf), imm_buf);
                } else {
                    ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, %s",
                              arm_reg_sp(rd, sf), arm_reg_sp(rn, sf), imm_buf);
                }
                return true;
            } else {
                if (rd == 31U) {
                    kstrcpy(insn->mnemonic, op ? "cmp" : "cmn");
                    if (sh != 0U) {
                        ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, lsl #12",
                                  arm_reg_sp(rn, sf), imm_buf);
                    } else {
                        ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                                  arm_reg_sp(rn, sf), imm_buf);
                    }
                } else {
                    kstrcpy(insn->mnemonic, op ? "subs" : "adds");
                    if (sh != 0U) {
                        ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, %s, lsl #12",
                                  arm_reg_zr(rd, sf), arm_reg_sp(rn, sf), imm_buf);
                    } else {
                        ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, %s",
                                  arm_reg_zr(rd, sf), arm_reg_sp(rn, sf), imm_buf);
                    }
                }
                return true;
            }
        }

        // Logical (immediate): AND / ORR (MOV) / EOR / ANDS (TST)
        if ((w & 0x1F800000U) == 0x12000000U) {
            const uint32_t sf    = (w >> 31) & 1U;
            const uint32_t opc   = (w >> 29) & 3U;
            const uint32_t n_bit = (w >> 22) & 1U;
            const uint32_t immr  = (w >> 16) & 0x3FU;
            const uint32_t imms  = (w >> 10) & 0x3FU;
            const uint32_t rn    = (w >> 5) & 31U;
            const uint32_t rd    = w & 31U;

            uint64_t bmask = 0ULL;
            if (!arm_decode_bitmask_imm(sf, n_bit, imms, immr, &bmask)) {
                return false;
            }

            if (opc == 1U && rn == 31U) {
                kstrcpy(insn->mnemonic, "mov");
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, #0x%llx",
                          arm_reg_sp(rd, sf), (unsigned long long)bmask);
                return true;
            }
            if (opc == 3U && rd == 31U) {
                kstrcpy(insn->mnemonic, "tst");
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, #0x%llx",
                          arm_reg_zr(rn, sf), (unsigned long long)bmask);
                return true;
            }

            const char *mnem = (opc == 0U) ? "and" :
                               (opc == 1U) ? "orr" :
                               (opc == 2U) ? "eor" : "ands";
            const char *rd_s = (opc == 3U) ? arm_reg_zr(rd, sf) : arm_reg_sp(rd, sf);
            kstrcpy(insn->mnemonic, mnem);
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, #0x%llx",
                      rd_s, arm_reg_zr(rn, sf), (unsigned long long)bmask);
            return true;
        }

        // Move Wide (immediate): MOVN / MOVZ (MOV) / MOVK
        if ((w & 0x1F800000U) == 0x12800000U) {
            const uint32_t sf    = (w >> 31) & 1U;
            const uint32_t opc   = (w >> 29) & 3U;
            const uint32_t hw    = (w >> 21) & 3U;
            const uint32_t imm16 = (w >> 5) & 0xFFFFU;
            const uint32_t rd    = w & 31U;

            if (opc == 1U || (sf == 0U && hw >= 2U)) {
                return false;
            }

            char imm_buf[24];
            arm_fmt_uimm(imm_buf, sizeof(imm_buf), imm16);

            if (opc == 2U && hw == 0U) {
                kstrcpy(insn->mnemonic, "mov");
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                          arm_reg_zr(rd, sf), imm_buf);
                return true;
            }

            kstrcpy(insn->mnemonic, (opc == 0U) ? "movn" : (opc == 2U) ? "movz" : "movk");
            if (hw == 0U) {
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                          arm_reg_zr(rd, sf), imm_buf);
            } else {
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, lsl #%u",
                          arm_reg_zr(rd, sf), imm_buf, (unsigned)(hw * 16U));
            }
            return true;
        }

        // Bitfield: SBFM / BFM / UBFM (LSL / LSR / ASR / UXTB / UXTH / SXTB / SXTH / SXTW)
        if ((w & 0x1F800000U) == 0x13000000U) {
            const uint32_t sf    = (w >> 31) & 1U;
            const uint32_t opc   = (w >> 29) & 3U;
            const uint32_t n_bit = (w >> 22) & 1U;
            const uint32_t immr  = (w >> 16) & 0x3FU;
            const uint32_t imms  = (w >> 10) & 0x3FU;
            const uint32_t rn    = (w >> 5) & 31U;
            const uint32_t rd    = w & 31U;

            if (opc == 3U || sf != n_bit) {
                return false;
            }
            if (sf == 0U && ((immr & 0x20U) != 0U || (imms & 0x20U) != 0U)) {
                return false;
            }

            const uint32_t regbits = sf ? 64U : 32U;
            const uint32_t maxbit  = regbits - 1U;

            if (opc == 2U) { // UBFM
                if (imms == maxbit) {
                    kstrcpy(insn->mnemonic, "lsr");
                    ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, #%u",
                              arm_reg_zr(rd, sf), arm_reg_zr(rn, sf), (unsigned)immr);
                    return true;
                }
                if (imms + 1U == immr) {
                    kstrcpy(insn->mnemonic, "lsl");
                    ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, #%u",
                              arm_reg_zr(rd, sf), arm_reg_zr(rn, sf), (unsigned)(regbits - immr));
                    return true;
                }
                if (sf == 0U && immr == 0U && imms == 7U) {
                    kstrcpy(insn->mnemonic, "uxtb");
                    ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                              arm_reg_zr(rd, 0U), arm_reg_zr(rn, 0U));
                    return true;
                }
                if (sf == 0U && immr == 0U && imms == 15U) {
                    kstrcpy(insn->mnemonic, "uxth");
                    ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                              arm_reg_zr(rd, 0U), arm_reg_zr(rn, 0U));
                    return true;
                }
                kstrcpy(insn->mnemonic, "ubfm");
            } else if (opc == 0U) { // SBFM
                if (imms == maxbit) {
                    kstrcpy(insn->mnemonic, "asr");
                    ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, #%u",
                              arm_reg_zr(rd, sf), arm_reg_zr(rn, sf), (unsigned)immr);
                    return true;
                }
                if (immr == 0U && imms == 7U) {
                    kstrcpy(insn->mnemonic, "sxtb");
                    ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                              arm_reg_zr(rd, sf), arm_reg_zr(rn, 0U));
                    return true;
                }
                if (immr == 0U && imms == 15U) {
                    kstrcpy(insn->mnemonic, "sxth");
                    ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                              arm_reg_zr(rd, sf), arm_reg_zr(rn, 0U));
                    return true;
                }
                if (sf == 1U && immr == 0U && imms == 31U) {
                    kstrcpy(insn->mnemonic, "sxtw");
                    ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                              arm_reg_zr(rd, 1U), arm_reg_zr(rn, 0U));
                    return true;
                }
                kstrcpy(insn->mnemonic, "sbfm");
            } else {
                kstrcpy(insn->mnemonic, "bfm");
            }

            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, #%u, #%u",
                      arm_reg_zr(rd, sf), arm_reg_zr(rn, sf), (unsigned)immr, (unsigned)imms);
            return true;
        }

        // Extract: EXTR / ROR
        if ((w & 0x7FA00000U) == 0x13800000U) {
            const uint32_t sf    = (w >> 31) & 1U;
            const uint32_t n_bit = (w >> 22) & 1U;
            const uint32_t rm    = (w >> 16) & 31U;
            const uint32_t imms  = (w >> 10) & 0x3FU;
            const uint32_t rn    = (w >> 5) & 31U;
            const uint32_t rd    = w & 31U;
            if (sf != n_bit || (sf == 0U && (imms & 0x20U) != 0U)) {
                return false;
            }
            if (rn == rm) {
                kstrcpy(insn->mnemonic, "ror");
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, #%u",
                          arm_reg_zr(rd, sf), arm_reg_zr(rn, sf), (unsigned)imms);
            } else {
                kstrcpy(insn->mnemonic, "extr");
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, %s, #%u",
                          arm_reg_zr(rd, sf), arm_reg_zr(rn, sf), arm_reg_zr(rm, sf), (unsigned)imms);
            }
            return true;
        }
    }

    // ------------------------------------------------------------------------
    // Group 3: Data-Processing (Register) (op0 = x101)
    // ------------------------------------------------------------------------
    if ((w & 0x0E000000U) == 0x0A000000U) {
        const uint32_t sf = (w >> 31) & 1U;
        const uint32_t rd = w & 31U;
        const uint32_t rn = (w >> 5) & 31U;
        const uint32_t rm = (w >> 16) & 31U;

        // Logical (shifted register): AND / BIC / ORR (MOV) / ORN (MVN) / EOR / EON / ANDS (TST) / BICS
        if ((w & 0x1F000000U) == 0x0A000000U) {
            const uint32_t opc   = (w >> 29) & 3U;
            const uint32_t shift = (w >> 22) & 3U;
            const uint32_t n_bit = (w >> 21) & 1U;
            const uint32_t imm6  = (w >> 10) & 0x3FU;
            if (sf == 0U && (imm6 & 0x20U) != 0U) {
                return false;
            }

            if (n_bit == 0U && opc == 1U && shift == 0U && imm6 == 0U && rn == 31U) {
                kstrcpy(insn->mnemonic, "mov");
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                          arm_reg_zr(rd, sf), arm_reg_zr(rm, sf));
                return true;
            }

            char shift_suf[20];
            shift_suf[0] = '\0';
            if (imm6 != 0U) {
                ksnprintf(shift_suf, sizeof(shift_suf), ", %s #%u", kArmShifts[shift], (unsigned)imm6);
            }

            if (n_bit == 0U && opc == 3U && rd == 31U) {
                kstrcpy(insn->mnemonic, "tst");
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s%s",
                          arm_reg_zr(rn, sf), arm_reg_zr(rm, sf), shift_suf);
                return true;
            }
            if (n_bit == 1U && opc == 1U && rn == 31U) {
                kstrcpy(insn->mnemonic, "mvn");
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s%s",
                          arm_reg_zr(rd, sf), arm_reg_zr(rm, sf), shift_suf);
                return true;
            }

            static const char *const kLogMnems[2][4] = {
                { "and", "orr", "eor", "ands" },
                { "bic", "orn", "eon", "bics" }
            };
            kstrcpy(insn->mnemonic, kLogMnems[n_bit][opc]);
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, %s%s",
                      arm_reg_zr(rd, sf), arm_reg_zr(rn, sf), arm_reg_zr(rm, sf), shift_suf);
            return true;
        }

        // Add/subtract (shifted register)
        if ((w & 0x1F200000U) == 0x0B000000U) {
            const uint32_t op    = (w >> 30) & 1U;
            const uint32_t s_bit = (w >> 29) & 1U;
            const uint32_t shift = (w >> 22) & 3U;
            const uint32_t imm6  = (w >> 10) & 0x3FU;
            if (shift == 3U || (sf == 0U && (imm6 & 0x20U) != 0U)) {
                return false;
            }

            char shift_suf[20];
            shift_suf[0] = '\0';
            if (imm6 != 0U) {
                ksnprintf(shift_suf, sizeof(shift_suf), ", %s #%u", kArmShifts[shift], (unsigned)imm6);
            }

            if (s_bit != 0U && rd == 31U) {
                kstrcpy(insn->mnemonic, op ? "cmp" : "cmn");
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s%s",
                          arm_reg_zr(rn, sf), arm_reg_zr(rm, sf), shift_suf);
                return true;
            }
            if (op == 1U && rn == 31U) {
                kstrcpy(insn->mnemonic, s_bit ? "negs" : "neg");
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s%s",
                          arm_reg_zr(rd, sf), arm_reg_zr(rm, sf), shift_suf);
                return true;
            }

            const char *mnem = op ? (s_bit ? "subs" : "sub") : (s_bit ? "adds" : "add");
            kstrcpy(insn->mnemonic, mnem);
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, %s%s",
                      arm_reg_zr(rd, sf), arm_reg_zr(rn, sf), arm_reg_zr(rm, sf), shift_suf);
            return true;
        }

        // Add/subtract (extended register)
        if ((w & 0x1FE00000U) == 0x0B200000U) {
            const uint32_t op     = (w >> 30) & 1U;
            const uint32_t s_bit  = (w >> 29) & 1U;
            const uint32_t option = (w >> 13) & 7U;
            const uint32_t imm3   = (w >> 10) & 7U;
            if (imm3 > 4U) {
                return false;
            }

            const uint32_t rm_sf = ((option & 3U) == 3U) ? 1U : 0U;
            char ext_suf[24];
            if (imm3 != 0U) {
                ksnprintf(ext_suf, sizeof(ext_suf), ", %s #%u", kArmExtends[option], (unsigned)imm3);
            } else {
                ksnprintf(ext_suf, sizeof(ext_suf), ", %s", kArmExtends[option]);
            }

            if (s_bit != 0U && rd == 31U) {
                kstrcpy(insn->mnemonic, op ? "cmp" : "cmn");
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s%s",
                          arm_reg_sp(rn, sf), arm_reg_zr(rm, rm_sf), ext_suf);
                return true;
            }

            const char *mnem = op ? (s_bit ? "subs" : "sub") : (s_bit ? "adds" : "add");
            const char *rd_s = s_bit ? arm_reg_zr(rd, sf) : arm_reg_sp(rd, sf);
            kstrcpy(insn->mnemonic, mnem);
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, %s%s",
                      rd_s, arm_reg_sp(rn, sf), arm_reg_zr(rm, rm_sf), ext_suf);
            return true;
        }

        // Conditional Select: CSEL / CSINC (CSET, CINC) / CSINV (CSETM) / CSNEG (CNEG)
        if ((w & 0x3FE00800U) == 0x1A800000U) {
            const uint32_t op   = (w >> 30) & 1U;
            const uint32_t cond = (w >> 12) & 0xFU;
            const uint32_t o2   = (w >> 10) & 1U;
            const bool     inv_ok = ((cond & 0xEU) != 0xEU);

            if (op == 0U && o2 == 1U && rn == 31U && rm == 31U && inv_ok) {
                kstrcpy(insn->mnemonic, "cset");
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                          arm_reg_zr(rd, sf), kArmCond[cond ^ 1U]);
                return true;
            }
            if (op == 1U && o2 == 0U && rn == 31U && rm == 31U && inv_ok) {
                kstrcpy(insn->mnemonic, "csetm");
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                          arm_reg_zr(rd, sf), kArmCond[cond ^ 1U]);
                return true;
            }

            const char *mnem = (op == 0U) ? (o2 ? "csinc" : "csel") : (o2 ? "csneg" : "csinv");
            kstrcpy(insn->mnemonic, mnem);
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, %s, %s",
                      arm_reg_zr(rd, sf), arm_reg_zr(rn, sf), arm_reg_zr(rm, sf), kArmCond[cond]);
            return true;
        }

        // Data-processing (2 source): UDIV / SDIV / LSLV / LSRV / ASRV / RORV
        if ((w & 0x7FE00000U) == 0x1AC00000U) {
            const uint32_t opcode = (w >> 10) & 0x3FU;
            const char *mnem = nullptr;
            if (opcode == 0x02U)      mnem = "udiv";
            else if (opcode == 0x03U) mnem = "sdiv";
            else if (opcode == 0x08U) mnem = "lsl";
            else if (opcode == 0x09U) mnem = "lsr";
            else if (opcode == 0x0AU) mnem = "asr";
            else if (opcode == 0x0BU) mnem = "ror";

            if (mnem != nullptr) {
                kstrcpy(insn->mnemonic, mnem);
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, %s",
                          arm_reg_zr(rd, sf), arm_reg_zr(rn, sf), arm_reg_zr(rm, sf));
                return true;
            }
        }

        // Data-processing (1 source): RBIT / REV16 / REV / REV32 / CLZ / CLS
        if ((w & 0x7FFF0000U) == 0x5AC00000U) {
            const uint32_t opcode = (w >> 10) & 0x3FU;
            const char *mnem = nullptr;
            if (opcode == 0U)                  mnem = "rbit";
            else if (opcode == 1U)             mnem = "rev16";
            else if (opcode == 2U)             mnem = sf ? "rev32" : "rev";
            else if (opcode == 3U && sf == 1U) mnem = "rev";
            else if (opcode == 4U)             mnem = "clz";
            else if (opcode == 5U)             mnem = "cls";

            if (mnem != nullptr) {
                kstrcpy(insn->mnemonic, mnem);
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                          arm_reg_zr(rd, sf), arm_reg_zr(rn, sf));
                return true;
            }
        }

        // Data-processing (3 source): MADD (MUL) / MSUB (MNEG) / SMADDL / UMADDL / SMULH / UMULH
        if ((w & 0x7F000000U) == 0x1B000000U) {
            const uint32_t o31 = (w >> 21) & 7U;
            const uint32_t o0  = (w >> 15) & 1U;
            const uint32_t ra  = (w >> 10) & 31U;

            if (o31 == 0U) {
                if (o0 == 0U) {
                    if (ra == 31U) {
                        kstrcpy(insn->mnemonic, "mul");
                        ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, %s",
                                  arm_reg_zr(rd, sf), arm_reg_zr(rn, sf), arm_reg_zr(rm, sf));
                    } else {
                        kstrcpy(insn->mnemonic, "madd");
                        ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, %s, %s",
                                  arm_reg_zr(rd, sf), arm_reg_zr(rn, sf), arm_reg_zr(rm, sf), arm_reg_zr(ra, sf));
                    }
                } else {
                    if (ra == 31U) {
                        kstrcpy(insn->mnemonic, "mneg");
                        ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, %s",
                                  arm_reg_zr(rd, sf), arm_reg_zr(rn, sf), arm_reg_zr(rm, sf));
                    } else {
                        kstrcpy(insn->mnemonic, "msub");
                        ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, %s, %s",
                                  arm_reg_zr(rd, sf), arm_reg_zr(rn, sf), arm_reg_zr(rm, sf), arm_reg_zr(ra, sf));
                    }
                }
                return true;
            }
            if (sf == 1U && (o31 == 1U || o31 == 5U)) {
                const bool is_u = (o31 == 5U);
                if (o0 == 0U && ra == 31U) {
                    kstrcpy(insn->mnemonic, is_u ? "umull" : "smull");
                    ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, %s",
                              arm_reg_zr(rd, 1U), arm_reg_zr(rn, 0U), arm_reg_zr(rm, 0U));
                } else {
                    kstrcpy(insn->mnemonic, is_u ? (o0 ? "umsubl" : "umaddl") : (o0 ? "smsubl" : "smaddl"));
                    ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, %s, %s",
                              arm_reg_zr(rd, 1U), arm_reg_zr(rn, 0U), arm_reg_zr(rm, 0U), arm_reg_zr(ra, 1U));
                }
                return true;
            }
            if (sf == 1U && (o31 == 2U || o31 == 6U) && o0 == 0U) {
                kstrcpy(insn->mnemonic, (o31 == 6U) ? "umulh" : "smulh");
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, %s",
                          arm_reg_zr(rd, 1U), arm_reg_zr(rn, 1U), arm_reg_zr(rm, 1U));
                return true;
            }
        }
    }

    // ------------------------------------------------------------------------
    // Group 4: Loads & Stores (op0 = x1x0, V == 0 GPR only)
    // ------------------------------------------------------------------------
    if ((w & 0x0E000000U) == 0x08000000U || (w & 0x0E000000U) == 0x0C000000U) {
        if ((w & 0x04000000U) != 0U) {
            return false; // V=1 SIMD/FP falls through cleanly to .word
        }

        // Load Register (PC-relative literal): LDR / LDRSW Xt/Wt, label
        if ((w & 0x3F000000U) == 0x18000000U) {
            const uint32_t opc    = (w >> 30) & 3U;
            const uint32_t rt     = w & 31U;
            const int64_t  off    = sign_ext64((w >> 5) & 0x7FFFFU, 19) * 4;
            const uint64_t target = (uint64_t)((int64_t)vaddr + off);
            if (opc == 3U) {
                return false;
            }
            kstrcpy(insn->mnemonic, (opc == 2U) ? "ldrsw" : "ldr");
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, 0x%llx",
                      arm_reg_zr(rt, (opc == 0U) ? 0U : 1U), (unsigned long long)target);
            insn->has_target  = true;
            insn->target_addr = target;
            return true;
        }

        // Load/Store Register Pair: LDP / STP / LDPSW / LDNP / STNP
        if ((w & 0x3C000000U) == 0x28000000U) {
            const uint32_t opc   = (w >> 30) & 3U;
            const uint32_t mode  = (w >> 23) & 7U;
            const uint32_t l_bit = (w >> 22) & 1U;
            const uint32_t imm7  = (w >> 15) & 0x7FU;
            const uint32_t rt2   = (w >> 10) & 31U;
            const uint32_t rn    = (w >> 5) & 31U;
            const uint32_t rt    = w & 31U;

            if (mode > 3U || opc == 3U || (opc == 1U && (l_bit == 0U || mode == 0U))) {
                return false;
            }

            const uint32_t rt_sf = (opc == 0U) ? 0U : 1U;
            const int64_t  scale = (opc == 2U) ? 8 : 4;
            const int64_t  simm  = sign_ext64(imm7, 7) * scale;

            if (mode == 0U) {
                kstrcpy(insn->mnemonic, l_bit ? "ldnp" : "stnp");
            } else if (opc == 1U) {
                kstrcpy(insn->mnemonic, "ldpsw");
            } else {
                kstrcpy(insn->mnemonic, l_bit ? "ldp" : "stp");
            }

            char imm_buf[24];
            arm_fmt_simm(imm_buf, sizeof(imm_buf), simm);
            const char *rn_s  = arm_reg_sp(rn, 1U);
            const char *rt_s  = arm_reg_zr(rt, rt_sf);
            const char *rt2_s = arm_reg_zr(rt2, rt_sf);

            if (mode == 1U) { // post-index
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, [%s], %s",
                          rt_s, rt2_s, rn_s, imm_buf);
            } else if (mode == 3U) { // pre-index
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, [%s, %s]!",
                          rt_s, rt2_s, rn_s, imm_buf);
            } else { // signed offset
                if (simm == 0) {
                    ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, [%s]",
                              rt_s, rt2_s, rn_s);
                } else {
                    ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, [%s, %s]",
                              rt_s, rt2_s, rn_s, imm_buf);
                }
            }
            return true;
        }

        // Load/Store Register (unsigned immediate): [Xn, #uimm]
        if ((w & 0x3F000000U) == 0x39000000U) {
            const uint32_t size  = (w >> 30) & 3U;
            const uint32_t opc   = (w >> 22) & 3U;
            const uint32_t imm12 = (w >> 10) & 0xFFFU;
            const uint32_t rn    = (w >> 5) & 31U;
            const uint32_t rt    = w & 31U;

            const char *mnem  = nullptr;
            uint32_t    rt_sf = 0U;
            if (!arm_decode_ldst_single_mnem(size, opc, false, &mnem, &rt_sf)) {
                return false;
            }

            const uint64_t uimm = (uint64_t)imm12 << size;
            kstrcpy(insn->mnemonic, mnem);
            if (uimm == 0ULL) {
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, [%s]",
                          arm_reg_zr(rt, rt_sf), arm_reg_sp(rn, 1U));
            } else {
                char imm_buf[24];
                arm_fmt_uimm(imm_buf, sizeof(imm_buf), uimm);
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, [%s, %s]",
                          arm_reg_zr(rt, rt_sf), arm_reg_sp(rn, 1U), imm_buf);
            }
            return true;
        }

        // Load/Store Register (unscaled immediate LDUR/STUR, post-index, pre-index)
        if ((w & 0x3F200000U) == 0x38000000U) {
            const uint32_t size  = (w >> 30) & 3U;
            const uint32_t opc   = (w >> 22) & 3U;
            const uint32_t imm9  = (w >> 12) & 0x1FFU;
            const uint32_t mode  = (w >> 10) & 3U;
            const uint32_t rn    = (w >> 5) & 31U;
            const uint32_t rt    = w & 31U;

            if (mode == 2U) {
                return false;
            }
            const char *mnem  = nullptr;
            uint32_t    rt_sf = 0U;
            if (!arm_decode_ldst_single_mnem(size, opc, mode == 0U, &mnem, &rt_sf)) {
                return false;
            }

            const int64_t simm9 = sign_ext64(imm9, 9);
            char imm_buf[24];
            arm_fmt_simm(imm_buf, sizeof(imm_buf), simm9);

            kstrcpy(insn->mnemonic, mnem);
            if (mode == 1U) {
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, [%s], %s",
                          arm_reg_zr(rt, rt_sf), arm_reg_sp(rn, 1U), imm_buf);
            } else if (mode == 3U) {
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, [%s, %s]!",
                          arm_reg_zr(rt, rt_sf), arm_reg_sp(rn, 1U), imm_buf);
            } else {
                if (simm9 == 0) {
                    ksnprintf(insn->operands, sizeof(insn->operands), "%s, [%s]",
                              arm_reg_zr(rt, rt_sf), arm_reg_sp(rn, 1U));
                } else {
                    ksnprintf(insn->operands, sizeof(insn->operands), "%s, [%s, %s]",
                              arm_reg_zr(rt, rt_sf), arm_reg_sp(rn, 1U), imm_buf);
                }
            }
            return true;
        }

        // Load/Store Register (register offset): [Xn, Xm{, extend {#shift}}]
        if ((w & 0x3F200C00U) == 0x38200800U) {
            const uint32_t size   = (w >> 30) & 3U;
            const uint32_t opc    = (w >> 22) & 3U;
            const uint32_t rm     = (w >> 16) & 31U;
            const uint32_t option = (w >> 13) & 7U;
            const uint32_t s_bit  = (w >> 12) & 1U;
            const uint32_t rn     = (w >> 5) & 31U;
            const uint32_t rt     = w & 31U;

            if ((option & 2U) == 0U) {
                return false;
            }
            const char *mnem  = nullptr;
            uint32_t    rt_sf = 0U;
            if (!arm_decode_ldst_single_mnem(size, opc, false, &mnem, &rt_sf)) {
                return false;
            }

            const uint32_t rm_sf = ((option & 3U) == 3U) ? 1U : 0U;
            kstrcpy(insn->mnemonic, mnem);

            if (option == 3U) {
                if (s_bit == 0U) {
                    ksnprintf(insn->operands, sizeof(insn->operands), "%s, [%s, %s]",
                              arm_reg_zr(rt, rt_sf), arm_reg_sp(rn, 1U), arm_reg_zr(rm, 1U));
                } else {
                    ksnprintf(insn->operands, sizeof(insn->operands), "%s, [%s, %s, lsl #%u]",
                              arm_reg_zr(rt, rt_sf), arm_reg_sp(rn, 1U), arm_reg_zr(rm, 1U), (unsigned)size);
                }
            } else {
                if (s_bit == 0U) {
                    ksnprintf(insn->operands, sizeof(insn->operands), "%s, [%s, %s, %s]",
                              arm_reg_zr(rt, rt_sf), arm_reg_sp(rn, 1U), arm_reg_zr(rm, rm_sf), kArmExtends[option]);
                } else {
                    ksnprintf(insn->operands, sizeof(insn->operands), "%s, [%s, %s, %s #%u]",
                              arm_reg_zr(rt, rt_sf), arm_reg_sp(rn, 1U), arm_reg_zr(rm, rm_sf),
                              kArmExtends[option], (unsigned)size);
                }
            }
            return true;
        }

        // Load-Acquire / Store-Release: LDAR / STLR / LDARB / STLRB / LDARH / STLRH
        if ((w & 0x3FBFC000U) == 0x089FC000U) {
            const uint32_t size  = (w >> 30) & 3U;
            const uint32_t l_bit = (w >> 22) & 1U;
            const uint32_t rn    = (w >> 5) & 31U;
            const uint32_t rt    = w & 31U;
            const uint32_t rt_sf = (size == 3U) ? 1U : 0U;
            const char *mnem = (size == 0U) ? (l_bit ? "ldarb" : "stlrb") :
                               (size == 1U) ? (l_bit ? "ldarh" : "stlrh") :
                                              (l_bit ? "ldar"  : "stlr");
            kstrcpy(insn->mnemonic, mnem);
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, [%s]",
                      arm_reg_zr(rt, rt_sf), arm_reg_sp(rn, 1U));
            return true;
        }
    }

    return false;
}

// ============================================================================
// RISC-V 64 (RV64IMAC: 16-bit RVC & 32-bit RV64IMA) Tables & Decoder
// ============================================================================

const char *const kRvRegAbi[32] = {
    "zero", "ra", "sp",  "gp",  "tp", "t0", "t1", "t2",
    "s0",   "s1", "a0",  "a1",  "a2", "a3", "a4", "a5",
    "a6",   "a7", "s2",  "s3",  "s4", "s5", "s6", "s7",
    "s8",   "s9", "s10", "s11", "t3", "t4", "t5", "t6"
};

bool decode_riscv64_rvc(uint16_t h, uint64_t vaddr, nexus_insn_t *insn) {
    if (h == 0x0000U) {
        kstrcpy(insn->mnemonic, "unimp");
        insn->is_trap_or_priv = true;
        return true;
    }

    const uint32_t quad   = h & 3U;
    const uint32_t funct3 = (h >> 13) & 7U;

    // ------------------------------------------------------------------------
    // Quadrant 0 (op = 00)
    // ------------------------------------------------------------------------
    if (quad == 0U) {
        const uint32_t rd_p  = 8U + ((h >> 2) & 7U);
        const uint32_t rs1_p = 8U + ((h >> 7) & 7U);

        if (funct3 == 0U) { // c.addi4spn
            const uint32_t uimm = (((h >> 7) & 0xFU) << 6) |
                                  (((h >> 11) & 3U) << 4)  |
                                  (((h >> 5) & 1U) << 3)   |
                                  (((h >> 6) & 1U) << 2);
            if (uimm == 0U) {
                return false;
            }
            kstrcpy(insn->mnemonic, "c.addi4spn");
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, sp, %u",
                      kRvRegAbi[rd_p], (unsigned)uimm);
            return true;
        }
        if (funct3 == 2U || funct3 == 6U) { // c.lw / c.sw
            const uint32_t uimm = (((h >> 5) & 1U) << 6)  |
                                  (((h >> 10) & 7U) << 3) |
                                  (((h >> 6) & 1U) << 2);
            kstrcpy(insn->mnemonic, (funct3 == 2U) ? "c.lw" : "c.sw");
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %u(%s)",
                      kRvRegAbi[rd_p], (unsigned)uimm, kRvRegAbi[rs1_p]);
            return true;
        }
        if (funct3 == 3U || funct3 == 7U) { // c.ld / c.sd (RV64C)
            const uint32_t uimm = (((h >> 5) & 3U) << 6) |
                                  (((h >> 10) & 7U) << 3);
            kstrcpy(insn->mnemonic, (funct3 == 3U) ? "c.ld" : "c.sd");
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %u(%s)",
                      kRvRegAbi[rd_p], (unsigned)uimm, kRvRegAbi[rs1_p]);
            return true;
        }
        return false;
    }

    // ------------------------------------------------------------------------
    // Quadrant 1 (op = 01)
    // ------------------------------------------------------------------------
    if (quad == 1U) {
        const uint32_t rd    = (h >> 7) & 31U;
        const uint32_t imm6  = (((h >> 12) & 1U) << 5) | ((h >> 2) & 0x1FU);
        const int32_t  simm6 = (int32_t)sign_ext64(imm6, 6);

        if (funct3 == 0U) { // c.nop / c.addi
            if (rd == 0U) {
                kstrcpy(insn->mnemonic, "c.nop");
            } else {
                kstrcpy(insn->mnemonic, "c.addi");
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %d",
                          kRvRegAbi[rd], (int)simm6);
            }
            return true;
        }
        if (funct3 == 1U) { // c.addiw (RV64C)
            if (rd == 0U) {
                return false;
            }
            kstrcpy(insn->mnemonic, "c.addiw");
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %d",
                      kRvRegAbi[rd], (int)simm6);
            return true;
        }
        if (funct3 == 2U) { // c.li
            kstrcpy(insn->mnemonic, "c.li");
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %d",
                      kRvRegAbi[rd], (int)simm6);
            return true;
        }
        if (funct3 == 3U) { // c.addi16sp / c.lui
            if (rd == 2U) {
                const uint32_t u10 = (((h >> 12) & 1U) << 9) |
                                     (((h >> 3) & 3U) << 7)  |
                                     (((h >> 5) & 1U) << 6)  |
                                     (((h >> 2) & 1U) << 5)  |
                                     (((h >> 6) & 1U) << 4);
                if (u10 == 0U) {
                    return false;
                }
                const int32_t simm10 = (int32_t)sign_ext64(u10, 10);
                kstrcpy(insn->mnemonic, "c.addi16sp");
                ksnprintf(insn->operands, sizeof(insn->operands), "sp, %d", (int)simm10);
                return true;
            }
            if (rd != 0U && imm6 != 0U) {
                const uint32_t u20 = (uint32_t)((uint64_t)(int64_t)simm6 & 0xFFFFFULL);
                kstrcpy(insn->mnemonic, "c.lui");
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, 0x%x",
                          kRvRegAbi[rd], (unsigned)u20);
                return true;
            }
            return false;
        }
        if (funct3 == 4U) { // c.srli / c.srai / c.andi / c.sub / c.xor / c.or / c.and / c.subw / c.addw
            const uint32_t op2  = (h >> 10) & 3U;
            const uint32_t rd_p = 8U + ((h >> 7) & 7U);
            if (op2 == 0U || op2 == 1U) {
                kstrcpy(insn->mnemonic, (op2 == 0U) ? "c.srli" : "c.srai");
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %u",
                          kRvRegAbi[rd_p], (unsigned)imm6);
                return true;
            }
            if (op2 == 2U) {
                kstrcpy(insn->mnemonic, "c.andi");
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %d",
                          kRvRegAbi[rd_p], (int)simm6);
                return true;
            }
            const uint32_t bit12  = (h >> 12) & 1U;
            const uint32_t funct2 = (h >> 5) & 3U;
            const uint32_t rs2_p  = 8U + ((h >> 2) & 7U);
            const char *mnem = nullptr;
            if (bit12 == 0U) {
                static const char *const kCArit0[4] = { "c.sub", "c.xor", "c.or", "c.and" };
                mnem = kCArit0[funct2];
            } else {
                if (funct2 == 0U)      mnem = "c.subw";
                else if (funct2 == 1U) mnem = "c.addw";
            }
            if (mnem == nullptr) {
                return false;
            }
            kstrcpy(insn->mnemonic, mnem);
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                      kRvRegAbi[rd_p], kRvRegAbi[rs2_p]);
            return true;
        }
        if (funct3 == 5U) { // c.j
            const uint32_t u12 = (((h >> 12) & 1U) << 11) |
                                 (((h >> 8) & 1U) << 10)  |
                                 (((h >> 9) & 3U) << 8)   |
                                 (((h >> 6) & 1U) << 7)   |
                                 (((h >> 7) & 1U) << 6)   |
                                 (((h >> 2) & 1U) << 5)   |
                                 (((h >> 11) & 1U) << 4)  |
                                 (((h >> 3) & 7U) << 1);
            const uint64_t target = (uint64_t)((int64_t)vaddr + sign_ext64(u12, 12));
            kstrcpy(insn->mnemonic, "c.j");
            ksnprintf(insn->operands, sizeof(insn->operands), "0x%llx", (unsigned long long)target);
            insn->is_branch   = true;
            insn->has_target  = true;
            insn->target_addr = target;
            return true;
        }
        if (funct3 == 6U || funct3 == 7U) { // c.beqz / c.bnez
            const uint32_t rs1_p = 8U + ((h >> 7) & 7U);
            const uint32_t u9 = (((h >> 12) & 1U) << 8)  |
                                (((h >> 5) & 3U) << 6)   |
                                (((h >> 2) & 1U) << 5)   |
                                (((h >> 10) & 3U) << 3)  |
                                (((h >> 3) & 3U) << 1);
            const uint64_t target = (uint64_t)((int64_t)vaddr + sign_ext64(u9, 9));
            kstrcpy(insn->mnemonic, (funct3 == 6U) ? "c.beqz" : "c.bnez");
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, 0x%llx",
                      kRvRegAbi[rs1_p], (unsigned long long)target);
            insn->is_branch      = true;
            insn->is_cond_branch = true;
            insn->has_target     = true;
            insn->target_addr    = target;
            return true;
        }
        return false;
    }

    // ------------------------------------------------------------------------
    // Quadrant 2 (op = 10)
    // ------------------------------------------------------------------------
    if (quad == 2U) {
        const uint32_t rd  = (h >> 7) & 31U;
        const uint32_t rs2 = (h >> 2) & 31U;

        if (funct3 == 0U) { // c.slli
            const uint32_t shamt = (((h >> 12) & 1U) << 5) | rs2;
            kstrcpy(insn->mnemonic, "c.slli");
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %u",
                      kRvRegAbi[rd], (unsigned)shamt);
            return true;
        }
        if (funct3 == 2U) { // c.lwsp
            if (rd == 0U) {
                return false;
            }
            const uint32_t uimm = (((h >> 2) & 3U) << 6)  |
                                  (((h >> 12) & 1U) << 5) |
                                  (((h >> 4) & 7U) << 2);
            kstrcpy(insn->mnemonic, "c.lwsp");
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %u(sp)",
                      kRvRegAbi[rd], (unsigned)uimm);
            return true;
        }
        if (funct3 == 3U) { // c.ldsp (RV64C)
            if (rd == 0U) {
                return false;
            }
            const uint32_t uimm = (((h >> 2) & 7U) << 6)  |
                                  (((h >> 12) & 1U) << 5) |
                                  (((h >> 5) & 3U) << 3);
            kstrcpy(insn->mnemonic, "c.ldsp");
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %u(sp)",
                      kRvRegAbi[rd], (unsigned)uimm);
            return true;
        }
        if (funct3 == 4U) { // c.jr / c.mv / c.ebreak / c.jalr / c.add
            const uint32_t bit12 = (h >> 12) & 1U;
            if (bit12 == 0U) {
                if (rs2 == 0U) {
                    if (rd == 0U) {
                        return false;
                    }
                    if (rd == 1U) {
                        kstrcpy(insn->mnemonic, "ret");
                        insn->is_ret = true;
                    } else {
                        kstrcpy(insn->mnemonic, "c.jr");
                        ksnprintf(insn->operands, sizeof(insn->operands), "%s", kRvRegAbi[rd]);
                        insn->is_branch = true;
                    }
                    return true;
                }
                if (rd == 0U) {
                    kstrcpy(insn->mnemonic, "c.nop");
                    return true;
                }
                kstrcpy(insn->mnemonic, "c.mv");
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                          kRvRegAbi[rd], kRvRegAbi[rs2]);
                return true;
            } else {
                if (rd == 0U && rs2 == 0U) {
                    kstrcpy(insn->mnemonic, "c.ebreak");
                    insn->is_trap_or_priv = true;
                    return true;
                }
                if (rd != 0U && rs2 == 0U) {
                    kstrcpy(insn->mnemonic, "c.jalr");
                    ksnprintf(insn->operands, sizeof(insn->operands), "%s", kRvRegAbi[rd]);
                    insn->is_call = true;
                    return true;
                }
                if (rd != 0U && rs2 != 0U) {
                    kstrcpy(insn->mnemonic, "c.add");
                    ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                              kRvRegAbi[rd], kRvRegAbi[rs2]);
                    return true;
                }
                return false;
            }
        }
        if (funct3 == 6U) { // c.swsp
            const uint32_t uimm = (((h >> 7) & 3U) << 6) |
                                  (((h >> 9) & 0xFU) << 2);
            kstrcpy(insn->mnemonic, "c.swsp");
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %u(sp)",
                      kRvRegAbi[rs2], (unsigned)uimm);
            return true;
        }
        if (funct3 == 7U) { // c.sdsp (RV64C)
            const uint32_t uimm = (((h >> 7) & 7U) << 6) |
                                  (((h >> 10) & 7U) << 3);
            kstrcpy(insn->mnemonic, "c.sdsp");
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %u(sp)",
                      kRvRegAbi[rs2], (unsigned)uimm);
            return true;
        }
    }

    return false;
}

bool decode_riscv64_rv32(uint32_t w, uint64_t vaddr, nexus_insn_t *insn) {
    const uint32_t opcode = w & 0x7FU;
    const uint32_t rd     = (w >> 7) & 0x1FU;
    const uint32_t funct3 = (w >> 12) & 0x7U;
    const uint32_t rs1    = (w >> 15) & 0x1FU;
    const uint32_t rs2    = (w >> 20) & 0x1FU;
    const uint32_t funct7 = (w >> 25) & 0x7FU;

    const int64_t imm_i = sign_ext64(w >> 20, 12);
    const int64_t imm_s = sign_ext64(((w >> 25) << 5) | rd, 12);
    const int64_t imm_u = (int64_t)(int32_t)(w & 0xFFFFF000U);

    switch (opcode) {
        case 0x37U: { // LUI
            kstrcpy(insn->mnemonic, "lui");
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, 0x%x",
                      kRvRegAbi[rd], (unsigned)(w >> 12));
            return true;
        }

        case 0x17U: { // AUIPC
            const uint64_t target = (uint64_t)((int64_t)vaddr + imm_u);
            kstrcpy(insn->mnemonic, "auipc");
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, 0x%x",
                      kRvRegAbi[rd], (unsigned)(w >> 12));
            insn->has_target  = true;
            insn->target_addr = target;
            return true;
        }

        case 0x6FU: { // JAL
            const uint32_t u_j = (((w >> 31) & 1U) << 20)   |
                                 (((w >> 12) & 0xFFU) << 12) |
                                 (((w >> 20) & 1U) << 11)   |
                                 (((w >> 21) & 0x3FFU) << 1);
            const uint64_t target = (uint64_t)((int64_t)vaddr + sign_ext64(u_j, 21));
            if (rd == 0U) {
                kstrcpy(insn->mnemonic, "j");
                ksnprintf(insn->operands, sizeof(insn->operands), "0x%llx", (unsigned long long)target);
                insn->is_branch = true;
            } else {
                kstrcpy(insn->mnemonic, "jal");
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, 0x%llx",
                          kRvRegAbi[rd], (unsigned long long)target);
                insn->is_call = true;
            }
            insn->has_target  = true;
            insn->target_addr = target;
            return true;
        }

        case 0x67U: { // JALR
            if (funct3 != 0U) {
                return false;
            }
            if (rd == 0U && rs1 == 1U && imm_i == 0) {
                kstrcpy(insn->mnemonic, "ret");
                insn->is_ret = true;
                return true;
            }
            if (rd == 0U && imm_i == 0) {
                kstrcpy(insn->mnemonic, "jr");
                ksnprintf(insn->operands, sizeof(insn->operands), "%s", kRvRegAbi[rs1]);
                insn->is_branch = true;
                return true;
            }
            kstrcpy(insn->mnemonic, "jalr");
            if (rd == 1U && imm_i == 0) {
                ksnprintf(insn->operands, sizeof(insn->operands), "%s", kRvRegAbi[rs1]);
            } else {
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %lld(%s)",
                          kRvRegAbi[rd], (long long)imm_i, kRvRegAbi[rs1]);
            }
            if (rd == 0U) {
                insn->is_branch = true;
            } else {
                insn->is_call = true;
            }
            return true;
        }

        case 0x63U: { // Branches
            const char *mnem = nullptr;
            if (funct3 == 0U)      mnem = "beq";
            else if (funct3 == 1U) mnem = "bne";
            else if (funct3 == 4U) mnem = "blt";
            else if (funct3 == 5U) mnem = "bge";
            else if (funct3 == 6U) mnem = "bltu";
            else if (funct3 == 7U) mnem = "bgeu";
            if (mnem == nullptr) {
                return false;
            }

            const uint32_t u_b = (((w >> 31) & 1U) << 12)   |
                                 (((w >> 7) & 1U) << 11)    |
                                 (((w >> 25) & 0x3FU) << 5) |
                                 (((w >> 8) & 0xFU) << 1);
            const uint64_t target = (uint64_t)((int64_t)vaddr + sign_ext64(u_b, 13));

            if (rs2 == 0U && (funct3 == 0U || funct3 == 1U)) {
                kstrcpy(insn->mnemonic, (funct3 == 0U) ? "beqz" : "bnez");
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, 0x%llx",
                          kRvRegAbi[rs1], (unsigned long long)target);
            } else {
                kstrcpy(insn->mnemonic, mnem);
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, 0x%llx",
                          kRvRegAbi[rs1], kRvRegAbi[rs2], (unsigned long long)target);
            }
            insn->is_branch      = true;
            insn->is_cond_branch = true;
            insn->has_target     = true;
            insn->target_addr    = target;
            return true;
        }

        case 0x03U: { // Loads
            static const char *const kRvLoads[8] = {
                "lb", "lh", "lw", "ld", "lbu", "lhu", "lwu", nullptr
            };
            if (kRvLoads[funct3] == nullptr) {
                return false;
            }
            kstrcpy(insn->mnemonic, kRvLoads[funct3]);
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %lld(%s)",
                      kRvRegAbi[rd], (long long)imm_i, kRvRegAbi[rs1]);
            return true;
        }

        case 0x23U: { // Stores
            static const char *const kRvStores[8] = {
                "sb", "sh", "sw", "sd", nullptr, nullptr, nullptr, nullptr
            };
            if (kRvStores[funct3] == nullptr) {
                return false;
            }
            kstrcpy(insn->mnemonic, kRvStores[funct3]);
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %lld(%s)",
                      kRvRegAbi[rs2], (long long)imm_s, kRvRegAbi[rs1]);
            return true;
        }

        case 0x13U: { // OP-IMM
            if (funct3 == 0U) {
                if (rd == 0U && rs1 == 0U && imm_i == 0) {
                    kstrcpy(insn->mnemonic, "nop");
                } else if (rs1 == 0U) {
                    kstrcpy(insn->mnemonic, "li");
                    ksnprintf(insn->operands, sizeof(insn->operands), "%s, %lld",
                              kRvRegAbi[rd], (long long)imm_i);
                } else if (imm_i == 0) {
                    kstrcpy(insn->mnemonic, "mv");
                    ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                              kRvRegAbi[rd], kRvRegAbi[rs1]);
                } else {
                    kstrcpy(insn->mnemonic, "addi");
                    ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, %lld",
                              kRvRegAbi[rd], kRvRegAbi[rs1], (long long)imm_i);
                }
                return true;
            }
            if (funct3 == 1U) {
                const uint32_t funct6 = w >> 26;
                const uint32_t shamt  = (w >> 20) & 0x3FU;
                if (funct6 != 0x00U) {
                    return false;
                }
                kstrcpy(insn->mnemonic, "slli");
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, %u",
                          kRvRegAbi[rd], kRvRegAbi[rs1], (unsigned)shamt);
                return true;
            }
            if (funct3 == 5U) {
                const uint32_t funct6 = w >> 26;
                const uint32_t shamt  = (w >> 20) & 0x3FU;
                if (funct6 != 0x00U && funct6 != 0x10U) {
                    return false;
                }
                kstrcpy(insn->mnemonic, (funct6 == 0x10U) ? "srai" : "srli");
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, %u",
                          kRvRegAbi[rd], kRvRegAbi[rs1], (unsigned)shamt);
                return true;
            }

            static const char *const kOpImm[8] = {
                nullptr, nullptr, "slti", "sltiu", "xori", nullptr, "ori", "andi"
            };
            kstrcpy(insn->mnemonic, kOpImm[funct3]);
            if ((funct3 == 4U || funct3 == 6U || funct3 == 7U) && imm_i >= 10) {
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, 0x%llx",
                          kRvRegAbi[rd], kRvRegAbi[rs1], (unsigned long long)(uint64_t)imm_i);
            } else {
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, %lld",
                          kRvRegAbi[rd], kRvRegAbi[rs1], (long long)imm_i);
            }
            return true;
        }

        case 0x1BU: { // OP-IMM-32
            if (funct3 == 0U) {
                kstrcpy(insn->mnemonic, "addiw");
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, %lld",
                          kRvRegAbi[rd], kRvRegAbi[rs1], (long long)imm_i);
                return true;
            }
            if (funct3 == 1U && funct7 == 0x00U) {
                kstrcpy(insn->mnemonic, "slliw");
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, %u",
                          kRvRegAbi[rd], kRvRegAbi[rs1], (unsigned)rs2);
                return true;
            }
            if (funct3 == 5U && (funct7 == 0x00U || funct7 == 0x20U)) {
                kstrcpy(insn->mnemonic, (funct7 == 0x20U) ? "sraiw" : "srliw");
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, %u",
                          kRvRegAbi[rd], kRvRegAbi[rs1], (unsigned)rs2);
                return true;
            }
            return false;
        }

        case 0x33U: { // OP (RV64I + RV64M)
            const char *mnem = nullptr;
            if (funct7 == 0x00U) {
                static const char *const kOpBase[8] = {
                    "add", "sll", "slt", "sltu", "xor", "srl", "or", "and"
                };
                mnem = kOpBase[funct3];
            } else if (funct7 == 0x20U) {
                if (funct3 == 0U)      mnem = "sub";
                else if (funct3 == 5U) mnem = "sra";
            } else if (funct7 == 0x01U) {
                static const char *const kOpMul[8] = {
                    "mul", "mulh", "mulhsu", "mulhu", "div", "divu", "rem", "remu"
                };
                mnem = kOpMul[funct3];
            }
            if (mnem == nullptr) {
                return false;
            }
            kstrcpy(insn->mnemonic, mnem);
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, %s",
                      kRvRegAbi[rd], kRvRegAbi[rs1], kRvRegAbi[rs2]);
            return true;
        }

        case 0x3BU: { // OP-32 (RV64I + RV64M)
            const char *mnem = nullptr;
            if (funct7 == 0x00U) {
                if (funct3 == 0U)      mnem = "addw";
                else if (funct3 == 1U) mnem = "sllw";
                else if (funct3 == 5U) mnem = "srlw";
            } else if (funct7 == 0x20U) {
                if (funct3 == 0U)      mnem = "subw";
                else if (funct3 == 5U) mnem = "sraw";
            } else if (funct7 == 0x01U) {
                if (funct3 == 0U)      mnem = "mulw";
                else if (funct3 == 4U) mnem = "divw";
                else if (funct3 == 5U) mnem = "divuw";
                else if (funct3 == 6U) mnem = "remw";
                else if (funct3 == 7U) mnem = "remuw";
            }
            if (mnem == nullptr) {
                return false;
            }
            kstrcpy(insn->mnemonic, mnem);
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, %s",
                      kRvRegAbi[rd], kRvRegAbi[rs1], kRvRegAbi[rs2]);
            return true;
        }

        case 0x2FU: { // AMO (RV64A)
            if (funct3 != 2U && funct3 != 3U) {
                return false;
            }
            const char *suf    = (funct3 == 3U) ? ".d" : ".w";
            const uint32_t f5  = funct7 >> 2;
            const char *amo_op = nullptr;
            bool has_rs2 = true;
            switch (f5) {
                case 0x02U: amo_op = "lr";      has_rs2 = false; break;
                case 0x03U: amo_op = "sc";      break;
                case 0x01U: amo_op = "amoswap"; break;
                case 0x00U: amo_op = "amoadd";  break;
                case 0x04U: amo_op = "amoxor";  break;
                case 0x0CU: amo_op = "amoand";  break;
                case 0x08U: amo_op = "amoor";   break;
                default: return false;
            }
            ksnprintf(insn->mnemonic, sizeof(insn->mnemonic), "%s%s", amo_op, suf);
            if (!has_rs2) {
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, (%s)",
                          kRvRegAbi[rd], kRvRegAbi[rs1]);
            } else {
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, (%s)",
                          kRvRegAbi[rd], kRvRegAbi[rs2], kRvRegAbi[rs1]);
            }
            return true;
        }

        case 0x0FU: { // FENCE / FENCE.I
            if (funct3 == 0U) {
                kstrcpy(insn->mnemonic, "fence");
                return true;
            }
            if (funct3 == 1U) {
                kstrcpy(insn->mnemonic, "fence.i");
                return true;
            }
            return false;
        }

        case 0x73U: { // SYSTEM
            if (funct3 == 0U) {
                const uint32_t sys_imm = w >> 20;
                if (rd == 0U && rs1 == 0U) {
                    if (sys_imm == 0x000U) {
                        kstrcpy(insn->mnemonic, "ecall");
                        insn->is_trap_or_priv = true;
                        return true;
                    }
                    if (sys_imm == 0x001U) {
                        kstrcpy(insn->mnemonic, "ebreak");
                        insn->is_trap_or_priv = true;
                        return true;
                    }
                    if (sys_imm == 0x102U || sys_imm == 0x302U) {
                        kstrcpy(insn->mnemonic, (sys_imm == 0x302U) ? "mret" : "sret");
                        insn->is_ret          = true;
                        insn->is_trap_or_priv = true;
                        return true;
                    }
                    if (sys_imm == 0x105U) {
                        kstrcpy(insn->mnemonic, "wfi");
                        insn->is_trap_or_priv = true;
                        return true;
                    }
                }
                return false;
            }

            static const char *const kCsrOps[8] = {
                nullptr, "csrrw", "csrrs", "csrrc", nullptr, "csrrwi", "csrrsi", "csrrci"
            };
            if (kCsrOps[funct3] != nullptr) {
                const uint32_t csr = w >> 20;
                kstrcpy(insn->mnemonic, kCsrOps[funct3]);
                if (funct3 >= 5U) {
                    ksnprintf(insn->operands, sizeof(insn->operands), "%s, 0x%x, %u",
                              kRvRegAbi[rd], (unsigned)csr, (unsigned)rs1);
                } else {
                    ksnprintf(insn->operands, sizeof(insn->operands), "%s, 0x%x, %s",
                              kRvRegAbi[rd], (unsigned)csr, kRvRegAbi[rs1]);
                }
                insn->is_trap_or_priv = true;
                return true;
            }
            return false;
        }

        default:
            return false;
    }
}

} // namespace

EXTERN_C_BEGIN

const char *cross_arch_name(uint16_t e_machine, bool is_pe64) {
    if (is_pe64) {
        return "PE32+/WIN64";
    }
    if (e_machine == NEXUS_EM_AARCH64) {
        return "ARM64";
    }
    if (e_machine == NEXUS_EM_RISCV) {
        return "RISCV64";
    }
    if (e_machine == NEXUS_EM_X86_64) {
        return "X86_64";
    }
    return "UNKNOWN";
}

bool cross_arch_is_native_x86_64(void) {
    return !g_target.loaded || g_target.is_pe64 || g_target.elf_machine == NEXUS_EM_X86_64;
}

int cross_disasm_arm64(const uint8_t *buf, size_t avail, uint64_t vaddr, nexus_insn_t *out_insn) {
    nexus_insn_t  local_insn;
    nexus_insn_t *insn = out_insn ? out_insn : &local_insn;
    kmemset(insn, 0, sizeof(*insn));

    if (!buf || avail == 0) {
        return 0;
    }
    if (avail < 4U) {
        return emit_fallback_db(buf, vaddr, insn);
    }

    const uint32_t w = (uint32_t)buf[0] |
                       ((uint32_t)buf[1] << 8) |
                       ((uint32_t)buf[2] << 16) |
                       ((uint32_t)buf[3] << 24);

    insn->addr     = vaddr;
    insn->len      = 4;
    insn->bytes[0] = buf[0];
    insn->bytes[1] = buf[1];
    insn->bytes[2] = buf[2];
    insn->bytes[3] = buf[3];

    if (!decode_arm64_word(w, vaddr, insn)) {
        kstrcpy(insn->mnemonic, ".word");
        ksnprintf(insn->operands, sizeof(insn->operands), "0x%08x", (unsigned)w);
    }
    return 4;
}

int cross_disasm_riscv64(const uint8_t *buf, size_t avail, uint64_t vaddr, nexus_insn_t *out_insn) {
    nexus_insn_t  local_insn;
    nexus_insn_t *insn = out_insn ? out_insn : &local_insn;
    kmemset(insn, 0, sizeof(*insn));

    if (!buf || avail == 0) {
        return 0;
    }
    if (avail < 2U) {
        return emit_fallback_db(buf, vaddr, insn);
    }

    // 16-bit Compressed RVC instruction when lowest 2 bits != 0b11
    if ((buf[0] & 3U) != 3U) {
        const uint16_t h = (uint16_t)buf[0] | ((uint16_t)buf[1] << 8);
        insn->addr     = vaddr;
        insn->len      = 2;
        insn->bytes[0] = buf[0];
        insn->bytes[1] = buf[1];

        if (!decode_riscv64_rvc(h, vaddr, insn)) {
            kstrcpy(insn->mnemonic, ".half");
            ksnprintf(insn->operands, sizeof(insn->operands), "0x%04x", (unsigned)h);
        }
        return 2;
    }

    // 32-bit RV64IM/A/Zicsr instruction
    if (avail < 4U) {
        return emit_fallback_db(buf, vaddr, insn);
    }

    const uint32_t w = (uint32_t)buf[0] |
                       ((uint32_t)buf[1] << 8) |
                       ((uint32_t)buf[2] << 16) |
                       ((uint32_t)buf[3] << 24);

    insn->addr     = vaddr;
    insn->len      = 4;
    insn->bytes[0] = buf[0];
    insn->bytes[1] = buf[1];
    insn->bytes[2] = buf[2];
    insn->bytes[3] = buf[3];

    if (!decode_riscv64_rv32(w, vaddr, insn)) {
        kstrcpy(insn->mnemonic, ".word");
        ksnprintf(insn->operands, sizeof(insn->operands), "0x%08x", (unsigned)w);
    }
    return 4;
}

EXTERN_C_END
