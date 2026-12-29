#include "re_core.h"
#include "cross_arch.h"
#include "klibc.h"

// ============================================================================
// x86_64 Table & Structural Decoder (Intel Syntax, 64-bit Long Mode)
// ============================================================================

static const char *const kReg64[16] = {
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15"
};

static const char *const kReg32[16] = {
    "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
    "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"
};

static const char *const kReg16[16] = {
    "ax",  "cx",  "dx",  "bx",  "sp",  "bp",  "si",  "di",
    "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w"
};

static const char *const kReg8Rex[16] = {
    "al",  "cl",  "dl",  "bl",  "spl", "bpl", "sil", "dil",
    "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b"
};

static const char *const kReg8Legacy[8] = {
    "al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"
};

static const char *const kAluNames[8] = {
    "add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"
};

static const char *const kShiftNames[8] = {
    "rol", "ror", "rcl", "rcr", "shl", "shr", "sal", "sar"
};

static const char *const kCondSuffix[16] = {
    "o", "no", "b", "ae", "e", "ne", "be", "a",
    "s", "ns", "p", "np", "l", "ge", "le", "g"
};

static const char *const kSegRegs[8] = {
    "es", "cs", "ss", "ds", "fs", "gs", "seg6", "seg7"
};

static const char *const kXmmRegs[16] = {
    "xmm0",  "xmm1",  "xmm2",  "xmm3",  "xmm4",  "xmm5",  "xmm6",  "xmm7",
    "xmm8",  "xmm9",  "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15"
};

typedef struct {
    const uint8_t *buf;
    size_t         avail;
    size_t         pos;
    uint64_t       vaddr;

    bool           pfx_66;
    bool           pfx_67;
    bool           pfx_lock;
    bool           pfx_f2;
    bool           pfx_f3;
    const char    *seg_pfx;

    bool           has_rex;
    uint8_t        rex_w;
    uint8_t        rex_r;
    uint8_t        rex_x;
    uint8_t        rex_b;
} disasm_ctx_t;

typedef struct {
    bool    is_reg;
    uint8_t mod;
    uint8_t reg;        // 0..15 (includes REX.R)
    uint8_t subop;      // 0..7  (raw ModR/M reg field without REX.R)
    uint8_t rm;         // 0..15 (includes REX.B)

    bool    is_rip_rel;
    bool    has_base;
    uint8_t base_reg;
    bool    has_index;
    uint8_t index_reg;
    uint8_t scale;
    bool    has_disp;
    int32_t disp;
} modrm_info_t;

static const char *reg_name(uint8_t idx, int size_bytes, bool has_rex) {
    idx &= 15U;
    switch (size_bytes) {
        case 8: return kReg64[idx];
        case 4: return kReg32[idx];
        case 2: return kReg16[idx];
        case 1:
        default:
            return has_rex ? kReg8Rex[idx] : kReg8Legacy[idx & 7U];
    }
}

static const char *size_ptr_prefix(int size_bytes) {
    switch (size_bytes) {
        case 1:  return "byte ptr ";
        case 2:  return "word ptr ";
        case 4:  return "dword ptr ";
        case 8:  return "qword ptr ";
        case 16: return "xmmword ptr ";
        default: return "";
    }
}

static bool read_u8(disasm_ctx_t *ctx, uint8_t *out) {
    if (ctx->pos >= ctx->avail) return false;
    *out = ctx->buf[ctx->pos++];
    return true;
}

static bool read_u16(disasm_ctx_t *ctx, uint16_t *out) {
    if (ctx->pos + 2 > ctx->avail) return false;
    uint16_t v = (uint16_t)ctx->buf[ctx->pos] |
                 ((uint16_t)ctx->buf[ctx->pos + 1] << 8);
    ctx->pos += 2;
    *out = v;
    return true;
}

static bool read_u32(disasm_ctx_t *ctx, uint32_t *out) {
    if (ctx->pos + 4 > ctx->avail) return false;
    uint32_t v = (uint32_t)ctx->buf[ctx->pos] |
                 ((uint32_t)ctx->buf[ctx->pos + 1] << 8) |
                 ((uint32_t)ctx->buf[ctx->pos + 2] << 16) |
                 ((uint32_t)ctx->buf[ctx->pos + 3] << 24);
    ctx->pos += 4;
    *out = v;
    return true;
}

static bool read_u64(disasm_ctx_t *ctx, uint64_t *out) {
    uint32_t lo = 0, hi = 0;
    if (!read_u32(ctx, &lo)) return false;
    if (!read_u32(ctx, &hi)) return false;
    *out = (uint64_t)lo | ((uint64_t)hi << 32);
    return true;
}

static bool decode_modrm(disasm_ctx_t *ctx, modrm_info_t *m) {
    kmemset(m, 0, sizeof(*m));
    uint8_t modrm = 0;
    if (!read_u8(ctx, &modrm)) return false;

    uint8_t mod    = (modrm >> 6) & 3U;
    uint8_t subop  = (modrm >> 3) & 7U;
    uint8_t rm_low = modrm & 7U;

    m->mod   = mod;
    m->subop = subop;
    m->reg   = subop | (uint8_t)(ctx->rex_r << 3);
    m->rm    = rm_low | (uint8_t)(ctx->rex_b << 3);

    if (mod == 3U) {
        m->is_reg = true;
        return true;
    }

    if (rm_low == 4U) {
        // SIB byte follows
        uint8_t sib = 0;
        if (!read_u8(ctx, &sib)) return false;

        uint8_t scale_bits = (sib >> 6) & 3U;
        uint8_t idx_low    = (sib >> 3) & 7U;
        uint8_t base_low   = sib & 7U;

        uint8_t idx_reg  = idx_low | (uint8_t)(ctx->rex_x << 3);
        uint8_t base_reg = base_low | (uint8_t)(ctx->rex_b << 3);

        m->scale = (uint8_t)(1U << scale_bits);
        if (idx_reg != 4U) { // RSP (4) cannot be an index register; R12 (12) can
            m->has_index = true;
            m->index_reg = idx_reg;
        }

        if (mod == 0U && base_low == 5U) {
            // No base register + disp32
            uint32_t d32 = 0;
            if (!read_u32(ctx, &d32)) return false;
            m->has_base = false;
            m->has_disp = true;
            m->disp     = (int32_t)d32;
        } else {
            m->has_base = true;
            m->base_reg = base_reg;
            if (mod == 1U) {
                uint8_t d8 = 0;
                if (!read_u8(ctx, &d8)) return false;
                m->has_disp = true;
                m->disp     = (int32_t)(int8_t)d8;
            } else if (mod == 2U) {
                uint32_t d32 = 0;
                if (!read_u32(ctx, &d32)) return false;
                m->has_disp = true;
                m->disp     = (int32_t)d32;
            }
        }
        return true;
    }

    if (mod == 0U && rm_low == 5U) {
        // [rip + disp32] in 64-bit mode (independent of REX.B)
        uint32_t d32 = 0;
        if (!read_u32(ctx, &d32)) return false;
        m->is_rip_rel = true;
        m->has_disp   = true;
        m->disp       = (int32_t)d32;
        return true;
    }

    m->has_base = true;
    m->base_reg = m->rm;
    if (mod == 1U) {
        uint8_t d8 = 0;
        if (!read_u8(ctx, &d8)) return false;
        m->has_disp = true;
        m->disp     = (int32_t)(int8_t)d8;
    } else if (mod == 2U) {
        uint32_t d32 = 0;
        if (!read_u32(ctx, &d32)) return false;
        m->has_disp = true;
        m->disp     = (int32_t)d32;
    }
    return true;
}

// Formats r/m operand AFTER total instruction length `ctx->pos` is finalized so RIP-relative
// target resolution (`vaddr + insn_len + disp32`) is always exact.
static void format_rm_operand(const disasm_ctx_t *ctx,
                              const modrm_info_t *m,
                              int op_size,
                              bool show_mem_size,
                              char *out_str,
                              size_t out_cap,
                              nexus_insn_t *insn,
                              bool *out_rip_used) {
    if (out_rip_used) *out_rip_used = false;

    if (m->is_reg) {
        ksnprintf(out_str, out_cap, "%s", reg_name(m->rm, op_size, ctx->has_rex));
        return;
    }

    const char *sz_pfx  = (show_mem_size || ctx->seg_pfx != nullptr) ? size_ptr_prefix(op_size) : "";
    const char *seg_pfx = ctx->seg_pfx ? ctx->seg_pfx : "";
    int addr_sz         = ctx->pfx_67 ? 4 : 8;

    if (m->is_rip_rel) {
        uint64_t rip_base = ctx->vaddr + (uint64_t)ctx->pos;
        uint64_t target   = (uint64_t)((int64_t)rip_base + (int64_t)m->disp);
        if (ctx->pfx_67) {
            target &= 0xFFFFFFFFULL;
        }
        insn->has_target  = true;
        insn->target_addr = target;
        if (out_rip_used) *out_rip_used = true;

        const char *rip_reg = ctx->pfx_67 ? "eip" : "rip";
        if (m->disp >= 0) {
            ksnprintf(out_str, out_cap, "%s%s[%s + 0x%x]",
                      sz_pfx, seg_pfx, rip_reg, (uint32_t)m->disp);
        } else {
            uint32_t mag = (uint32_t)(-(int64_t)m->disp);
            ksnprintf(out_str, out_cap, "%s%s[%s - 0x%x]",
                      sz_pfx, seg_pfx, rip_reg, mag);
        }
        return;
    }

    char inner[40];
    inner[0] = '\0';
    bool has_term = false;

    if (m->has_base) {
        ksnprintf(inner, sizeof(inner), "%s", reg_name(m->base_reg, addr_sz, true));
        has_term = true;
    }

    if (m->has_index) {
        char idx_part[20];
        if (m->scale > 1) {
            ksnprintf(idx_part, sizeof(idx_part), "%s*%u",
                      reg_name(m->index_reg, addr_sz, true), (unsigned)m->scale);
        } else {
            ksnprintf(idx_part, sizeof(idx_part), "%s",
                      reg_name(m->index_reg, addr_sz, true));
        }

        if (has_term) {
            char combined[40];
            ksnprintf(combined, sizeof(combined), "%s + %s", inner, idx_part);
            kstrncpy(inner, combined, sizeof(inner) - 1);
            inner[sizeof(inner) - 1] = '\0';
        } else {
            kstrncpy(inner, idx_part, sizeof(inner) - 1);
            inner[sizeof(inner) - 1] = '\0';
            has_term = true;
        }
    }

    if (!has_term) {
        // Absolute disp32 addressing [0x...] (with signed TLS offset formatting for fs:/gs:)
        if (ctx->seg_pfx != nullptr && m->disp < 0) {
            uint32_t mag = (uint32_t)(-(int64_t)m->disp);
            ksnprintf(inner, sizeof(inner), "-0x%x", mag);
        } else {
            uint64_t abs_addr = (uint64_t)(int64_t)m->disp;
            if (ctx->pfx_67) abs_addr &= 0xFFFFFFFFULL;
            ksnprintf(inner, sizeof(inner), "0x%llx", (unsigned long long)abs_addr);
        }
    } else if (m->has_disp && m->disp != 0) {
        char combined[40];
        if (m->disp > 0) {
            ksnprintf(combined, sizeof(combined), "%s + 0x%x", inner, (uint32_t)m->disp);
        } else {
            uint32_t mag = (uint32_t)(-(int64_t)m->disp);
            ksnprintf(combined, sizeof(combined), "%s - 0x%x", inner, mag);
        }
        kstrncpy(inner, combined, sizeof(inner) - 1);
        inner[sizeof(inner) - 1] = '\0';
    }

    ksnprintf(out_str, out_cap, "%s%s[%s]", sz_pfx, seg_pfx, inner);
}

static void format_xmm_rm_operand(const disasm_ctx_t *ctx,
                                  const modrm_info_t *m,
                                  int mem_bytes,
                                  char *out_str,
                                  size_t out_cap,
                                  nexus_insn_t *insn,
                                  bool *out_rip_used) {
    if (m->is_reg) {
        if (out_rip_used) *out_rip_used = false;
        ksnprintf(out_str, out_cap, "%s", kXmmRegs[m->rm & 15U]);
        return;
    }
    format_rm_operand(ctx, m, mem_bytes, true, out_str, out_cap, insn, out_rip_used);
}

static void append_rip_comment(nexus_insn_t *insn) {
    if (!insn->has_target) return;
    char suffix[24];
    ksnprintf(suffix, sizeof(suffix), " ; 0x%llx", (unsigned long long)insn->target_addr);
    size_t cur_len = kstrlen(insn->operands);
    size_t suf_len = kstrlen(suffix);
    if (cur_len + suf_len < sizeof(insn->operands)) {
        kmemcpy(insn->operands + cur_len, suffix, suf_len + 1);
    } else {
        // Compact fallback without spaces around ';' if operands are already long
        ksnprintf(suffix, sizeof(suffix), ";0x%llx", (unsigned long long)insn->target_addr);
        suf_len = kstrlen(suffix);
        if (cur_len + suf_len < sizeof(insn->operands)) {
            kmemcpy(insn->operands + cur_len, suffix, suf_len + 1);
        }
    }
}

static void set_mnemonic_with_lock(nexus_insn_t *insn, bool lock, bool is_mem, const char *mnem) {
    if (lock && is_mem) {
        ksnprintf(insn->mnemonic, sizeof(insn->mnemonic), "lock %s", mnem);
    } else {
        ksnprintf(insn->mnemonic, sizeof(insn->mnemonic), "%s", mnem);
    }
}

static int fallback_db(const uint8_t *buf, uint64_t vaddr, nexus_insn_t *insn) {
    kmemset(insn, 0, sizeof(*insn));
    insn->addr     = vaddr;
    insn->len      = 1;
    insn->bytes[0] = buf[0];
    kstrcpy(insn->mnemonic, "db");
    ksnprintf(insn->operands, sizeof(insn->operands), "0x%02x", (unsigned)buf[0]);
    return 1;
}

static int finalize_insn(const disasm_ctx_t *ctx, nexus_insn_t *insn) {
    if (ctx->pos == 0 || ctx->pos > 15 || ctx->pos > ctx->avail) {
        return fallback_db(ctx->buf, ctx->vaddr, insn);
    }
    insn->addr = ctx->vaddr;
    insn->len  = (uint8_t)ctx->pos;
    for (size_t i = 0; i < ctx->pos; i++) {
        insn->bytes[i] = ctx->buf[i];
    }
    return (int)ctx->pos;
}

static void format_simm8(char *buf, size_t cap, int8_t val) {
    if (val >= 0) {
        ksnprintf(buf, cap, "0x%x", (unsigned)(uint8_t)val);
    } else {
        ksnprintf(buf, cap, "-0x%x", (unsigned)(uint32_t)(-(int32_t)val));
    }
}

static void format_imm_op(char *buf, size_t cap, uint64_t imm, int op_size, bool sign_ext32) {
    if (op_size == 1) {
        ksnprintf(buf, cap, "0x%x", (unsigned)(imm & 0xFFU));
    } else if (op_size == 2) {
        ksnprintf(buf, cap, "0x%x", (unsigned)(imm & 0xFFFFU));
    } else if (op_size == 8 && sign_ext32) {
        int32_t s = (int32_t)(uint32_t)imm;
        if (s < 0 && s >= -0x10000) {
            ksnprintf(buf, cap, "-0x%x", (unsigned)(uint32_t)(-(int64_t)s));
        } else {
            ksnprintf(buf, cap, "0x%llx", (unsigned long long)(uint64_t)(int64_t)s);
        }
    } else if (op_size == 4) {
        ksnprintf(buf, cap, "0x%x", (unsigned)(uint32_t)imm);
    } else {
        ksnprintf(buf, cap, "0x%llx", (unsigned long long)imm);
    }
}

static const char *lookup_sse2_66_binop(uint8_t op2) {
    switch (op2) {
        case 0x60U: return "punpcklbw";
        case 0x61U: return "punpcklwd";
        case 0x62U: return "punpckldq";
        case 0x63U: return "packsswb";
        case 0x64U: return "pcmpgtb";
        case 0x65U: return "pcmpgtw";
        case 0x66U: return "pcmpgtd";
        case 0x67U: return "packuswb";
        case 0x68U: return "punpckhbw";
        case 0x69U: return "punpckhwd";
        case 0x6AU: return "punpckhdq";
        case 0x6BU: return "packssdw";
        case 0x6CU: return "punpcklqdq";
        case 0x6DU: return "punpckhqdq";
        case 0x74U: return "pcmpeqb";
        case 0x75U: return "pcmpeqw";
        case 0x76U: return "pcmpeqd";
        case 0xD1U: return "psrlw";
        case 0xD2U: return "psrld";
        case 0xD3U: return "psrlq";
        case 0xD4U: return "paddq";
        case 0xD5U: return "pmullw";
        case 0xD8U: return "psubusb";
        case 0xD9U: return "psubusw";
        case 0xDAU: return "pminub";
        case 0xDBU: return "pand";
        case 0xDCU: return "paddusb";
        case 0xDDU: return "paddusw";
        case 0xDEU: return "pmaxub";
        case 0xDFU: return "pandn";
        case 0xE0U: return "pavgb";
        case 0xE1U: return "psraw";
        case 0xE2U: return "psrad";
        case 0xE3U: return "pavgw";
        case 0xE4U: return "pmulhuw";
        case 0xE5U: return "pmulhw";
        case 0xE8U: return "psubsb";
        case 0xE9U: return "psubsw";
        case 0xEAU: return "pminsw";
        case 0xEBU: return "por";
        case 0xECU: return "paddsb";
        case 0xEDU: return "paddsw";
        case 0xEEU: return "pmaxsw";
        case 0xEFU: return "pxor";
        case 0xF1U: return "psllw";
        case 0xF2U: return "pslld";
        case 0xF3U: return "psllq";
        case 0xF4U: return "pmuludq";
        case 0xF5U: return "pmaddwd";
        case 0xF6U: return "psadbw";
        case 0xF8U: return "psubb";
        case 0xF9U: return "psubw";
        case 0xFAU: return "psubd";
        case 0xFBU: return "psubq";
        case 0xFCU: return "paddb";
        case 0xFDU: return "paddw";
        case 0xFEU: return "paddd";
        default:    return nullptr;
    }
}

static bool decode_three_byte_0f38(disasm_ctx_t *ctx, nexus_insn_t *insn) {
    uint8_t op3 = 0;
    if (!read_u8(ctx, &op3)) return false;

    if (ctx->pfx_66 && !ctx->pfx_f2 && !ctx->pfx_f3) {
        const char *mn   = nullptr;
        int         msz  = 16;
        switch (op3) {
            case 0x00U: mn = "pshufb";   break;
            case 0x08U: mn = "psignb";   break;
            case 0x09U: mn = "psignw";   break;
            case 0x0AU: mn = "psignd";   break;
            case 0x17U: mn = "ptest";    break;
            case 0x1CU: mn = "pabsb";    break;
            case 0x1DU: mn = "pabsw";    break;
            case 0x1EU: mn = "pabsd";    break;
            case 0x20U: mn = "pmovsxbw"; msz = 8; break;
            case 0x21U: mn = "pmovsxbd"; msz = 4; break;
            case 0x22U: mn = "pmovsxbq"; msz = 2; break;
            case 0x23U: mn = "pmovsxwd"; msz = 8; break;
            case 0x24U: mn = "pmovsxwq"; msz = 4; break;
            case 0x25U: mn = "pmovsxdq"; msz = 8; break;
            case 0x28U: mn = "pmuldq";   break;
            case 0x29U: mn = "pcmpeqq";  break;
            case 0x30U: mn = "pmovzxbw"; msz = 8; break;
            case 0x31U: mn = "pmovzxbd"; msz = 4; break;
            case 0x32U: mn = "pmovzxbq"; msz = 2; break;
            case 0x33U: mn = "pmovzxwd"; msz = 8; break;
            case 0x34U: mn = "pmovzxwq"; msz = 4; break;
            case 0x35U: mn = "pmovzxdq"; msz = 8; break;
            case 0x37U: mn = "pcmpgtq";  break;
            case 0x38U: mn = "pminsb";   break;
            case 0x39U: mn = "pminsd";   break;
            case 0x3AU: mn = "pminuw";   break;
            case 0x3BU: mn = "pminud";   break;
            case 0x3CU: mn = "pmaxsb";   break;
            case 0x3DU: mn = "pmaxsd";   break;
            case 0x3EU: mn = "pmaxuw";   break;
            case 0x3FU: mn = "pmaxud";   break;
            case 0x40U: mn = "pmulld";   break;
            default: break;
        }
        if (mn != nullptr) {
            modrm_info_t m;
            if (!decode_modrm(ctx, &m)) return false;
            kstrcpy(insn->mnemonic, mn);
            char rm_str[48];
            bool rip_used = false;
            format_xmm_rm_operand(ctx, &m, msz, rm_str, sizeof(rm_str), insn, &rip_used);
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                      kXmmRegs[m.reg & 15U], rm_str);
            if (rip_used) append_rip_comment(insn);
            return true;
        }
    }
    return false;
}

static bool decode_two_byte_0f(disasm_ctx_t *ctx, nexus_insn_t *insn, int std_op_sz) {
    uint8_t op2 = 0;
    if (!read_u8(ctx, &op2)) return false;

    // 0F 05: syscall
    if (op2 == 0x05U) {
        kstrcpy(insn->mnemonic, "syscall");
        insn->is_trap_or_priv = true;
        return true;
    }

    // 0F 0B: ud2
    if (op2 == 0x0BU) {
        kstrcpy(insn->mnemonic, "ud2");
        insn->is_trap_or_priv = true;
        return true;
    }

    // 0F 1E: endbr64 / endbr32 / hint nop
    if (op2 == 0x1EU) {
        if (ctx->pfx_f3 && ctx->pos < ctx->avail &&
            (ctx->buf[ctx->pos] == 0xFAU || ctx->buf[ctx->pos] == 0xFBU)) {
            uint8_t b = ctx->buf[ctx->pos++];
            kstrcpy(insn->mnemonic, (b == 0xFAU) ? "endbr64" : "endbr32");
            return true;
        }
        modrm_info_t m;
        if (!decode_modrm(ctx, &m)) return false;
        kstrcpy(insn->mnemonic, "nop");
        return true;
    }

    // 0F 1F: multi-byte nop r/m
    if (op2 == 0x1FU) {
        modrm_info_t m;
        if (!decode_modrm(ctx, &m)) return false;
        kstrcpy(insn->mnemonic, "nop");
        return true;
    }

    // 0F 20..23: mov r64 <-> crN / drN
    if (op2 >= 0x20U && op2 <= 0x23U) {
        uint8_t modrm = 0;
        if (!read_u8(ctx, &modrm)) return false;
        uint8_t sp_idx  = ((modrm >> 3) & 7U) | (uint8_t)(ctx->rex_r << 3);
        uint8_t gpr_idx = (modrm & 7U) | (uint8_t)(ctx->rex_b << 3);
        const char *sp_kind = (op2 == 0x20U || op2 == 0x22U) ? "cr" : "dr";
        kstrcpy(insn->mnemonic, "mov");
        insn->is_trap_or_priv = true;
        if (op2 == 0x20U || op2 == 0x21U) {
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s%u",
                      kReg64[gpr_idx], sp_kind, (unsigned)sp_idx);
        } else {
            ksnprintf(insn->operands, sizeof(insn->operands), "%s%u, %s",
                      sp_kind, (unsigned)sp_idx, kReg64[gpr_idx]);
        }
        return true;
    }

    // 0F 31: rdtsc
    if (op2 == 0x31U) {
        kstrcpy(insn->mnemonic, "rdtsc");
        insn->is_trap_or_priv = true;
        return true;
    }

    // 0F 40..4F: cmovcc r, r/m
    if (op2 >= 0x40U && op2 <= 0x4FU) {
        modrm_info_t m;
        if (!decode_modrm(ctx, &m)) return false;
        ksnprintf(insn->mnemonic, sizeof(insn->mnemonic), "cmov%s", kCondSuffix[op2 & 0x0FU]);
        char rm_str[40];
        bool rip_used = false;
        format_rm_operand(ctx, &m, std_op_sz, false, rm_str, sizeof(rm_str), insn, &rip_used);
        ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                  reg_name(m.reg, std_op_sz, ctx->has_rex), rm_str);
        if (rip_used) append_rip_comment(insn);
        return true;
    }

    // 0F 80..8F: near jcc rel32
    if (op2 >= 0x80U && op2 <= 0x8FU) {
        uint32_t rel32 = 0;
        if (!read_u32(ctx, &rel32)) return false;
        uint64_t tgt = (uint64_t)((int64_t)(ctx->vaddr + ctx->pos) + (int64_t)(int32_t)rel32);
        ksnprintf(insn->mnemonic, sizeof(insn->mnemonic), "j%s", kCondSuffix[op2 & 0x0FU]);
        ksnprintf(insn->operands, sizeof(insn->operands), "0x%llx", (unsigned long long)tgt);
        insn->is_branch      = true;
        insn->is_cond_branch = true;
        insn->has_target     = true;
        insn->target_addr    = tgt;
        return true;
    }

    // 0F 90..9F: setcc r/m8
    if (op2 >= 0x90U && op2 <= 0x9FU) {
        modrm_info_t m;
        if (!decode_modrm(ctx, &m)) return false;
        ksnprintf(insn->mnemonic, sizeof(insn->mnemonic), "set%s", kCondSuffix[op2 & 0x0FU]);
        char rm_str[40];
        bool rip_used = false;
        format_rm_operand(ctx, &m, 1, !m.is_reg, rm_str, sizeof(rm_str), insn, &rip_used);
        ksnprintf(insn->operands, sizeof(insn->operands), "%s", rm_str);
        if (rip_used) append_rip_comment(insn);
        return true;
    }

    // 0F A2: cpuid
    if (op2 == 0xA2U) {
        kstrcpy(insn->mnemonic, "cpuid");
        insn->is_trap_or_priv = true;
        return true;
    }

    // 0F A3 / AB / B3 / BB: bt / bts / btr / btc r/m, r
    if (op2 == 0xA3U || op2 == 0xABU || op2 == 0xB3U || op2 == 0xBBU) {
        modrm_info_t m;
        if (!decode_modrm(ctx, &m)) return false;
        const char *bt_mn = (op2 == 0xA3U) ? "bt" :
                            (op2 == 0xABU) ? "bts" :
                            (op2 == 0xB3U) ? "btr" : "btc";
        set_mnemonic_with_lock(insn, ctx->pfx_lock && op2 != 0xA3U, !m.is_reg, bt_mn);
        char rm_str[40];
        bool rip_used = false;
        format_rm_operand(ctx, &m, std_op_sz, false, rm_str, sizeof(rm_str), insn, &rip_used);
        ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                  rm_str, reg_name(m.reg, std_op_sz, ctx->has_rex));
        if (rip_used) append_rip_comment(insn);
        return true;
    }

    // 0F A4 / A5 / AC / AD: shld / shrd
    if (op2 == 0xA4U || op2 == 0xA5U || op2 == 0xACU || op2 == 0xADU) {
        modrm_info_t m;
        if (!decode_modrm(ctx, &m)) return false;
        uint8_t imm8 = 0;
        bool has_imm = (op2 == 0xA4U || op2 == 0xACU);
        if (has_imm && !read_u8(ctx, &imm8)) return false;
        kstrcpy(insn->mnemonic, (op2 == 0xA4U || op2 == 0xA5U) ? "shld" : "shrd");
        char rm_str[36];
        bool rip_used = false;
        format_rm_operand(ctx, &m, std_op_sz, false, rm_str, sizeof(rm_str), insn, &rip_used);
        if (has_imm) {
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, 0x%x",
                      rm_str, reg_name(m.reg, std_op_sz, ctx->has_rex), (unsigned)imm8);
        } else {
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, cl",
                      rm_str, reg_name(m.reg, std_op_sz, ctx->has_rex));
        }
        if (rip_used) append_rip_comment(insn);
        return true;
    }

    // 0F AF: imul r, r/m
    if (op2 == 0xAFU) {
        modrm_info_t m;
        if (!decode_modrm(ctx, &m)) return false;
        kstrcpy(insn->mnemonic, "imul");
        char rm_str[40];
        bool rip_used = false;
        format_rm_operand(ctx, &m, std_op_sz, false, rm_str, sizeof(rm_str), insn, &rip_used);
        ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                  reg_name(m.reg, std_op_sz, ctx->has_rex), rm_str);
        if (rip_used) append_rip_comment(insn);
        return true;
    }

    // 0F B0 / B1: cmpxchg r/m, r
    if (op2 == 0xB0U || op2 == 0xB1U) {
        int sz = (op2 == 0xB0U) ? 1 : std_op_sz;
        modrm_info_t m;
        if (!decode_modrm(ctx, &m)) return false;
        set_mnemonic_with_lock(insn, ctx->pfx_lock, !m.is_reg, "cmpxchg");
        char rm_str[40];
        bool rip_used = false;
        format_rm_operand(ctx, &m, sz, false, rm_str, sizeof(rm_str), insn, &rip_used);
        ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                  rm_str, reg_name(m.reg, sz, ctx->has_rex));
        if (rip_used) append_rip_comment(insn);
        return true;
    }

    // 0F BA /4..7: bt / bts / btr / btc r/m, imm8
    if (op2 == 0xBAU) {
        modrm_info_t m;
        if (!decode_modrm(ctx, &m)) return false;
        if (m.subop < 4U) return false;
        uint8_t imm8 = 0;
        if (!read_u8(ctx, &imm8)) return false;
        const char *bt_names[4] = { "bt", "bts", "btr", "btc" };
        set_mnemonic_with_lock(insn, ctx->pfx_lock && m.subop != 4U, !m.is_reg, bt_names[m.subop - 4U]);
        char rm_str[36];
        bool rip_used = false;
        format_rm_operand(ctx, &m, std_op_sz, !m.is_reg, rm_str, sizeof(rm_str), insn, &rip_used);
        ksnprintf(insn->operands, sizeof(insn->operands), "%s, 0x%x", rm_str, (unsigned)imm8);
        if (rip_used) append_rip_comment(insn);
        return true;
    }

    // 0F B6..B7: movzx, 0F BE..BF: movsx
    if (op2 == 0xB6U || op2 == 0xB7U || op2 == 0xBEU || op2 == 0xBFU) {
        int src_sz = (op2 == 0xB6U || op2 == 0xBEU) ? 1 : 2;
        int dst_sz = std_op_sz;
        if (dst_sz <= src_sz) dst_sz = 4;
        modrm_info_t m;
        if (!decode_modrm(ctx, &m)) return false;
        kstrcpy(insn->mnemonic, (op2 == 0xB6U || op2 == 0xB7U) ? "movzx" : "movsx");
        char rm_str[40];
        bool rip_used = false;
        format_rm_operand(ctx, &m, src_sz, !m.is_reg, rm_str, sizeof(rm_str), insn, &rip_used);
        ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                  reg_name(m.reg, dst_sz, ctx->has_rex), rm_str);
        if (rip_used) append_rip_comment(insn);
        return true;
    }

    // 0F B8 (with F3): popcnt, 0F BC: bsf/tzcnt, 0F BD: bsr/lzcnt
    if ((op2 == 0xB8U && ctx->pfx_f3) || op2 == 0xBCU || op2 == 0xBDU) {
        modrm_info_t m;
        if (!decode_modrm(ctx, &m)) return false;
        if (op2 == 0xB8U) {
            kstrcpy(insn->mnemonic, "popcnt");
        } else if (op2 == 0xBCU) {
            kstrcpy(insn->mnemonic, ctx->pfx_f3 ? "tzcnt" : "bsf");
        } else {
            kstrcpy(insn->mnemonic, ctx->pfx_f3 ? "lzcnt" : "bsr");
        }
        char rm_str[40];
        bool rip_used = false;
        format_rm_operand(ctx, &m, std_op_sz, false, rm_str, sizeof(rm_str), insn, &rip_used);
        ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                  reg_name(m.reg, std_op_sz, ctx->has_rex), rm_str);
        if (rip_used) append_rip_comment(insn);
        return true;
    }

    // 0F C0 / C1: xadd r/m, r
    if (op2 == 0xC0U || op2 == 0xC1U) {
        int sz = (op2 == 0xC0U) ? 1 : std_op_sz;
        modrm_info_t m;
        if (!decode_modrm(ctx, &m)) return false;
        set_mnemonic_with_lock(insn, ctx->pfx_lock, !m.is_reg, "xadd");
        char rm_str[40];
        bool rip_used = false;
        format_rm_operand(ctx, &m, sz, false, rm_str, sizeof(rm_str), insn, &rip_used);
        ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                  rm_str, reg_name(m.reg, sz, ctx->has_rex));
        if (rip_used) append_rip_comment(insn);
        return true;
    }

    // 0F C8..CF: bswap r32/r64
    if (op2 >= 0xC8U && op2 <= 0xCFU) {
        uint8_t r = (op2 & 7U) | (uint8_t)(ctx->rex_b << 3);
        int sz    = ctx->rex_w ? 8 : 4;
        kstrcpy(insn->mnemonic, "bswap");
        ksnprintf(insn->operands, sizeof(insn->operands), "%s", reg_name(r, sz, true));
        return true;
    }

    // 0F 38: three-byte SSSE3/SSE4.1 opcode escape
    if (op2 == 0x38U) {
        return decode_three_byte_0f38(ctx, insn);
    }

    // 0F 10 /r & 0F 11 /r: movups / movupd / movss / movsd
    if (op2 == 0x10U || op2 == 0x11U) {
        modrm_info_t m;
        if (!decode_modrm(ctx, &m)) return false;
        const char *mn  = "movups";
        int         msz = 16;
        if (ctx->pfx_f3) {
            mn  = "movss";
            msz = 4;
        } else if (ctx->pfx_f2) {
            mn  = "movsd";
            msz = 8;
        } else if (ctx->pfx_66) {
            mn  = "movupd";
            msz = 16;
        }
        kstrcpy(insn->mnemonic, mn);
        char rm_str[48];
        bool rip_used = false;
        format_xmm_rm_operand(ctx, &m, msz, rm_str, sizeof(rm_str), insn, &rip_used);
        if (op2 == 0x10U) {
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                      kXmmRegs[m.reg & 15U], rm_str);
        } else {
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                      rm_str, kXmmRegs[m.reg & 15U]);
        }
        if (rip_used) append_rip_comment(insn);
        return true;
    }

    // 0F 12..17: movlps/movhlps/movlpd/movddup/movsldup, unpckl/hps/pd, movhps/movlhps/movhpd/movshdup
    if (op2 >= 0x12U && op2 <= 0x17U) {
        modrm_info_t m;
        if (!decode_modrm(ctx, &m)) return false;
        const char *mn      = nullptr;
        int         msz     = 8;
        bool        dir_dst = true;
        if (op2 == 0x12U) {
            if (ctx->pfx_f3)      { mn = "movsldup"; msz = 16; }
            else if (ctx->pfx_f2) { mn = "movddup";  msz = 8; }
            else if (ctx->pfx_66) { if (m.is_reg) return false; mn = "movlpd"; }
            else                  { mn = m.is_reg ? "movhlps" : "movlps"; }
        } else if (op2 == 0x13U) {
            if (m.is_reg || ctx->pfx_f2 || ctx->pfx_f3) return false;
            mn      = ctx->pfx_66 ? "movlpd" : "movlps";
            dir_dst = false;
        } else if (op2 == 0x14U || op2 == 0x15U) {
            if (ctx->pfx_f2 || ctx->pfx_f3) return false;
            msz = 16;
            if (op2 == 0x14U) mn = ctx->pfx_66 ? "unpcklpd" : "unpcklps";
            else              mn = ctx->pfx_66 ? "unpckhpd" : "unpckhps";
        } else if (op2 == 0x16U) {
            if (ctx->pfx_f3)      { mn = "movshdup"; msz = 16; }
            else if (ctx->pfx_f2) { return false; }
            else if (ctx->pfx_66) { if (m.is_reg) return false; mn = "movhpd"; }
            else                  { mn = m.is_reg ? "movlhps" : "movhps"; }
        } else {
            if (m.is_reg || ctx->pfx_f2 || ctx->pfx_f3) return false;
            mn      = ctx->pfx_66 ? "movhpd" : "movhps";
            dir_dst = false;
        }
        kstrcpy(insn->mnemonic, mn);
        char rm_str[48];
        bool rip_used = false;
        format_xmm_rm_operand(ctx, &m, msz, rm_str, sizeof(rm_str), insn, &rip_used);
        if (dir_dst) {
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                      kXmmRegs[m.reg & 15U], rm_str);
        } else {
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                      rm_str, kXmmRegs[m.reg & 15U]);
        }
        if (rip_used) append_rip_comment(insn);
        return true;
    }

    // 0F 28 /r & 0F 29 /r: movaps / movapd (plus 0F 2B /r: movntps / movntpd)
    if (op2 == 0x28U || op2 == 0x29U || op2 == 0x2BU) {
        if (ctx->pfx_f2 || ctx->pfx_f3) return false;
        modrm_info_t m;
        if (!decode_modrm(ctx, &m)) return false;
        if (op2 == 0x2BU && m.is_reg) return false;
        const char *mn = (op2 == 0x2BU)
                             ? (ctx->pfx_66 ? "movntpd" : "movntps")
                             : (ctx->pfx_66 ? "movapd"  : "movaps");
        kstrcpy(insn->mnemonic, mn);
        char rm_str[48];
        bool rip_used = false;
        format_xmm_rm_operand(ctx, &m, 16, rm_str, sizeof(rm_str), insn, &rip_used);
        if (op2 == 0x28U) {
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                      kXmmRegs[m.reg & 15U], rm_str);
        } else {
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                      rm_str, kXmmRegs[m.reg & 15U]);
        }
        if (rip_used) append_rip_comment(insn);
        return true;
    }

    // 0F 2E /r & 0F 2F /r: ucomiss/ucomisd & comiss/comisd
    if (op2 == 0x2EU || op2 == 0x2FU) {
        if (ctx->pfx_f2 || ctx->pfx_f3) return false;
        modrm_info_t m;
        if (!decode_modrm(ctx, &m)) return false;
        const char *mn = (op2 == 0x2EU)
                             ? (ctx->pfx_66 ? "ucomisd" : "ucomiss")
                             : (ctx->pfx_66 ? "comisd"  : "comiss");
        kstrcpy(insn->mnemonic, mn);
        char rm_str[48];
        bool rip_used = false;
        format_xmm_rm_operand(ctx, &m, ctx->pfx_66 ? 8 : 4, rm_str, sizeof(rm_str), insn, &rip_used);
        ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                  kXmmRegs[m.reg & 15U], rm_str);
        if (rip_used) append_rip_comment(insn);
        return true;
    }

    // 0F 54..57 /r: andps/andpd, andnps/andnpd, orps/orpd, xorps/xorpd
    if (op2 >= 0x54U && op2 <= 0x57U) {
        if (ctx->pfx_f2 || ctx->pfx_f3) return false;
        modrm_info_t m;
        if (!decode_modrm(ctx, &m)) return false;
        static const char *const kBitPs[4] = { "andps", "andnps", "orps", "xorps" };
        static const char *const kBitPd[4] = { "andpd", "andnpd", "orpd", "xorpd" };
        kstrcpy(insn->mnemonic, ctx->pfx_66 ? kBitPd[op2 - 0x54U] : kBitPs[op2 - 0x54U]);
        char rm_str[48];
        bool rip_used = false;
        format_xmm_rm_operand(ctx, &m, 16, rm_str, sizeof(rm_str), insn, &rip_used);
        ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                  kXmmRegs[m.reg & 15U], rm_str);
        if (rip_used) append_rip_comment(insn);
        return true;
    }

    // 0F 51, 0F 58..59, 0F 5C..5F /r: sqrt/add/mul/sub/min/div/max (ps/pd/ss/sd)
    if (op2 == 0x51U || op2 == 0x58U || op2 == 0x59U || (op2 >= 0x5CU && op2 <= 0x5FU)) {
        modrm_info_t m;
        if (!decode_modrm(ctx, &m)) return false;
        const char *stem = "add";
        switch (op2) {
            case 0x51U: stem = "sqrt"; break;
            case 0x58U: stem = "add";  break;
            case 0x59U: stem = "mul";  break;
            case 0x5CU: stem = "sub";  break;
            case 0x5DU: stem = "min";  break;
            case 0x5EU: stem = "div";  break;
            case 0x5FU: stem = "max";  break;
            default: break;
        }
        const char *suf = "ps";
        int         msz = 16;
        if (ctx->pfx_f3)      { suf = "ss"; msz = 4; }
        else if (ctx->pfx_f2) { suf = "sd"; msz = 8; }
        else if (ctx->pfx_66) { suf = "pd"; msz = 16; }
        ksnprintf(insn->mnemonic, sizeof(insn->mnemonic), "%s%s", stem, suf);
        char rm_str[48];
        bool rip_used = false;
        format_xmm_rm_operand(ctx, &m, msz, rm_str, sizeof(rm_str), insn, &rip_used);
        ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                  kXmmRegs[m.reg & 15U], rm_str);
        if (rip_used) append_rip_comment(insn);
        return true;
    }

    // 66 0F 6E /r: movd/movq xmm, r/m32 or r/m64
    if (op2 == 0x6EU && ctx->pfx_66 && !ctx->pfx_f2 && !ctx->pfx_f3) {
        modrm_info_t m;
        if (!decode_modrm(ctx, &m)) return false;
        int gpr_sz = ctx->rex_w ? 8 : 4;
        kstrcpy(insn->mnemonic, ctx->rex_w ? "movq" : "movd");
        char rm_str[48];
        bool rip_used = false;
        format_rm_operand(ctx, &m, gpr_sz, !m.is_reg, rm_str, sizeof(rm_str), insn, &rip_used);
        ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                  kXmmRegs[m.reg & 15U], rm_str);
        if (rip_used) append_rip_comment(insn);
        return true;
    }

    // 66/F3 0F 6F /r & 66/F3 0F 7F /r: movdqa / movdqu
    if ((op2 == 0x6FU || op2 == 0x7FU) && (ctx->pfx_66 || ctx->pfx_f3) && !ctx->pfx_f2) {
        modrm_info_t m;
        if (!decode_modrm(ctx, &m)) return false;
        kstrcpy(insn->mnemonic, ctx->pfx_f3 ? "movdqu" : "movdqa");
        char rm_str[48];
        bool rip_used = false;
        format_xmm_rm_operand(ctx, &m, 16, rm_str, sizeof(rm_str), insn, &rip_used);
        if (op2 == 0x6FU) {
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                      kXmmRegs[m.reg & 15U], rm_str);
        } else {
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                      rm_str, kXmmRegs[m.reg & 15U]);
        }
        if (rip_used) append_rip_comment(insn);
        return true;
    }

    // 66/F3/F2 0F 70 /r ib: pshufd / pshufhw / pshuflw xmm1, xmm2/m128, imm8
    if (op2 == 0x70U && (ctx->pfx_66 || ctx->pfx_f3 || ctx->pfx_f2)) {
        modrm_info_t m;
        if (!decode_modrm(ctx, &m)) return false;
        uint8_t imm8 = 0;
        if (!read_u8(ctx, &imm8)) return false;
        const char *mn = ctx->pfx_f3 ? "pshufhw" : (ctx->pfx_f2 ? "pshuflw" : "pshufd");
        kstrcpy(insn->mnemonic, mn);
        char rm_str[48];
        bool rip_used = false;
        format_xmm_rm_operand(ctx, &m, 16, rm_str, sizeof(rm_str), insn, &rip_used);
        ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, 0x%x",
                  kXmmRegs[m.reg & 15U], rm_str, (unsigned)imm8);
        if (rip_used) append_rip_comment(insn);
        return true;
    }

    // 66 0F 71..73 /subop ib: immediate packed shifts on xmm
    if ((op2 >= 0x71U && op2 <= 0x73U) && ctx->pfx_66 && !ctx->pfx_f2 && !ctx->pfx_f3) {
        modrm_info_t m;
        if (!decode_modrm(ctx, &m) || !m.is_reg) return false;
        uint8_t imm8 = 0;
        if (!read_u8(ctx, &imm8)) return false;
        const char *mn = nullptr;
        if (op2 == 0x71U) {
            if (m.subop == 2U)      mn = "psrlw";
            else if (m.subop == 4U) mn = "psraw";
            else if (m.subop == 6U) mn = "psllw";
        } else if (op2 == 0x72U) {
            if (m.subop == 2U)      mn = "psrld";
            else if (m.subop == 4U) mn = "psrad";
            else if (m.subop == 6U) mn = "pslld";
        } else {
            if (m.subop == 2U)      mn = "psrlq";
            else if (m.subop == 3U) mn = "psrldq";
            else if (m.subop == 6U) mn = "psllq";
            else if (m.subop == 7U) mn = "pslldq";
        }
        if (mn == nullptr) return false;
        kstrcpy(insn->mnemonic, mn);
        ksnprintf(insn->operands, sizeof(insn->operands), "%s, 0x%x",
                  kXmmRegs[m.rm & 15U], (unsigned)imm8);
        return true;
    }

    // F3 0F 7E /r (movq xmm1, xmm2/m64) & 66 0F 7E /r (movd/movq r/m32/64, xmm)
    if (op2 == 0x7EU && !ctx->pfx_f2 && (ctx->pfx_f3 || ctx->pfx_66)) {
        modrm_info_t m;
        if (!decode_modrm(ctx, &m)) return false;
        char rm_str[48];
        bool rip_used = false;
        if (ctx->pfx_f3) {
            kstrcpy(insn->mnemonic, "movq");
            format_xmm_rm_operand(ctx, &m, 8, rm_str, sizeof(rm_str), insn, &rip_used);
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                      kXmmRegs[m.reg & 15U], rm_str);
        } else {
            int gpr_sz = ctx->rex_w ? 8 : 4;
            kstrcpy(insn->mnemonic, ctx->rex_w ? "movq" : "movd");
            format_rm_operand(ctx, &m, gpr_sz, !m.is_reg, rm_str, sizeof(rm_str), insn, &rip_used);
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                      rm_str, kXmmRegs[m.reg & 15U]);
        }
        if (rip_used) append_rip_comment(insn);
        return true;
    }

    // 66 0F C4 /r ib: pinsrw xmm, r32/m16, imm8 | 66 0F C5 /r ib: pextrw r32/r64, xmm, imm8
    if ((op2 == 0xC4U || op2 == 0xC5U) && ctx->pfx_66 && !ctx->pfx_f2 && !ctx->pfx_f3) {
        modrm_info_t m;
        if (!decode_modrm(ctx, &m)) return false;
        if (op2 == 0xC5U && !m.is_reg) return false;
        uint8_t imm8 = 0;
        if (!read_u8(ctx, &imm8)) return false;
        if (op2 == 0xC4U) {
            kstrcpy(insn->mnemonic, "pinsrw");
            char rm_str[48];
            bool rip_used = false;
            if (m.is_reg) {
                ksnprintf(rm_str, sizeof(rm_str), "%s", reg_name(m.rm, ctx->rex_w ? 8 : 4, true));
            } else {
                format_rm_operand(ctx, &m, 2, true, rm_str, sizeof(rm_str), insn, &rip_used);
            }
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, 0x%x",
                      kXmmRegs[m.reg & 15U], rm_str, (unsigned)imm8);
            if (rip_used) append_rip_comment(insn);
        } else {
            kstrcpy(insn->mnemonic, "pextrw");
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, 0x%x",
                      reg_name(m.reg, ctx->rex_w ? 8 : 4, true),
                      kXmmRegs[m.rm & 15U],
                      (unsigned)imm8);
        }
        return true;
    }

    // 0F C6 /r ib: shufps / shufpd xmm1, xmm2/m128, imm8
    if (op2 == 0xC6U && !ctx->pfx_f2 && !ctx->pfx_f3) {
        modrm_info_t m;
        if (!decode_modrm(ctx, &m)) return false;
        uint8_t imm8 = 0;
        if (!read_u8(ctx, &imm8)) return false;
        kstrcpy(insn->mnemonic, ctx->pfx_66 ? "shufpd" : "shufps");
        char rm_str[48];
        bool rip_used = false;
        format_xmm_rm_operand(ctx, &m, 16, rm_str, sizeof(rm_str), insn, &rip_used);
        ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, 0x%x",
                  kXmmRegs[m.reg & 15U], rm_str, (unsigned)imm8);
        if (rip_used) append_rip_comment(insn);
        return true;
    }

    // 66 0F D6 /r: movq xmm2/m64, xmm1
    if (op2 == 0xD6U && ctx->pfx_66 && !ctx->pfx_f2 && !ctx->pfx_f3) {
        modrm_info_t m;
        if (!decode_modrm(ctx, &m)) return false;
        kstrcpy(insn->mnemonic, "movq");
        char rm_str[48];
        bool rip_used = false;
        format_xmm_rm_operand(ctx, &m, 8, rm_str, sizeof(rm_str), insn, &rip_used);
        ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                  rm_str, kXmmRegs[m.reg & 15U]);
        if (rip_used) append_rip_comment(insn);
        return true;
    }

    // 66 0F D7 /r: pmovmskb reg32/64, xmm
    if (op2 == 0xD7U && ctx->pfx_66 && !ctx->pfx_f2 && !ctx->pfx_f3) {
        modrm_info_t m;
        if (!decode_modrm(ctx, &m) || !m.is_reg) return false;
        int dst_sz = ctx->rex_w ? 8 : 4;
        kstrcpy(insn->mnemonic, "pmovmskb");
        ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                  reg_name(m.reg, dst_sz, true), kXmmRegs[m.rm & 15U]);
        return true;
    }

    // 66 0F E7 /r: movntdq m128, xmm
    if (op2 == 0xE7U && ctx->pfx_66 && !ctx->pfx_f2 && !ctx->pfx_f3) {
        modrm_info_t m;
        if (!decode_modrm(ctx, &m) || m.is_reg) return false;
        kstrcpy(insn->mnemonic, "movntdq");
        char rm_str[48];
        bool rip_used = false;
        format_rm_operand(ctx, &m, 16, true, rm_str, sizeof(rm_str), insn, &rip_used);
        ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                  rm_str, kXmmRegs[m.reg & 15U]);
        if (rip_used) append_rip_comment(insn);
        return true;
    }

    // 66 0F <binop> /r: packed SSE2 integer ALU, unpack, pack, compare, and shift-by-xmm
    if (ctx->pfx_66 && !ctx->pfx_f2 && !ctx->pfx_f3) {
        const char *sse2_mn = lookup_sse2_66_binop(op2);
        if (sse2_mn != nullptr) {
            modrm_info_t m;
            if (!decode_modrm(ctx, &m)) return false;
            kstrcpy(insn->mnemonic, sse2_mn);
            char rm_str[48];
            bool rip_used = false;
            format_xmm_rm_operand(ctx, &m, 16, rm_str, sizeof(rm_str), insn, &rip_used);
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                      kXmmRegs[m.reg & 15U], rm_str);
            if (rip_used) append_rip_comment(insn);
            return true;
        }
    }

    return false;
}

EXTERN_C_BEGIN

int re_disasm_buffer(const uint8_t *buf, size_t avail, uint64_t vaddr, nexus_insn_t *out_insn) {
    if (g_target.loaded && !g_target.is_pe64) {
        if (g_target.elf_machine == NEXUS_EM_AARCH64) {
            return cross_disasm_arm64(buf, avail, vaddr, out_insn);
        }
        if (g_target.elf_machine == NEXUS_EM_RISCV) {
            return cross_disasm_riscv64(buf, avail, vaddr, out_insn);
        }
    }

    nexus_insn_t local_insn;
    nexus_insn_t *insn = out_insn ? out_insn : &local_insn;
    kmemset(insn, 0, sizeof(*insn));

    if (!buf || avail == 0) {
        return 0;
    }
    if (avail > 15) {
        avail = 15;
    }

    disasm_ctx_t ctx;
    kmemset(&ctx, 0, sizeof(ctx));
    ctx.buf   = buf;
    ctx.avail = avail;
    ctx.vaddr = vaddr;

    // 1) Consume legacy prefixes
    while (ctx.pos < ctx.avail) {
        uint8_t b = ctx.buf[ctx.pos];
        if (b == 0x66U)      { ctx.pfx_66   = true; ctx.pos++; }
        else if (b == 0x67U) { ctx.pfx_67   = true; ctx.pos++; }
        else if (b == 0xF0U) { ctx.pfx_lock = true; ctx.pos++; }
        else if (b == 0xF2U) { ctx.pfx_f2   = true; ctx.pos++; }
        else if (b == 0xF3U) { ctx.pfx_f3   = true; ctx.pos++; }
        else if (b == 0x64U) { ctx.seg_pfx  = "fs:"; ctx.pos++; }
        else if (b == 0x65U) { ctx.seg_pfx  = "gs:"; ctx.pos++; }
        else if (b == 0x26U || b == 0x2EU || b == 0x36U || b == 0x3EU) {
            ctx.pos++;
        } else {
            break;
        }
    }

    // 2) Optional REX prefix (0x40..0x4F) immediately preceding opcode
    if (ctx.pos < ctx.avail && (ctx.buf[ctx.pos] & 0xF0U) == 0x40U) {
        uint8_t rex = ctx.buf[ctx.pos++];
        ctx.has_rex = true;
        ctx.rex_w   = (rex >> 3) & 1U;
        ctx.rex_r   = (rex >> 2) & 1U;
        ctx.rex_x   = (rex >> 1) & 1U;
        ctx.rex_b   = (rex >> 0) & 1U;
    }

    uint8_t op = 0;
    if (!read_u8(&ctx, &op)) {
        return fallback_db(buf, vaddr, insn);
    }

    int std_op_sz   = ctx.rex_w ? 8 : (ctx.pfx_66 ? 2 : 4);
    int stack_op_sz = (ctx.pfx_66 && !ctx.rex_w) ? 2 : 8;

    // 0x0F two-byte opcode escape
    if (op == 0x0FU) {
        if (!decode_two_byte_0f(&ctx, insn, std_op_sz)) {
            return fallback_db(buf, vaddr, insn);
        }
        return finalize_insn(&ctx, insn);
    }

    // 0x00..0x3F: Standard ALU rows (0..5 within each group of 8: add, or, adc, sbb, and, sub, xor, cmp)
    if (op < 0x40U && (op & 7U) <= 5U) {
        uint8_t alu_id = (op >> 3) & 7U;
        uint8_t kind   = op & 7U;
        const char *mn = kAluNames[alu_id];

        if (kind <= 3U) {
            int sz = (kind & 1U) ? std_op_sz : 1;
            bool dir_reg_dst = (kind >= 2U);
            modrm_info_t m;
            if (!decode_modrm(&ctx, &m)) return fallback_db(buf, vaddr, insn);

            set_mnemonic_with_lock(insn, ctx.pfx_lock && !dir_reg_dst && alu_id != 7U, !m.is_reg, mn);
            char rm_str[40];
            bool rip_used = false;
            format_rm_operand(&ctx, &m, sz, false, rm_str, sizeof(rm_str), insn, &rip_used);
            const char *r_str = reg_name(m.reg, sz, ctx.has_rex);
            if (dir_reg_dst) {
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s", r_str, rm_str);
            } else {
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s", rm_str, r_str);
            }
            if (rip_used) append_rip_comment(insn);
            return finalize_insn(&ctx, insn);
        } else if (kind == 4U) {
            uint8_t imm8 = 0;
            if (!read_u8(&ctx, &imm8)) return fallback_db(buf, vaddr, insn);
            kstrcpy(insn->mnemonic, mn);
            ksnprintf(insn->operands, sizeof(insn->operands), "al, 0x%x", (unsigned)imm8);
            return finalize_insn(&ctx, insn);
        } else {
            uint64_t imm = 0;
            if (std_op_sz == 2) {
                uint16_t v16 = 0;
                if (!read_u16(&ctx, &v16)) return fallback_db(buf, vaddr, insn);
                imm = v16;
            } else {
                uint32_t v32 = 0;
                if (!read_u32(&ctx, &v32)) return fallback_db(buf, vaddr, insn);
                imm = v32;
            }
            char imm_str[24];
            format_imm_op(imm_str, sizeof(imm_str), imm, std_op_sz, std_op_sz == 8);
            kstrcpy(insn->mnemonic, mn);
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                      reg_name(0, std_op_sz, ctx.has_rex), imm_str);
            return finalize_insn(&ctx, insn);
        }
    }

    // 0x50..0x57: push r64/r16 | 0x58..0x5F: pop r64/r16
    if (op >= 0x50U && op <= 0x5FU) {
        uint8_t r = (op & 7U) | (uint8_t)(ctx.rex_b << 3);
        kstrcpy(insn->mnemonic, (op < 0x58U) ? "push" : "pop");
        ksnprintf(insn->operands, sizeof(insn->operands), "%s", reg_name(r, stack_op_sz, true));
        return finalize_insn(&ctx, insn);
    }

    // 0x63: movsxd r64, r/m32 (or mov/movsxd r32, r/m32)
    if (op == 0x63U) {
        modrm_info_t m;
        if (!decode_modrm(&ctx, &m)) return fallback_db(buf, vaddr, insn);
        int dst_sz = ctx.rex_w ? 8 : 4;
        kstrcpy(insn->mnemonic, "movsxd");
        char rm_str[40];
        bool rip_used = false;
        format_rm_operand(&ctx, &m, 4, !m.is_reg, rm_str, sizeof(rm_str), insn, &rip_used);
        ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                  reg_name(m.reg, dst_sz, ctx.has_rex), rm_str);
        if (rip_used) append_rip_comment(insn);
        return finalize_insn(&ctx, insn);
    }

    // 0x68: push imm32/imm16 | 0x6A: push imm8
    if (op == 0x68U || op == 0x6AU) {
        kstrcpy(insn->mnemonic, "push");
        if (op == 0x6AU) {
            uint8_t imm8 = 0;
            if (!read_u8(&ctx, &imm8)) return fallback_db(buf, vaddr, insn);
            format_simm8(insn->operands, sizeof(insn->operands), (int8_t)imm8);
        } else if (ctx.pfx_66 && !ctx.rex_w) {
            uint16_t imm16 = 0;
            if (!read_u16(&ctx, &imm16)) return fallback_db(buf, vaddr, insn);
            ksnprintf(insn->operands, sizeof(insn->operands), "0x%x", (unsigned)imm16);
        } else {
            uint32_t imm32 = 0;
            if (!read_u32(&ctx, &imm32)) return fallback_db(buf, vaddr, insn);
            format_imm_op(insn->operands, sizeof(insn->operands), imm32, 8, true);
        }
        return finalize_insn(&ctx, insn);
    }

    // 0x69 / 0x6B: imul r, r/m, imm32/imm8
    if (op == 0x69U || op == 0x6BU) {
        modrm_info_t m;
        if (!decode_modrm(&ctx, &m)) return fallback_db(buf, vaddr, insn);
        char imm_str[24];
        if (op == 0x6BU) {
            uint8_t imm8 = 0;
            if (!read_u8(&ctx, &imm8)) return fallback_db(buf, vaddr, insn);
            format_simm8(imm_str, sizeof(imm_str), (int8_t)imm8);
        } else if (std_op_sz == 2) {
            uint16_t imm16 = 0;
            if (!read_u16(&ctx, &imm16)) return fallback_db(buf, vaddr, insn);
            ksnprintf(imm_str, sizeof(imm_str), "0x%x", (unsigned)imm16);
        } else {
            uint32_t imm32 = 0;
            if (!read_u32(&ctx, &imm32)) return fallback_db(buf, vaddr, insn);
            format_imm_op(imm_str, sizeof(imm_str), imm32, std_op_sz, std_op_sz == 8);
        }
        kstrcpy(insn->mnemonic, "imul");
        char rm_str[36];
        bool rip_used = false;
        format_rm_operand(&ctx, &m, std_op_sz, false, rm_str, sizeof(rm_str), insn, &rip_used);
        ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s, %s",
                  reg_name(m.reg, std_op_sz, ctx.has_rex), rm_str, imm_str);
        if (rip_used) append_rip_comment(insn);
        return finalize_insn(&ctx, insn);
    }

    // 0x70..0x7F: short jcc rel8
    if (op >= 0x70U && op <= 0x7FU) {
        uint8_t rel8 = 0;
        if (!read_u8(&ctx, &rel8)) return fallback_db(buf, vaddr, insn);
        uint64_t tgt = (uint64_t)((int64_t)(ctx.vaddr + ctx.pos) + (int64_t)(int8_t)rel8);
        ksnprintf(insn->mnemonic, sizeof(insn->mnemonic), "j%s", kCondSuffix[op & 0x0FU]);
        ksnprintf(insn->operands, sizeof(insn->operands), "0x%llx", (unsigned long long)tgt);
        insn->is_branch      = true;
        insn->is_cond_branch = true;
        insn->has_target     = true;
        insn->target_addr    = tgt;
        return finalize_insn(&ctx, insn);
    }

    // 0x80, 0x81, 0x83: Group 1 ALU r/m, imm (0x82 is invalid in 64-bit mode)
    if (op == 0x80U || op == 0x81U || op == 0x83U) {
        int sz = (op == 0x80U) ? 1 : std_op_sz;
        modrm_info_t m;
        if (!decode_modrm(&ctx, &m)) return fallback_db(buf, vaddr, insn);

        char imm_str[24];
        if (op == 0x80U) {
            uint8_t imm8 = 0;
            if (!read_u8(&ctx, &imm8)) return fallback_db(buf, vaddr, insn);
            ksnprintf(imm_str, sizeof(imm_str), "0x%x", (unsigned)imm8);
        } else if (op == 0x83U) {
            uint8_t imm8 = 0;
            if (!read_u8(&ctx, &imm8)) return fallback_db(buf, vaddr, insn);
            // Bitwise ops look cleaner as sign-extended hex or compact signed hex
            if (m.subop == 1U || m.subop == 4U || m.subop == 6U) {
                uint64_t mask = (sz == 2) ? 0xFFFFULL : ((sz == 4) ? 0xFFFFFFFFULL : ~0ULL);
                uint64_t sext = (uint64_t)(int64_t)(int8_t)imm8 & mask;
                ksnprintf(imm_str, sizeof(imm_str), "0x%llx", (unsigned long long)sext);
            } else {
                format_simm8(imm_str, sizeof(imm_str), (int8_t)imm8);
            }
        } else if (sz == 2) {
            uint16_t imm16 = 0;
            if (!read_u16(&ctx, &imm16)) return fallback_db(buf, vaddr, insn);
            ksnprintf(imm_str, sizeof(imm_str), "0x%x", (unsigned)imm16);
        } else {
            uint32_t imm32 = 0;
            if (!read_u32(&ctx, &imm32)) return fallback_db(buf, vaddr, insn);
            format_imm_op(imm_str, sizeof(imm_str), imm32, sz, sz == 8);
        }

        set_mnemonic_with_lock(insn, ctx.pfx_lock && m.subop != 7U, !m.is_reg, kAluNames[m.subop]);
        char rm_str[36];
        bool rip_used = false;
        format_rm_operand(&ctx, &m, sz, !m.is_reg, rm_str, sizeof(rm_str), insn, &rip_used);
        ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s", rm_str, imm_str);
        if (rip_used) append_rip_comment(insn);
        return finalize_insn(&ctx, insn);
    }

    // 0x84..0x87: test / xchg
    if (op >= 0x84U && op <= 0x87U) {
        int sz      = (op & 1U) ? std_op_sz : 1;
        bool is_xch = (op >= 0x86U);
        modrm_info_t m;
        if (!decode_modrm(&ctx, &m)) return fallback_db(buf, vaddr, insn);
        set_mnemonic_with_lock(insn, ctx.pfx_lock && is_xch, !m.is_reg, is_xch ? "xchg" : "test");
        char rm_str[40];
        bool rip_used = false;
        format_rm_operand(&ctx, &m, sz, false, rm_str, sizeof(rm_str), insn, &rip_used);
        ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                  rm_str, reg_name(m.reg, sz, ctx.has_rex));
        if (rip_used) append_rip_comment(insn);
        return finalize_insn(&ctx, insn);
    }

    // 0x88..0x8B: mov r/m,r and mov r,r/m
    if (op >= 0x88U && op <= 0x8BU) {
        int sz           = (op & 1U) ? std_op_sz : 1;
        bool dir_reg_dst = (op >= 0x8AU);
        modrm_info_t m;
        if (!decode_modrm(&ctx, &m)) return fallback_db(buf, vaddr, insn);
        kstrcpy(insn->mnemonic, "mov");
        char rm_str[40];
        bool rip_used = false;
        format_rm_operand(&ctx, &m, sz, false, rm_str, sizeof(rm_str), insn, &rip_used);
        const char *r_str = reg_name(m.reg, sz, ctx.has_rex);
        if (dir_reg_dst) {
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s", r_str, rm_str);
        } else {
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s", rm_str, r_str);
        }
        if (rip_used) append_rip_comment(insn);
        return finalize_insn(&ctx, insn);
    }

    // 0x8C / 0x8E: mov r/m16, sreg | mov sreg, r/m16
    if (op == 0x8CU || op == 0x8EU) {
        modrm_info_t m;
        if (!decode_modrm(&ctx, &m)) return fallback_db(buf, vaddr, insn);
        if (m.subop >= 6U) return fallback_db(buf, vaddr, insn);
        kstrcpy(insn->mnemonic, "mov");
        int sz = m.is_reg ? std_op_sz : 2;
        char rm_str[40];
        bool rip_used = false;
        format_rm_operand(&ctx, &m, sz, !m.is_reg, rm_str, sizeof(rm_str), insn, &rip_used);
        if (op == 0x8CU) {
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s", rm_str, kSegRegs[m.subop]);
        } else {
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s", kSegRegs[m.subop], rm_str);
        }
        if (rip_used) append_rip_comment(insn);
        return finalize_insn(&ctx, insn);
    }

    // 0x8D: lea r, m
    if (op == 0x8DU) {
        modrm_info_t m;
        if (!decode_modrm(&ctx, &m) || m.is_reg) return fallback_db(buf, vaddr, insn);
        kstrcpy(insn->mnemonic, "lea");
        char rm_str[40];
        bool rip_used = false;
        format_rm_operand(&ctx, &m, std_op_sz, false, rm_str, sizeof(rm_str), insn, &rip_used);
        ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                  reg_name(m.reg, std_op_sz, ctx.has_rex), rm_str);
        if (rip_used) append_rip_comment(insn);
        return finalize_insn(&ctx, insn);
    }

    // 0x8F /0: pop r/m64
    if (op == 0x8FU) {
        modrm_info_t m;
        if (!decode_modrm(&ctx, &m) || m.subop != 0U) return fallback_db(buf, vaddr, insn);
        kstrcpy(insn->mnemonic, "pop");
        char rm_str[40];
        bool rip_used = false;
        format_rm_operand(&ctx, &m, stack_op_sz, !m.is_reg, rm_str, sizeof(rm_str), insn, &rip_used);
        ksnprintf(insn->operands, sizeof(insn->operands), "%s", rm_str);
        if (rip_used) append_rip_comment(insn);
        return finalize_insn(&ctx, insn);
    }

    // 0x90..0x97: nop / pause / xchg reg, rax
    if (op >= 0x90U && op <= 0x97U) {
        uint8_t r = (op & 7U) | (uint8_t)(ctx.rex_b << 3);
        if (r == 0U) {
            kstrcpy(insn->mnemonic, ctx.pfx_f3 ? "pause" : "nop");
        } else {
            kstrcpy(insn->mnemonic, "xchg");
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                      reg_name(r, std_op_sz, true), reg_name(0, std_op_sz, true));
        }
        return finalize_insn(&ctx, insn);
    }

    // 0x98: cbw / cwde / cdqe | 0x99: cwd / cdq / cqo
    if (op == 0x98U) {
        kstrcpy(insn->mnemonic, ctx.rex_w ? "cdqe" : (ctx.pfx_66 ? "cbw" : "cwde"));
        return finalize_insn(&ctx, insn);
    }
    if (op == 0x99U) {
        kstrcpy(insn->mnemonic, ctx.rex_w ? "cqo" : (ctx.pfx_66 ? "cwd" : "cdq"));
        return finalize_insn(&ctx, insn);
    }

    // 0x9C / 0x9D: pushfq / popfq
    if (op == 0x9CU || op == 0x9DU) {
        if (ctx.pfx_66 && !ctx.rex_w) {
            kstrcpy(insn->mnemonic, (op == 0x9CU) ? "pushfw" : "popfw");
        } else {
            kstrcpy(insn->mnemonic, (op == 0x9CU) ? "pushfq" : "popfq");
        }
        return finalize_insn(&ctx, insn);
    }

    // 0xA0..0xA3: mov al/eax/rax <-> moffs64 (or moffs32 with 0x67)
    if (op >= 0xA0U && op <= 0xA3U) {
        int sz = (op & 1U) ? std_op_sz : 1;
        uint64_t moffs = 0;
        if (ctx.pfx_67) {
            uint32_t m32 = 0;
            if (!read_u32(&ctx, &m32)) return fallback_db(buf, vaddr, insn);
            moffs = m32;
        } else {
            if (!read_u64(&ctx, &moffs)) return fallback_db(buf, vaddr, insn);
        }
        const char *seg_pfx = ctx.seg_pfx ? ctx.seg_pfx : "";
        const char *acc     = reg_name(0, sz, ctx.has_rex);
        kstrcpy(insn->mnemonic, (ctx.pfx_67 ? "mov" : "movabs"));
        if (op <= 0xA1U) {
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s[0x%llx]",
                      acc, seg_pfx, (unsigned long long)moffs);
        } else {
            ksnprintf(insn->operands, sizeof(insn->operands), "%s[0x%llx], %s",
                      seg_pfx, (unsigned long long)moffs, acc);
        }
        return finalize_insn(&ctx, insn);
    }

    // 0xA8..0xA9: test al/rax, imm
    if (op == 0xA8U || op == 0xA9U) {
        kstrcpy(insn->mnemonic, "test");
        if (op == 0xA8U) {
            uint8_t imm8 = 0;
            if (!read_u8(&ctx, &imm8)) return fallback_db(buf, vaddr, insn);
            ksnprintf(insn->operands, sizeof(insn->operands), "al, 0x%x", (unsigned)imm8);
        } else if (std_op_sz == 2) {
            uint16_t imm16 = 0;
            if (!read_u16(&ctx, &imm16)) return fallback_db(buf, vaddr, insn);
            ksnprintf(insn->operands, sizeof(insn->operands), "ax, 0x%x", (unsigned)imm16);
        } else {
            uint32_t imm32 = 0;
            if (!read_u32(&ctx, &imm32)) return fallback_db(buf, vaddr, insn);
            char imm_str[24];
            format_imm_op(imm_str, sizeof(imm_str), imm32, std_op_sz, std_op_sz == 8);
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s",
                      reg_name(0, std_op_sz, ctx.has_rex), imm_str);
        }
        return finalize_insn(&ctx, insn);
    }

    // 0xA4..0xA7, 0xAA..0xAF: string instructions (movs, cmps, stos, lods, scas)
    if ((op >= 0xA4U && op <= 0xA7U) || (op >= 0xAAU && op <= 0xAFU)) {
        const char *base = "";
        bool is_cmp_sca  = false;
        switch (op & 0xFEU) {
            case 0xA4U: base = "movs"; break;
            case 0xA6U: base = "cmps"; is_cmp_sca = true; break;
            case 0xAAU: base = "stos"; break;
            case 0xACU: base = "lods"; break;
            case 0xAEU: base = "scas"; is_cmp_sca = true; break;
            default: break;
        }
        char suf = 'b';
        if (op & 1U) {
            suf = ctx.rex_w ? 'q' : (ctx.pfx_66 ? 'w' : 'd');
        }
        if (ctx.pfx_f3) {
            ksnprintf(insn->mnemonic, sizeof(insn->mnemonic), "%s %s%c",
                      is_cmp_sca ? "repe" : "rep", base, suf);
        } else if (ctx.pfx_f2) {
            ksnprintf(insn->mnemonic, sizeof(insn->mnemonic), "repne %s%c", base, suf);
        } else {
            ksnprintf(insn->mnemonic, sizeof(insn->mnemonic), "%s%c", base, suf);
        }
        return finalize_insn(&ctx, insn);
    }

    // 0xB0..0xB7: mov r8, imm8
    if (op >= 0xB0U && op <= 0xB7U) {
        uint8_t imm8 = 0;
        if (!read_u8(&ctx, &imm8)) return fallback_db(buf, vaddr, insn);
        uint8_t r = (op & 7U) | (uint8_t)(ctx.rex_b << 3);
        kstrcpy(insn->mnemonic, "mov");
        ksnprintf(insn->operands, sizeof(insn->operands), "%s, 0x%x",
                  reg_name(r, 1, ctx.has_rex), (unsigned)imm8);
        return finalize_insn(&ctx, insn);
    }

    // 0xB8..0xBF: mov r16/r32/r64, imm16/imm32/imm64 (movabs for 64-bit imm64)
    if (op >= 0xB8U && op <= 0xBFU) {
        uint8_t r = (op & 7U) | (uint8_t)(ctx.rex_b << 3);
        if (ctx.rex_w) {
            uint64_t imm64 = 0;
            if (!read_u64(&ctx, &imm64)) return fallback_db(buf, vaddr, insn);
            kstrcpy(insn->mnemonic, "movabs");
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, 0x%llx",
                      reg_name(r, 8, true), (unsigned long long)imm64);
        } else if (ctx.pfx_66) {
            uint16_t imm16 = 0;
            if (!read_u16(&ctx, &imm16)) return fallback_db(buf, vaddr, insn);
            kstrcpy(insn->mnemonic, "mov");
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, 0x%x",
                      reg_name(r, 2, true), (unsigned)imm16);
        } else {
            uint32_t imm32 = 0;
            if (!read_u32(&ctx, &imm32)) return fallback_db(buf, vaddr, insn);
            kstrcpy(insn->mnemonic, "mov");
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, 0x%x",
                      reg_name(r, 4, true), (unsigned)imm32);
        }
        return finalize_insn(&ctx, insn);
    }

    // 0xC0, 0xC1, 0xD0..0xD3: Group 2 shifts & rotates
    if (op == 0xC0U || op == 0xC1U || (op >= 0xD0U && op <= 0xD3U)) {
        int sz = (op & 1U) ? std_op_sz : 1;
        modrm_info_t m;
        if (!decode_modrm(&ctx, &m)) return fallback_db(buf, vaddr, insn);
        uint8_t imm8 = 0;
        bool has_imm = (op == 0xC0U || op == 0xC1U);
        if (has_imm && !read_u8(&ctx, &imm8)) return fallback_db(buf, vaddr, insn);

        kstrcpy(insn->mnemonic, kShiftNames[m.subop]);
        char rm_str[36];
        bool rip_used = false;
        format_rm_operand(&ctx, &m, sz, !m.is_reg, rm_str, sizeof(rm_str), insn, &rip_used);
        if (has_imm) {
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, 0x%x", rm_str, (unsigned)imm8);
        } else if (op == 0xD0U || op == 0xD1U) {
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, 1", rm_str);
        } else {
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, cl", rm_str);
        }
        if (rip_used) append_rip_comment(insn);
        return finalize_insn(&ctx, insn);
    }

    // 0xC2: ret imm16 | 0xC3: ret
    if (op == 0xC2U || op == 0xC3U) {
        if (op == 0xC2U) {
            uint16_t imm16 = 0;
            if (!read_u16(&ctx, &imm16)) return fallback_db(buf, vaddr, insn);
            kstrcpy(insn->mnemonic, "ret");
            ksnprintf(insn->operands, sizeof(insn->operands), "0x%x", (unsigned)imm16);
        } else {
            kstrcpy(insn->mnemonic, ctx.pfx_f3 ? "rep ret" : "ret");
        }
        insn->is_ret = true;
        return finalize_insn(&ctx, insn);
    }

    // 0xC6 /0, 0xC7 /0: mov r/m, imm
    if (op == 0xC6U || op == 0xC7U) {
        int sz = (op == 0xC6U) ? 1 : std_op_sz;
        modrm_info_t m;
        if (!decode_modrm(&ctx, &m) || m.subop != 0U) return fallback_db(buf, vaddr, insn);

        char imm_str[24];
        if (sz == 1) {
            uint8_t imm8 = 0;
            if (!read_u8(&ctx, &imm8)) return fallback_db(buf, vaddr, insn);
            ksnprintf(imm_str, sizeof(imm_str), "0x%x", (unsigned)imm8);
        } else if (sz == 2) {
            uint16_t imm16 = 0;
            if (!read_u16(&ctx, &imm16)) return fallback_db(buf, vaddr, insn);
            ksnprintf(imm_str, sizeof(imm_str), "0x%x", (unsigned)imm16);
        } else {
            uint32_t imm32 = 0;
            if (!read_u32(&ctx, &imm32)) return fallback_db(buf, vaddr, insn);
            format_imm_op(imm_str, sizeof(imm_str), imm32, sz, sz == 8);
        }

        kstrcpy(insn->mnemonic, "mov");
        char rm_str[36];
        bool rip_used = false;
        format_rm_operand(&ctx, &m, sz, !m.is_reg, rm_str, sizeof(rm_str), insn, &rip_used);
        ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s", rm_str, imm_str);
        if (rip_used) append_rip_comment(insn);
        return finalize_insn(&ctx, insn);
    }

    // 0xC9: leave
    if (op == 0xC9U) {
        kstrcpy(insn->mnemonic, "leave");
        return finalize_insn(&ctx, insn);
    }

    // 0xCC: int3 | 0xCD: int imm8 | 0xCF: iretq/iretd
    if (op == 0xCCU) {
        kstrcpy(insn->mnemonic, "int3");
        insn->is_trap_or_priv = true;
        return finalize_insn(&ctx, insn);
    }
    if (op == 0xCDU) {
        uint8_t vec = 0;
        if (!read_u8(&ctx, &vec)) return fallback_db(buf, vaddr, insn);
        kstrcpy(insn->mnemonic, "int");
        ksnprintf(insn->operands, sizeof(insn->operands), "0x%x", (unsigned)vec);
        insn->is_trap_or_priv = true;
        return finalize_insn(&ctx, insn);
    }
    if (op == 0xCFU) {
        kstrcpy(insn->mnemonic, ctx.rex_w ? "iretq" : "iretd");
        insn->is_trap_or_priv = true;
        insn->is_ret          = true;
        return finalize_insn(&ctx, insn);
    }

    // 0xE0..0xE3: loopne, loope, loop, jrcxz/jecxz rel8
    if (op >= 0xE0U && op <= 0xE3U) {
        uint8_t rel8 = 0;
        if (!read_u8(&ctx, &rel8)) return fallback_db(buf, vaddr, insn);
        uint64_t tgt = (uint64_t)((int64_t)(ctx.vaddr + ctx.pos) + (int64_t)(int8_t)rel8);
        const char *mnames[4] = { "loopne", "loope", "loop", ctx.pfx_67 ? "jecxz" : "jrcxz" };
        kstrcpy(insn->mnemonic, mnames[op - 0xE0U]);
        ksnprintf(insn->operands, sizeof(insn->operands), "0x%llx", (unsigned long long)tgt);
        insn->is_branch      = true;
        insn->is_cond_branch = true;
        insn->has_target     = true;
        insn->target_addr    = tgt;
        return finalize_insn(&ctx, insn);
    }

    // 0xE4..0xE7, 0xEC..0xEF: Port I/O in/out
    if ((op >= 0xE4U && op <= 0xE7U) || (op >= 0xECU && op <= 0xEFU)) {
        int io_sz = (op & 1U) ? (ctx.pfx_66 ? 2 : 4) : 1;
        const char *acc = reg_name(0, io_sz, false);
        insn->is_trap_or_priv = true;
        if (op <= 0xE7U) {
            uint8_t port = 0;
            if (!read_u8(&ctx, &port)) return fallback_db(buf, vaddr, insn);
            if (op <= 0xE5U) {
                kstrcpy(insn->mnemonic, "in");
                ksnprintf(insn->operands, sizeof(insn->operands), "%s, 0x%x", acc, (unsigned)port);
            } else {
                kstrcpy(insn->mnemonic, "out");
                ksnprintf(insn->operands, sizeof(insn->operands), "0x%x, %s", (unsigned)port, acc);
            }
        } else if (op <= 0xEDU) {
            kstrcpy(insn->mnemonic, "in");
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, dx", acc);
        } else {
            kstrcpy(insn->mnemonic, "out");
            ksnprintf(insn->operands, sizeof(insn->operands), "dx, %s", acc);
        }
        return finalize_insn(&ctx, insn);
    }

    // 0xE8: call rel32 | 0xE9: jmp rel32 | 0xEB: jmp rel8
    if (op == 0xE8U || op == 0xE9U) {
        uint32_t rel32 = 0;
        if (!read_u32(&ctx, &rel32)) return fallback_db(buf, vaddr, insn);
        uint64_t tgt = (uint64_t)((int64_t)(ctx.vaddr + ctx.pos) + (int64_t)(int32_t)rel32);
        kstrcpy(insn->mnemonic, (op == 0xE8U) ? "call" : "jmp");
        ksnprintf(insn->operands, sizeof(insn->operands), "0x%llx", (unsigned long long)tgt);
        if (op == 0xE8U) {
            insn->is_call = true;
        } else {
            insn->is_branch = true;
        }
        insn->has_target  = true;
        insn->target_addr = tgt;
        return finalize_insn(&ctx, insn);
    }
    if (op == 0xEBU) {
        uint8_t rel8 = 0;
        if (!read_u8(&ctx, &rel8)) return fallback_db(buf, vaddr, insn);
        uint64_t tgt = (uint64_t)((int64_t)(ctx.vaddr + ctx.pos) + (int64_t)(int8_t)rel8);
        kstrcpy(insn->mnemonic, "jmp");
        ksnprintf(insn->operands, sizeof(insn->operands), "0x%llx", (unsigned long long)tgt);
        insn->is_branch   = true;
        insn->has_target  = true;
        insn->target_addr = tgt;
        return finalize_insn(&ctx, insn);
    }

    // 0xF4: hlt | 0xF5, 0xF8..0xFD: flag/system ops
    if (op == 0xF4U) {
        kstrcpy(insn->mnemonic, "hlt");
        insn->is_trap_or_priv = true;
        return finalize_insn(&ctx, insn);
    }
    if (op == 0xF5U) { kstrcpy(insn->mnemonic, "cmc"); return finalize_insn(&ctx, insn); }
    if (op == 0xF8U) { kstrcpy(insn->mnemonic, "clc"); return finalize_insn(&ctx, insn); }
    if (op == 0xF9U) { kstrcpy(insn->mnemonic, "stc"); return finalize_insn(&ctx, insn); }
    if (op == 0xFAU) { kstrcpy(insn->mnemonic, "cli"); insn->is_trap_or_priv = true; return finalize_insn(&ctx, insn); }
    if (op == 0xFBU) { kstrcpy(insn->mnemonic, "sti"); insn->is_trap_or_priv = true; return finalize_insn(&ctx, insn); }
    if (op == 0xFCU) { kstrcpy(insn->mnemonic, "cld"); return finalize_insn(&ctx, insn); }
    if (op == 0xFDU) { kstrcpy(insn->mnemonic, "std"); return finalize_insn(&ctx, insn); }

    // 0xF6, 0xF7: Group 3 (test, not, neg, mul, imul, div, idiv)
    if (op == 0xF6U || op == 0xF7U) {
        int sz = (op == 0xF6U) ? 1 : std_op_sz;
        modrm_info_t m;
        if (!decode_modrm(&ctx, &m)) return fallback_db(buf, vaddr, insn);

        if (m.subop == 0U || m.subop == 1U) {
            char imm_str[24];
            if (sz == 1) {
                uint8_t imm8 = 0;
                if (!read_u8(&ctx, &imm8)) return fallback_db(buf, vaddr, insn);
                ksnprintf(imm_str, sizeof(imm_str), "0x%x", (unsigned)imm8);
            } else if (sz == 2) {
                uint16_t imm16 = 0;
                if (!read_u16(&ctx, &imm16)) return fallback_db(buf, vaddr, insn);
                ksnprintf(imm_str, sizeof(imm_str), "0x%x", (unsigned)imm16);
            } else {
                uint32_t imm32 = 0;
                if (!read_u32(&ctx, &imm32)) return fallback_db(buf, vaddr, insn);
                format_imm_op(imm_str, sizeof(imm_str), imm32, sz, sz == 8);
            }
            kstrcpy(insn->mnemonic, "test");
            char rm_str[36];
            bool rip_used = false;
            format_rm_operand(&ctx, &m, sz, !m.is_reg, rm_str, sizeof(rm_str), insn, &rip_used);
            ksnprintf(insn->operands, sizeof(insn->operands), "%s, %s", rm_str, imm_str);
            if (rip_used) append_rip_comment(insn);
            return finalize_insn(&ctx, insn);
        }

        const char *g3_names[8] = { "test", "test", "not", "neg", "mul", "imul", "div", "idiv" };
        bool lock_ok = (m.subop == 2U || m.subop == 3U);
        set_mnemonic_with_lock(insn, ctx.pfx_lock && lock_ok, !m.is_reg, g3_names[m.subop]);
        char rm_str[40];
        bool rip_used = false;
        format_rm_operand(&ctx, &m, sz, !m.is_reg, rm_str, sizeof(rm_str), insn, &rip_used);
        ksnprintf(insn->operands, sizeof(insn->operands), "%s", rm_str);
        if (rip_used) append_rip_comment(insn);
        return finalize_insn(&ctx, insn);
    }

    // 0xFE: Group 4 (inc/dec r/m8)
    if (op == 0xFEU) {
        modrm_info_t m;
        if (!decode_modrm(&ctx, &m) || m.subop > 1U) return fallback_db(buf, vaddr, insn);
        set_mnemonic_with_lock(insn, ctx.pfx_lock, !m.is_reg, (m.subop == 0U) ? "inc" : "dec");
        char rm_str[40];
        bool rip_used = false;
        format_rm_operand(&ctx, &m, 1, !m.is_reg, rm_str, sizeof(rm_str), insn, &rip_used);
        ksnprintf(insn->operands, sizeof(insn->operands), "%s", rm_str);
        if (rip_used) append_rip_comment(insn);
        return finalize_insn(&ctx, insn);
    }

    // 0xFF: Group 5 (inc, dec, call r/m64, jmp r/m64, push r/m64)
    if (op == 0xFFU) {
        modrm_info_t m;
        if (!decode_modrm(&ctx, &m)) return fallback_db(buf, vaddr, insn);

        int sz = std_op_sz;
        if (m.subop == 0U || m.subop == 1U) {
            set_mnemonic_with_lock(insn, ctx.pfx_lock, !m.is_reg, (m.subop == 0U) ? "inc" : "dec");
        } else if (m.subop == 2U) {
            kstrcpy(insn->mnemonic, "call");
            insn->is_call = true;
            sz = 8;
        } else if (m.subop == 4U) {
            kstrcpy(insn->mnemonic, "jmp");
            insn->is_branch = true;
            sz = 8;
        } else if (m.subop == 6U) {
            kstrcpy(insn->mnemonic, "push");
            sz = stack_op_sz;
        } else {
            return fallback_db(buf, vaddr, insn);
        }

        char rm_str[40];
        bool rip_used = false;
        format_rm_operand(&ctx, &m, sz, !m.is_reg, rm_str, sizeof(rm_str), insn, &rip_used);
        ksnprintf(insn->operands, sizeof(insn->operands), "%s", rm_str);
        if (rip_used) append_rip_comment(insn);
        return finalize_insn(&ctx, insn);
    }

    return fallback_db(buf, vaddr, insn);
}

int re_disasm_one(uint64_t vaddr, nexus_insn_t *out_insn) {
    uint8_t tmp[15];
    size_t avail = 0;

    if (re_read_vmem(vaddr, tmp, sizeof(tmp))) {
        avail = sizeof(tmp);
    } else {
        while (avail < sizeof(tmp)) {
            if (!re_read_vmem(vaddr + avail, &tmp[avail], 1)) {
                break;
            }
            avail++;
        }
    }

    if (avail == 0) {
        if (out_insn) {
            kmemset(out_insn, 0, sizeof(*out_insn));
        }
        return 0;
    }

    return re_disasm_buffer(tmp, avail, vaddr, out_insn);
}

EXTERN_C_END
