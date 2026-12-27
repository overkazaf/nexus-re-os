#include "re_core.h"
#include "scale_index.h"
#include "project_db.h"
#include "cross_arch.h"
#include "klibc.h"

// ============================================================================
// NEXUS-RE OS v4.0 OMEGA // Multi-Arch (x86_64 + ARM64 + RISC-V64) Pseudo-C
// Bare-Metal Ring-0 Decompiler Engine (-mno-sse, zero FPU, static .bss state)
// ============================================================================

#define DECOMP_MAX_INSNS      96
#define MULTIARCH_MAX_INSNS   80
#define DECOMP_CALLEE_SCAN    32

#define SHF_ALLOC_BIT         0x2ULL
#define SHF_EXEC_BIT          0x4ULL
#define PT_LOAD_SEG           1U
#define PF_X_SEG              0x1U
#define STT_OBJECT_SYM        1U
#define STT_FUNC_SYM          2U

// Canonical x86_64 GPR indices matching disasm_x86_64.cpp
enum {
    GPR_RAX = 0,
    GPR_RCX = 1,
    GPR_RDX = 2,
    GPR_RBX = 3,
    GPR_RSP = 4,
    GPR_RBP = 5,
    GPR_RSI = 6,
    GPR_RDI = 7,
    GPR_R8  = 8,
    GPR_R9  = 9,
    GPR_R10 = 10,
    GPR_R11 = 11,
    GPR_R12 = 12,
    GPR_R13 = 13,
    GPR_R14 = 14,
    GPR_R15 = 15
};

typedef enum {
    OP_NONE = 0,
    OP_REG  = 1,
    OP_IMM  = 2,
    OP_MEM  = 3,
    OP_SPEC = 4
} op_kind_t;

typedef struct {
    op_kind_t kind;
    int8_t    gpr;         // 0..15 if OP_REG, else -1
    uint8_t   size;        // 1, 2, 4, 8 (0 if unspecified memory size)
    bool      is_neg_imm;
    bool      is_rip_mem;
    uint64_t  imm;
    char      raw[44];
    char      mem_inner[40];
    char      seg_pfx[8];
} parsed_op_t;

typedef struct {
    nexus_insn_t insn;
    uint8_t      op_count;
    parsed_op_t  ops[3];

    bool         is_patched;
    bool         is_boilerplate;
    bool         is_leader;
    bool         is_loop_header;
    bool         is_back_edge;
    bool         has_goto_ref;
    bool         inline_ret;
    bool         jmp_is_epilogue_ret;
    bool         skip_unreachable_tramp;
    bool         skip_arg_fold;
    char         inline_ret_expr[32];
} decomp_insn_t;

typedef enum {
    FLAG_NONE      = 0,
    FLAG_CMP       = 1,
    FLAG_TEST_SELF = 2,
    FLAG_TEST_MASK = 3,
    FLAG_BT        = 4,
    FLAG_RESULT    = 5
} flag_kind_t;

typedef struct {
    flag_kind_t kind;
    uint64_t    src_addr;
    bool        src_patched;
    char        lhs[44];
    char        rhs[44];
} flag_state_t;

// Static .bss buffers keep Ring-0 kernel stack frames tiny (< 256 bytes)
static decomp_insn_t s_insns[DECOMP_MAX_INSNS];
static decomp_insn_t s_callee_tmp;
static char          s_reg_expr[16][48];
static bool          s_reg_valid[16];
static flag_state_t  s_flags;
static uint64_t      s_cur_func_start = 0;

// Multi-Arch (ARM64 / RISC-V64) .bss operand & constant-propagation tables
static char          s_ma_ops[MULTIARCH_MAX_INSNS][4][40];
static uint8_t       s_ma_op_cnt[MULTIARCH_MAX_INSNS];
static uint64_t      s_ma_const_val[32];
static bool          s_ma_const_valid[32];

static const uint8_t kSysVParamGprs[6] = {
    GPR_RDI, GPR_RSI, GPR_RDX, GPR_RCX, GPR_R8, GPR_R9
};

static const char *const kSysVParamNames64[6] = {
    "arg1_rdi", "arg2_rsi", "arg3_rdx", "arg4_rcx", "arg5_r8", "arg6_r9"
};

static const char *const kSysVParamNames32[6] = {
    "arg1_edi", "arg2_esi", "arg3_edx", "arg4_ecx", "arg5_r8d", "arg6_r9d"
};

static const char *const kSysVShortNames[6] = {
    "rdi", "rsi", "rdx", "rcx", "r8", "r9"
};

static const char *const kCanonReg64[16] = {
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15"
};

// ============================================================================
// Low-Level String & Target Memory Helpers
// ============================================================================

static void copy_trunc(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) return;
    size_t i = 0;
    if (src) {
        while (i + 1 < cap && src[i] != '\0') {
            dst[i] = src[i];
            i++;
        }
    }
    dst[i] = '\0';
}

static void trim_inplace(char *s) {
    if (!s) return;
    char *p = s;
    while (*p && kisspace(*p)) p++;
    if (p != s) {
        size_t len = kstrlen(p);
        kmemmove(s, p, len + 1);
    }
    size_t len = kstrlen(s);
    while (len > 0 && kisspace(s[len - 1])) {
        s[--len] = '\0';
    }
}

static const char *resolve_var_name(uint64_t fn_addr, const char *raw_name) {
    if (!raw_name || !raw_name[0]) return raw_name;
    const char *alias = proj_lookup_var_alias(fn_addr, raw_name);
    return (alias && alias[0]) ? alias : raw_name;
}

static bool get_exec_range_for_addr(uint64_t vaddr, uint64_t *out_start, uint64_t *out_end) {
    bool has_exec_sec = false;
    for (int i = 0; i < g_target.section_count; i++) {
        const re_section_t *sec = &g_target.sections[i];
        if ((sec->sh_flags & SHF_EXEC_BIT) && sec->size > 0) {
            has_exec_sec = true;
            if (vaddr >= sec->vaddr && vaddr < sec->vaddr + sec->size) {
                if (out_start) *out_start = sec->vaddr;
                if (out_end)   *out_end   = sec->vaddr + sec->size;
                return true;
            }
        }
    }
    if (!has_exec_sec) {
        for (int i = 0; i < g_target.segment_count; i++) {
            const re_segment_t *seg = &g_target.segments[i];
            if (seg->p_type == PT_LOAD_SEG && (seg->p_flags & PF_X_SEG) && seg->memsz > 0) {
                if (vaddr >= seg->vaddr && vaddr < seg->vaddr + seg->memsz) {
                    if (out_start) *out_start = seg->vaddr;
                    if (out_end)   *out_end   = seg->vaddr + seg->memsz;
                    return true;
                }
            }
        }
    }
    return false;
}

static bool is_mapped_target_vaddr(uint64_t vaddr) {
    if (!g_target.loaded || vaddr < 0x10000ULL) return false;
    if (vaddr < g_target.base_vaddr || vaddr >= g_target.end_vaddr) return false;

    for (int i = 0; i < g_target.section_count; i++) {
        const re_section_t *sec = &g_target.sections[i];
        if ((sec->sh_flags & SHF_ALLOC_BIT) && sec->size > 0) {
            if (vaddr >= sec->vaddr && vaddr < sec->vaddr + sec->size) {
                return true;
            }
        }
    }
    for (int i = 0; i < g_target.segment_count; i++) {
        const re_segment_t *seg = &g_target.segments[i];
        if (seg->p_type == PT_LOAD_SEG && seg->memsz > 0) {
            if (vaddr >= seg->vaddr && vaddr < seg->vaddr + seg->memsz) {
                return true;
            }
        }
    }
    return false;
}

static bool is_exec_target_vaddr(uint64_t vaddr) {
    return get_exec_range_for_addr(vaddr, NULL, NULL);
}

static bool is_callee_saved_gpr(int gpr) {
    return gpr == GPR_RBX || gpr == GPR_RBP ||
           (gpr >= GPR_R12 && gpr <= GPR_R15);
}

static int sysv_param_index(int gpr) {
    for (int i = 0; i < 6; i++) {
        if ((int)kSysVParamGprs[i] == gpr) return i;
    }
    return -1;
}

// Lookup GPR index (0..15) and byte width (1, 2, 4, 8) from Intel register name
static bool match_gpr_name(const char *s, int8_t *out_gpr, uint8_t *out_sz) {
    if (!s || !s[0]) return false;

    static const char *const r64[16] = {
        "rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
        "r8","r9","r10","r11","r12","r13","r14","r15"
    };
    static const char *const r32[16] = {
        "eax","ecx","edx","ebx","esp","ebp","esi","edi",
        "r8d","r9d","r10d","r11d","r12d","r13d","r14d","r15d"
    };
    static const char *const r16[16] = {
        "ax","cx","dx","bx","sp","bp","si","di",
        "r8w","r9w","r10w","r11w","r12w","r13w","r14w","r15w"
    };
    static const char *const r8[16] = {
        "al","cl","dl","bl","spl","bpl","sil","dil",
        "r8b","r9b","r10b","r11b","r12b","r13b","r14b","r15b"
    };
    static const char *const r8_hi[4] = { "ah", "ch", "dh", "bh" };

    for (int i = 0; i < 16; i++) {
        if (kstrcmp(s, r64[i]) == 0) { *out_gpr = (int8_t)i; *out_sz = 8; return true; }
        if (kstrcmp(s, r32[i]) == 0) { *out_gpr = (int8_t)i; *out_sz = 4; return true; }
        if (kstrcmp(s, r16[i]) == 0) { *out_gpr = (int8_t)i; *out_sz = 2; return true; }
        if (kstrcmp(s, r8[i])  == 0) { *out_gpr = (int8_t)i; *out_sz = 1; return true; }
    }
    for (int i = 0; i < 4; i++) {
        if (kstrcmp(s, r8_hi[i]) == 0) { *out_gpr = (int8_t)i; *out_sz = 1; return true; }
    }
    return false;
}

// ============================================================================
// Printable ASCII String & Symbol Resolution
// ============================================================================

static bool try_read_target_cstring(uint64_t vaddr, char *out_lit, size_t out_cap) {
    if (!out_lit || out_cap < 12) return false;
    if (!is_mapped_target_vaddr(vaddr) || is_exec_target_vaddr(vaddr)) return false;

    uint8_t raw[80];
    size_t  avail = 0;
    while (avail < sizeof(raw)) {
        if (!re_read_vmem(vaddr + avail, &raw[avail], 1)) break;
        if (raw[avail] == 0) {
            avail++;
            break;
        }
        avail++;
    }

    if (avail < 5) return false;
    bool saw_nul = (raw[avail - 1] == 0);
    size_t str_len = saw_nul ? (avail - 1) : avail;
    if (str_len < 4) return false;
    if (!saw_nul && str_len < 16) return false;

    size_t printable_cnt = 0;
    for (size_t i = 0; i < str_len; i++) {
        uint8_t c = raw[i];
        if (c >= 0x20U && c <= 0x7EU) {
            printable_cnt++;
        } else if (c == '\n' || c == '\r' || c == '\t') {
            // Allowed standard C whitespace escape
        } else {
            return false;
        }
    }
    if (printable_cnt < 4) return false;

    // Format quoted & escaped string literal truncated neatly to ~25 visible chars
    const size_t max_vis = 25;
    size_t pos = 0;
    out_lit[pos++] = '"';

    size_t vis = 0;
    bool   truncated = false;
    for (size_t i = 0; i < str_len; i++) {
        if (vis >= max_vis || pos + 6 >= out_cap) {
            truncated = true;
            break;
        }
        char c = (char)raw[i];
        if (c == '\n') {
            // Omit trailing newline clutter if right at end of string
            if (i + 1 == str_len) break;
            out_lit[pos++] = '\\';
            out_lit[pos++] = 'n';
            vis += 2;
        } else if (c == '\r') {
            out_lit[pos++] = '\\';
            out_lit[pos++] = 'r';
            vis += 2;
        } else if (c == '\t') {
            out_lit[pos++] = '\\';
            out_lit[pos++] = 't';
            vis += 2;
        } else if (c == '"' || c == '\\') {
            out_lit[pos++] = '\\';
            out_lit[pos++] = c;
            vis += 2;
        } else {
            out_lit[pos++] = c;
            vis++;
        }
    }

    if (truncated || !saw_nul) {
        if (pos + 5 < out_cap) {
            out_lit[pos++] = '.';
            out_lit[pos++] = '.';
            out_lit[pos++] = '.';
        }
    }
    out_lit[pos++] = '"';
    out_lit[pos]   = '\0';
    return true;
}

static bool resolve_exact_data_or_func_symbol(uint64_t vaddr, char *out_name, size_t cap, bool *out_is_func) {
    if (out_is_func) *out_is_func = false;
    for (int i = 0; i < g_target.symbol_count; i++) {
        const re_symbol_t *sym = &g_target.symbols[i];
        if (sym->vaddr == vaddr && sym->name[0] != '\0' &&
            sym->name[0] != '.' && sym->name[0] != '$') {
            copy_trunc(out_name, cap, sym->name);
            if (out_is_func) {
                *out_is_func = (sym->type == STT_FUNC_SYM) || is_exec_target_vaddr(vaddr);
            }
            return true;
        }
        if (sym->vaddr > vaddr) break;
    }

    uint64_t delta = 0;
    char tmp[48];
    if (re_symbol_at(vaddr, tmp, sizeof(tmp), &delta) && delta == 0 &&
        tmp[0] != '.' && tmp[0] != '$') {
        copy_trunc(out_name, cap, tmp);
        if (out_is_func) *out_is_func = is_exec_target_vaddr(vaddr);
        return true;
    }
    return false;
}

static bool resolve_pointer_expr(uint64_t vaddr, bool allow_cstring, char *out_expr, size_t cap) {
    if (!is_mapped_target_vaddr(vaddr)) return false;

    if (allow_cstring && try_read_target_cstring(vaddr, out_expr, cap)) {
        return true;
    }

    char gfield[48];
    if (proj_lookup_field_access(vaddr, "", 0, gfield, sizeof(gfield)) != NULL) {
        ksnprintf(out_expr, cap, "&%s", gfield);
        return true;
    }

    char sym[40];
    bool is_func = false;
    if (resolve_exact_data_or_func_symbol(vaddr, sym, sizeof(sym), &is_func)) {
        ksnprintf(out_expr, cap, "&%s", sym);
        return true;
    }

    // Check offset inside a sized STT_OBJECT array/struct symbol
    for (int i = 0; i < g_target.symbol_count; i++) {
        const re_symbol_t *s = &g_target.symbols[i];
        if (s->type == STT_OBJECT_SYM && s->size > 0 &&
            vaddr > s->vaddr && vaddr < s->vaddr + s->size &&
            s->name[0] != '.' && s->name[0] != '$') {
            ksnprintf(out_expr, cap, "(&%s + 0x%llx)",
                      s->name, (unsigned long long)(vaddr - s->vaddr));
            return true;
        }
    }
    return false;
}

// ============================================================================
// Operand Parsing & Memory Expression Formatting
// ============================================================================

static void parse_single_operand(const char *raw_in, const nexus_insn_t *insn, parsed_op_t *op) {
    kmemset(op, 0, sizeof(*op));
    op->gpr = -1;
    if (!raw_in || !raw_in[0]) return;

    copy_trunc(op->raw, sizeof(op->raw), raw_in);
    trim_inplace(op->raw);
    if (!op->raw[0]) return;

    int8_t  gpr = -1;
    uint8_t rsz = 0;
    if (match_gpr_name(op->raw, &gpr, &rsz)) {
        op->kind = OP_REG;
        op->gpr  = gpr;
        op->size = rsz;
        return;
    }

    // Memory operand: optional "<size> ptr ", optional "<seg>:", "[...]"
    const char *lbr = kstrchr(op->raw, '[');
    const char *rbr = lbr ? kstrchr(lbr, ']') : NULL;
    if (lbr && rbr && rbr > lbr) {
        op->kind = OP_MEM;
        if (kstrncmp(op->raw, "byte ptr ", 9) == 0)       op->size = 1;
        else if (kstrncmp(op->raw, "word ptr ", 9) == 0)  op->size = 2;
        else if (kstrncmp(op->raw, "dword ptr ", 10) == 0) op->size = 4;
        else if (kstrncmp(op->raw, "qword ptr ", 10) == 0) op->size = 8;

        if (kstrstr(op->raw, "fs:") != NULL) copy_trunc(op->seg_pfx, sizeof(op->seg_pfx), "fs");
        else if (kstrstr(op->raw, "gs:") != NULL) copy_trunc(op->seg_pfx, sizeof(op->seg_pfx), "gs");

        size_t inner_len = (size_t)(rbr - (lbr + 1));
        if (inner_len >= sizeof(op->mem_inner)) inner_len = sizeof(op->mem_inner) - 1;
        kmemcpy(op->mem_inner, lbr + 1, inner_len);
        op->mem_inner[inner_len] = '\0';
        trim_inplace(op->mem_inner);

        if (kstrncmp(op->mem_inner, "rip", 3) == 0 || kstrncmp(op->mem_inner, "eip", 3) == 0) {
            op->is_rip_mem = true;
            if (insn && insn->has_target) {
                op->imm = insn->target_addr;
            }
        }
        return;
    }

    // Immediate operand: hex or decimal, positive or negative
    const char *p = op->raw;
    if (*p == '-') {
        const char *endp = NULL;
        int64_t sv = kstrtoll(p, &endp, 0);
        if (endp && *endp == '\0') {
            op->kind       = OP_IMM;
            op->is_neg_imm = true;
            op->imm        = (uint64_t)sv;
            return;
        }
    } else if (kisdigit(*p)) {
        const char *endp = NULL;
        uint64_t uv = kstrtoull(p, &endp, 0);
        if (endp && *endp == '\0') {
            op->kind = OP_IMM;
            op->imm  = uv;
            return;
        }
    }

    op->kind = OP_SPEC;
}

static void decode_and_parse_insn(uint64_t pc, decomp_insn_t *di) {
    kmemset(di, 0, sizeof(*di));
    re_disasm_one(pc, &di->insn);
    if (di->insn.len == 0) return;

    for (uint8_t k = 0; k < di->insn.len; k++) {
        if (re_is_byte_patched(pc + k, NULL)) {
            di->is_patched = true;
            break;
        }
    }

    // Copy operands and strip any disassembler "; 0x..." RIP comment suffix
    char clean_ops[48];
    copy_trunc(clean_ops, sizeof(clean_ops), di->insn.operands);
    char *semi = (char *)kstrchr(clean_ops, ';');
    if (semi) *semi = '\0';
    trim_inplace(clean_ops);
    if (!clean_ops[0]) return;

    char *cur = clean_ops;
    while (cur && *cur && di->op_count < 3) {
        char *comma = (char *)kstrchr(cur, ',');
        if (comma) *comma = '\0';
        parse_single_operand(cur, &di->insn, &di->ops[di->op_count]);
        di->op_count++;
        cur = comma ? (comma + 1) : NULL;
    }
}

// Extract GPRs referenced inside a memory operand `[base + idx*scale + disp]`
static void mark_mem_read_gprs(const parsed_op_t *op, bool read_out[16]) {
    if (!op || op->kind != OP_MEM || op->is_rip_mem) return;
    const char *p = op->mem_inner;
    while (*p) {
        while (*p && (kisspace(*p) || *p == '+' || *p == '-' || *p == '*')) p++;
        if (!*p) break;
        char tok[16];
        size_t ti = 0;
        while (*p && !kisspace(*p) && *p != '+' && *p != '-' && *p != '*') {
            if (ti + 1 < sizeof(tok)) tok[ti++] = *p;
            p++;
        }
        tok[ti] = '\0';
        int8_t  g  = -1;
        uint8_t sz = 0;
        if (match_gpr_name(tok, &g, &sz) && g >= 0 && g < 16) {
            read_out[(int)g] = true;
        }
    }
}

static const char *c_ptr_type_for_size(uint8_t sz, bool is_signed) {
    if (is_signed) {
        switch (sz) {
            case 1:  return "int8_t";
            case 2:  return "int16_t";
            case 4:  return "int32_t";
            default: return "int64_t";
        }
    }
    switch (sz) {
        case 1:  return "uint8_t";
        case 2:  return "uint16_t";
        case 4:  return "uint32_t";
        default: return "uint64_t";
    }
}

// Format inner `[...]` tokens, resolving embedded data addresses & custom variable aliases
static void format_inner_addr_terms(const char *inner, char *out, size_t cap, bool *out_compound) {
    if (out_compound) *out_compound = false;
    out[0] = '\0';
    if (!inner || !inner[0]) return;

    const char *p = inner;
    int term_cnt = 0;
    while (*p) {
        while (*p && kisspace(*p)) p++;
        if (!*p) break;

        char sign = '+';
        if (*p == '+' || *p == '-') {
            sign = *p++;
            while (*p && kisspace(*p)) p++;
        }

        char tok[32];
        size_t ti = 0;
        while (*p && !kisspace(*p) && *p != '+' && *p != '-') {
            if (ti + 1 < sizeof(tok)) tok[ti++] = *p;
            p++;
        }
        tok[ti] = '\0';
        if (!tok[0]) break;

        char formatted_tok[40];
        const char *star = kstrchr(tok, '*');
        if (star) {
            if (out_compound) *out_compound = true;
            size_t rlen = (size_t)(star - tok);
            char rpart[16];
            if (rlen >= sizeof(rpart)) rlen = sizeof(rpart) - 1;
            kmemcpy(rpart, tok, rlen);
            rpart[rlen] = '\0';
            ksnprintf(formatted_tok, sizeof(formatted_tok), "%s * %s",
                      resolve_var_name(s_cur_func_start, rpart), star + 1);
        } else if (sign == '+' && tok[0] == '0' && (tok[1] == 'x' || tok[1] == 'X')) {
            const char *endp = NULL;
            uint64_t addr = kstrtoull(tok, &endp, 16);
            if (endp && *endp == '\0' && resolve_pointer_expr(addr, false, formatted_tok, sizeof(formatted_tok))) {
                // Resolved e.g. 0x40012a4 -> &ENC_VAULT_KEY
            } else {
                copy_trunc(formatted_tok, sizeof(formatted_tok), tok);
            }
        } else {
            copy_trunc(formatted_tok, sizeof(formatted_tok), resolve_var_name(s_cur_func_start, tok));
        }

        size_t cur_len = kstrlen(out);
        if (term_cnt == 0) {
            if (sign == '-') {
                ksnprintf(out, cap, "-%s", formatted_tok);
                if (out_compound) *out_compound = true;
            } else {
                copy_trunc(out, cap, formatted_tok);
            }
        } else {
            if (out_compound) *out_compound = true;
            ksnprintf(out + cur_len, (cur_len < cap) ? (cap - cur_len) : 0,
                      " %c %s", sign, formatted_tok);
        }
        term_cnt++;
    }
}

// Parse simple `[reg]`, `[reg + disp]`, or `[reg - disp]` for C struct field overlay
static bool try_extract_x86_base_disp(const char *mem_inner,
                                      char *out_reg,
                                      size_t reg_cap,
                                      int64_t *out_disp) {
    if (!mem_inner || !mem_inner[0] || !out_reg || reg_cap == 0 || !out_disp) return false;
    if (kstrchr(mem_inner, '*') != NULL) return false;

    const char *p = mem_inner;
    while (*p && kisspace(*p)) p++;

    size_t ri = 0;
    while (*p && !kisspace(*p) && *p != '+' && *p != '-') {
        if (ri + 1 < reg_cap) out_reg[ri++] = *p;
        p++;
    }
    out_reg[ri] = '\0';

    int8_t  gpr = -1;
    uint8_t rsz = 0;
    if (!match_gpr_name(out_reg, &gpr, &rsz) || gpr < 0) {
        return false;
    }

    while (*p && kisspace(*p)) p++;
    if (*p == '\0') {
        *out_disp = 0;
        return true;
    }

    if (*p != '+' && *p != '-') return false;
    char sign = *p++;
    while (*p && kisspace(*p)) p++;
    if (!*p) return false;

    char disp_tok[24];
    size_t di = 0;
    while (*p && !kisspace(*p) && *p != '+' && *p != '-') {
        if (di + 1 < sizeof(disp_tok)) disp_tok[di++] = *p;
        p++;
    }
    disp_tok[di] = '\0';
    while (*p && kisspace(*p)) p++;
    if (*p != '\0') return false;

    const char *endp = NULL;
    uint64_t uval = kstrtoull(disp_tok, &endp, 0);
    if (!endp || *endp != '\0') return false;

    *out_disp = (sign == '-') ? -(int64_t)uval : (int64_t)uval;
    return true;
}

static void format_mem_operand_c(const parsed_op_t *op,
                                 uint8_t fallback_sz,
                                 bool is_lea,
                                 bool is_signed_load,
                                 uint64_t stack_frame_sz,
                                 char *out,
                                 size_t cap) {
    uint8_t sz = (op->size != 0) ? op->size : ((fallback_sz != 0) ? fallback_sz : 8);
    const char *ctype = c_ptr_type_for_size(sz, is_signed_load);

    if (op->seg_pfx[0]) {
        ksnprintf(out, cap, "*(__%s_%s *)(%s)", op->seg_pfx, ctype, op->mem_inner);
        return;
    }

    if (op->is_rip_mem && op->imm != 0) {
        char gfield[48];
        if (proj_lookup_field_access(op->imm, "", 0, gfield, sizeof(gfield)) != NULL) {
            if (is_lea) {
                ksnprintf(out, cap, "&%s", gfield);
            } else {
                copy_trunc(out, cap, gfield);
            }
            return;
        }
        if (is_lea) {
            if (!resolve_pointer_expr(op->imm, true, out, cap)) {
                ksnprintf(out, cap, "(void *)0x%llx", (unsigned long long)op->imm);
            }
            return;
        }
        char sym[40];
        bool is_func = false;
        if (resolve_exact_data_or_func_symbol(op->imm, sym, sizeof(sym), &is_func) && !is_func) {
            ksnprintf(out, cap, "%s", sym);
            return;
        }
        ksnprintf(out, cap, "*(%s *)0x%llx", ctype, (unsigned long long)op->imm);
        return;
    }

    // Check C Struct Pointer Binding `[reg + disp]` -> `ptr->field_name`
    {
        char    base_reg[16];
        int64_t disp = 0;
        char    field_expr[56];
        if (try_extract_x86_base_disp(op->mem_inner, base_reg, sizeof(base_reg), &disp) &&
            proj_lookup_field_access(s_cur_func_start, base_reg, disp,
                                     field_expr, sizeof(field_expr)) != NULL) {
            if (is_lea) {
                ksnprintf(out, cap, "&%s", field_expr);
            } else {
                copy_trunc(out, cap, field_expr);
            }
            return;
        }
    }

    // Stack frame buffer `stack_buf[...]` lifting when `sub rsp, 0x...` was detected
    if (stack_frame_sz > 0 && kstrncmp(op->mem_inner, "rsp", 3) == 0 &&
        (op->mem_inner[3] == '\0' || op->mem_inner[3] == ' ')) {
        const char *sbuf_name = resolve_var_name(s_cur_func_start, "stack_buf");
        const char *rest = op->mem_inner + 3;
        while (*rest && kisspace(*rest)) rest++;
        if (*rest == '\0') {
            if (is_lea) {
                copy_trunc(out, cap, sbuf_name);
            } else if (sz == 1 && !is_signed_load) {
                ksnprintf(out, cap, "%s[0x0]", sbuf_name);
            } else {
                ksnprintf(out, cap, "*(%s *)&%s[0x0]", ctype, sbuf_name);
            }
            return;
        } else if (*rest == '+') {
            rest++;
            while (*rest && kisspace(*rest)) rest++;
            char idx_fmt[36];
            bool dummy_cmp = false;
            format_inner_addr_terms(rest, idx_fmt, sizeof(idx_fmt), &dummy_cmp);
            if (is_lea) {
                ksnprintf(out, cap, "&%s[%s]", sbuf_name, idx_fmt);
            } else if (sz == 1 && !is_signed_load) {
                ksnprintf(out, cap, "%s[%s]", sbuf_name, idx_fmt);
            } else {
                ksnprintf(out, cap, "*(%s *)&%s[%s]", ctype, sbuf_name, idx_fmt);
            }
            return;
        }
    }

    // Direct absolute memory address `[0x4001350]`
    if (op->mem_inner[0] == '0' && (op->mem_inner[1] == 'x' || op->mem_inner[1] == 'X')) {
        const char *endp = NULL;
        uint64_t abs_v = kstrtoull(op->mem_inner, &endp, 16);
        if (endp && *endp == '\0') {
            char gfield[48];
            if (proj_lookup_field_access(abs_v, "", 0, gfield, sizeof(gfield)) != NULL) {
                if (is_lea) ksnprintf(out, cap, "&%s", gfield);
                else copy_trunc(out, cap, gfield);
                return;
            }
            if (is_lea) {
                if (!resolve_pointer_expr(abs_v, true, out, cap)) {
                    ksnprintf(out, cap, "0x%llx", (unsigned long long)abs_v);
                }
                return;
            }
            char sym[40];
            bool is_func = false;
            if (resolve_exact_data_or_func_symbol(abs_v, sym, sizeof(sym), &is_func) && !is_func) {
                ksnprintf(out, cap, "%s", sym);
                return;
            }
            ksnprintf(out, cap, "*(%s *)0x%llx", ctype, (unsigned long long)abs_v);
            return;
        }
    }

    char inner_c[44];
    bool is_compound = false;
    format_inner_addr_terms(op->mem_inner, inner_c, sizeof(inner_c), &is_compound);

    if (is_lea) {
        copy_trunc(out, cap, inner_c);
        return;
    }

    if (is_compound) {
        ksnprintf(out, cap, "*(%s *)(%s)", ctype, inner_c);
    } else {
        ksnprintf(out, cap, "*(%s *)%s", ctype, inner_c);
    }
}

static void format_operand_c(const parsed_op_t *op,
                             uint8_t companion_sz,
                             bool allow_cstring_imm,
                             bool use_atomic_reg_expr,
                             uint64_t stack_frame_sz,
                             char *out,
                             size_t cap) {
    if (!op || op->kind == OP_NONE) {
        out[0] = '\0';
        return;
    }

    if (op->kind == OP_REG) {
        if (use_atomic_reg_expr && op->gpr >= 0 && op->gpr < 16 && s_reg_valid[(int)op->gpr]) {
            copy_trunc(out, cap, s_reg_expr[(int)op->gpr]);
            return;
        }
        if (op->gpr == GPR_RSP && stack_frame_sz > 0) {
            copy_trunc(out, cap, resolve_var_name(s_cur_func_start, "stack_buf"));
            return;
        }
        copy_trunc(out, cap, resolve_var_name(s_cur_func_start, op->raw));
        return;
    }

    if (op->kind == OP_IMM) {
        if (!op->is_neg_imm && resolve_pointer_expr(op->imm, allow_cstring_imm, out, cap)) {
            return;
        }
        copy_trunc(out, cap, op->raw);
        return;
    }

    if (op->kind == OP_MEM) {
        format_mem_operand_c(op, companion_sz, false, false, stack_frame_sz, out, cap);
        return;
    }

    copy_trunc(out, cap, op->raw);
}

// ============================================================================
// Instruction Read/Write GPR Effects & Lightweight Callee Arity Analyzer
// ============================================================================

static void analyze_insn_gpr_rw(const decomp_insn_t *di,
                                bool reads[16],
                                uint8_t read_sz[16],
                                bool writes[16],
                                int tracked_syscall_nr) {
    kmemset(reads, 0, 16 * sizeof(bool));
    kmemset(read_sz, 0, 16 * sizeof(uint8_t));
    kmemset(writes, 0, 16 * sizeof(bool));

    const char *m = di->insn.mnemonic;
    if (!m[0]) return;

    // Zeroing idiom `xor reg, reg` or `sub reg, reg` only writes `reg`
    if ((kstrcmp(m, "xor") == 0 || kstrcmp(m, "sub") == 0) &&
        di->op_count == 2 &&
        di->ops[0].kind == OP_REG && di->ops[1].kind == OP_REG &&
        di->ops[0].gpr == di->ops[1].gpr && di->ops[0].gpr >= 0) {
        writes[(int)di->ops[0].gpr] = true;
        return;
    }

    // Memory addressing base/index registers are ALWAYS read, even on destination stores
    for (uint8_t k = 0; k < di->op_count; k++) {
        if (di->ops[k].kind == OP_MEM) {
            bool mem_r[16];
            kmemset(mem_r, 0, sizeof(mem_r));
            mark_mem_read_gprs(&di->ops[k], mem_r);
            for (int r = 0; r < 16; r++) {
                if (mem_r[r]) {
                    reads[r]   = true;
                    read_sz[r] = 8;
                }
            }
        }
    }

    if (di->insn.is_call) {
        if (di->op_count == 1 && di->ops[0].kind == OP_REG && di->ops[0].gpr >= 0) {
            reads[(int)di->ops[0].gpr]   = true;
            read_sz[(int)di->ops[0].gpr] = di->ops[0].size;
        }
        // SysV caller-saved registers clobbered across call
        writes[GPR_RAX] = true;
        writes[GPR_RCX] = true;
        writes[GPR_RDX] = true;
        writes[GPR_RSI] = true;
        writes[GPR_RDI] = true;
        writes[GPR_R8]  = true;
        writes[GPR_R9]  = true;
        writes[GPR_R10] = true;
        writes[GPR_R11] = true;
        return;
    }

    if (kstrcmp(m, "syscall") == 0 || kstrcmp(m, "int") == 0) {
        reads[GPR_RAX] = true; read_sz[GPR_RAX] = 8;
        reads[GPR_RDI] = true; read_sz[GPR_RDI] = 8;
        if (tracked_syscall_nr != 0x3c && tracked_syscall_nr != 0xe7) {
            reads[GPR_RSI] = true; read_sz[GPR_RSI] = 8;
            reads[GPR_RDX] = true; read_sz[GPR_RDX] = 8;
        }
        writes[GPR_RAX] = true;
        return;
    }

    if (kstrcmp(m, "rdtsc") == 0) {
        writes[GPR_RAX] = true;
        writes[GPR_RDX] = true;
        return;
    }

    if (kstrcmp(m, "cpuid") == 0) {
        reads[GPR_RAX] = true; read_sz[GPR_RAX] = 4;
        reads[GPR_RCX] = true; read_sz[GPR_RCX] = 4;
        writes[GPR_RAX] = true;
        writes[GPR_RBX] = true;
        writes[GPR_RCX] = true;
        writes[GPR_RDX] = true;
        return;
    }

    if (kstrcmp(m, "cdqe") == 0 || kstrcmp(m, "cwde") == 0 || kstrcmp(m, "cbw") == 0) {
        reads[GPR_RAX] = true; read_sz[GPR_RAX] = 4;
        writes[GPR_RAX] = true;
        return;
    }

    if (kstrcmp(m, "cqo") == 0 || kstrcmp(m, "cdq") == 0 || kstrcmp(m, "cwd") == 0) {
        reads[GPR_RAX] = true; read_sz[GPR_RAX] = 8;
        writes[GPR_RDX] = true;
        return;
    }

    if (kstrcmp(m, "push") == 0) {
        if (di->op_count >= 1 && di->ops[0].kind == OP_REG && di->ops[0].gpr >= 0) {
            reads[(int)di->ops[0].gpr]   = true;
            read_sz[(int)di->ops[0].gpr] = di->ops[0].size;
        }
        return;
    }

    if (kstrcmp(m, "pop") == 0) {
        if (di->op_count >= 1 && di->ops[0].kind == OP_REG && di->ops[0].gpr >= 0) {
            writes[(int)di->ops[0].gpr] = true;
        }
        return;
    }

    // Pure compare / test / bt read both operands without writing any GPR
    if (kstrcmp(m, "cmp") == 0 || kstrcmp(m, "test") == 0 || kstrcmp(m, "bt") == 0) {
        for (uint8_t k = 0; k < di->op_count; k++) {
            if (di->ops[k].kind == OP_REG && di->ops[k].gpr >= 0) {
                reads[(int)di->ops[k].gpr]   = true;
                read_sz[(int)di->ops[k].gpr] = di->ops[k].size;
            }
        }
        return;
    }

    // Pure overwrite moves (`mov`, `movabs`, `movzx`, `movsx`, `movsxd`, `lea`, `set*`)
    bool pure_write_op0 =
        kstrcmp(m, "mov") == 0 || kstrcmp(m, "movabs") == 0 ||
        kstrcmp(m, "movzx") == 0 || kstrcmp(m, "movsx") == 0 ||
        kstrcmp(m, "movsxd") == 0 || kstrcmp(m, "lea") == 0 ||
        kstrncmp(m, "set", 3) == 0 ||
        (kstrcmp(m, "imul") == 0 && di->op_count == 3);

    if (pure_write_op0) {
        for (uint8_t k = 1; k < di->op_count; k++) {
            if (di->ops[k].kind == OP_REG && di->ops[k].gpr >= 0) {
                reads[(int)di->ops[k].gpr]   = true;
                read_sz[(int)di->ops[k].gpr] = di->ops[k].size;
            }
        }
        if (di->op_count >= 1 && di->ops[0].kind == OP_REG && di->ops[0].gpr >= 0) {
            writes[(int)di->ops[0].gpr] = true;
        }
        return;
    }

    // Read-modify-write ALU / shift / cmov / xchg instructions
    for (uint8_t k = 0; k < di->op_count; k++) {
        if (di->ops[k].kind == OP_REG && di->ops[k].gpr >= 0) {
            reads[(int)di->ops[k].gpr]   = true;
            read_sz[(int)di->ops[k].gpr] = di->ops[k].size;
        }
    }
    if (di->op_count >= 1 && di->ops[0].kind == OP_REG && di->ops[0].gpr >= 0) {
        writes[(int)di->ops[0].gpr] = true;
    }
    if ((kstrcmp(m, "xchg") == 0 || kstrcmp(m, "xadd") == 0) &&
        di->op_count >= 2 && di->ops[1].kind == OP_REG && di->ops[1].gpr >= 0) {
        writes[(int)di->ops[1].gpr] = true;
    }
}

// Fast bounded scan of a target callee to determine its incoming parameter arity (0..6)
static int inspect_callee_arity(uint64_t callee_addr) {
    if (!is_exec_target_vaddr(callee_addr)) return -1;

    char cname[48];
    bool is_fn = false;
    if (resolve_exact_data_or_func_symbol(callee_addr, cname, sizeof(cname), &is_fn)) {
        if (kstrcmp(cname, "main") == 0)   return 2;
        if (kstrcmp(cname, "_start") == 0) return 0;
    }

    bool    written[16];
    bool    param_used[6];
    kmemset(written, 0, sizeof(written));
    kmemset(param_used, 0, sizeof(param_used));

    uint64_t pc = callee_addr;
    int      tracked_eax_imm = -1;

    for (int step = 0; step < DECOMP_CALLEE_SCAN; step++) {
        decode_and_parse_insn(pc, &s_callee_tmp);
        if (s_callee_tmp.insn.len == 0) break;

        if ((kstrcmp(s_callee_tmp.insn.mnemonic, "mov") == 0 ||
             kstrcmp(s_callee_tmp.insn.mnemonic, "movabs") == 0) &&
            s_callee_tmp.op_count == 2 && s_callee_tmp.ops[0].kind == OP_REG &&
            s_callee_tmp.ops[0].gpr == GPR_RAX && s_callee_tmp.ops[1].kind == OP_IMM) {
            tracked_eax_imm = (int)s_callee_tmp.ops[1].imm;
        } else if (kstrcmp(s_callee_tmp.insn.mnemonic, "xor") == 0 && s_callee_tmp.op_count == 2 &&
                   s_callee_tmp.ops[0].kind == OP_REG && s_callee_tmp.ops[1].kind == OP_REG &&
                   s_callee_tmp.ops[0].gpr == GPR_RAX && s_callee_tmp.ops[1].gpr == GPR_RAX) {
            tracked_eax_imm = 0;
        }

        bool    r[16], w[16];
        uint8_t rsz[16];
        analyze_insn_gpr_rw(&s_callee_tmp, r, rsz, w, tracked_eax_imm);

        for (int p = 0; p < 6; p++) {
            int g = (int)kSysVParamGprs[p];
            if (r[g] && !written[g]) {
                param_used[p] = true;
            }
        }
        for (int g = 0; g < 16; g++) {
            if (w[g]) written[g] = true;
        }

        if (s_callee_tmp.insn.is_ret || kstrcmp(s_callee_tmp.insn.mnemonic, "ud2") == 0) break;
        if (s_callee_tmp.insn.is_branch && !s_callee_tmp.insn.is_cond_branch &&
            s_callee_tmp.insn.has_target && s_callee_tmp.insn.target_addr == pc) {
            break;
        }
        pc += s_callee_tmp.insn.len;
    }

    int arity = 0;
    for (int p = 0; p < 6; p++) {
        if (param_used[p]) arity = p + 1;
    }
    return arity;
}

// ============================================================================
// Condition Code Mapping (`cmp`, `test`, `bt`, `FLAG_RESULT` -> C Expression)
// ============================================================================

static void build_cond_expr(const char *cc, const flag_state_t *fl, char *out, size_t cap) {
    if (!cc || !cc[0]) {
        copy_trunc(out, cap, "cond");
        return;
    }

    if (fl->kind == FLAG_CMP) {
        if (kstrcmp(cc, "e") == 0 || kstrcmp(cc, "z") == 0) {
            ksnprintf(out, cap, "%s == %s", fl->lhs, fl->rhs);
        } else if (kstrcmp(cc, "ne") == 0 || kstrcmp(cc, "nz") == 0) {
            ksnprintf(out, cap, "%s != %s", fl->lhs, fl->rhs);
        } else if (kstrcmp(cc, "g") == 0) {
            ksnprintf(out, cap, "%s > %s", fl->lhs, fl->rhs);
        } else if (kstrcmp(cc, "ge") == 0) {
            ksnprintf(out, cap, "%s >= %s", fl->lhs, fl->rhs);
        } else if (kstrcmp(cc, "l") == 0) {
            ksnprintf(out, cap, "%s < %s", fl->lhs, fl->rhs);
        } else if (kstrcmp(cc, "le") == 0) {
            ksnprintf(out, cap, "%s <= %s", fl->lhs, fl->rhs);
        } else if (kstrcmp(cc, "a") == 0) {
            ksnprintf(out, cap, "(uint)%s > %s", fl->lhs, fl->rhs);
        } else if (kstrcmp(cc, "ae") == 0 || kstrcmp(cc, "nc") == 0) {
            ksnprintf(out, cap, "(uint)%s >= %s", fl->lhs, fl->rhs);
        } else if (kstrcmp(cc, "b") == 0 || kstrcmp(cc, "c") == 0) {
            ksnprintf(out, cap, "(uint)%s < %s", fl->lhs, fl->rhs);
        } else if (kstrcmp(cc, "be") == 0) {
            ksnprintf(out, cap, "(uint)%s <= %s", fl->lhs, fl->rhs);
        } else if (kstrcmp(cc, "s") == 0) {
            ksnprintf(out, cap, "(int)(%s - %s) < 0", fl->lhs, fl->rhs);
        } else if (kstrcmp(cc, "ns") == 0) {
            ksnprintf(out, cap, "(int)(%s - %s) >= 0", fl->lhs, fl->rhs);
        } else {
            ksnprintf(out, cap, "cond_%s(%s, %s)", cc, fl->lhs, fl->rhs);
        }
        return;
    }

    if (fl->kind == FLAG_TEST_SELF || fl->kind == FLAG_RESULT) {
        if (kstrcmp(cc, "e") == 0 || kstrcmp(cc, "z") == 0) {
            ksnprintf(out, cap, "%s == 0", fl->lhs);
        } else if (kstrcmp(cc, "ne") == 0 || kstrcmp(cc, "nz") == 0) {
            ksnprintf(out, cap, "%s != 0", fl->lhs);
        } else if (kstrcmp(cc, "s") == 0 || kstrcmp(cc, "l") == 0) {
            ksnprintf(out, cap, "(int)%s < 0", fl->lhs);
        } else if (kstrcmp(cc, "ns") == 0 || kstrcmp(cc, "ge") == 0) {
            ksnprintf(out, cap, "(int)%s >= 0", fl->lhs);
        } else if (kstrcmp(cc, "le") == 0) {
            ksnprintf(out, cap, "(int)%s <= 0", fl->lhs);
        } else if (kstrcmp(cc, "g") == 0) {
            ksnprintf(out, cap, "(int)%s > 0", fl->lhs);
        } else {
            ksnprintf(out, cap, "cond_%s(%s)", cc, fl->lhs);
        }
        return;
    }

    if (fl->kind == FLAG_TEST_MASK) {
        if (kstrcmp(cc, "e") == 0 || kstrcmp(cc, "z") == 0) {
            ksnprintf(out, cap, "(%s & %s) == 0", fl->lhs, fl->rhs);
        } else if (kstrcmp(cc, "ne") == 0 || kstrcmp(cc, "nz") == 0) {
            ksnprintf(out, cap, "(%s & %s) != 0", fl->lhs, fl->rhs);
        } else if (kstrcmp(cc, "s") == 0) {
            ksnprintf(out, cap, "(int)(%s & %s) < 0", fl->lhs, fl->rhs);
        } else {
            ksnprintf(out, cap, "cond_%s(%s & %s)", cc, fl->lhs, fl->rhs);
        }
        return;
    }

    if (fl->kind == FLAG_BT) {
        if (kstrcmp(cc, "b") == 0 || kstrcmp(cc, "c") == 0) {
            ksnprintf(out, cap, "((%s >> %s) & 1) != 0", fl->lhs, fl->rhs);
        } else if (kstrcmp(cc, "ae") == 0 || kstrcmp(cc, "nc") == 0) {
            ksnprintf(out, cap, "((%s >> %s) & 1) == 0", fl->lhs, fl->rhs);
        } else {
            ksnprintf(out, cap, "bit_%s(%s, %s)", cc, fl->lhs, fl->rhs);
        }
        return;
    }

    // Fallback symbolic condition name
    if (kstrcmp(cc, "a") == 0)       copy_trunc(out, cap, "cond_above");
    else if (kstrcmp(cc, "ae") == 0) copy_trunc(out, cap, "cond_above_eq");
    else if (kstrcmp(cc, "b") == 0)  copy_trunc(out, cap, "cond_below");
    else if (kstrcmp(cc, "be") == 0) copy_trunc(out, cap, "cond_below_eq");
    else if (kstrcmp(cc, "e") == 0)  copy_trunc(out, cap, "cond_eq");
    else if (kstrcmp(cc, "ne") == 0) copy_trunc(out, cap, "cond_neq");
    else if (kstrcmp(cc, "g") == 0)  copy_trunc(out, cap, "cond_gt");
    else if (kstrcmp(cc, "ge") == 0) copy_trunc(out, cap, "cond_ge");
    else if (kstrcmp(cc, "l") == 0)  copy_trunc(out, cap, "cond_lt");
    else if (kstrcmp(cc, "le") == 0) copy_trunc(out, cap, "cond_le");
    else ksnprintf(out, cap, "cond_%s", cc);
}

// ============================================================================
// Control-Flow Helpers & Line Emitter
// ============================================================================

static int find_insn_idx(int num_insns, uint64_t addr) {
    for (int i = 0; i < num_insns; i++) {
        if (s_insns[i].insn.addr == addr) return i;
    }
    return -1;
}

// Exact intra-function CFG reachability check (bitmask BFS, zero dynamic memory)
// Verifies whether a backward branch `i -> tidx` actually forms a loop cycle (`tidx ~> i`).
static bool can_reach_insn(int num_insns, int from_idx, int goal_idx) {
    if (from_idx < 0 || from_idx >= num_insns || goal_idx < 0 || goal_idx >= num_insns) {
        return false;
    }
    uint64_t vis[2] = { 0ULL, 0ULL };
    uint8_t  queue[DECOMP_MAX_INSNS];
    int      qhead = 0, qtail = 0;

    vis[from_idx >> 6] |= (1ULL << (from_idx & 63));
    queue[qtail++] = (uint8_t)from_idx;

    while (qhead < qtail) {
        int cur = (int)queue[qhead++];
        if (cur == goal_idx) return true;

        const decomp_insn_t *di = &s_insns[cur];
        if (di->insn.is_ret ||
            kstrcmp(di->insn.mnemonic, "ud2") == 0 ||
            kstrcmp(di->insn.mnemonic, "hlt") == 0) {
            continue;
        }

        if (di->insn.is_branch) {
            if (di->insn.has_target) {
                int tidx = find_insn_idx(num_insns, di->insn.target_addr);
                if (tidx >= 0 && (vis[tidx >> 6] & (1ULL << (tidx & 63))) == 0) {
                    vis[tidx >> 6] |= (1ULL << (tidx & 63));
                    queue[qtail++] = (uint8_t)tidx;
                }
            }
            if (di->insn.is_cond_branch && cur + 1 < num_insns) {
                int nxt = cur + 1;
                if ((vis[nxt >> 6] & (1ULL << (nxt & 63))) == 0) {
                    vis[nxt >> 6] |= (1ULL << (nxt & 63));
                    queue[qtail++] = (uint8_t)nxt;
                }
            }
            continue;
        }

        if (cur + 1 < num_insns) {
            int nxt = cur + 1;
            if ((vis[nxt >> 6] & (1ULL << (nxt & 63))) == 0) {
                vis[nxt >> 6] |= (1ULL << (nxt & 63));
                queue[qtail++] = (uint8_t)nxt;
            }
        }
    }
    return false;
}

static bool is_pure_epilogue_to_ret(int num_insns, int start_idx) {
    if (start_idx < 0 || start_idx >= num_insns) return false;
    for (int i = start_idx; i < num_insns; i++) {
        if (s_insns[i].is_patched) return false;
        if (s_insns[i].is_boilerplate) continue;
        return s_insns[i].insn.is_ret;
    }
    return false;
}

static bool match_return_trampoline(int num_insns,
                                    uint64_t target_addr,
                                    uint64_t stack_frame_sz,
                                    bool allow_reg_src,
                                    char *out_ret_val,
                                    size_t cap) {
    int idx = find_insn_idx(num_insns, target_addr);
    if (idx < 0 || idx + 1 >= num_insns) return false;

    const decomp_insn_t *d0 = &s_insns[idx];
    if (d0->is_patched || re_get_comment(d0->insn.addr) != NULL) return false;

    bool sets_rax = false;
    char val_buf[32];
    val_buf[0] = '\0';

    if ((kstrcmp(d0->insn.mnemonic, "mov") == 0 || kstrcmp(d0->insn.mnemonic, "movabs") == 0) &&
        d0->op_count == 2 && d0->ops[0].kind == OP_REG && d0->ops[0].gpr == GPR_RAX &&
        (d0->ops[1].kind == OP_IMM || (allow_reg_src && d0->ops[1].kind == OP_REG))) {
        format_operand_c(&d0->ops[1], d0->ops[0].size, true, false, stack_frame_sz, val_buf, sizeof(val_buf));
        sets_rax = true;
    } else if (kstrcmp(d0->insn.mnemonic, "xor") == 0 && d0->op_count == 2 &&
               d0->ops[0].kind == OP_REG && d0->ops[1].kind == OP_REG &&
               d0->ops[0].gpr == GPR_RAX && d0->ops[1].gpr == GPR_RAX) {
        copy_trunc(val_buf, sizeof(val_buf), "0x0");
        sets_rax = true;
    }

    if (!sets_rax) return false;

    // Immediately followed by `ret` (with optional epilogue pops) OR `jmp <pure_epilogue_ret>`
    if (is_pure_epilogue_to_ret(num_insns, idx + 1)) {
        copy_trunc(out_ret_val, cap, val_buf);
        return true;
    }

    const decomp_insn_t *d1 = &s_insns[idx + 1];
    if (!d1->is_patched && d1->insn.is_branch && !d1->insn.is_cond_branch && d1->insn.has_target) {
        int ep_idx = find_insn_idx(num_insns, d1->insn.target_addr);
        if (ep_idx >= 0 && is_pure_epilogue_to_ret(num_insns, ep_idx)) {
            copy_trunc(out_ret_val, cap, val_buf);
            return true;
        }
    }
    return false;
}

static bool is_rax_read_before_overwrite(int num_insns, int after_idx) {
    for (int i = after_idx; i < num_insns; i++) {
        const decomp_insn_t *di = &s_insns[i];
        if (di->is_boilerplate) continue;
        if (di->insn.is_ret) return false;

        bool    r[16], w[16];
        uint8_t rsz[16];
        analyze_insn_gpr_rw(di, r, rsz, w, -1);
        if (r[GPR_RAX]) return true;
        if (w[GPR_RAX]) return false;
        if (di->insn.is_branch && !di->insn.is_cond_branch) break;
    }
    return false;
}

static void reset_block_reg_exprs(uint64_t stack_frame_sz) {
    for (int i = 0; i < 16; i++) {
        s_reg_valid[i]   = false;
        s_reg_expr[i][0] = '\0';
    }
    if (stack_frame_sz > 0) {
        s_reg_valid[GPR_RSP] = true;
        copy_trunc(s_reg_expr[GPR_RSP], sizeof(s_reg_expr[GPR_RSP]),
                   resolve_var_name(s_cur_func_start, "stack_buf"));
    }
}

static void set_atomic_reg_expr(int gpr, const char *expr) {
    if (gpr < 0 || gpr >= 16 || gpr == GPR_RSP) return;
    if (expr && expr[0] && kstrlen(expr) < sizeof(s_reg_expr[0])) {
        copy_trunc(s_reg_expr[gpr], sizeof(s_reg_expr[gpr]), expr);
        s_reg_valid[gpr] = true;
    } else {
        s_reg_valid[gpr]   = false;
        s_reg_expr[gpr][0] = '\0';
    }
}

static void clear_reg_expr(int gpr) {
    if (gpr < 0 || gpr >= 16 || gpr == GPR_RSP) return;
    s_reg_valid[gpr]   = false;
    s_reg_expr[gpr][0] = '\0';
}

typedef struct {
    re_decomp_line_t *lines;
    int               max_lines;
    int               count;
    bool              truncated;
} line_emitter_t;

static void emit_c_line(line_emitter_t *em,
                        uint64_t addr,
                        uint32_t color,
                        const char *stmt,
                        uint64_t extra_cmt_addr,
                        bool mark_patched) {
    if (!em || !em->lines || em->max_lines <= 0) return;

    // Reserve final slot for closing `}` whenever max_lines >= 2
    int limit = (em->max_lines >= 2) ? (em->max_lines - 1) : em->max_lines;
    if (em->count >= limit) {
        em->truncated = true;
        return;
    }

    re_decomp_line_t *dst = &em->lines[em->count++];
    dst->addr  = addr;
    dst->color = mark_patched ? COLOR_NEON_MAGENTA : color;
    copy_trunc(dst->text, sizeof(dst->text), stmt);

    if (mark_patched && kstrstr(dst->text, "PATCH") == NULL) {
        const char *tag = " /* [LIVE PATCH] */";
        size_t cur = kstrlen(dst->text);
        if (cur + kstrlen(tag) < sizeof(dst->text)) {
            kstrcat(dst->text, tag);
        }
    }

    const char *cmt = (addr != 0) ? re_get_comment(addr) : NULL;
    if (!cmt && extra_cmt_addr != 0) {
        cmt = re_get_comment(extra_cmt_addr);
    }
    if (cmt && cmt[0]) {
        size_t cur = kstrlen(dst->text);
        if (cur + 6 < sizeof(dst->text)) {
            kstrcat(dst->text, " // ");
            cur += 4;
            size_t avail = sizeof(dst->text) - 1 - cur;
            size_t clen  = kstrlen(cmt);
            if (clen <= avail) {
                kmemcpy(dst->text + cur, cmt, clen + 1);
            } else if (avail > 2) {
                kmemcpy(dst->text + cur, cmt, avail - 2);
                dst->text[cur + avail - 2] = '.';
                dst->text[cur + avail - 1] = '.';
                dst->text[cur + avail]     = '\0';
            }
        }
    }
}

// ============================================================================
// Multi-Arch (ARM64 AArch64 + RISC-V 64 RV64IMAC) Pseudo-C Lifter Engine
// ============================================================================

static void ma_reset_consts(void) {
    kmemset(s_ma_const_val, 0, sizeof(s_ma_const_val));
    kmemset(s_ma_const_valid, 0, sizeof(s_ma_const_valid));
}

static uint8_t ma_split_operands(const char *raw_operands, char out_ops[4][40]) {
    for (int k = 0; k < 4; k++) out_ops[k][0] = '\0';
    if (!raw_operands || !raw_operands[0]) return 0;

    char clean[56];
    copy_trunc(clean, sizeof(clean), raw_operands);

    // Strip disassembler trailing '; ...' comment outside brackets
    int depth = 0;
    for (size_t i = 0; clean[i] != '\0'; i++) {
        if (clean[i] == '[' || clean[i] == '(') depth++;
        else if ((clean[i] == ']' || clean[i] == ')') && depth > 0) depth--;
        else if (clean[i] == ';' && depth == 0) {
            clean[i] = '\0';
            break;
        }
    }
    trim_inplace(clean);
    if (!clean[0]) return 0;

    uint8_t cnt   = 0;
    size_t  start = 0;
    depth = 0;
    for (size_t i = 0; ; i++) {
        char c = clean[i];
        if (c == '[' || c == '(') depth++;
        else if ((c == ']' || c == ')') && depth > 0) depth--;

        if ((c == ',' && depth == 0) || c == '\0') {
            if (cnt < 4) {
                size_t seg_len = i - start;
                if (seg_len >= 40) seg_len = 39;
                kmemcpy(out_ops[cnt], clean + start, seg_len);
                out_ops[cnt][seg_len] = '\0';
                trim_inplace(out_ops[cnt]);
                if (out_ops[cnt][0] != '\0') {
                    cnt++;
                }
            }
            if (c == '\0') break;
            start = i + 1;
        }
    }
    return cnt;
}

static bool ma_parse_imm(const char *tok, int64_t *out_sval, uint64_t *out_uval) {
    if (!tok || !tok[0]) return false;
    const char *p = tok;
    while (*p && kisspace(*p)) p++;
    if (*p == '#') p++;
    while (*p && kisspace(*p)) p++;
    if (!*p) return false;

    if (*p == '-') {
        const char *endp = NULL;
        int64_t sv = kstrtoll(p, &endp, 0);
        if (endp && *endp == '\0' && endp != p) {
            if (out_sval) *out_sval = sv;
            if (out_uval) *out_uval = (uint64_t)sv;
            return true;
        }
        return false;
    }

    if (kisdigit(*p)) {
        const char *endp = NULL;
        uint64_t uv = kstrtoull(p, &endp, 0);
        if (endp && *endp == '\0' && endp != p) {
            if (out_sval) *out_sval = (int64_t)uv;
            if (out_uval) *out_uval = uv;
            return true;
        }
    }
    return false;
}

static int arm64_reg_idx(const char *r) {
    if (!r || !r[0]) return -1;
    if (kstrcmp(r, "fp") == 0) return 29;
    if (kstrcmp(r, "lr") == 0) return 30;
    if ((r[0] == 'x' || r[0] == 'w') && kisdigit(r[1])) {
        const char *endp = NULL;
        uint64_t idx = kstrtoull(r + 1, &endp, 10);
        if (endp && *endp == '\0' && idx <= 30ULL) return (int)idx;
    }
    return -1;
}

static int riscv_reg_idx(const char *r) {
    if (!r || !r[0]) return -1;
    static const char *const kRvNames[32] = {
        "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2",
        "s0",   "s1", "a0", "a1", "a2", "a3", "a4", "a5",
        "a6",   "a7", "s2", "s3", "s4", "s5", "s6", "s7",
        "s8",   "s9", "s10","s11","t3", "t4", "t5", "t6"
    };
    if (kstrcmp(r, "fp") == 0) return 8;
    for (int i = 0; i < 32; i++) {
        if (kstrcmp(r, kRvNames[i]) == 0) return i;
    }
    if (r[0] == 'x' && kisdigit(r[1])) {
        const char *endp = NULL;
        uint64_t idx = kstrtoull(r + 1, &endp, 10);
        if (endp && *endp == '\0' && idx <= 31ULL) return (int)idx;
    }
    return -1;
}

static void format_ma_val(uint64_t fn_start,
                          const char *tok,
                          bool is_arm64,
                          bool allow_str,
                          char *out,
                          size_t cap) {
    if (!tok || !tok[0]) {
        out[0] = '\0';
        return;
    }
    if (is_arm64 && (kstrcmp(tok, "xzr") == 0 || kstrcmp(tok, "wzr") == 0)) {
        copy_trunc(out, cap, "0");
        return;
    }
    if (!is_arm64 && (kstrcmp(tok, "zero") == 0 || kstrcmp(tok, "x0") == 0)) {
        copy_trunc(out, cap, "0");
        return;
    }

    int64_t  sv = 0;
    uint64_t uv = 0;
    if (ma_parse_imm(tok, &sv, &uv)) {
        if (sv >= 0 && resolve_pointer_expr(uv, allow_str, out, cap)) {
            return;
        }
        const char *p = (tok[0] == '#') ? (tok + 1) : tok;
        copy_trunc(out, cap, p);
        return;
    }

    copy_trunc(out, cap, resolve_var_name(fn_start, tok));
}

static uint32_t parse_arm_lsl_shift(const char *shift_op) {
    if (!shift_op || !shift_op[0]) return 0;
    const char *p = shift_op;
    if (kstrncmp(p, "lsl", 3) == 0 || kstrncmp(p, "uxtw", 4) == 0 || kstrncmp(p, "sxtw", 4) == 0) {
        while (*p && !kisdigit(*p) && *p != '#') p++;
        int64_t  sv = 0;
        uint64_t uv = 0;
        if (ma_parse_imm(p, &sv, &uv) && uv < 64ULL) {
            return (uint32_t)uv;
        }
    }
    return 0;
}

static void format_arm64_mem_c(uint64_t fn_start,
                               const char *mem_op,
                               const char *ctype,
                               char *out,
                               size_t cap) {
    const char *lbr = kstrchr(mem_op, '[');
    const char *rbr = lbr ? kstrchr(lbr, ']') : NULL;
    if (!lbr || !rbr || rbr <= lbr + 1) {
        int64_t  sv = 0;
        uint64_t uv = 0;
        if (ma_parse_imm(mem_op, &sv, &uv) && sv > 0) {
            char gfield[48];
            if (proj_lookup_field_access(uv, "", 0, gfield, sizeof(gfield)) != NULL) {
                copy_trunc(out, cap, gfield);
                return;
            }
            char sym[40];
            bool is_fn = false;
            if (resolve_exact_data_or_func_symbol(uv, sym, sizeof(sym), &is_fn) && !is_fn) {
                copy_trunc(out, cap, sym);
                return;
            }
            ksnprintf(out, cap, "*(%s *)0x%llx", ctype, (unsigned long long)uv);
            return;
        }
        ksnprintf(out, cap, "*(%s *)(%s)", ctype, mem_op);
        return;
    }

    char inner[40];
    size_t ilen = (size_t)(rbr - (lbr + 1));
    if (ilen >= sizeof(inner)) ilen = sizeof(inner) - 1;
    kmemcpy(inner, lbr + 1, ilen);
    inner[ilen] = '\0';

    char parts[4][40];
    uint8_t pcnt = ma_split_operands(inner, parts);
    if (pcnt == 0) {
        ksnprintf(out, cap, "*(%s *)(0)", ctype);
        return;
    }

    const char *base_tok = parts[0];
    int b_idx = arm64_reg_idx(base_tok);

    if (pcnt == 1 || (pcnt == 2 && ma_parse_imm(parts[1], NULL, NULL))) {
        int64_t  disp  = 0;
        uint64_t udisp = 0;
        if (pcnt == 2) ma_parse_imm(parts[1], &disp, &udisp);

        if (b_idx >= 0 && s_ma_const_valid[b_idx]) {
            uint64_t full = (uint64_t)((int64_t)s_ma_const_val[b_idx] + disp);
            char gfield[48];
            if (proj_lookup_field_access(full, "", 0, gfield, sizeof(gfield)) != NULL) {
                copy_trunc(out, cap, gfield);
                return;
            }
            char sym[40];
            bool is_fn = false;
            if (resolve_exact_data_or_func_symbol(full, sym, sizeof(sym), &is_fn) && !is_fn) {
                copy_trunc(out, cap, sym);
                return;
            }
            ksnprintf(out, cap, "*(%s *)0x%llx", ctype, (unsigned long long)full);
            return;
        }

        char field_expr[56];
        if (proj_lookup_field_access(fn_start, base_tok, disp, field_expr, sizeof(field_expr)) != NULL) {
            copy_trunc(out, cap, field_expr);
            return;
        }

        const char *base_c = resolve_var_name(fn_start, base_tok);
        if (disp == 0) {
            ksnprintf(out, cap, "*(%s *)%s", ctype, base_c);
        } else if (disp > 0) {
            ksnprintf(out, cap, "*(%s *)(%s + 0x%llx)", ctype, base_c, (unsigned long long)disp);
        } else {
            ksnprintf(out, cap, "*(%s *)(%s - 0x%llx)", ctype, base_c, (unsigned long long)(-disp));
        }
        return;
    }

    // Register-indexed `[base, idx]` or `[base, idx, lsl #sh]`
    const char *base_c = resolve_var_name(fn_start, base_tok);
    const char *idx_c  = resolve_var_name(fn_start, parts[1]);
    uint32_t sh = (pcnt >= 3) ? parse_arm_lsl_shift(parts[2]) : 0U;
    if (sh > 0) {
        ksnprintf(out, cap, "*(%s *)(%s + (%s << %u))", ctype, base_c, idx_c, (unsigned)sh);
    } else {
        ksnprintf(out, cap, "*(%s *)(%s + %s)", ctype, base_c, idx_c);
    }
}

static void format_riscv_mem_c(uint64_t fn_start,
                               const char *mem_op,
                               const char *ctype,
                               char *out,
                               size_t cap) {
    const char *lp = kstrchr(mem_op, '(');
    const char *rp = lp ? kstrchr(lp, ')') : NULL;
    if (!lp || !rp || rp <= lp + 1) {
        // Handle compressed stack-pointer immediate or raw address fallback
        int64_t  sv = 0;
        uint64_t uv = 0;
        if (ma_parse_imm(mem_op, &sv, &uv)) {
            if (sv >= 0 && sv < 0x1000) {
                ksnprintf(out, cap, "*(%s *)(sp + 0x%llx)", ctype, (unsigned long long)uv);
            } else {
                ksnprintf(out, cap, "*(%s *)0x%llx", ctype, (unsigned long long)uv);
            }
            return;
        }
        ksnprintf(out, cap, "*(%s *)(%s)", ctype, mem_op);
        return;
    }

    char off_str[24];
    size_t olen = (size_t)(lp - mem_op);
    if (olen >= sizeof(off_str)) olen = sizeof(off_str) - 1;
    kmemcpy(off_str, mem_op, olen);
    off_str[olen] = '\0';
    trim_inplace(off_str);

    char base_tok[20];
    size_t blen = (size_t)(rp - (lp + 1));
    if (blen >= sizeof(base_tok)) blen = sizeof(base_tok) - 1;
    kmemcpy(base_tok, lp + 1, blen);
    base_tok[blen] = '\0';
    trim_inplace(base_tok);

    int64_t  disp  = 0;
    uint64_t udisp = 0;
    if (off_str[0] != '\0') {
        ma_parse_imm(off_str, &disp, &udisp);
    }

    int b_idx = riscv_reg_idx(base_tok);
    if (b_idx > 0 && s_ma_const_valid[b_idx]) {
        uint64_t full = (uint64_t)((int64_t)s_ma_const_val[b_idx] + disp);
        char gfield[48];
        if (proj_lookup_field_access(full, "", 0, gfield, sizeof(gfield)) != NULL) {
            copy_trunc(out, cap, gfield);
            return;
        }
        char sym[40];
        bool is_fn = false;
        if (resolve_exact_data_or_func_symbol(full, sym, sizeof(sym), &is_fn) && !is_fn) {
            copy_trunc(out, cap, sym);
            return;
        }
        ksnprintf(out, cap, "*(%s *)0x%llx", ctype, (unsigned long long)full);
        return;
    }

    char field_expr[56];
    if (proj_lookup_field_access(fn_start, base_tok, disp, field_expr, sizeof(field_expr)) != NULL) {
        copy_trunc(out, cap, field_expr);
        return;
    }

    const char *base_c = resolve_var_name(fn_start, base_tok);
    if (disp == 0) {
        ksnprintf(out, cap, "*(%s *)%s", ctype, base_c);
    } else if (disp > 0) {
        ksnprintf(out, cap, "*(%s *)(%s + 0x%llx)", ctype, base_c, (unsigned long long)disp);
    } else {
        ksnprintf(out, cap, "*(%s *)(%s - 0x%llx)", ctype, base_c, (unsigned long long)(-disp));
    }
}

static void build_arm64_cond_expr(const char *cc_raw, const flag_state_t *fl, char *out, size_t cap) {
    const char *cc = cc_raw;
    if (cc[0] == '.') cc++;

    const char *mapped = cc;
    if (kstrcmp(cc, "eq") == 0)      mapped = "e";
    else if (kstrcmp(cc, "ne") == 0) mapped = "ne";
    else if (kstrcmp(cc, "lt") == 0) mapped = "l";
    else if (kstrcmp(cc, "le") == 0) mapped = "le";
    else if (kstrcmp(cc, "gt") == 0) mapped = "g";
    else if (kstrcmp(cc, "ge") == 0) mapped = "ge";
    else if (kstrcmp(cc, "hi") == 0) mapped = "a";
    else if (kstrcmp(cc, "hs") == 0 || kstrcmp(cc, "cs") == 0) mapped = "ae";
    else if (kstrcmp(cc, "lo") == 0 || kstrcmp(cc, "cc") == 0) mapped = "b";
    else if (kstrcmp(cc, "ls") == 0) mapped = "be";
    else if (kstrcmp(cc, "mi") == 0) mapped = "s";
    else if (kstrcmp(cc, "pl") == 0) mapped = "ns";

    build_cond_expr(mapped, fl, out, cap);
}

static void emit_ma_goto_or_tail(line_emitter_t *em,
                                 const decomp_insn_t *di,
                                 int num_insns,
                                 uint64_t fn_start,
                                 bool is_arm64,
                                 const char *cond_or_null) {
    char stmt[92];
    uint64_t tgt  = di->insn.target_addr;
    int      tidx = di->insn.has_target ? find_insn_idx(num_insns, tgt) : -1;

    if (cond_or_null && cond_or_null[0]) {
        if (di->insn.has_target) {
            const char *lkind = (tidx >= 0 && s_insns[tidx].is_loop_header) ? "loop" : "loc";
            if (di->is_back_edge) {
                ksnprintf(stmt, sizeof(stmt), "    if (%s) goto %s_%08llx; // back-edge loop",
                          cond_or_null, lkind, (unsigned long long)tgt);
            } else {
                ksnprintf(stmt, sizeof(stmt), "    if (%s) goto %s_%08llx;",
                          cond_or_null, lkind, (unsigned long long)tgt);
            }
        } else {
            ksnprintf(stmt, sizeof(stmt), "    if (%s) goto *target;", cond_or_null);
        }
        uint64_t folded_addr = (s_flags.kind != FLAG_NONE && s_flags.kind != FLAG_RESULT)
                                   ? s_flags.src_addr : 0;
        emit_c_line(em, di->insn.addr, COLOR_NEON_AMBER, stmt, folded_addr, di->is_patched);
        return;
    }

    if (di->insn.has_target && tgt == di->insn.addr) {
        emit_c_line(em, di->insn.addr, COLOR_NEON_AMBER,
                    "    for (;;) {} /* halt loop */", 0, di->is_patched);
        return;
    }

    if (di->insn.has_target && tidx >= 0) {
        const char *lkind = s_insns[tidx].is_loop_header ? "loop" : "loc";
        if (di->is_back_edge) {
            ksnprintf(stmt, sizeof(stmt), "    goto %s_%08llx; // back-edge loop",
                      lkind, (unsigned long long)tgt);
        } else {
            ksnprintf(stmt, sizeof(stmt), "    goto %s_%08llx;",
                      lkind, (unsigned long long)tgt);
        }
        emit_c_line(em, di->insn.addr, COLOR_NEON_AMBER, stmt, 0, di->is_patched);
        return;
    }

    if (di->insn.has_target) {
        char tname[40];
        bool dummy_fn = false;
        if (!resolve_exact_data_or_func_symbol(tgt, tname, sizeof(tname), &dummy_fn)) {
            ksnprintf(tname, sizeof(tname), "sub_%llx", (unsigned long long)tgt);
        }
        const char *a0 = resolve_var_name(fn_start, is_arm64 ? "x0" : "a0");
        const char *a1 = resolve_var_name(fn_start, is_arm64 ? "x1" : "a1");
        ksnprintf(stmt, sizeof(stmt), "    return %s(%s, %s); /* tailcall */", tname, a0, a1);
        emit_c_line(em, di->insn.addr, COLOR_NEON_GREEN, stmt, 0, di->is_patched);
        return;
    }

    emit_c_line(em, di->insn.addr, COLOR_NEON_AMBER, "    goto *target;", 0, di->is_patched);
}

static void lift_arm64_insn(line_emitter_t *em,
                            int idx,
                            int num_insns,
                            uint64_t fn_start) {
    const decomp_insn_t *di  = &s_insns[idx];
    const char          *m   = di->insn.mnemonic;
    const uint8_t        cnt = s_ma_op_cnt[idx];
    const char          *op0 = s_ma_ops[idx][0];
    const char          *op1 = s_ma_ops[idx][1];
    const char          *op2 = s_ma_ops[idx][2];
    const char          *op3 = s_ma_ops[idx][3];
    char stmt[92];

    if (kstrcmp(m, "svc") == 0) {
        const char *rx0 = resolve_var_name(fn_start, "x0");
        const char *rx1 = resolve_var_name(fn_start, "x1");
        const char *rx2 = resolve_var_name(fn_start, "x2");
        const char *rx8 = resolve_var_name(fn_start, "x8");
        ksnprintf(stmt, sizeof(stmt), "    %s = __arm64_svc(%s, %s, %s, %s);",
                  rx0, rx8, rx0, rx1, rx2);
        emit_c_line(em, di->insn.addr, COLOR_NEON_MAGENTA, stmt, 0, di->is_patched);
        int r0 = arm64_reg_idx("x0");
        if (r0 >= 0) s_ma_const_valid[r0] = false;
        return;
    }

    if (kstrcmp(m, "brk") == 0) {
        ksnprintf(stmt, sizeof(stmt), "    __arm64_brk(%s);", cnt >= 1 ? op0 : "0");
        emit_c_line(em, di->insn.addr, COLOR_NEON_MAGENTA, stmt, 0, di->is_patched);
        return;
    }

    if (di->insn.is_ret || kstrcmp(m, "ret") == 0) {
        ksnprintf(stmt, sizeof(stmt), "    return %s;", resolve_var_name(fn_start, "x0"));
        emit_c_line(em, di->insn.addr, COLOR_NEON_MAGENTA, stmt, 0, di->is_patched);
        return;
    }

    if (di->insn.is_call || kstrcmp(m, "bl") == 0 || kstrcmp(m, "blr") == 0) {
        char callee[44];
        if (di->insn.has_target) {
            bool dummy_fn = false;
            if (!resolve_exact_data_or_func_symbol(di->insn.target_addr, callee, sizeof(callee), &dummy_fn)) {
                ksnprintf(callee, sizeof(callee), "sub_%llx", (unsigned long long)di->insn.target_addr);
            }
        } else {
            ksnprintf(callee, sizeof(callee), "(*%s)", resolve_var_name(fn_start, op0));
        }
        const char *rx0 = resolve_var_name(fn_start, "x0");
        const char *rx1 = resolve_var_name(fn_start, "x1");
        ksnprintf(stmt, sizeof(stmt), "    %s = %s(%s, %s);", rx0, callee, rx0, rx1);
        emit_c_line(em, di->insn.addr, COLOR_NEON_GREEN, stmt, 0, di->is_patched);
        for (int r = 0; r <= 18; r++) s_ma_const_valid[r] = false;
        kmemset(&s_flags, 0, sizeof(s_flags));
        return;
    }

    if ((kstrcmp(m, "cmp") == 0 || kstrcmp(m, "cmn") == 0) && cnt >= 2) {
        format_ma_val(fn_start, op0, true, false, s_flags.lhs, sizeof(s_flags.lhs));
        char rhs_tmp[40];
        format_ma_val(fn_start, op1, true, false, rhs_tmp, sizeof(rhs_tmp));
        if (m[2] == 'n') {
            ksnprintf(s_flags.rhs, sizeof(s_flags.rhs), "-%s", rhs_tmp);
        } else {
            copy_trunc(s_flags.rhs, sizeof(s_flags.rhs), rhs_tmp);
        }
        s_flags.kind     = FLAG_CMP;
        s_flags.src_addr = di->insn.addr;
        return;
    }

    if (kstrcmp(m, "tst") == 0 && cnt >= 2) {
        format_ma_val(fn_start, op0, true, false, s_flags.lhs, sizeof(s_flags.lhs));
        format_ma_val(fn_start, op1, true, false, s_flags.rhs, sizeof(s_flags.rhs));
        s_flags.kind     = (kstrcmp(op0, op1) == 0) ? FLAG_TEST_SELF : FLAG_TEST_MASK;
        s_flags.src_addr = di->insn.addr;
        return;
    }

    if ((kstrcmp(m, "cbz") == 0 || kstrcmp(m, "cbnz") == 0) && cnt >= 2) {
        char reg_c[36], cond_c[56];
        format_ma_val(fn_start, op0, true, false, reg_c, sizeof(reg_c));
        ksnprintf(cond_c, sizeof(cond_c), "%s %s 0", reg_c, (m[2] == 'n') ? "!=" : "==");
        s_flags.kind = FLAG_NONE;
        emit_ma_goto_or_tail(em, di, num_insns, fn_start, true, cond_c);
        return;
    }

    if ((kstrcmp(m, "tbz") == 0 || kstrcmp(m, "tbnz") == 0) && cnt >= 3) {
        char reg_c[32], bit_c[16], cond_c[60];
        format_ma_val(fn_start, op0, true, false, reg_c, sizeof(reg_c));
        format_ma_val(fn_start, op1, true, false, bit_c, sizeof(bit_c));
        ksnprintf(cond_c, sizeof(cond_c), "((%s >> %s) & 1) %s 0",
                  reg_c, bit_c, (m[2] == 'n') ? "!=" : "==");
        s_flags.kind = FLAG_NONE;
        emit_ma_goto_or_tail(em, di, num_insns, fn_start, true, cond_c);
        return;
    }

    if (kstrncmp(m, "b.", 2) == 0 ||
        (di->insn.is_cond_branch && m[0] == 'b' && kstrlen(m) == 3)) {
        char cond_c[60];
        const char *cc = (m[1] == '.') ? (m + 2) : (m + 1);
        build_arm64_cond_expr(cc, &s_flags, cond_c, sizeof(cond_c));
        emit_ma_goto_or_tail(em, di, num_insns, fn_start, true, cond_c);
        return;
    }

    if (kstrcmp(m, "b") == 0 || (di->insn.is_branch && !di->insn.is_cond_branch)) {
        emit_ma_goto_or_tail(em, di, num_insns, fn_start, true, NULL);
        return;
    }

    if ((kstrcmp(m, "adr") == 0 || kstrcmp(m, "adrp") == 0) && cnt >= 2) {
        int r_idx = arm64_reg_idx(op0);
        int64_t  sv = 0;
        uint64_t uv = 0;
        uint64_t tgt = di->insn.has_target ? di->insn.target_addr
                                           : (ma_parse_imm(op1, &sv, &uv) ? uv : 0ULL);
        if (r_idx >= 0 && tgt != 0) {
            s_ma_const_val[r_idx]   = tgt;
            s_ma_const_valid[r_idx] = true;
        }
        // Fold `adrp xN, page` when immediately refined by `add xN, xN, #lo12` in same block
        if (kstrcmp(m, "adrp") == 0 && idx + 1 < num_insns &&
            !s_insns[idx + 1].is_leader && !di->is_patched &&
            re_get_comment(di->insn.addr) == NULL &&
            kstrcmp(s_insns[idx + 1].insn.mnemonic, "add") == 0 &&
            s_ma_op_cnt[idx + 1] >= 3 &&
            arm64_reg_idx(s_ma_ops[idx + 1][0]) == r_idx &&
            arm64_reg_idx(s_ma_ops[idx + 1][1]) == r_idx &&
            ma_parse_imm(s_ma_ops[idx + 1][2], NULL, NULL)) {
            return;
        }

        const char *rd_c = resolve_var_name(fn_start, op0);
        char rhs_c[56];
        if (kstrcmp(m, "adr") == 0 && resolve_pointer_expr(tgt, true, rhs_c, sizeof(rhs_c))) {
            ksnprintf(stmt, sizeof(stmt), "    %s = %s;", rd_c, rhs_c);
        } else {
            ksnprintf(stmt, sizeof(stmt), "    %s = 0x%llx;%s",
                      rd_c, (unsigned long long)tgt,
                      (kstrcmp(m, "adrp") == 0) ? " /* adrp */" : "");
        }
        emit_c_line(em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
        return;
    }

    if ((kstrcmp(m, "mov") == 0 || kstrcmp(m, "movz") == 0 ||
         kstrcmp(m, "movn") == 0 || kstrcmp(m, "movk") == 0) && cnt >= 2) {
        const char *rd_c = resolve_var_name(fn_start, op0);
        int r_idx = arm64_reg_idx(op0);
        int64_t  sv = 0;
        uint64_t uv = 0;
        uint32_t sh = (cnt >= 3) ? parse_arm_lsl_shift(op2) : 0U;

        if (ma_parse_imm(op1, &sv, &uv)) {
            uint64_t val = (uv << sh);
            if (kstrcmp(m, "movn") == 0) {
                val = ~val;
                if (op0[0] == 'w') val &= 0xFFFFFFFFULL;
            } else if (kstrcmp(m, "movk") == 0) {
                if (r_idx >= 0 && s_ma_const_valid[r_idx]) {
                    val = (s_ma_const_val[r_idx] & ~(0xFFFFULL << sh)) | ((uv & 0xFFFFULL) << sh);
                } else {
                    ksnprintf(stmt, sizeof(stmt), "    %s = (%s & ~0x%llx) | 0x%llx;",
                              rd_c, rd_c,
                              (unsigned long long)(0xFFFFULL << sh),
                              (unsigned long long)((uv & 0xFFFFULL) << sh));
                    emit_c_line(em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
                    return;
                }
            }
            if (r_idx >= 0) {
                s_ma_const_val[r_idx]   = val;
                s_ma_const_valid[r_idx] = true;
            }
            char rhs_c[56];
            if (!resolve_pointer_expr(val, true, rhs_c, sizeof(rhs_c))) {
                ksnprintf(rhs_c, sizeof(rhs_c), "0x%llx", (unsigned long long)val);
            }
            ksnprintf(stmt, sizeof(stmt), "    %s = %s;", rd_c, rhs_c);
        } else {
            if (r_idx >= 0) s_ma_const_valid[r_idx] = false;
            char rhs_c[40];
            format_ma_val(fn_start, op1, true, true, rhs_c, sizeof(rhs_c));
            ksnprintf(stmt, sizeof(stmt), "    %s = %s;", rd_c, rhs_c);
        }
        emit_c_line(em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
        return;
    }

    // ARM64 Single-Register Loads (`ldr*`, `ldur*`, `ldar*`)
    if ((kstrncmp(m, "ldr", 3) == 0 || kstrncmp(m, "ldur", 4) == 0 ||
         kstrncmp(m, "ldar", 4) == 0) && cnt >= 2) {
        const char *suf = (m[2] == 'u' || m[2] == 'a') ? (m + 4) : (m + 3);
        const char *ctype = (op0[0] == 'w') ? "uint32_t" : "uint64_t";
        if (kstrcmp(suf, "b") == 0)       ctype = "uint8_t";
        else if (kstrcmp(suf, "sb") == 0) ctype = "int8_t";
        else if (kstrcmp(suf, "h") == 0)  ctype = "uint16_t";
        else if (kstrcmp(suf, "sh") == 0) ctype = "int16_t";
        else if (kstrcmp(suf, "sw") == 0) ctype = "int32_t";

        const char *rd_c = resolve_var_name(fn_start, op0);
        int r_idx = arm64_reg_idx(op0);
        if (r_idx >= 0) s_ma_const_valid[r_idx] = false;

        char mem_c[60];
        format_arm64_mem_c(fn_start, op1, ctype, mem_c, sizeof(mem_c));
        ksnprintf(stmt, sizeof(stmt), "    %s = %s;", rd_c, mem_c);
        emit_c_line(em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
        return;
    }

    // ARM64 Single-Register Stores (`str*`, `stur*`, `stlr*`)
    if ((kstrncmp(m, "str", 3) == 0 || kstrncmp(m, "stur", 4) == 0 ||
         kstrncmp(m, "stlr", 4) == 0) && cnt >= 2) {
        const char *suf = (m[2] == 'u' || m[2] == 'l') ? (m + 4) : (m + 3);
        const char *ctype = (op0[0] == 'w') ? "uint32_t" : "uint64_t";
        if (kstrcmp(suf, "b") == 0)      ctype = "uint8_t";
        else if (kstrcmp(suf, "h") == 0) ctype = "uint16_t";

        char val_c[36], mem_c[60];
        format_ma_val(fn_start, op0, true, true, val_c, sizeof(val_c));
        format_arm64_mem_c(fn_start, op1, ctype, mem_c, sizeof(mem_c));
        ksnprintf(stmt, sizeof(stmt), "    %s = %s;", mem_c, val_c);
        emit_c_line(em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
        return;
    }

    // ARM64 Arithmetic & Bitwise (`add`/`adds`, `sub`/`subs`, `eor`, `orr`, `and`/`ands`, `lsl`, `lsr`, `asr`, `mul`, `udiv`, `sdiv`)
    const char *bin_op  = NULL;
    const char *comp_op = NULL;
    bool sets_flags = false;
    if (kstrcmp(m, "add") == 0 || kstrcmp(m, "adds") == 0) {
        bin_op = "+"; comp_op = "+="; sets_flags = (m[3] == 's');
    } else if (kstrcmp(m, "sub") == 0 || kstrcmp(m, "subs") == 0) {
        bin_op = "-"; comp_op = "-="; sets_flags = (m[3] == 's');
    } else if (kstrcmp(m, "eor") == 0) {
        bin_op = "^"; comp_op = "^=";
    } else if (kstrcmp(m, "orr") == 0) {
        bin_op = "|"; comp_op = "|=";
    } else if (kstrcmp(m, "and") == 0 || kstrcmp(m, "ands") == 0) {
        bin_op = "&"; comp_op = "&="; sets_flags = (m[3] == 's');
    } else if (kstrcmp(m, "lsl") == 0) {
        bin_op = "<<"; comp_op = "<<=";
    } else if (kstrcmp(m, "lsr") == 0 || kstrcmp(m, "asr") == 0) {
        bin_op = ">>"; comp_op = ">>=";
    } else if (kstrcmp(m, "mul") == 0) {
        bin_op = "*"; comp_op = "*=";
    } else if (kstrcmp(m, "udiv") == 0 || kstrcmp(m, "sdiv") == 0) {
        bin_op = "/"; comp_op = "/=";
    }

    if (bin_op && cnt >= 3) {
        int rd_idx = arm64_reg_idx(op0);
        int rn_idx = arm64_reg_idx(op1);
        const char *rd_c = resolve_var_name(fn_start, op0);

        // Constant propagation for `adrp + add` string/symbol resolution
        int64_t  sv = 0;
        uint64_t uv = 0;
        if (bin_op[0] == '+' && rn_idx >= 0 && s_ma_const_valid[rn_idx] && ma_parse_imm(op2, &sv, &uv)) {
            uint32_t sh = (cnt >= 4) ? parse_arm_lsl_shift(op3) : 0U;
            uint64_t full = (uint64_t)((int64_t)s_ma_const_val[rn_idx] + (sv << sh));
            if (rd_idx >= 0) {
                s_ma_const_val[rd_idx]   = full;
                s_ma_const_valid[rd_idx] = true;
            }
            char ptr_c[60];
            if (!resolve_pointer_expr(full, true, ptr_c, sizeof(ptr_c))) {
                ksnprintf(ptr_c, sizeof(ptr_c), "0x%llx", (unsigned long long)full);
            }
            ksnprintf(stmt, sizeof(stmt), "    %s = %s;", rd_c, ptr_c);
            emit_c_line(em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
            return;
        }

        if (rd_idx >= 0) s_ma_const_valid[rd_idx] = false;

        char rn_c[36], rm_base[36], rm_c[44];
        format_ma_val(fn_start, op1, true, false, rn_c, sizeof(rn_c));
        format_ma_val(fn_start, op2, true, false, rm_base, sizeof(rm_base));
        uint32_t sh = (cnt >= 4) ? parse_arm_lsl_shift(op3) : 0U;
        if (sh > 0) {
            ksnprintf(rm_c, sizeof(rm_c), "(%s << %u)", rm_base, (unsigned)sh);
        } else {
            copy_trunc(rm_c, sizeof(rm_c), rm_base);
        }

        if ((rd_idx >= 0 && rd_idx == rn_idx) || kstrcmp(rd_c, rn_c) == 0) {
            ksnprintf(stmt, sizeof(stmt), "    %s %s %s;", rd_c, comp_op, rm_c);
        } else {
            ksnprintf(stmt, sizeof(stmt), "    %s = %s %s %s;", rd_c, rn_c, bin_op, rm_c);
        }

        if (sets_flags) {
            s_flags.kind     = FLAG_RESULT;
            s_flags.src_addr = di->insn.addr;
            copy_trunc(s_flags.lhs, sizeof(s_flags.lhs), rd_c);
        }
        emit_c_line(em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
        return;
    }

    if ((kstrcmp(m, "uxtb") == 0 || kstrcmp(m, "uxth") == 0 ||
         kstrcmp(m, "sxtb") == 0 || kstrcmp(m, "sxth") == 0 ||
         kstrcmp(m, "sxtw") == 0 || kstrcmp(m, "mvn") == 0 ||
         kstrcmp(m, "neg") == 0) && cnt >= 2) {
        int rd_idx = arm64_reg_idx(op0);
        if (rd_idx >= 0) s_ma_const_valid[rd_idx] = false;
        const char *rd_c = resolve_var_name(fn_start, op0);
        char rs_c[36];
        format_ma_val(fn_start, op1, true, false, rs_c, sizeof(rs_c));

        if (kstrcmp(m, "mvn") == 0)      ksnprintf(stmt, sizeof(stmt), "    %s = ~%s;", rd_c, rs_c);
        else if (kstrcmp(m, "neg") == 0) ksnprintf(stmt, sizeof(stmt), "    %s = -%s;", rd_c, rs_c);
        else if (kstrcmp(m, "uxtb") == 0) ksnprintf(stmt, sizeof(stmt), "    %s = (uint8_t)%s;", rd_c, rs_c);
        else if (kstrcmp(m, "uxth") == 0) ksnprintf(stmt, sizeof(stmt), "    %s = (uint16_t)%s;", rd_c, rs_c);
        else if (kstrcmp(m, "sxtb") == 0) ksnprintf(stmt, sizeof(stmt), "    %s = (int8_t)%s;", rd_c, rs_c);
        else if (kstrcmp(m, "sxth") == 0) ksnprintf(stmt, sizeof(stmt), "    %s = (int16_t)%s;", rd_c, rs_c);
        else                              ksnprintf(stmt, sizeof(stmt), "    %s = (int32_t)%s;", rd_c, rs_c);
        emit_c_line(em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
        return;
    }

    if (kstrcmp(m, "cset") == 0 && cnt >= 2) {
        int rd_idx = arm64_reg_idx(op0);
        if (rd_idx >= 0) s_ma_const_valid[rd_idx] = false;
        char cond_c[48];
        build_arm64_cond_expr(op1, &s_flags, cond_c, sizeof(cond_c));
        ksnprintf(stmt, sizeof(stmt), "    %s = (%s) ? 1 : 0;",
                  resolve_var_name(fn_start, op0), cond_c);
        emit_c_line(em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
        return;
    }

    if (kstrcmp(m, "csel") == 0 && cnt >= 4) {
        int rd_idx = arm64_reg_idx(op0);
        if (rd_idx >= 0) s_ma_const_valid[rd_idx] = false;
        char cond_c[44], a_c[28], b_c[28];
        build_arm64_cond_expr(op3, &s_flags, cond_c, sizeof(cond_c));
        format_ma_val(fn_start, op1, true, false, a_c, sizeof(a_c));
        format_ma_val(fn_start, op2, true, false, b_c, sizeof(b_c));
        ksnprintf(stmt, sizeof(stmt), "    %s = (%s) ? %s : %s;",
                  resolve_var_name(fn_start, op0), cond_c, a_c, b_c);
        emit_c_line(em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
        return;
    }

    if (di->insn.operands[0]) {
        ksnprintf(stmt, sizeof(stmt), "    __asm(\"%s %s\");", m, di->insn.operands);
    } else {
        ksnprintf(stmt, sizeof(stmt), "    __asm(\"%s\");", m);
    }
    emit_c_line(em, di->insn.addr,
                di->insn.is_trap_or_priv ? COLOR_NEON_MAGENTA : COLOR_FG_DIM,
                stmt, 0, di->is_patched);
}

static void lift_riscv64_insn(line_emitter_t *em,
                              int idx,
                              int num_insns,
                              uint64_t fn_start) {
    const decomp_insn_t *di = &s_insns[idx];
    const char *raw_m = di->insn.mnemonic;
    const char *m     = (kstrncmp(raw_m, "c.", 2) == 0) ? (raw_m + 2) : raw_m;

    const uint8_t cnt = s_ma_op_cnt[idx];
    const char   *op0 = s_ma_ops[idx][0];
    const char   *op1 = s_ma_ops[idx][1];
    const char   *op2 = s_ma_ops[idx][2];
    char stmt[92];

    if (kstrcmp(m, "ecall") == 0) {
        const char *ra0 = resolve_var_name(fn_start, "a0");
        const char *ra1 = resolve_var_name(fn_start, "a1");
        const char *ra2 = resolve_var_name(fn_start, "a2");
        const char *ra7 = resolve_var_name(fn_start, "a7");
        ksnprintf(stmt, sizeof(stmt), "    %s = __riscv_ecall(%s, %s, %s, %s);",
                  ra0, ra7, ra0, ra1, ra2);
        emit_c_line(em, di->insn.addr, COLOR_NEON_MAGENTA, stmt, 0, di->is_patched);
        int a0_i = riscv_reg_idx("a0");
        if (a0_i > 0) s_ma_const_valid[a0_i] = false;
        return;
    }

    if (kstrcmp(m, "ebreak") == 0) {
        emit_c_line(em, di->insn.addr, COLOR_NEON_MAGENTA,
                    "    __riscv_ebreak();", 0, di->is_patched);
        return;
    }

    if (di->insn.is_ret || kstrcmp(m, "ret") == 0 ||
        (kstrcmp(m, "jr") == 0 && cnt >= 1 && riscv_reg_idx(op0) == 1)) {
        ksnprintf(stmt, sizeof(stmt), "    return %s;", resolve_var_name(fn_start, "a0"));
        emit_c_line(em, di->insn.addr, COLOR_NEON_MAGENTA, stmt, 0, di->is_patched);
        return;
    }

    bool is_jal_jump = (kstrcmp(m, "jal") == 0 && cnt >= 2 && riscv_reg_idx(op0) == 0);
    if (!is_jal_jump &&
        (di->insn.is_call || kstrcmp(m, "call") == 0 || kstrcmp(m, "jal") == 0 ||
         (kstrcmp(m, "jalr") == 0 && (cnt == 1 || riscv_reg_idx(op0) == 1)))) {
        char callee[44];
        if (di->insn.has_target) {
            bool dummy_fn = false;
            if (!resolve_exact_data_or_func_symbol(di->insn.target_addr, callee, sizeof(callee), &dummy_fn)) {
                ksnprintf(callee, sizeof(callee), "sub_%llx", (unsigned long long)di->insn.target_addr);
            }
        } else {
            const char *t_op = (cnt >= 2) ? op1 : op0;
            ksnprintf(callee, sizeof(callee), "(*%s)", resolve_var_name(fn_start, t_op));
        }
        const char *ra0 = resolve_var_name(fn_start, "a0");
        const char *ra1 = resolve_var_name(fn_start, "a1");
        ksnprintf(stmt, sizeof(stmt), "    %s = %s(%s, %s);", ra0, callee, ra0, ra1);
        emit_c_line(em, di->insn.addr, COLOR_NEON_GREEN, stmt, 0, di->is_patched);
        for (int r = 5; r <= 7; r++)   s_ma_const_valid[r] = false;
        for (int r = 10; r <= 17; r++) s_ma_const_valid[r] = false;
        for (int r = 28; r <= 31; r++) s_ma_const_valid[r] = false;
        return;
    }

    // RISC-V 2-Operand Zero-Compare Conditional Branches (`beqz`, `bnez`, `blez`, `bgez`, `bltz`, `bgtz`)
    const char *zcmp = NULL;
    if (kstrcmp(m, "beqz") == 0)      zcmp = "==";
    else if (kstrcmp(m, "bnez") == 0) zcmp = "!=";
    else if (kstrcmp(m, "bltz") == 0) zcmp = "<";
    else if (kstrcmp(m, "bgez") == 0) zcmp = ">=";
    else if (kstrcmp(m, "blez") == 0) zcmp = "<=";
    else if (kstrcmp(m, "bgtz") == 0) zcmp = ">";

    if (zcmp && cnt >= 2) {
        char lhs_c[36], cond_c[56];
        format_ma_val(fn_start, op0, false, false, lhs_c, sizeof(lhs_c));
        ksnprintf(cond_c, sizeof(cond_c), "%s %s 0", lhs_c, zcmp);
        s_flags.kind = FLAG_NONE;
        emit_ma_goto_or_tail(em, di, num_insns, fn_start, false, cond_c);
        return;
    }

    // RISC-V 3-Operand Conditional Branches (`beq`, `bne`, `blt`, `bge`, `bltu`, `bgeu`, `ble`, `bgt`)
    const char *bcmp = NULL;
    bool unsigned_bcmp = false;
    if (kstrcmp(m, "beq") == 0)       bcmp = "==";
    else if (kstrcmp(m, "bne") == 0)  bcmp = "!=";
    else if (kstrcmp(m, "blt") == 0)  bcmp = "<";
    else if (kstrcmp(m, "bge") == 0)  bcmp = ">=";
    else if (kstrcmp(m, "ble") == 0)  bcmp = "<=";
    else if (kstrcmp(m, "bgt") == 0)  bcmp = ">";
    else if (kstrcmp(m, "bltu") == 0) { bcmp = "<";  unsigned_bcmp = true; }
    else if (kstrcmp(m, "bgeu") == 0) { bcmp = ">="; unsigned_bcmp = true; }
    else if (kstrcmp(m, "bleu") == 0) { bcmp = "<="; unsigned_bcmp = true; }
    else if (kstrcmp(m, "bgtu") == 0) { bcmp = ">";  unsigned_bcmp = true; }

    if (bcmp && cnt >= 3) {
        char lhs_c[32], rhs_c[32], cond_c[64];
        format_ma_val(fn_start, op0, false, false, lhs_c, sizeof(lhs_c));
        format_ma_val(fn_start, op1, false, false, rhs_c, sizeof(rhs_c));
        if (unsigned_bcmp) {
            ksnprintf(cond_c, sizeof(cond_c), "(uint)%s %s %s", lhs_c, bcmp, rhs_c);
        } else {
            ksnprintf(cond_c, sizeof(cond_c), "%s %s %s", lhs_c, bcmp, rhs_c);
        }
        s_flags.kind = FLAG_NONE;
        emit_ma_goto_or_tail(em, di, num_insns, fn_start, false, cond_c);
        return;
    }

    if (kstrcmp(m, "j") == 0 || is_jal_jump ||
        (di->insn.is_branch && !di->insn.is_cond_branch)) {
        emit_ma_goto_or_tail(em, di, num_insns, fn_start, false, NULL);
        return;
    }

    // `li`, `mv`, `lui`, `auipc`
    if (kstrcmp(m, "li") == 0 && cnt >= 2) {
        int rd_i = riscv_reg_idx(op0);
        int64_t  sv = 0;
        uint64_t uv = 0;
        if (ma_parse_imm(op1, &sv, &uv) && rd_i > 0) {
            s_ma_const_val[rd_i]   = uv;
            s_ma_const_valid[rd_i] = true;
        } else if (rd_i > 0) {
            s_ma_const_valid[rd_i] = false;
        }
        char rhs_c[56];
        format_ma_val(fn_start, op1, false, true, rhs_c, sizeof(rhs_c));
        ksnprintf(stmt, sizeof(stmt), "    %s = %s;", resolve_var_name(fn_start, op0), rhs_c);
        emit_c_line(em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
        return;
    }

    if (kstrcmp(m, "mv") == 0 && cnt >= 2) {
        int rd_i = riscv_reg_idx(op0);
        int rs_i = riscv_reg_idx(op1);
        if (rd_i > 0 && rs_i > 0 && s_ma_const_valid[rs_i]) {
            s_ma_const_val[rd_i]   = s_ma_const_val[rs_i];
            s_ma_const_valid[rd_i] = true;
        } else if (rd_i > 0) {
            s_ma_const_valid[rd_i] = false;
        }
        char rhs_c[40];
        format_ma_val(fn_start, op1, false, false, rhs_c, sizeof(rhs_c));
        ksnprintf(stmt, sizeof(stmt), "    %s = %s;", resolve_var_name(fn_start, op0), rhs_c);
        emit_c_line(em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
        return;
    }

    if ((kstrcmp(m, "lui") == 0 || kstrcmp(m, "auipc") == 0) && cnt >= 2) {
        int rd_i = riscv_reg_idx(op0);
        int64_t  sv = 0;
        uint64_t uv = 0;
        uint64_t val = 0;
        if (kstrcmp(m, "auipc") == 0 && di->insn.has_target) {
            val = di->insn.target_addr;
        } else if (ma_parse_imm(op1, &sv, &uv)) {
            uint64_t shifted = ((uv & 0xFFFULL) == 0 && uv >= 0x100000ULL)
                                   ? uv
                                   : (uint64_t)(int64_t)(int32_t)((uint32_t)uv << 12);
            val = (kstrcmp(m, "auipc") == 0) ? (uint64_t)((int64_t)di->insn.addr + (int64_t)shifted) : shifted;
        }
        if (rd_i > 0) {
            s_ma_const_val[rd_i]   = val;
            s_ma_const_valid[rd_i] = true;
        }

        // Suppress raw `auipc`/`lui` if immediately folded by `addi rd, rd, lo12` in same block
        if (idx + 1 < num_insns && !s_insns[idx + 1].is_leader &&
            !di->is_patched && re_get_comment(di->insn.addr) == NULL) {
            const char *nm = s_insns[idx + 1].insn.mnemonic;
            if (kstrncmp(nm, "c.", 2) == 0) nm += 2;
            if ((kstrcmp(nm, "addi") == 0 || kstrcmp(nm, "addiw") == 0) &&
                s_ma_op_cnt[idx + 1] >= 3 &&
                riscv_reg_idx(s_ma_ops[idx + 1][0]) == rd_i &&
                riscv_reg_idx(s_ma_ops[idx + 1][1]) == rd_i &&
                ma_parse_imm(s_ma_ops[idx + 1][2], NULL, NULL)) {
                return;
            }
        }

        ksnprintf(stmt, sizeof(stmt), "    %s = 0x%llx;%s",
                  resolve_var_name(fn_start, op0),
                  (unsigned long long)val,
                  (kstrcmp(m, "auipc") == 0) ? " /* auipc */" : "");
        emit_c_line(em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
        return;
    }

    // RISC-V Loads (`ld`, `lw`, `lwu`, `lh`, `lhu`, `lb`, `lbu`, `ldsp`, `lwsp`)
    const char *ld_type = NULL;
    if (kstrcmp(m, "ld") == 0 || kstrcmp(m, "ldsp") == 0)       ld_type = "uint64_t";
    else if (kstrcmp(m, "lw") == 0 || kstrcmp(m, "lwsp") == 0)  ld_type = "int32_t";
    else if (kstrcmp(m, "lwu") == 0)                            ld_type = "uint32_t";
    else if (kstrcmp(m, "lh") == 0)                             ld_type = "int16_t";
    else if (kstrcmp(m, "lhu") == 0)                            ld_type = "uint16_t";
    else if (kstrcmp(m, "lb") == 0)                             ld_type = "int8_t";
    else if (kstrcmp(m, "lbu") == 0)                            ld_type = "uint8_t";

    if (ld_type && cnt >= 2) {
        int rd_i = riscv_reg_idx(op0);
        if (rd_i > 0) s_ma_const_valid[rd_i] = false;
        char mem_c[60];
        format_riscv_mem_c(fn_start, op1, ld_type, mem_c, sizeof(mem_c));
        ksnprintf(stmt, sizeof(stmt), "    %s = %s;", resolve_var_name(fn_start, op0), mem_c);
        emit_c_line(em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
        return;
    }

    // RISC-V Stores (`sd`, `sw`, `sh`, `sb`, `sdsp`, `swsp`)
    const char *st_type = NULL;
    if (kstrcmp(m, "sd") == 0 || kstrcmp(m, "sdsp") == 0)       st_type = "uint64_t";
    else if (kstrcmp(m, "sw") == 0 || kstrcmp(m, "swsp") == 0)  st_type = "uint32_t";
    else if (kstrcmp(m, "sh") == 0)                             st_type = "uint16_t";
    else if (kstrcmp(m, "sb") == 0)                             st_type = "uint8_t";

    if (st_type && cnt >= 2) {
        char val_c[36], mem_c[60];
        format_ma_val(fn_start, op0, false, true, val_c, sizeof(val_c));
        format_riscv_mem_c(fn_start, op1, st_type, mem_c, sizeof(mem_c));
        ksnprintf(stmt, sizeof(stmt), "    %s = %s;", mem_c, val_c);
        emit_c_line(em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
        return;
    }

    // Unary / Pseudo RISC-V ops (`neg`, `negw`, `not`, `sext.w`, `zext.b`, `seqz`, `snez`)
    if ((kstrcmp(m, "neg") == 0 || kstrcmp(m, "negw") == 0 ||
         kstrcmp(m, "not") == 0 || kstrcmp(m, "sext.w") == 0 ||
         kstrcmp(m, "zext.b") == 0 || kstrcmp(m, "seqz") == 0 ||
         kstrcmp(m, "snez") == 0) && cnt >= 2) {
        int rd_i = riscv_reg_idx(op0);
        if (rd_i > 0) s_ma_const_valid[rd_i] = false;
        const char *rd_c = resolve_var_name(fn_start, op0);
        char rs_c[36];
        format_ma_val(fn_start, op1, false, false, rs_c, sizeof(rs_c));

        if (kstrcmp(m, "not") == 0)         ksnprintf(stmt, sizeof(stmt), "    %s = ~%s;", rd_c, rs_c);
        else if (kstrncmp(m, "neg", 3) == 0) ksnprintf(stmt, sizeof(stmt), "    %s = -%s;", rd_c, rs_c);
        else if (kstrcmp(m, "sext.w") == 0) ksnprintf(stmt, sizeof(stmt), "    %s = (int32_t)%s;", rd_c, rs_c);
        else if (kstrcmp(m, "zext.b") == 0) ksnprintf(stmt, sizeof(stmt), "    %s = (uint8_t)%s;", rd_c, rs_c);
        else if (kstrcmp(m, "seqz") == 0)   ksnprintf(stmt, sizeof(stmt), "    %s = (%s == 0) ? 1 : 0;", rd_c, rs_c);
        else                                ksnprintf(stmt, sizeof(stmt), "    %s = (%s != 0) ? 1 : 0;", rd_c, rs_c);
        emit_c_line(em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
        return;
    }

    if ((kstrcmp(m, "slt") == 0 || kstrcmp(m, "slti") == 0 ||
         kstrcmp(m, "sltu") == 0 || kstrcmp(m, "sltiu") == 0) && cnt >= 3) {
        int rd_i = riscv_reg_idx(op0);
        if (rd_i > 0) s_ma_const_valid[rd_i] = false;
        bool is_u = (kstrchr(m, 'u') != NULL);
        char a_c[32], b_c[32];
        format_ma_val(fn_start, op1, false, false, a_c, sizeof(a_c));
        format_ma_val(fn_start, op2, false, false, b_c, sizeof(b_c));
        ksnprintf(stmt, sizeof(stmt), "    %s = (%s%s < %s) ? 1 : 0;",
                  resolve_var_name(fn_start, op0), is_u ? "(uint)" : "", a_c, b_c);
        emit_c_line(em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
        return;
    }

    // RISC-V Arithmetic, Bitwise & Shift (both 3-op RV64I and 2-op RVC forms)
    const char *bin_op  = NULL;
    const char *comp_op = NULL;
    if (kstrcmp(m, "add") == 0 || kstrcmp(m, "addi") == 0 ||
        kstrcmp(m, "addw") == 0 || kstrcmp(m, "addiw") == 0 ||
        kstrcmp(m, "addi4spn") == 0) {
        bin_op = "+"; comp_op = "+=";
    } else if (kstrcmp(m, "sub") == 0 || kstrcmp(m, "subw") == 0) {
        bin_op = "-"; comp_op = "-=";
    } else if (kstrcmp(m, "xor") == 0 || kstrcmp(m, "xori") == 0) {
        bin_op = "^"; comp_op = "^=";
    } else if (kstrcmp(m, "or") == 0 || kstrcmp(m, "ori") == 0) {
        bin_op = "|"; comp_op = "|=";
    } else if (kstrcmp(m, "and") == 0 || kstrcmp(m, "andi") == 0) {
        bin_op = "&"; comp_op = "&=";
    } else if (kstrncmp(m, "sll", 3) == 0) {
        bin_op = "<<"; comp_op = "<<=";
    } else if (kstrncmp(m, "srl", 3) == 0 || kstrncmp(m, "sra", 3) == 0) {
        bin_op = ">>"; comp_op = ">>=";
    } else if (kstrcmp(m, "mul") == 0 || kstrcmp(m, "mulw") == 0) {
        bin_op = "*"; comp_op = "*=";
    } else if (kstrncmp(m, "div", 3) == 0) {
        bin_op = "/"; comp_op = "/=";
    } else if (kstrncmp(m, "rem", 3) == 0) {
        bin_op = "%"; comp_op = "%=";
    }

    if (bin_op && cnt >= 2) {
        const char *rs1_tok = (cnt >= 3) ? op1 : op0;
        const char *rhs_tok = (cnt >= 3) ? op2 : op1;
        int rd_i  = riscv_reg_idx(op0);
        int rs1_i = riscv_reg_idx(rs1_tok);
        const char *rd_c = resolve_var_name(fn_start, op0);

        int64_t  sv = 0;
        uint64_t uv = 0;
        bool rhs_is_imm = ma_parse_imm(rhs_tok, &sv, &uv);

        // `auipc`/`lui` + `addi rd, rs1, lo12` full address resolution
        if (bin_op[0] == '+' && rs1_i > 0 && s_ma_const_valid[rs1_i] && rhs_is_imm) {
            uint64_t full = (uint64_t)((int64_t)s_ma_const_val[rs1_i] + sv);
            if (rd_i > 0) {
                s_ma_const_val[rd_i]   = full;
                s_ma_const_valid[rd_i] = true;
            }
            char ptr_c[60];
            if (!resolve_pointer_expr(full, true, ptr_c, sizeof(ptr_c))) {
                ksnprintf(ptr_c, sizeof(ptr_c), "0x%llx", (unsigned long long)full);
            }
            ksnprintf(stmt, sizeof(stmt), "    %s = %s;", rd_c, ptr_c);
            emit_c_line(em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
            return;
        }

        // Canonical `addi rd, zero, imm` -> `rd = imm;` and `sub rd, zero, rs2` -> `rd = -rs2;`
        if (rs1_i == 0 && bin_op[0] == '+') {
            if (rd_i > 0) {
                if (rhs_is_imm) {
                    s_ma_const_val[rd_i]   = uv;
                    s_ma_const_valid[rd_i] = true;
                } else {
                    s_ma_const_valid[rd_i] = false;
                }
            }
            char rhs_c[56];
            format_ma_val(fn_start, rhs_tok, false, true, rhs_c, sizeof(rhs_c));
            ksnprintf(stmt, sizeof(stmt), "    %s = %s;", rd_c, rhs_c);
            emit_c_line(em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
            return;
        }
        if (rs1_i == 0 && bin_op[0] == '-') {
            if (rd_i > 0) s_ma_const_valid[rd_i] = false;
            char rhs_c[36];
            format_ma_val(fn_start, rhs_tok, false, false, rhs_c, sizeof(rhs_c));
            ksnprintf(stmt, sizeof(stmt), "    %s = -%s;", rd_c, rhs_c);
            emit_c_line(em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
            return;
        }
        if (bin_op[0] == '^' && rhs_is_imm && sv == -1) {
            if (rd_i > 0) s_ma_const_valid[rd_i] = false;
            char rs1_c[36];
            format_ma_val(fn_start, rs1_tok, false, false, rs1_c, sizeof(rs1_c));
            ksnprintf(stmt, sizeof(stmt), "    %s = ~%s;", rd_c, rs1_c);
            emit_c_line(em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
            return;
        }

        if (rd_i > 0) s_ma_const_valid[rd_i] = false;

        char rs1_c[36], rhs_c[40];
        format_ma_val(fn_start, rs1_tok, false, false, rs1_c, sizeof(rs1_c));
        if (bin_op[0] == '+' && rhs_is_imm && sv < 0) {
            ksnprintf(rhs_c, sizeof(rhs_c), "0x%llx", (unsigned long long)(-sv));
            if ((rd_i > 0 && rd_i == rs1_i) || kstrcmp(rd_c, rs1_c) == 0) {
                ksnprintf(stmt, sizeof(stmt), "    %s -= %s;", rd_c, rhs_c);
            } else {
                ksnprintf(stmt, sizeof(stmt), "    %s = %s - %s;", rd_c, rs1_c, rhs_c);
            }
        } else {
            format_ma_val(fn_start, rhs_tok, false, false, rhs_c, sizeof(rhs_c));
            if ((rd_i > 0 && rd_i == rs1_i) || kstrcmp(rd_c, rs1_c) == 0) {
                ksnprintf(stmt, sizeof(stmt), "    %s %s %s;", rd_c, comp_op, rhs_c);
            } else {
                ksnprintf(stmt, sizeof(stmt), "    %s = %s %s %s;", rd_c, rs1_c, bin_op, rhs_c);
            }
        }
        emit_c_line(em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
        return;
    }

    if (di->insn.operands[0]) {
        ksnprintf(stmt, sizeof(stmt), "    __asm(\"%s %s\");", raw_m, di->insn.operands);
    } else {
        ksnprintf(stmt, sizeof(stmt), "    __asm(\"%s\");", raw_m);
    }
    emit_c_line(em, di->insn.addr,
                di->insn.is_trap_or_priv ? COLOR_NEON_MAGENTA : COLOR_FG_DIM,
                stmt, 0, di->is_patched);
}

static int decompile_multiarch_function(uint64_t func_start,
                                        uint64_t func_end,
                                        uint64_t hard_limit,
                                        const char *func_name,
                                        re_decomp_line_t *out_lines,
                                        int max_lines,
                                        char *out_signature,
                                        size_t sig_size) {
    bool is_arm64 = (g_target.elf_machine == NEXUS_EM_AARCH64);

    // 1. Disassemble up to 80 instructions via re_disasm_one
    int      num_insns      = 0;
    bool     insn_cap_hit   = false;
    uint64_t pc             = func_start;
    uint64_t max_fwd_branch = func_start;
    bool     exact_bound    = (func_end > func_start);

    while (pc < hard_limit) {
        if (num_insns >= MULTIARCH_MAX_INSNS) {
            insn_cap_hit = true;
            break;
        }
        decomp_insn_t *di = &s_insns[num_insns];
        kmemset(di, 0, sizeof(*di));
        re_disasm_one(pc, &di->insn);
        if (di->insn.len == 0 || pc + di->insn.len > hard_limit) break;

        for (uint8_t k = 0; k < di->insn.len; k++) {
            if (re_is_byte_patched(pc + k, NULL)) {
                di->is_patched = true;
                break;
            }
        }

        s_ma_op_cnt[num_insns] = ma_split_operands(di->insn.operands, s_ma_ops[num_insns]);

        // Ensure branch target address is populated even if disassembler only formatted hex text
        if ((di->insn.is_branch || di->insn.is_call) && !di->insn.has_target &&
            s_ma_op_cnt[num_insns] >= 1) {
            const char *last_op = s_ma_ops[num_insns][s_ma_op_cnt[num_insns] - 1];
            int64_t  sv = 0;
            uint64_t uv = 0;
            if (ma_parse_imm(last_op, &sv, &uv) && sv > 0) {
                di->insn.has_target  = true;
                di->insn.target_addr = uv;
            }
        }

        num_insns++;
        if (di->insn.is_branch && di->insn.has_target &&
            di->insn.target_addr > func_start && di->insn.target_addr < hard_limit) {
            if (di->insn.target_addr > max_fwd_branch) {
                max_fwd_branch = di->insn.target_addr;
            }
        }

        if (!exact_bound) {
            bool term = di->insn.is_ret ||
                        kstrcmp(di->insn.mnemonic, "ret") == 0 ||
                        (kstrcmp(di->insn.mnemonic, "c.jr") == 0 &&
                         kstrcmp(s_ma_ops[num_insns - 1][0], "ra") == 0) ||
                        (di->insn.is_branch && !di->insn.is_cond_branch &&
                         di->insn.has_target && di->insn.target_addr == pc);
            if (term && pc >= max_fwd_branch) {
                pc += di->insn.len;
                break;
            }
        }
        pc += di->insn.len;
    }

    if (num_insns == 0) return 0;

    // 2. Prologue / Epilogue Suppression & Basic-Block / Label Discovery
    s_insns[0].is_leader = true;
    for (int i = 0; i < num_insns; i++) {
        decomp_insn_t *di = &s_insns[i];
        const char *raw_m = di->insn.mnemonic;
        const char *m     = (!is_arm64 && kstrncmp(raw_m, "c.", 2) == 0) ? (raw_m + 2) : raw_m;
        uint8_t     cnt   = s_ma_op_cnt[i];
        const char *op0   = s_ma_ops[i][0];
        const char *op1   = s_ma_ops[i][1];

        bool can_suppress = !di->is_patched && (re_get_comment(di->insn.addr) == NULL);
        if (can_suppress) {
            if (is_arm64) {
                if ((kstrcmp(m, "stp") == 0 || kstrcmp(m, "ldp") == 0) && cnt >= 3 &&
                    (kstrcmp(op0, "x29") == 0 || kstrcmp(op0, "fp") == 0) &&
                    (kstrcmp(op1, "x30") == 0 || kstrcmp(op1, "lr") == 0)) {
                    di->is_boilerplate = true;
                } else if (kstrcmp(m, "mov") == 0 && cnt >= 2 &&
                           (kstrcmp(op0, "x29") == 0 || kstrcmp(op0, "fp") == 0) &&
                           kstrcmp(op1, "sp") == 0) {
                    di->is_boilerplate = true;
                } else if ((kstrcmp(m, "sub") == 0 || kstrcmp(m, "add") == 0) && cnt >= 3 &&
                           kstrcmp(op0, "sp") == 0 && kstrcmp(op1, "sp") == 0) {
                    di->is_boilerplate = true;
                } else if (kstrcmp(m, "paciasp") == 0 || kstrcmp(m, "autiasp") == 0 ||
                           kstrncmp(m, "bti", 3) == 0) {
                    di->is_boilerplate = true;
                }
            } else {
                // RISC-V 64 prologue/epilogue suppression
                if (kstrcmp(m, "addi16sp") == 0 ||
                    (kstrcmp(m, "addi") == 0 && cnt >= 2 && kstrcmp(op0, "sp") == 0 &&
                     (cnt == 2 || kstrcmp(op1, "sp") == 0))) {
                    di->is_boilerplate = true;
                } else if ((kstrcmp(m, "sd") == 0 || kstrcmp(m, "ld") == 0 ||
                            kstrcmp(m, "sdsp") == 0 || kstrcmp(m, "ldsp") == 0) && cnt >= 2 &&
                           (riscv_reg_idx(op0) == 1 || riscv_reg_idx(op0) == 8) &&
                           (kstrstr(op1, "(sp)") != NULL || kstrstr(m, "sp") != NULL)) {
                    di->is_boilerplate = true;
                } else if ((kstrcmp(m, "addi") == 0 || kstrcmp(m, "mv") == 0) && cnt >= 2 &&
                           riscv_reg_idx(op0) == 8 && kstrcmp(op1, "sp") == 0) {
                    di->is_boilerplate = true;
                }
            }
        }

        if (di->insn.is_branch || di->insn.is_ret) {
            if (di->insn.is_branch && di->insn.has_target) {
                int tidx = find_insn_idx(num_insns, di->insn.target_addr);
                if (tidx >= 0) {
                    s_insns[tidx].is_leader    = true;
                    s_insns[tidx].has_goto_ref = true;
                    if (di->insn.target_addr <= di->insn.addr) {
                        s_insns[tidx].is_loop_header = true;
                        di->is_back_edge             = true;
                    }
                }
            }
            if (i + 1 < num_insns) {
                s_insns[i + 1].is_leader = true;
            }
        }
    }

    // 3. Synthesize Multi-Arch Function Signature (honoring proj_lookup_var_alias)
    char sig_buf[96];
    const char *p0 = resolve_var_name(func_start, is_arm64 ? "x0" : "a0");
    const char *p1 = resolve_var_name(func_start, is_arm64 ? "x1" : "a1");
    ksnprintf(sig_buf, sizeof(sig_buf), "int64_t %s(uint64_t %s, uint64_t %s)",
              func_name, p0, p1);

    if (out_signature && sig_size > 0) {
        copy_trunc(out_signature, sig_size, sig_buf);
    }

    // 4. Emit Structured Colored Pseudo-C
    line_emitter_t em;
    em.lines     = out_lines;
    em.max_lines = max_lines;
    em.count     = 0;
    em.truncated = false;

    emit_c_line(&em, 0, COLOR_NEON_CYAN, sig_buf, 0, false);
    emit_c_line(&em, 0, COLOR_FG_PRIMARY, "{", 0, false);

    ma_reset_consts();
    kmemset(&s_flags, 0, sizeof(s_flags));

    for (int i = 0; i < num_insns; i++) {
        const decomp_insn_t *di   = &s_insns[i];
        const char          *mnem = di->insn.mnemonic;

        if (di->is_leader) {
            if (i > 0) {
                ma_reset_consts();
                kmemset(&s_flags, 0, sizeof(s_flags));
            }
            if (di->has_goto_ref) {
                char lbl[48];
                ksnprintf(lbl, sizeof(lbl), "  %s_%08llx:",
                          di->is_loop_header ? "loop" : "loc",
                          (unsigned long long)di->insn.addr);
                emit_c_line(&em, di->insn.addr, COLOR_NEON_YELLOW, lbl, 0, false);
            }
        }

        if (kstrcmp(mnem, "nop") == 0 || kstrcmp(mnem, "c.nop") == 0) {
            if (di->is_patched) {
                char pmsg[80];
                ksnprintf(pmsg, sizeof(pmsg), "    /* [LIVE PATCH: NOP @ 0x%08llx] */",
                          (unsigned long long)di->insn.addr);
                emit_c_line(&em, di->insn.addr, COLOR_NEON_MAGENTA, pmsg, 0, false);
            } else if (re_get_comment(di->insn.addr) != NULL) {
                emit_c_line(&em, di->insn.addr, COLOR_FG_DIM, "    /* nop */", 0, false);
            }
            continue;
        }

        if (di->is_boilerplate) continue;

        if (is_arm64) {
            lift_arm64_insn(&em, i, num_insns, func_start);
        } else {
            lift_riscv64_insn(&em, i, num_insns, func_start);
        }
    }

    if (insn_cap_hit && !em.truncated) {
        emit_c_line(&em, 0, COLOR_FG_DIM, "    /* ... truncated at 80 instructions ... */", 0, false);
    }
    if (em.truncated && em.count > 0 && max_lines >= 3) {
        out_lines[em.count - 1].addr  = 0;
        out_lines[em.count - 1].color = COLOR_FG_DIM;
        copy_trunc(out_lines[em.count - 1].text,
                   sizeof(out_lines[em.count - 1].text),
                   "    /* ... output truncated ... */");
    }

    if (em.count < max_lines) {
        re_decomp_line_t *end_ln = &out_lines[em.count++];
        end_ln->addr  = 0;
        end_ln->color = COLOR_FG_PRIMARY;
        copy_trunc(end_ln->text, sizeof(end_ln->text), "}");
    }

    return em.count;
}

// ============================================================================
// Public Decompiler Entry Point
// ============================================================================

EXTERN_C_BEGIN

int re_decompile_function(uint64_t func_or_cursor_addr,
                          re_decomp_line_t *out_lines,
                          int max_lines,
                          char *out_signature,
                          size_t sig_size) {
    if (out_signature && sig_size > 0) {
        out_signature[0] = '\0';
    }
    if (!g_target.loaded || !out_lines || max_lines <= 0) {
        return 0;
    }

    uint64_t query_addr = (func_or_cursor_addr != 0) ? func_or_cursor_addr : g_target.entry_vaddr;
    uint64_t exec_start = 0, exec_end = 0;
    if (!get_exec_range_for_addr(query_addr, &exec_start, &exec_end)) {
        if (!get_exec_range_for_addr(g_target.entry_vaddr, &exec_start, &exec_end)) {
            return 0;
        }
        query_addr = g_target.entry_vaddr;
    }

    // ------------------------------------------------------------------------
    // 1. Resolve Containing Function & Bounds
    // ------------------------------------------------------------------------
    uint64_t func_start = 0;
    uint64_t func_end   = 0;
    char     func_name[48];
    func_name[0] = '\0';

    for (int i = 0; i < g_target.function_count; i++) {
        const re_function_t *fn = &g_target.functions[i];
        if (query_addr == fn->start_addr ||
            (query_addr > fn->start_addr && query_addr < fn->end_addr)) {
            func_start = fn->start_addr;
            func_end   = fn->end_addr;
            copy_trunc(func_name, sizeof(func_name), fn->name);
            break;
        }
    }

    // v8.0 Enterprise: O(log N) interval lookup across up to 32,768 stripped .eh_frame/.pdata functions!
    if (func_start == 0) {
        scale_func_entry_t sfn;
        if (scale_function_at_ologn(query_addr, &sfn)) {
            func_start = sfn.start_addr;
            func_end   = sfn.end_addr;
            copy_trunc(func_name, sizeof(func_name), sfn.name);
        }
    }

    // Check 16-slot LRU Pseudo-C cache when function has no live binary patches
    if (func_start != 0 && g_target.patch_count == 0 && max_lines >= DECOMP_MAX_LINES) {
        int cached_cnt = 0;
        if (scale_decomp_cache_lookup(func_start, out_lines, max_lines,
                                      &cached_cnt, out_signature, sig_size) &&
            cached_cnt > 0) {
            return cached_cnt;
        }
    }

    // Nearest preceding symbol in same executable section if not in g_target.functions
    if (func_start == 0) {
        const re_section_t *qsec = re_section_for_vaddr(query_addr);
        int best_sym = -1;
        for (int i = 0; i < g_target.symbol_count; i++) {
            const re_symbol_t *s = &g_target.symbols[i];
            if (s->vaddr <= query_addr && s->name[0] != '\0' &&
                s->name[0] != '.' && s->name[0] != '$') {
                if (qsec == NULL || re_section_for_vaddr(s->vaddr) == qsec) {
                    best_sym = i;
                }
            } else if (s->vaddr > query_addr) {
                break;
            }
        }
        if (best_sym >= 0) {
            const re_symbol_t *s = &g_target.symbols[best_sym];
            uint64_t delta = query_addr - s->vaddr;
            bool ok = (s->size > 0 && delta < s->size) ||
                      (s->size == 0 && delta < 0x180ULL && s->type == STT_FUNC_SYM);
            if (ok) {
                func_start = s->vaddr;
                if (s->size > 0 && s->vaddr + s->size <= exec_end) {
                    func_end = s->vaddr + s->size;
                }
                copy_trunc(func_name, sizeof(func_name), s->name);
            }
        }
    }

    if (func_start == 0) {
        func_start = query_addr;
        bool dummy_fn = false;
        if (!resolve_exact_data_or_func_symbol(func_start, func_name, sizeof(func_name), &dummy_fn)) {
            ksnprintf(func_name, sizeof(func_name), "sub_%llx", (unsigned long long)func_start);
        }
    } else if (func_name[0] == '\0' || func_name[0] == '$') {
        bool dummy_fn = false;
        if (!resolve_exact_data_or_func_symbol(func_start, func_name, sizeof(func_name), &dummy_fn)) {
            ksnprintf(func_name, sizeof(func_name), "sub_%llx", (unsigned long long)func_start);
        }
    }

    s_cur_func_start = func_start;

    uint64_t hard_limit = exec_end;
    if (func_end > func_start && func_end <= exec_end) {
        hard_limit = func_end;
    } else {
        for (int i = 0; i < g_target.function_count; i++) {
            if (g_target.functions[i].start_addr > func_start &&
                g_target.functions[i].start_addr < hard_limit) {
                hard_limit = g_target.functions[i].start_addr;
                break;
            }
        }
    }

    // Dispatch Cross-Architecture ARM64 (183) & RISC-V 64 (243) ELF64 targets!
    if (g_target.loaded && !g_target.is_pe64 &&
        (g_target.elf_machine == NEXUS_EM_AARCH64 ||
         g_target.elf_machine == NEXUS_EM_RISCV)) {
        return decompile_multiarch_function(func_start, func_end, hard_limit, func_name,
                                            out_lines, max_lines, out_signature, sig_size);
    }

    // ------------------------------------------------------------------------
    // 2. Decode Up To DECOMP_MAX_INSNS Instructions
    // ------------------------------------------------------------------------
    int      num_insns      = 0;
    bool     insn_cap_hit   = false;
    uint64_t pc             = func_start;
    uint64_t max_fwd_branch = func_start;
    bool     exact_bound    = (func_end > func_start);

    while (pc < hard_limit) {
        if (num_insns >= DECOMP_MAX_INSNS) {
            insn_cap_hit = true;
            break;
        }
        decomp_insn_t *di = &s_insns[num_insns];
        decode_and_parse_insn(pc, di);
        if (di->insn.len == 0 || pc + di->insn.len > hard_limit) break;

        num_insns++;
        if (di->insn.is_branch && di->insn.has_target &&
            di->insn.target_addr > func_start && di->insn.target_addr < hard_limit) {
            if (di->insn.target_addr > max_fwd_branch) {
                max_fwd_branch = di->insn.target_addr;
            }
        }

        if (!exact_bound) {
            bool term = di->insn.is_ret ||
                        kstrcmp(di->insn.mnemonic, "ud2") == 0 ||
                        kstrcmp(di->insn.mnemonic, "hlt") == 0 ||
                        (di->insn.is_branch && !di->insn.is_cond_branch &&
                         di->insn.has_target && di->insn.target_addr == pc);
            if (term && pc >= max_fwd_branch) {
                pc += di->insn.len;
                break;
            }
        }
        pc += di->insn.len;
    }

    if (num_insns == 0) return 0;

    // ------------------------------------------------------------------------
    // 3. Prologue / Epilogue Suppression & Stack Frame Analysis
    // ------------------------------------------------------------------------
    uint64_t stack_frame_sz   = 0;
    uint64_t stack_alloc_addr = 0;
    uint16_t saved_callee_msk = 0;

    for (int i = 0; i < num_insns; i++) {
        decomp_insn_t *di = &s_insns[i];
        const char    *m  = di->insn.mnemonic;
        if (di->insn.is_call || di->insn.is_branch || di->insn.is_ret) break;

        bool can_suppress = !di->is_patched && (re_get_comment(di->insn.addr) == NULL);

        if (kstrcmp(m, "endbr64") == 0 || kstrcmp(m, "endbr32") == 0) {
            if (can_suppress) di->is_boilerplate = true;
            continue;
        }
        if (kstrcmp(m, "push") == 0 && di->op_count == 1 &&
            di->ops[0].kind == OP_REG && is_callee_saved_gpr(di->ops[0].gpr)) {
            saved_callee_msk |= (uint16_t)(1U << di->ops[0].gpr);
            if (can_suppress) di->is_boilerplate = true;
            continue;
        }
        if (kstrcmp(m, "mov") == 0 && di->op_count == 2 &&
            di->ops[0].kind == OP_REG && di->ops[0].gpr == GPR_RBP &&
            di->ops[1].kind == OP_REG && di->ops[1].gpr == GPR_RSP) {
            if (can_suppress) di->is_boilerplate = true;
            continue;
        }
        if (kstrcmp(m, "sub") == 0 && di->op_count == 2 &&
            di->ops[0].kind == OP_REG && di->ops[0].gpr == GPR_RSP &&
            di->ops[1].kind == OP_IMM && !di->ops[1].is_neg_imm &&
            di->ops[1].imm > 0 && di->ops[1].imm <= 0x100000ULL) {
            stack_frame_sz   = di->ops[1].imm;
            stack_alloc_addr = di->insn.addr;
            if (can_suppress) di->is_boilerplate = true;
            continue;
        }
    }

    for (int i = 0; i < num_insns; i++) {
        decomp_insn_t *di = &s_insns[i];
        if (di->is_boilerplate || di->is_patched || re_get_comment(di->insn.addr) != NULL) {
            continue;
        }
        const char *m = di->insn.mnemonic;
        if (kstrcmp(m, "endbr64") == 0 || kstrcmp(m, "endbr32") == 0 || kstrcmp(m, "leave") == 0) {
            di->is_boilerplate = true;
        } else if (kstrcmp(m, "add") == 0 && stack_frame_sz > 0 && di->op_count == 2 &&
                   di->ops[0].kind == OP_REG && di->ops[0].gpr == GPR_RSP &&
                   di->ops[1].kind == OP_IMM && di->ops[1].imm == stack_frame_sz) {
            di->is_boilerplate = true;
        } else if (kstrcmp(m, "pop") == 0 && di->op_count == 1 && di->ops[0].kind == OP_REG &&
                   di->ops[0].gpr >= 0 && (saved_callee_msk & (1U << di->ops[0].gpr)) != 0) {
            di->is_boilerplate = true;
        }
    }

    // ------------------------------------------------------------------------
    // 4. Reconstruct Function Signature (Return Type + SysV Parameters)
    // ------------------------------------------------------------------------
    bool is_main  = (kstrcmp(func_name, "main") == 0);
    bool is_start = (kstrcmp(func_name, "_start") == 0);

    // Mark basic block leaders first
    s_insns[0].is_leader = true;
    for (int i = 0; i < num_insns; i++) {
        const decomp_insn_t *di = &s_insns[i];
        if (di->insn.is_branch || di->insn.is_ret) {
            if (di->insn.is_branch && di->insn.has_target) {
                int tidx = find_insn_idx(num_insns, di->insn.target_addr);
                if (tidx >= 0) s_insns[tidx].is_leader = true;
            }
            if (i + 1 < num_insns) {
                s_insns[i + 1].is_leader = true;
            }
        }
    }

    // Determine void vs value-returning (`int64_t`)
    bool has_any_ret = false;
    bool returns_val = false;
    for (int i = 0; i < num_insns; i++) {
        if (s_insns[i].insn.is_ret) has_any_ret = true;
    }

    if (is_main) {
        returns_val = true;
    } else if (is_start || !has_any_ret) {
        returns_val = false;
    } else {
        // Check if any basic block reaching `ret` (directly or via pure-epilogue jump) writes RAX explicitly
        int blk_start = 0;
        while (blk_start < num_insns) {
            int blk_end = blk_start + 1;
            while (blk_end < num_insns && !s_insns[blk_end].is_leader) blk_end++;

            const decomp_insn_t *last = &s_insns[blk_end - 1];
            bool reaches_ret = last->insn.is_ret || is_pure_epilogue_to_ret(num_insns, blk_start);
            if (!reaches_ret && !last->insn.is_branch && !last->insn.is_ret && blk_end < num_insns) {
                if (is_pure_epilogue_to_ret(num_insns, blk_end)) reaches_ret = true;
            }
            if (!reaches_ret && last->insn.is_branch && !last->insn.is_cond_branch && last->insn.has_target) {
                int tidx = find_insn_idx(num_insns, last->insn.target_addr);
                if (tidx >= 0 && is_pure_epilogue_to_ret(num_insns, tidx)) reaches_ret = true;
            }

            if (reaches_ret) {
                bool rax_live = false;
                for (int k = blk_start; k < blk_end; k++) {
                    if (s_insns[k].is_boilerplate) continue;
                    if (s_insns[k].insn.is_call) {
                        rax_live = false;
                        continue;
                    }
                    bool    r[16], w[16];
                    uint8_t rsz[16];
                    analyze_insn_gpr_rw(&s_insns[k], r, rsz, w, -1);
                    if (w[GPR_RAX]) rax_live = true;
                }
                if (rax_live) {
                    returns_val = true;
                    break;
                }
            }
            blk_start = blk_end;
        }
    }

    const char *main_argc_name = "argc";
    const char *main_argv_name = "argv";
    if (is_main) {
        const char *ac = proj_lookup_var_alias(func_start, "argc");
        if (!ac) ac = proj_lookup_var_alias(func_start, "rdi");
        if (ac && ac[0]) main_argc_name = ac;

        const char *av = proj_lookup_var_alias(func_start, "argv");
        if (!av) av = proj_lookup_var_alias(func_start, "rsi");
        if (av && av[0]) main_argv_name = av;
    }

    char sig_buf[96];
    if (is_main) {
        ksnprintf(sig_buf, sizeof(sig_buf), "int64_t %s(int32_t %s, char **%s)",
                  func_name, main_argc_name, main_argv_name);
    } else if (is_start) {
        ksnprintf(sig_buf, sizeof(sig_buf), "void %s(void)", func_name);
    } else {
        bool    written[16];
        bool    param_read[6];
        uint8_t param_sz[6];
        kmemset(written, 0, sizeof(written));
        kmemset(param_read, 0, sizeof(param_read));
        kmemset(param_sz, 0, sizeof(param_sz));

        int tracked_eax_imm = -1;
        for (int i = 0; i < num_insns; i++) {
            const decomp_insn_t *di = &s_insns[i];
            if (di->is_boilerplate) continue;

            if ((kstrcmp(di->insn.mnemonic, "mov") == 0 || kstrcmp(di->insn.mnemonic, "movabs") == 0) &&
                di->op_count == 2 && di->ops[0].kind == OP_REG && di->ops[0].gpr == GPR_RAX &&
                di->ops[1].kind == OP_IMM) {
                tracked_eax_imm = (int)di->ops[1].imm;
            } else if (kstrcmp(di->insn.mnemonic, "xor") == 0 && di->op_count == 2 &&
                       di->ops[0].kind == OP_REG && di->ops[1].kind == OP_REG &&
                       di->ops[0].gpr == GPR_RAX && di->ops[1].gpr == GPR_RAX) {
                tracked_eax_imm = 0;
            }

            bool    r[16], w[16];
            uint8_t rsz[16];
            analyze_insn_gpr_rw(di, r, rsz, w, tracked_eax_imm);

            for (int p = 0; p < 6; p++) {
                int g = (int)kSysVParamGprs[p];
                if (r[g] && !written[g] && !param_read[p]) {
                    param_read[p] = true;
                    param_sz[p]   = rsz[g];
                }
            }
            for (int g = 0; g < 16; g++) {
                if (w[g]) written[g] = true;
            }
        }

        int max_p = -1;
        int p_cnt = 0;
        for (int p = 0; p < 6; p++) {
            if (param_read[p]) {
                max_p = p;
                p_cnt++;
            }
        }

        const char *ret_t = returns_val ? "int64_t" : "void";
        if (max_p < 0) {
            ksnprintf(sig_buf, sizeof(sig_buf), "%s %s(void)", ret_t, func_name);
        } else {
            bool compact = (max_p >= 3) || (kstrlen(func_name) > 22 && max_p >= 2);
            char plist[72];
            plist[0] = '\0';
            int emitted = 0;
            for (int p = 0; p <= max_p; p++) {
                if (!param_read[p] && p_cnt == 1) continue;
                uint8_t sz = param_sz[p] ? param_sz[p] : 8;
                const char *pt = (sz == 4) ? "uint32_t" : ((sz == 1) ? "uint8_t" : "uint64_t");
                const char *def_pnam = compact ? kSysVShortNames[p]
                                               : ((sz == 4) ? kSysVParamNames32[p] : kSysVParamNames64[p]);
                const char *al = proj_lookup_var_alias(func_start, def_pnam);
                if (!al) al = proj_lookup_var_alias(func_start, kSysVShortNames[p]);
                const char *pnam = (al && al[0]) ? al : def_pnam;
                char one[36];
                ksnprintf(one, sizeof(one), "%s%s %s", (emitted > 0) ? ", " : "", pt, pnam);
                if (kstrlen(plist) + kstrlen(one) + 1 < sizeof(plist)) {
                    kstrcat(plist, one);
                    emitted++;
                }
            }
            ksnprintf(sig_buf, sizeof(sig_buf), "%s %s(%s)", ret_t, func_name, plist);
        }
    }

    if (out_signature && sig_size > 0) {
        copy_trunc(out_signature, sig_size, sig_buf);
    }

    // ------------------------------------------------------------------------
    // 5. Control-Flow Structuring Pre-Pass (Return Trampolines, Labels & Call Args)
    // ------------------------------------------------------------------------
    for (int i = 0; i < num_insns; i++) {
        decomp_insn_t *di = &s_insns[i];
        if (!di->insn.is_branch || !di->insn.has_target) continue;

        uint64_t tgt  = di->insn.target_addr;
        int      tidx = find_insn_idx(num_insns, tgt);
        if (tidx < 0) continue;

        if (di->insn.is_cond_branch) {
            if (returns_val &&
                match_return_trampoline(num_insns, tgt, stack_frame_sz, false,
                                        di->inline_ret_expr, sizeof(di->inline_ret_expr))) {
                di->inline_ret = true;
            } else if (!returns_val && is_pure_epilogue_to_ret(num_insns, tidx)) {
                di->inline_ret          = true;
                di->inline_ret_expr[0]  = '\0';
            } else {
                s_insns[tidx].has_goto_ref = true;
                if (tgt <= di->insn.addr && can_reach_insn(num_insns, tidx, i)) {
                    s_insns[tidx].is_loop_header = true;
                    di->is_back_edge             = true;
                }
            }
        } else {
            if (tgt == di->insn.addr) {
                // Halt self-loop `1: jmp 1b`
            } else if (is_pure_epilogue_to_ret(num_insns, tidx)) {
                di->jmp_is_epilogue_ret = true;
            } else if (returns_val &&
                       match_return_trampoline(num_insns, tgt, stack_frame_sz, true,
                                               di->inline_ret_expr, sizeof(di->inline_ret_expr))) {
                di->inline_ret = true;
            } else {
                s_insns[tidx].has_goto_ref = true;
                if (tgt <= di->insn.addr && can_reach_insn(num_insns, tidx, i)) {
                    s_insns[tidx].is_loop_header = true;
                    di->is_back_edge             = true;
                }
            }
        }
    }

    // Prune dead 2-instruction return trampolines whose incoming jumps were all inlined
    int b_start = 0;
    while (b_start < num_insns) {
        int b_end = b_start + 1;
        while (b_end < num_insns && !s_insns[b_end].is_leader) b_end++;

        if (b_start > 0 && !s_insns[b_start].has_goto_ref) {
            const decomp_insn_t *prev = &s_insns[b_start - 1];
            bool no_fallthrough = prev->insn.is_ret ||
                                  (prev->insn.is_branch && !prev->insn.is_cond_branch) ||
                                  kstrcmp(prev->insn.mnemonic, "ud2") == 0 ||
                                  kstrcmp(prev->insn.mnemonic, "hlt") == 0;
            char dummy_ret[32];
            if (no_fallthrough && (b_end - b_start) <= 3 &&
                match_return_trampoline(num_insns, s_insns[b_start].insn.addr,
                                        stack_frame_sz, false, dummy_ret, sizeof(dummy_ret))) {
                bool clean = true;
                for (int k = b_start; k < b_end; k++) {
                    if (s_insns[k].is_patched || re_get_comment(s_insns[k].insn.addr) != NULL) {
                        clean = false;
                        break;
                    }
                }
                if (clean) {
                    for (int k = b_start; k < b_end; k++) {
                        s_insns[k].skip_unreachable_tramp = true;
                    }
                }
            }
        }
        b_start = b_end;
    }

    // Fold pure SysV argument-setup assignments immediately preceding a `call` in the same block
    b_start = 0;
    while (b_start < num_insns) {
        int b_end = b_start + 1;
        while (b_end < num_insns && !s_insns[b_end].is_leader) b_end++;

        for (int c = b_start; c < b_end; c++) {
            if (!s_insns[c].insn.is_call) continue;
            int arity = s_insns[c].insn.has_target ? inspect_callee_arity(s_insns[c].insn.target_addr) : -1;
            if (arity <= 0) continue;

            uint8_t folded_mask = 0;
            for (int j = c - 1; j >= b_start; j--) {
                decomp_insn_t *cand = &s_insns[j];
                if (cand->is_boilerplate) continue;
                if (cand->insn.is_call || cand->insn.is_branch || cand->insn.is_trap_or_priv) break;
                if (cand->is_patched || re_get_comment(cand->insn.addr) != NULL) continue;

                const char *cm = cand->insn.mnemonic;
                bool is_pure_assign =
                    ((kstrcmp(cm, "mov") == 0 || kstrcmp(cm, "movabs") == 0 ||
                      kstrcmp(cm, "lea") == 0 || kstrcmp(cm, "movsxd") == 0 ||
                      kstrcmp(cm, "movzx") == 0) &&
                     cand->op_count == 2 && cand->ops[0].kind == OP_REG &&
                     cand->ops[1].kind != OP_MEM) ||
                    (kstrcmp(cm, "lea") == 0 && cand->op_count == 2 && cand->ops[0].kind == OP_REG) ||
                    (kstrcmp(cm, "xor") == 0 && cand->op_count == 2 &&
                     cand->ops[0].kind == OP_REG && cand->ops[1].kind == OP_REG &&
                     cand->ops[0].gpr == cand->ops[1].gpr);

                if (!is_pure_assign) continue;

                int dst_gpr = cand->ops[0].gpr;
                int pidx    = sysv_param_index(dst_gpr);
                if (pidx < 0 || pidx >= arity || (folded_mask & (1U << pidx)) != 0) {
                    continue;
                }

                // Verify `dst_gpr` is not read/modified in (j, c) and `cand`'s source GPRs aren't clobbered in (j, c)
                bool cand_r[16], cand_w[16];
                uint8_t cand_rsz[16];
                analyze_insn_gpr_rw(cand, cand_r, cand_rsz, cand_w, -1);

                bool hazard = false;
                for (int m_idx = j + 1; m_idx < c; m_idx++) {
                    bool mr[16], mw[16];
                    uint8_t mrsz[16];
                    analyze_insn_gpr_rw(&s_insns[m_idx], mr, mrsz, mw, -1);
                    if (mr[dst_gpr] || mw[dst_gpr]) {
                        hazard = true;
                        break;
                    }
                    for (int g = 0; g < 16; g++) {
                        if (cand_r[g] && mw[g]) {
                            hazard = true;
                            break;
                        }
                    }
                    if (hazard) break;
                }

                if (!hazard) {
                    cand->skip_arg_fold = true;
                    folded_mask |= (uint8_t)(1U << pidx);
                }
            }
        }
        b_start = b_end;
    }

    // ------------------------------------------------------------------------
    // 6. Symbolic Expression Tracking & Structured Colored Pseudo-C Emission
    // ------------------------------------------------------------------------
    line_emitter_t em;
    em.lines     = out_lines;
    em.max_lines = max_lines;
    em.count     = 0;
    em.truncated = false;

    emit_c_line(&em, 0, COLOR_NEON_CYAN, sig_buf, 0, false);
    emit_c_line(&em, 0, COLOR_FG_PRIMARY, "{", 0, false);

    if (stack_frame_sz > 0) {
        char sdecl[72];
        ksnprintf(sdecl, sizeof(sdecl), "    uint8_t %s[0x%llx];",
                  resolve_var_name(func_start, "stack_buf"),
                  (unsigned long long)stack_frame_sz);
        emit_c_line(&em, stack_alloc_addr, COLOR_NEON_PURPLE, sdecl, 0, false);
    }

    reset_block_reg_exprs(stack_frame_sz);
    kmemset(&s_flags, 0, sizeof(s_flags));
    if (is_main) {
        set_atomic_reg_expr(GPR_RDI, main_argc_name);
        set_atomic_reg_expr(GPR_RSI, main_argv_name);
    }

    for (int i = 0; i < num_insns; i++) {
        const decomp_insn_t *di   = &s_insns[i];
        const char          *mnem = di->insn.mnemonic;

        if (di->skip_unreachable_tramp) continue;

        if (di->is_leader) {
            if (i > 0) {
                reset_block_reg_exprs(stack_frame_sz);
                kmemset(&s_flags, 0, sizeof(s_flags));
            }
            if (di->has_goto_ref) {
                char lbl[48];
                ksnprintf(lbl, sizeof(lbl), "  %s_%08llx:",
                          di->is_loop_header ? "loop" : "loc",
                          (unsigned long long)di->insn.addr);
                emit_c_line(&em, di->insn.addr, COLOR_NEON_YELLOW, lbl, 0, false);
            }
        }

        // NOP handling (suppress normal padding NOPs; celebrate live binary NOP patches!)
        if (kstrcmp(mnem, "nop") == 0 || kstrcmp(mnem, "pause") == 0) {
            if (di->is_patched) {
                int n_nops = 1;
                while (i + n_nops < num_insns &&
                       kstrcmp(s_insns[i + n_nops].insn.mnemonic, "nop") == 0 &&
                       s_insns[i + n_nops].is_patched &&
                       !s_insns[i + n_nops].has_goto_ref) {
                    n_nops++;
                }
                char pmsg[80];
                if (n_nops > 1) {
                    ksnprintf(pmsg, sizeof(pmsg),
                              "    /* [LIVE PATCH: NOP x%d @ 0x%08llx] */",
                              n_nops, (unsigned long long)di->insn.addr);
                } else {
                    ksnprintf(pmsg, sizeof(pmsg),
                              "    /* [LIVE PATCH: NOP @ 0x%08llx] */",
                              (unsigned long long)di->insn.addr);
                }
                emit_c_line(&em, di->insn.addr, COLOR_NEON_MAGENTA, pmsg, 0, false);
                i += (n_nops - 1);
            } else if (kstrcmp(mnem, "pause") == 0) {
                emit_c_line(&em, di->insn.addr, COLOR_FG_DIM, "    __builtin_ia32_pause();", 0, false);
            } else if (re_get_comment(di->insn.addr) != NULL) {
                emit_c_line(&em, di->insn.addr, COLOR_FG_DIM, "    /* nop */", 0, false);
            }
            continue;
        }

        if (di->is_boilerplate) {
            continue;
        }

        // Fold `mov eax/rax, expr` immediately preceding `ret` or `jmp <pure_epilogue>` into `return expr;`
        if (returns_val && !di->is_patched && !di->skip_arg_fold &&
            ((kstrcmp(mnem, "mov") == 0 || kstrcmp(mnem, "movabs") == 0) ||
             (kstrcmp(mnem, "xor") == 0 && di->op_count == 2 &&
              di->ops[0].kind == OP_REG && di->ops[1].kind == OP_REG &&
              di->ops[0].gpr == di->ops[1].gpr)) &&
            di->op_count == 2 && di->ops[0].kind == OP_REG && di->ops[0].gpr == GPR_RAX) {

            int nxt = i + 1;
            while (nxt < num_insns && s_insns[nxt].is_boilerplate && !s_insns[nxt].has_goto_ref) {
                nxt++;
            }
            if (nxt < num_insns && !s_insns[nxt].has_goto_ref && !s_insns[nxt].is_patched &&
                (s_insns[nxt].insn.is_ret || s_insns[nxt].jmp_is_epilogue_ret)) {
                char rval[48];
                if (kstrcmp(mnem, "xor") == 0) {
                    copy_trunc(rval, sizeof(rval), "0x0");
                } else {
                    format_operand_c(&di->ops[1], di->ops[0].size, true, true,
                                     stack_frame_sz, rval, sizeof(rval));
                }
                char stmt[88];
                ksnprintf(stmt, sizeof(stmt), "    return %s;", rval);
                emit_c_line(&em, di->insn.addr, COLOR_NEON_MAGENTA, stmt, s_insns[nxt].insn.addr, false);
                i = nxt;
                continue;
            }
        }

        // --------------------------------------------------------------------
        // Flag-Setting Comparisons (`cmp`, `test`, `bt`)
        // --------------------------------------------------------------------
        if (kstrcmp(mnem, "cmp") == 0 && di->op_count == 2) {
            uint8_t csz = (di->ops[0].size != 0) ? di->ops[0].size : di->ops[1].size;
            format_operand_c(&di->ops[0], csz, false, false, stack_frame_sz, s_flags.lhs, sizeof(s_flags.lhs));
            format_operand_c(&di->ops[1], csz, false, false, stack_frame_sz, s_flags.rhs, sizeof(s_flags.rhs));
            s_flags.kind        = FLAG_CMP;
            s_flags.src_addr    = di->insn.addr;
            s_flags.src_patched = di->is_patched;
            if (di->is_patched) {
                char stmt[88];
                ksnprintf(stmt, sizeof(stmt), "    /* cmp(%s, %s) */", s_flags.lhs, s_flags.rhs);
                emit_c_line(&em, di->insn.addr, COLOR_NEON_MAGENTA, stmt, 0, true);
            }
            continue;
        }

        if (kstrcmp(mnem, "test") == 0 && di->op_count == 2) {
            uint8_t csz = (di->ops[0].size != 0) ? di->ops[0].size : di->ops[1].size;
            format_operand_c(&di->ops[0], csz, false, false, stack_frame_sz, s_flags.lhs, sizeof(s_flags.lhs));
            format_operand_c(&di->ops[1], csz, false, false, stack_frame_sz, s_flags.rhs, sizeof(s_flags.rhs));
            if (di->ops[0].kind == OP_REG && di->ops[1].kind == OP_REG &&
                kstrcmp(di->ops[0].raw, di->ops[1].raw) == 0) {
                s_flags.kind = FLAG_TEST_SELF;
            } else {
                s_flags.kind = FLAG_TEST_MASK;
            }
            s_flags.src_addr    = di->insn.addr;
            s_flags.src_patched = di->is_patched;
            if (di->is_patched) {
                char stmt[88];
                ksnprintf(stmt, sizeof(stmt), "    /* test(%s, %s) */", s_flags.lhs, s_flags.rhs);
                emit_c_line(&em, di->insn.addr, COLOR_NEON_MAGENTA, stmt, 0, true);
            }
            continue;
        }

        if (kstrcmp(mnem, "bt") == 0 && di->op_count == 2) {
            uint8_t csz = (di->ops[0].size != 0) ? di->ops[0].size : di->ops[1].size;
            format_operand_c(&di->ops[0], csz, false, false, stack_frame_sz, s_flags.lhs, sizeof(s_flags.lhs));
            format_operand_c(&di->ops[1], csz, false, false, stack_frame_sz, s_flags.rhs, sizeof(s_flags.rhs));
            s_flags.kind        = FLAG_BT;
            s_flags.src_addr    = di->insn.addr;
            s_flags.src_patched = di->is_patched;
            continue;
        }

        // --------------------------------------------------------------------
        // Conditional & Unconditional Branches (`jcc`, `loop*`, `jmp`)
        // --------------------------------------------------------------------
        if (di->insn.is_cond_branch) {
            char cond_c[60];
            if (kstrcmp(mnem, "jrcxz") == 0 || kstrcmp(mnem, "jecxz") == 0) {
                ksnprintf(cond_c, sizeof(cond_c), "%s == 0",
                          resolve_var_name(func_start, (mnem[1] == 'r') ? "rcx" : "ecx"));
            } else if (kstrncmp(mnem, "loop", 4) == 0) {
                ksnprintf(cond_c, sizeof(cond_c), "--%s != 0",
                          resolve_var_name(func_start, "rcx"));
            } else {
                build_cond_expr(mnem + 1, &s_flags, cond_c, sizeof(cond_c));
            }

            char stmt[92];
            if (di->inline_ret) {
                if (returns_val && di->inline_ret_expr[0]) {
                    ksnprintf(stmt, sizeof(stmt), "    if (%s) return %s;",
                              cond_c, di->inline_ret_expr);
                } else {
                    ksnprintf(stmt, sizeof(stmt), "    if (%s) return;", cond_c);
                }
            } else if (di->insn.has_target) {
                uint64_t tgt  = di->insn.target_addr;
                int      tidx = find_insn_idx(num_insns, tgt);
                const char *lkind = (tidx >= 0 && s_insns[tidx].is_loop_header) ? "loop" : "loc";
                if (di->is_back_edge) {
                    ksnprintf(stmt, sizeof(stmt),
                              "    if (%s) goto %s_%08llx; // back-edge loop",
                              cond_c, lkind, (unsigned long long)tgt);
                } else {
                    ksnprintf(stmt, sizeof(stmt),
                              "    if (%s) goto %s_%08llx;",
                              cond_c, lkind, (unsigned long long)tgt);
                }
            } else {
                ksnprintf(stmt, sizeof(stmt), "    if (%s) goto *%s;",
                          cond_c, resolve_var_name(func_start, di->ops[0].raw));
            }

            uint64_t folded_flag_addr = (s_flags.kind != FLAG_RESULT) ? s_flags.src_addr : 0;
            emit_c_line(&em, di->insn.addr, COLOR_NEON_AMBER, stmt,
                        folded_flag_addr, di->is_patched);
            continue;
        }

        if (di->insn.is_branch && !di->insn.is_cond_branch) {
            char stmt[88];
            uint32_t col = COLOR_NEON_AMBER;

            if (di->insn.has_target && di->insn.target_addr == di->insn.addr) {
                copy_trunc(stmt, sizeof(stmt), "    for (;;) {} /* halt loop */");
            } else if (di->jmp_is_epilogue_ret) {
                col = COLOR_NEON_MAGENTA;
                if (returns_val) {
                    const char *rexp = s_reg_valid[GPR_RAX]
                                           ? s_reg_expr[GPR_RAX]
                                           : resolve_var_name(func_start, "eax");
                    ksnprintf(stmt, sizeof(stmt), "    return %s;", rexp);
                } else {
                    copy_trunc(stmt, sizeof(stmt), "    return;");
                }
            } else if (di->inline_ret) {
                col = COLOR_NEON_MAGENTA;
                const char *rexp = di->inline_ret_expr;
                int8_t  rgpr = -1;
                uint8_t rsz  = 0;
                if (match_gpr_name(rexp, &rgpr, &rsz) && rgpr >= 0) {
                    rexp = s_reg_valid[(int)rgpr] ? s_reg_expr[(int)rgpr]
                                                  : resolve_var_name(func_start, rexp);
                }
                ksnprintf(stmt, sizeof(stmt), "    return %s;", rexp);
            } else if (di->insn.has_target) {
                uint64_t tgt  = di->insn.target_addr;
                int      tidx = find_insn_idx(num_insns, tgt);
                if (tidx >= 0) {
                    const char *lkind = s_insns[tidx].is_loop_header ? "loop" : "loc";
                    if (di->is_back_edge) {
                        ksnprintf(stmt, sizeof(stmt), "    goto %s_%08llx; // back-edge loop",
                                  lkind, (unsigned long long)tgt);
                    } else {
                        ksnprintf(stmt, sizeof(stmt), "    goto %s_%08llx;",
                                  lkind, (unsigned long long)tgt);
                    }
                } else {
                    // External tail-call jump
                    char tname[40];
                    bool dummy_fn = false;
                    if (!resolve_exact_data_or_func_symbol(tgt, tname, sizeof(tname), &dummy_fn)) {
                        ksnprintf(tname, sizeof(tname), "sub_%llx", (unsigned long long)tgt);
                    }
                    col = COLOR_NEON_GREEN;
                    if (returns_val) {
                        ksnprintf(stmt, sizeof(stmt), "    return %s(); /* tailcall */", tname);
                    } else {
                        ksnprintf(stmt, sizeof(stmt), "    %s(); return;", tname);
                    }
                }
            } else {
                char ind_t[44];
                format_operand_c(&di->ops[0], 8, false, false, stack_frame_sz, ind_t, sizeof(ind_t));
                ksnprintf(stmt, sizeof(stmt), "    goto *(%s);", ind_t);
            }

            emit_c_line(&em, di->insn.addr, col, stmt, 0, di->is_patched);
            continue;
        }

        // --------------------------------------------------------------------
        // Function Calls (`call target` / indirect `call r/m64`)
        // --------------------------------------------------------------------
        if (di->insn.is_call) {
            char callee[44];
            int  arity = -1;

            if (di->insn.has_target) {
                bool dummy_fn = false;
                if (!resolve_exact_data_or_func_symbol(di->insn.target_addr, callee, sizeof(callee), &dummy_fn)) {
                    ksnprintf(callee, sizeof(callee), "sub_%llx",
                              (unsigned long long)di->insn.target_addr);
                }
                arity = inspect_callee_arity(di->insn.target_addr);
            } else {
                char fn_ptr[36];
                format_operand_c(&di->ops[0], 8, false, false, stack_frame_sz, fn_ptr, sizeof(fn_ptr));
                ksnprintf(callee, sizeof(callee), "(*%s)", fn_ptr);
            }

            if (arity < 0) {
                arity = 0;
                for (int p = 0; p < 3; p++) {
                    if (s_reg_valid[(int)kSysVParamGprs[p]]) arity = p + 1;
                }
            }

            char arg_str[68];
            arg_str[0] = '\0';
            for (int p = 0; p < arity && p < 6; p++) {
                int g = (int)kSysVParamGprs[p];
                const char *aexp = s_reg_valid[g]
                                       ? s_reg_expr[g]
                                       : resolve_var_name(func_start, kCanonReg64[g]);
                char piece[48];
                ksnprintf(piece, sizeof(piece), "%s%s", (p > 0) ? ", " : "", aexp);
                if (kstrlen(arg_str) + kstrlen(piece) + 1 < sizeof(arg_str)) {
                    kstrcat(arg_str, piece);
                } else {
                    if (kstrlen(arg_str) + 5 < sizeof(arg_str)) kstrcat(arg_str, ", ..");
                    break;
                }
            }

            bool capture_rax = is_rax_read_before_overwrite(num_insns, i + 1);
            char stmt[92];
            if (capture_rax) {
                ksnprintf(stmt, sizeof(stmt), "    %s = %s(%s);",
                          resolve_var_name(func_start, "rax"), callee, arg_str);
            } else {
                ksnprintf(stmt, sizeof(stmt), "    %s(%s);", callee, arg_str);
            }
            emit_c_line(&em, di->insn.addr, COLOR_NEON_GREEN, stmt, 0, di->is_patched);

            // Clobber SysV caller-saved GPRs; preserve callee-saved GPRs (rbx, rbp, r12..r15)
            clear_reg_expr(GPR_RAX);
            clear_reg_expr(GPR_RCX);
            clear_reg_expr(GPR_RDX);
            clear_reg_expr(GPR_RSI);
            clear_reg_expr(GPR_RDI);
            clear_reg_expr(GPR_R8);
            clear_reg_expr(GPR_R9);
            clear_reg_expr(GPR_R10);
            clear_reg_expr(GPR_R11);
            kmemset(&s_flags, 0, sizeof(s_flags));
            continue;
        }

        // --------------------------------------------------------------------
        // Hardware Traps, Syscalls & Returns
        // --------------------------------------------------------------------
        if (kstrcmp(mnem, "rdtsc") == 0) {
            emit_c_line(&em, di->insn.addr, COLOR_NEON_MAGENTA,
                        "    /* HW TRAP */ { edx:eax = __rdtsc(); }", 0, di->is_patched);
            clear_reg_expr(GPR_RAX);
            clear_reg_expr(GPR_RDX);
            continue;
        }

        if (kstrcmp(mnem, "cpuid") == 0) {
            emit_c_line(&em, di->insn.addr, COLOR_NEON_MAGENTA,
                        "    /* HW TRAP */ { __cpuid(&eax, &ebx, &ecx, &edx); }", 0, di->is_patched);
            clear_reg_expr(GPR_RAX);
            clear_reg_expr(GPR_RBX);
            clear_reg_expr(GPR_RCX);
            clear_reg_expr(GPR_RDX);
            continue;
        }

        if (kstrcmp(mnem, "syscall") == 0 ||
            (kstrcmp(mnem, "int") == 0 && di->op_count == 1 && di->ops[0].imm == 0x80ULL)) {
            const char *nr  = s_reg_valid[GPR_RAX] ? s_reg_expr[GPR_RAX] : resolve_var_name(func_start, "rax");
            const char *a1  = s_reg_valid[GPR_RDI] ? s_reg_expr[GPR_RDI] : resolve_var_name(func_start, "rdi");
            const char *a2  = s_reg_valid[GPR_RSI] ? s_reg_expr[GPR_RSI] : resolve_var_name(func_start, "rsi");
            const char *a3  = s_reg_valid[GPR_RDX] ? s_reg_expr[GPR_RDX] : resolve_var_name(func_start, "rdx");
            char stmt[92];
            ksnprintf(stmt, sizeof(stmt), "    %s = __syscall(%s, %s, %s, %s);",
                      resolve_var_name(func_start, "rax"), nr, a1, a2, a3);
            emit_c_line(&em, di->insn.addr, COLOR_NEON_MAGENTA, stmt, 0, di->is_patched);
            clear_reg_expr(GPR_RAX);
            clear_reg_expr(GPR_RCX);
            clear_reg_expr(GPR_R11);
            continue;
        }

        if (kstrcmp(mnem, "int3") == 0) {
            emit_c_line(&em, di->insn.addr, COLOR_NEON_MAGENTA,
                        "    __debugbreak(); /* int3 */", 0, di->is_patched);
            continue;
        }

        if (kstrcmp(mnem, "ud2") == 0 || kstrcmp(mnem, "hlt") == 0) {
            char stmt[64];
            ksnprintf(stmt, sizeof(stmt), "    __trap_%s();", mnem);
            emit_c_line(&em, di->insn.addr, COLOR_NEON_MAGENTA, stmt, 0, di->is_patched);
            continue;
        }

        if (di->insn.is_ret) {
            char stmt[64];
            if (returns_val) {
                const char *rexp = s_reg_valid[GPR_RAX]
                                       ? s_reg_expr[GPR_RAX]
                                       : resolve_var_name(func_start, "eax");
                ksnprintf(stmt, sizeof(stmt), "    return %s;", rexp);
            } else {
                copy_trunc(stmt, sizeof(stmt), "    return;");
            }
            emit_c_line(&em, di->insn.addr, COLOR_NEON_MAGENTA, stmt, 0, di->is_patched);
            continue;
        }

        // --------------------------------------------------------------------
        // Conditional Set / Conditional Move (`setcc`, `cmovcc`)
        // --------------------------------------------------------------------
        if (kstrncmp(mnem, "set", 3) == 0 && di->op_count == 1) {
            char dst_c[40], cond_c[56], stmt[92];
            format_operand_c(&di->ops[0], 1, false, false, stack_frame_sz, dst_c, sizeof(dst_c));
            build_cond_expr(mnem + 3, &s_flags, cond_c, sizeof(cond_c));
            ksnprintf(stmt, sizeof(stmt), "    %s = (%s) ? 1 : 0;", dst_c, cond_c);
            uint64_t folded_addr = (s_flags.kind != FLAG_RESULT) ? s_flags.src_addr : 0;
            if (di->ops[0].kind == OP_REG) clear_reg_expr(di->ops[0].gpr);
            emit_c_line(&em, di->insn.addr, COLOR_FG_PRIMARY, stmt, folded_addr, di->is_patched);
            continue;
        }

        if (kstrncmp(mnem, "cmov", 4) == 0 && di->op_count == 2) {
            char dst_c[32], src_c[36], cond_c[48], stmt[92];
            format_operand_c(&di->ops[0], di->ops[0].size, false, false, stack_frame_sz, dst_c, sizeof(dst_c));
            format_operand_c(&di->ops[1], di->ops[0].size, true, false, stack_frame_sz, src_c, sizeof(src_c));
            build_cond_expr(mnem + 4, &s_flags, cond_c, sizeof(cond_c));
            ksnprintf(stmt, sizeof(stmt), "    %s = (%s) ? %s : %s;", dst_c, cond_c, src_c, dst_c);
            uint64_t folded_addr = (s_flags.kind != FLAG_RESULT) ? s_flags.src_addr : 0;
            if (di->ops[0].kind == OP_REG) clear_reg_expr(di->ops[0].gpr);
            emit_c_line(&em, di->insn.addr, COLOR_FG_PRIMARY, stmt, folded_addr, di->is_patched);
            continue;
        }

        // --------------------------------------------------------------------
        // Data Movement, Address Calculation (`mov*`, `lea`)
        // --------------------------------------------------------------------
        if ((kstrcmp(mnem, "mov") == 0 || kstrcmp(mnem, "movabs") == 0) && di->op_count == 2) {
            // Suppress redundant self-move `mov eax, eax` zero-extension noise unless patched/commented
            if (di->ops[0].kind == OP_REG && di->ops[1].kind == OP_REG &&
                kstrcmp(di->ops[0].raw, di->ops[1].raw) == 0 &&
                !di->is_patched && re_get_comment(di->insn.addr) == NULL) {
                continue;
            }

            uint8_t sz = (di->ops[0].size != 0) ? di->ops[0].size : di->ops[1].size;
            char lhs_c[48], rhs_c[48], rhs_sym[48];
            format_operand_c(&di->ops[0], sz, false, false, stack_frame_sz, lhs_c, sizeof(lhs_c));
            format_operand_c(&di->ops[1], sz, true, false, stack_frame_sz, rhs_c, sizeof(rhs_c));
            format_operand_c(&di->ops[1], sz, true, true,  stack_frame_sz, rhs_sym, sizeof(rhs_sym));

            if (di->ops[0].kind == OP_REG) {
                if (di->ops[1].kind == OP_IMM ||
                    (di->ops[1].kind == OP_REG && (s_reg_valid[(int)di->ops[1].gpr] || di->ops[1].gpr == GPR_RSP))) {
                    set_atomic_reg_expr(di->ops[0].gpr, rhs_sym);
                    // Preserve `argc` / `argv` / `stack_buf` readability on direct register copies
                    if (s_reg_valid[(int)di->ops[0].gpr]) {
                        copy_trunc(rhs_c, sizeof(rhs_c), rhs_sym);
                    }
                } else if (di->skip_arg_fold && di->ops[1].kind == OP_REG) {
                    set_atomic_reg_expr(di->ops[0].gpr, resolve_var_name(func_start, di->ops[1].raw));
                } else {
                    clear_reg_expr(di->ops[0].gpr);
                }
            }

            if (!di->skip_arg_fold) {
                char stmt[92];
                ksnprintf(stmt, sizeof(stmt), "    %s = %s;", lhs_c, rhs_c);
                emit_c_line(&em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
            }
            continue;
        }

        if ((kstrcmp(mnem, "movzx") == 0 || kstrcmp(mnem, "movsx") == 0 || kstrcmp(mnem, "movsxd") == 0) &&
            di->op_count == 2) {
            bool is_signed = (mnem[3] == 's');
            uint8_t src_sz = di->ops[1].size;
            if (src_sz == 0) src_sz = (kstrcmp(mnem, "movsxd") == 0) ? 4 : 1;

            char lhs_c[36], rhs_c[52];
            format_operand_c(&di->ops[0], di->ops[0].size, false, false, stack_frame_sz, lhs_c, sizeof(lhs_c));
            if (di->ops[1].kind == OP_MEM) {
                format_mem_operand_c(&di->ops[1], src_sz, false, is_signed, stack_frame_sz, rhs_c, sizeof(rhs_c));
            } else {
                char inner_r[32];
                format_operand_c(&di->ops[1], src_sz, false, di->skip_arg_fold, stack_frame_sz, inner_r, sizeof(inner_r));
                ksnprintf(rhs_c, sizeof(rhs_c), "(%s)%s",
                          c_ptr_type_for_size(src_sz, is_signed), inner_r);
            }

            if (di->ops[0].kind == OP_REG) {
                if (di->skip_arg_fold) {
                    set_atomic_reg_expr(di->ops[0].gpr, rhs_c);
                } else {
                    clear_reg_expr(di->ops[0].gpr);
                }
            }

            if (!di->skip_arg_fold) {
                char stmt[92];
                ksnprintf(stmt, sizeof(stmt), "    %s = %s;", lhs_c, rhs_c);
                emit_c_line(&em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
            }
            continue;
        }

        if (kstrcmp(mnem, "lea") == 0 && di->op_count == 2 && di->ops[1].kind == OP_MEM) {
            char lhs_c[32], rhs_c[56];
            format_operand_c(&di->ops[0], di->ops[0].size, false, false, stack_frame_sz, lhs_c, sizeof(lhs_c));
            format_mem_operand_c(&di->ops[1], di->ops[0].size, true, false, stack_frame_sz, rhs_c, sizeof(rhs_c));

            if (di->ops[0].kind == OP_REG) {
                const char *sbuf_name = resolve_var_name(func_start, "stack_buf");
                size_t sbuf_len = kstrlen(sbuf_name);
                bool is_atomic_addr =
                    rhs_c[0] == '"' || rhs_c[0] == '&' ||
                    (sbuf_len > 0 && kstrncmp(rhs_c, sbuf_name, sbuf_len) == 0) ||
                    di->skip_arg_fold;
                if (is_atomic_addr) {
                    set_atomic_reg_expr(di->ops[0].gpr, rhs_c);
                } else {
                    clear_reg_expr(di->ops[0].gpr);
                }
            }

            if (!di->skip_arg_fold) {
                char stmt[92];
                ksnprintf(stmt, sizeof(stmt), "    %s = %s;", lhs_c, rhs_c);
                emit_c_line(&em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
            }
            continue;
        }

        // --------------------------------------------------------------------
        // Arithmetic, Bitwise & Shift Operations
        // --------------------------------------------------------------------
        if ((kstrcmp(mnem, "xor") == 0 || kstrcmp(mnem, "sub") == 0) &&
            di->op_count == 2 &&
            di->ops[0].kind == OP_REG && di->ops[1].kind == OP_REG &&
            di->ops[0].gpr == di->ops[1].gpr) {
            const char *zreg = resolve_var_name(func_start, di->ops[0].raw);
            set_atomic_reg_expr(di->ops[0].gpr, "0x0");
            s_flags.kind     = FLAG_RESULT;
            s_flags.src_addr = di->insn.addr;
            copy_trunc(s_flags.lhs, sizeof(s_flags.lhs), zreg);

            if (!di->skip_arg_fold) {
                char stmt[64];
                ksnprintf(stmt, sizeof(stmt), "    %s = 0;", zreg);
                emit_c_line(&em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
            }
            continue;
        }

        const char *compound_op = NULL;
        if (kstrcmp(mnem, "add") == 0 || kstrcmp(mnem, "lock add") == 0)      compound_op = "+=";
        else if (kstrcmp(mnem, "sub") == 0 || kstrcmp(mnem, "lock sub") == 0) compound_op = "-=";
        else if (kstrcmp(mnem, "xor") == 0 || kstrcmp(mnem, "lock xor") == 0) compound_op = "^=";
        else if (kstrcmp(mnem, "or")  == 0 || kstrcmp(mnem, "lock or")  == 0) compound_op = "|=";
        else if (kstrcmp(mnem, "and") == 0 || kstrcmp(mnem, "lock and") == 0) compound_op = "&=";
        else if (kstrcmp(mnem, "shl") == 0 || kstrcmp(mnem, "sal") == 0)      compound_op = "<<=";
        else if (kstrcmp(mnem, "shr") == 0)                                   compound_op = ">>=";
        else if (kstrcmp(mnem, "imul") == 0 && di->op_count == 2)             compound_op = "*=";

        if (compound_op && di->op_count == 2) {
            uint8_t sz = (di->ops[0].size != 0) ? di->ops[0].size : di->ops[1].size;
            char lhs_c[44], rhs_c[44], stmt[92];
            format_operand_c(&di->ops[0], sz, false, false, stack_frame_sz, lhs_c, sizeof(lhs_c));
            format_operand_c(&di->ops[1], sz, false, false, stack_frame_sz, rhs_c, sizeof(rhs_c));

            if (di->ops[0].kind == OP_REG) clear_reg_expr(di->ops[0].gpr);
            s_flags.kind     = FLAG_RESULT;
            s_flags.src_addr = di->insn.addr;
            copy_trunc(s_flags.lhs, sizeof(s_flags.lhs), lhs_c);

            ksnprintf(stmt, sizeof(stmt), "    %s %s %s;", lhs_c, compound_op, rhs_c);
            emit_c_line(&em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
            continue;
        }

        if (kstrcmp(mnem, "sar") == 0 && di->op_count == 2) {
            uint8_t sz = (di->ops[0].size != 0) ? di->ops[0].size : 8;
            char lhs_c[36], rhs_c[28], stmt[92];
            format_operand_c(&di->ops[0], sz, false, false, stack_frame_sz, lhs_c, sizeof(lhs_c));
            format_operand_c(&di->ops[1], 1,  false, false, stack_frame_sz, rhs_c, sizeof(rhs_c));
            if (di->ops[0].kind == OP_REG) clear_reg_expr(di->ops[0].gpr);
            s_flags.kind     = FLAG_RESULT;
            s_flags.src_addr = di->insn.addr;
            copy_trunc(s_flags.lhs, sizeof(s_flags.lhs), lhs_c);
            ksnprintf(stmt, sizeof(stmt), "    %s = (%s)%s >> %s;",
                      lhs_c, c_ptr_type_for_size(sz, true), lhs_c, rhs_c);
            emit_c_line(&em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
            continue;
        }

        if ((kstrcmp(mnem, "inc") == 0 || kstrcmp(mnem, "lock inc") == 0 ||
             kstrcmp(mnem, "dec") == 0 || kstrcmp(mnem, "lock dec") == 0) && di->op_count == 1) {
            bool is_inc = (kstrstr(mnem, "inc") != NULL);
            char dst_c[44], stmt[88];
            format_operand_c(&di->ops[0], di->ops[0].size, false, false, stack_frame_sz, dst_c, sizeof(dst_c));
            if (di->ops[0].kind == OP_REG) clear_reg_expr(di->ops[0].gpr);
            s_flags.kind     = FLAG_RESULT;
            s_flags.src_addr = di->insn.addr;
            copy_trunc(s_flags.lhs, sizeof(s_flags.lhs), dst_c);
            ksnprintf(stmt, sizeof(stmt), "    %s %s 1;", dst_c, is_inc ? "+=" : "-=");
            emit_c_line(&em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
            continue;
        }

        if ((kstrcmp(mnem, "neg") == 0 || kstrcmp(mnem, "not") == 0) && di->op_count == 1) {
            char dst_c[44], stmt[88];
            format_operand_c(&di->ops[0], di->ops[0].size, false, false, stack_frame_sz, dst_c, sizeof(dst_c));
            if (di->ops[0].kind == OP_REG) clear_reg_expr(di->ops[0].gpr);
            if (mnem[1] == 'e') {
                s_flags.kind     = FLAG_RESULT;
                s_flags.src_addr = di->insn.addr;
                copy_trunc(s_flags.lhs, sizeof(s_flags.lhs), dst_c);
            }
            ksnprintf(stmt, sizeof(stmt), "    %s = %c%s;", dst_c, (mnem[1] == 'e') ? '-' : '~', dst_c);
            emit_c_line(&em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
            continue;
        }

        if (kstrcmp(mnem, "imul") == 0 && di->op_count == 3) {
            uint8_t sz = di->ops[0].size;
            char d_c[28], s_c[32], imm_c[24], stmt[92];
            format_operand_c(&di->ops[0], sz, false, false, stack_frame_sz, d_c, sizeof(d_c));
            format_operand_c(&di->ops[1], sz, false, false, stack_frame_sz, s_c, sizeof(s_c));
            format_operand_c(&di->ops[2], sz, false, false, stack_frame_sz, imm_c, sizeof(imm_c));
            if (di->ops[0].kind == OP_REG) clear_reg_expr(di->ops[0].gpr);
            ksnprintf(stmt, sizeof(stmt), "    %s = %s * %s;", d_c, s_c, imm_c);
            emit_c_line(&em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
            continue;
        }

        if ((kstrcmp(mnem, "mul") == 0 || kstrcmp(mnem, "imul") == 0 ||
             kstrcmp(mnem, "div") == 0 || kstrcmp(mnem, "idiv") == 0) && di->op_count == 1) {
            char src_c[44], stmt[92];
            format_operand_c(&di->ops[0], di->ops[0].size, false, false, stack_frame_sz, src_c, sizeof(src_c));
            clear_reg_expr(GPR_RAX);
            clear_reg_expr(GPR_RDX);
            if (kstrstr(mnem, "mul") != NULL) {
                ksnprintf(stmt, sizeof(stmt), "    rdx:rax = rax * %s;", src_c);
            } else {
                ksnprintf(stmt, sizeof(stmt), "    rax = (rdx:rax) / %s;", src_c);
            }
            emit_c_line(&em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
            continue;
        }

        if ((kstrcmp(mnem, "rol") == 0 || kstrcmp(mnem, "ror") == 0) && di->op_count == 2) {
            char d_c[36], c_c[24], stmt[92];
            format_operand_c(&di->ops[0], di->ops[0].size, false, false, stack_frame_sz, d_c, sizeof(d_c));
            format_operand_c(&di->ops[1], 1, false, false, stack_frame_sz, c_c, sizeof(c_c));
            if (di->ops[0].kind == OP_REG) clear_reg_expr(di->ops[0].gpr);
            ksnprintf(stmt, sizeof(stmt), "    %s = __%s(%s, %s);", d_c, mnem, d_c, c_c);
            emit_c_line(&em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
            continue;
        }

        if (kstrcmp(mnem, "bswap") == 0 && di->op_count == 1) {
            char d_c[32], stmt[80];
            format_operand_c(&di->ops[0], di->ops[0].size, false, false, stack_frame_sz, d_c, sizeof(d_c));
            if (di->ops[0].kind == OP_REG) clear_reg_expr(di->ops[0].gpr);
            ksnprintf(stmt, sizeof(stmt), "    %s = __bswap(%s);", d_c, d_c);
            emit_c_line(&em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
            continue;
        }

        if (kstrcmp(mnem, "xchg") == 0 && di->op_count == 2) {
            char a_c[36], b_c[36], stmt[92];
            format_operand_c(&di->ops[0], di->ops[0].size, false, false, stack_frame_sz, a_c, sizeof(a_c));
            format_operand_c(&di->ops[1], di->ops[1].size, false, false, stack_frame_sz, b_c, sizeof(b_c));
            if (di->ops[0].kind == OP_REG) clear_reg_expr(di->ops[0].gpr);
            if (di->ops[1].kind == OP_REG) clear_reg_expr(di->ops[1].gpr);
            ksnprintf(stmt, sizeof(stmt), "    __swap(%s, %s);", a_c, b_c);
            emit_c_line(&em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
            continue;
        }

        if (kstrcmp(mnem, "cdqe") == 0) {
            clear_reg_expr(GPR_RAX);
            emit_c_line(&em, di->insn.addr, COLOR_FG_PRIMARY, "    rax = (int64_t)eax;", 0, di->is_patched);
            continue;
        }
        if (kstrcmp(mnem, "cwde") == 0) {
            clear_reg_expr(GPR_RAX);
            emit_c_line(&em, di->insn.addr, COLOR_FG_PRIMARY, "    eax = (int32_t)ax;", 0, di->is_patched);
            continue;
        }
        if (kstrcmp(mnem, "cdq") == 0 || kstrcmp(mnem, "cqo") == 0) {
            clear_reg_expr(GPR_RDX);
            emit_c_line(&em, di->insn.addr, COLOR_FG_PRIMARY,
                        (mnem[1] == 'q') ? "    rdx = (rax < 0) ? -1 : 0;"
                                         : "    edx = (eax < 0) ? -1 : 0;",
                        0, di->is_patched);
            continue;
        }

        if (kstrcmp(mnem, "push") == 0 && di->op_count == 1) {
            char v_c[44], stmt[80];
            format_operand_c(&di->ops[0], 8, true, false, stack_frame_sz, v_c, sizeof(v_c));
            ksnprintf(stmt, sizeof(stmt), "    __push(%s);", v_c);
            emit_c_line(&em, di->insn.addr, COLOR_FG_DIM, stmt, 0, di->is_patched);
            continue;
        }

        if (kstrcmp(mnem, "pop") == 0 && di->op_count == 1) {
            char d_c[44], stmt[80];
            format_operand_c(&di->ops[0], 8, false, false, stack_frame_sz, d_c, sizeof(d_c));
            if (di->ops[0].kind == OP_REG) clear_reg_expr(di->ops[0].gpr);
            ksnprintf(stmt, sizeof(stmt), "    %s = __pop();", d_c);
            emit_c_line(&em, di->insn.addr, COLOR_FG_PRIMARY, stmt, 0, di->is_patched);
            continue;
        }

        if (kstrncmp(mnem, "rep movs", 8) == 0) {
            emit_c_line(&em, di->insn.addr, COLOR_NEON_GREEN, "    __memcpy(rdi, rsi, rcx);", 0, di->is_patched);
            clear_reg_expr(GPR_RDI);
            clear_reg_expr(GPR_RSI);
            clear_reg_expr(GPR_RCX);
            continue;
        }

        if (kstrncmp(mnem, "rep stos", 8) == 0) {
            emit_c_line(&em, di->insn.addr, COLOR_NEON_GREEN, "    __memset(rdi, al, rcx);", 0, di->is_patched);
            clear_reg_expr(GPR_RDI);
            clear_reg_expr(GPR_RCX);
            continue;
        }

        // Generic intrinsic fallback for privileged/port-IO/uncommon instructions
        {
            uint32_t col = di->insn.is_trap_or_priv ? COLOR_NEON_MAGENTA : COLOR_FG_DIM;
            char stmt[92];
            if (di->insn.operands[0]) {
                ksnprintf(stmt, sizeof(stmt), "    __asm(\"%s %s\");", mnem, di->insn.operands);
            } else {
                ksnprintf(stmt, sizeof(stmt), "    __asm(\"%s\");", mnem);
            }
            emit_c_line(&em, di->insn.addr, col, stmt, 0, di->is_patched);
        }
    }

    if (insn_cap_hit && !em.truncated) {
        emit_c_line(&em, 0, COLOR_FG_DIM, "    /* ... truncated at 96 instructions ... */", 0, false);
    }
    if (em.truncated && em.count > 0 && max_lines >= 3) {
        out_lines[em.count - 1].addr  = 0;
        out_lines[em.count - 1].color = COLOR_FG_DIM;
        copy_trunc(out_lines[em.count - 1].text,
                   sizeof(out_lines[em.count - 1].text),
                   "    /* ... output truncated ... */");
    }

    // Emit final closing brace `}`
    if (em.count < max_lines) {
        re_decomp_line_t *end_ln = &out_lines[em.count++];
        end_ln->addr  = 0;
        end_ln->color = COLOR_FG_PRIMARY;
        copy_trunc(end_ln->text, sizeof(end_ln->text), "}");
    }

    if (func_start != 0 && g_target.patch_count == 0 && em.count > 0) {
        scale_decomp_cache_store(func_start, out_lines, em.count,
                                 out_signature ? out_signature : "");
    }

    return em.count;
}

EXTERN_C_END
