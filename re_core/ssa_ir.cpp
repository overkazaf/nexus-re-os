#include "ssa_ir.h"
#include "re_core.h"
#include "cross_arch.h"
#include "project_db.h"
#include "ui_shell.h"
#include "sandbox.h"
#include "memory.h"
#include "klibc.h"

// ============================================================================
// NEXUS-RE OS v6.0 ZENITH — NXIR Medium-Level SSA Microcode & Optimizer
// Multi-Arch (x86_64 ELF64, Win64 PE32+, ARM64 AArch64, RISC-V 64 RV64IMAC)
// Two-Stage Compiler IR Pipeline:
//   1. ISA Frontend Lifter -> Canonical 64-bit Register NXIR Micro-Ops
//   2. RPO Liveness + Pruned SSA PHI Placement + Trivial PHI Simplification
//   3. Pass A (O2): SSA Constant/Copy Propagation & Algebraic Folding
//   4. Pass B (O2): Iterative Fixed-Point Dead-Flag & Dead-Store Elimination
// Strictly integer-only (-mno-sse safe) & heap-backed (< 512B stack frames).
// ============================================================================

namespace {

constexpr int      SSA_MAX_BLOCKS      = 32;
constexpr int      SSA_MAX_PREDS       = 16;
constexpr int      SSA_MAX_BLOCK_PHIS  = 16;
constexpr int      SSA_MAX_INSNS       = 256;
constexpr int      SSA_MAX_OPS         = 512;
constexpr int      SSA_MAX_VALS        = 640;
constexpr int      SSA_MAX_CALL_ARGS   = 6;

constexpr uint8_t  SSA_REG_GPR_COUNT   = 32;
constexpr uint8_t  SSA_REG_FLAGS       = 32;
constexpr uint8_t  SSA_NUM_REGS        = 33;
constexpr uint8_t  SSA_REG_NONE        = 0xFFU;

constexpr uint64_t SHF_ALLOC_BIT       = 0x2ULL;
constexpr uint64_t SHF_EXEC_BIT        = 0x4ULL;
constexpr uint32_t PT_LOAD_SEG         = 1U;
constexpr uint32_t PF_X_SEG            = 0x1U;
constexpr uint8_t  STT_OBJECT_SYM      = 1U;
constexpr uint8_t  STT_FUNC_SYM        = 2U;

enum x86_gpr_t : uint8_t {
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

enum ssa_isa_t : uint8_t {
    ISA_X86_64_SYSV  = 0,
    ISA_X86_64_WIN64 = 1,
    ISA_ARM64        = 2,
    ISA_RISCV64      = 3
};

enum nxir_val_kind_t : uint8_t {
    VAL_NONE  = 0,
    VAL_REG   = 1,
    VAL_SSA   = 2,
    VAL_CONST = 3,
    VAL_RAW   = 4
};

struct nxir_val_t {
    nxir_val_kind_t kind;
    uint8_t         reg_id;
    uint16_t        ssa_id;
    bool            is_signed_neg;
    uint64_t        imm;
    char            label[32];
};

enum nxir_op_kind_t : uint8_t {
    IR_NOP       = 0,
    IR_PHI       = 1,
    IR_ASSIGN    = 2,
    IR_BINOP     = 3,
    IR_UNOP      = 4,
    IR_LEA       = 5,
    IR_LOAD      = 6,
    IR_STORE     = 7,
    IR_FLAGS_RES = 8,
    IR_CMP       = 9,
    IR_TEST      = 10,
    IR_CMOV      = 11,
    IR_SETCC     = 12,
    IR_BR_COND   = 13,
    IR_JMP       = 14,
    IR_CALL      = 15,
    IR_SYSCALL   = 16,
    IR_RET       = 17,
    IR_TRAP      = 18
};

struct nxir_op_t {
    nxir_op_kind_t kind;
    bool           eliminated;
    bool           is_zero_idiom;
    bool           zero_counted;
    bool           op_folded;
    bool           is_patched;
    bool           lhs_is_mem;
    bool           rhs_is_mem;
    bool           br_uses_flags;
    bool           call_is_direct;
    uint8_t        block_idx;
    uint8_t        dst_reg;
    uint16_t       dst_ssa;
    uint8_t        mem_bits;
    bool           mem_signed;
    uint8_t        addr_scale;
    int64_t        addr_disp;
    int16_t        target_bb_true;
    int16_t        target_bb_false;
    uint64_t       target_abs_addr;
    uint64_t       addr;
    char           op_str[16];
    char           sym_str[44];
    nxir_val_t     src1;
    nxir_val_t     src2;
    nxir_val_t     src3;
    nxir_val_t     addr_base;
    nxir_val_t     addr_index;
    uint8_t        call_argc;
    nxir_val_t     call_args[SSA_MAX_CALL_ARGS];
    uint8_t        phi_argc;
    uint8_t        phi_blocks[SSA_MAX_PREDS];
    uint16_t       phi_vals[SSA_MAX_PREDS];
};

struct ssa_val_info_t {
    uint8_t  reg_id;
    uint16_t ver;
    int16_t  def_op_idx;
    uint16_t copy_src;
    uint16_t use_count;
    bool     is_const;
    uint64_t const_val;
    char     const_label[32];
};

struct decoded_insn_t {
    nexus_insn_t insn;
    bool         is_patched;
    bool         is_boilerplate;
    uint8_t      op_cnt;
    char         ops[4][40];
};

struct ssa_workspace_t {
    ssa_isa_t        isa;
    uint64_t         func_start;
    uint64_t         func_end;
    uint64_t         exec_start;
    uint64_t         exec_end;
    char             func_name[48];

    int              num_blocks;
    re_basic_block_t blocks[SSA_MAX_BLOCKS];
    int16_t          succ_true[SSA_MAX_BLOCKS];
    int16_t          succ_false[SSA_MAX_BLOCKS];
    uint8_t          pred_cnt[SSA_MAX_BLOCKS];
    uint8_t          preds[SSA_MAX_BLOCKS][SSA_MAX_PREDS];

    uint8_t          rpo_order[SSA_MAX_BLOCKS];
    bool             rpo_visited[SSA_MAX_BLOCKS];
    int              rpo_count;

    int              num_insns;
    uint16_t         blk_insn_start[SSA_MAX_BLOCKS];
    uint16_t         blk_insn_end[SSA_MAX_BLOCKS];
    decoded_insn_t   insns[SSA_MAX_INSNS];

    int              num_ops;
    uint16_t         blk_body_start[SSA_MAX_BLOCKS];
    uint16_t         blk_body_end[SSA_MAX_BLOCKS];
    uint8_t          blk_phi_cnt[SSA_MAX_BLOCKS];
    uint16_t         blk_phis[SSA_MAX_BLOCKS][SSA_MAX_BLOCK_PHIS];
    nxir_op_t        ops[SSA_MAX_OPS];

    uint32_t         ue_var[SSA_MAX_BLOCKS];
    uint32_t         var_kill[SSA_MAX_BLOCKS];
    uint32_t         live_in[SSA_MAX_BLOCKS];
    uint32_t         live_out[SSA_MAX_BLOCKS];
    uint32_t         in_def_mask[SSA_MAX_BLOCKS];
    uint32_t         out_def_mask[SSA_MAX_BLOCKS];
    uint32_t         phi_mask[SSA_MAX_BLOCKS];

    uint16_t         ssa_count;
    uint16_t         entry_ssa[SSA_NUM_REGS];
    uint16_t         cur_ssa[SSA_NUM_REGS];
    uint16_t         blk_out_ssa[SSA_MAX_BLOCKS][SSA_NUM_REGS];
    bool             blk_renamed[SSA_MAX_BLOCKS];
    uint16_t         next_reg_ver[SSA_NUM_REGS];
    ssa_val_info_t   ssa_vals[SSA_MAX_VALS];

    // Scratch op & formatting buffers (keeps all stack frames < 256 bytes!)
    nxir_op_t        tmp_op;
    char             fmt_a[64];
    char             fmt_b[64];
    char             fmt_c[64];
    char             fmt_addr[64];
    char             fmt_line[128];
};

struct ssa_print_buf_t {
    re_ssa_stats_t stats;
    char           header[128];
    re_ssa_line_t  lines[SSA_MAX_VIEW_LINES];
};

const char *const kX86Canon64[16] = {
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15"
};

const char *const kArm64Canon64[32] = {
    "x0",  "x1",  "x2",  "x3",  "x4",  "x5",  "x6",  "x7",
    "x8",  "x9",  "x10", "x11", "x12", "x13", "x14", "x15",
    "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23",
    "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp"
};

const char *const kRiscvCanon64[32] = {
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2",
    "s0",   "s1", "a0", "a1", "a2", "a3", "a4", "a5",
    "a6",   "a7", "s2", "s3", "s4", "s5", "s6", "s7",
    "s8",   "s9", "s10","s11","t3", "t4", "t5", "t6"
};

const uint8_t kSysVArgRegs[6]  = { GPR_RDI, GPR_RSI, GPR_RDX, GPR_RCX, GPR_R8, GPR_R9 };
const uint8_t kWin64ArgRegs[4] = { GPR_RCX, GPR_RDX, GPR_R8, GPR_R9 };
const uint8_t kArm64ArgRegs[4] = { 0, 1, 2, 3 };
const uint8_t kRiscvArgRegs[4] = { 10, 11, 12, 13 };

// ============================================================================
// Low-Level String, Memory & Symbol Helpers
// ============================================================================

void copy_trunc(char *dst, size_t cap, const char *src) {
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

void trim_inplace(char *s) {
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

ssa_isa_t detect_target_isa(void) {
    if (g_target.is_pe64) {
        return ISA_X86_64_WIN64;
    }
    if (g_target.elf_machine == NEXUS_EM_AARCH64) {
        return ISA_ARM64;
    }
    if (g_target.elf_machine == NEXUS_EM_RISCV) {
        return ISA_RISCV64;
    }
    return ISA_X86_64_SYSV;
}

const char *isa_short_tag(ssa_isa_t isa) {
    switch (isa) {
        case ISA_X86_64_WIN64: return "Win64-PE32+";
        case ISA_ARM64:        return "ARM64-A64";
        case ISA_RISCV64:      return "RISC-V64";
        default:               return "x86_64-SysV";
    }
}

const char *canon_reg_name(ssa_isa_t isa, uint8_t reg_id) {
    if (reg_id == SSA_REG_FLAGS) return "FLAGS";
    if (reg_id >= SSA_REG_GPR_COUNT) return "r?";
    switch (isa) {
        case ISA_ARM64:
            return kArm64Canon64[reg_id];
        case ISA_RISCV64:
            return kRiscvCanon64[reg_id];
        default:
            return (reg_id < 16U) ? kX86Canon64[reg_id] : "r?";
    }
}

uint8_t isa_return_reg(ssa_isa_t isa) {
    switch (isa) {
        case ISA_ARM64:   return 0;  // x0
        case ISA_RISCV64: return 10; // a0
        default:          return GPR_RAX;
    }
}

int isa_arg_reg_slot(ssa_isa_t isa, uint8_t reg_id) {
    if (isa == ISA_X86_64_SYSV) {
        for (int i = 0; i < 6; i++) {
            if (kSysVArgRegs[i] == reg_id) return i;
        }
        return -1;
    }
    if (isa == ISA_X86_64_WIN64) {
        for (int i = 0; i < 4; i++) {
            if (kWin64ArgRegs[i] == reg_id) return i;
        }
        return -1;
    }
    if (isa == ISA_ARM64) {
        for (int i = 0; i < 4; i++) {
            if (kArm64ArgRegs[i] == reg_id) return i;
        }
        return -1;
    }
    for (int i = 0; i < 4; i++) {
        if (kRiscvArgRegs[i] == reg_id) return i;
    }
    return -1;
}

uint8_t isa_arg_reg_by_slot(ssa_isa_t isa, int slot) {
    if (isa == ISA_X86_64_SYSV)  return kSysVArgRegs[slot];
    if (isa == ISA_X86_64_WIN64) return kWin64ArgRegs[slot];
    if (isa == ISA_ARM64)        return kArm64ArgRegs[slot];
    return kRiscvArgRegs[slot];
}

int isa_max_arg_slots(ssa_isa_t isa) {
    return (isa == ISA_X86_64_SYSV) ? 6 : 4;
}

bool get_exec_range_for_addr(uint64_t vaddr, uint64_t *out_start, uint64_t *out_end) {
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

bool is_mapped_target_vaddr(uint64_t vaddr) {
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

bool is_exec_target_vaddr(uint64_t vaddr) {
    return get_exec_range_for_addr(vaddr, nullptr, nullptr);
}

bool try_read_short_cstring(uint64_t vaddr, char *out_lit, size_t out_cap) {
    if (!out_lit || out_cap < 12) return false;
    if (!is_mapped_target_vaddr(vaddr) || is_exec_target_vaddr(vaddr)) return false;

    uint8_t raw[48];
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
    bool   saw_nul = (raw[avail - 1] == 0);
    size_t str_len = saw_nul ? (avail - 1) : avail;
    if (str_len < 4) return false;
    if (!saw_nul && str_len < 16) return false;

    size_t printable = 0;
    for (size_t i = 0; i < str_len; i++) {
        uint8_t c = raw[i];
        if (c >= 0x20U && c <= 0x7EU) {
            printable++;
        } else if (c == '\n' || c == '\r' || c == '\t') {
            // Standard whitespace escape
        } else {
            return false;
        }
    }
    if (printable < 4) return false;

    const size_t max_vis = 18;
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
        }
    }
    out_lit[pos++] = '"';
    out_lit[pos]   = '\0';
    return true;
}

bool resolve_pe_iat_name(uint64_t target_vaddr, char *out_name, size_t cap) {
    if (!g_target.is_pe64 || target_vaddr == 0) return false;

    uint64_t check_iat = target_vaddr;
    // Also detect 6-byte MinGW `jmp qword ptr [rip + disp32]` (FF 25) import stub!
    uint8_t stub[6];
    if (is_exec_target_vaddr(target_vaddr) && re_read_vmem(target_vaddr, stub, 6)) {
        if (stub[0] == 0xFFU && stub[1] == 0x25U) {
            int32_t disp32 = (int32_t)((uint32_t)stub[2] |
                                       ((uint32_t)stub[3] << 8) |
                                       ((uint32_t)stub[4] << 16) |
                                       ((uint32_t)stub[5] << 24));
            check_iat = (uint64_t)((int64_t)(target_vaddr + 6ULL) + (int64_t)disp32);
        }
    }

    int lim = (g_target.import_count < 64) ? g_target.import_count : 64;
    for (int m = 0; m < lim; m++) {
        if (g_target.imports[m].iat_vaddr == check_iat ||
            g_target.imports[m].thunk_vaddr == check_iat ||
            g_target.imports[m].iat_vaddr == target_vaddr ||
            g_target.imports[m].thunk_vaddr == target_vaddr) {
            const char *dll = g_target.imports[m].dll_name;
            const char *fn  = g_target.imports[m].func_name;
            if (dll[0] != '\0') {
                char short_dll[20];
                copy_trunc(short_dll, sizeof(short_dll), dll);
                char *dot = (char *)kstrchr(short_dll, '.');
                if (dot && (kstrcasecmp(dot, ".dll") == 0)) {
                    *dot = '\0';
                }
                ksnprintf(out_name, cap, "%s!%s", short_dll, fn);
            } else {
                copy_trunc(out_name, cap, fn);
            }
            return true;
        }
    }
    return false;
}

bool resolve_exact_symbol(uint64_t vaddr, char *out_name, size_t cap, bool *out_is_func) {
    if (out_is_func) *out_is_func = false;
    if (resolve_pe_iat_name(vaddr, out_name, cap)) {
        if (out_is_func) *out_is_func = true;
        return true;
    }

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

bool resolve_data_label(uint64_t vaddr, bool allow_cstring, char *out_label, size_t cap) {
    if (!is_mapped_target_vaddr(vaddr)) return false;

    if (allow_cstring && try_read_short_cstring(vaddr, out_label, cap)) {
        return true;
    }

    char gfield[36];
    if (proj_lookup_field_access(vaddr, "", 0, gfield, sizeof(gfield)) != nullptr) {
        ksnprintf(out_label, cap, "&%s", gfield);
        return true;
    }

    char sym[32];
    bool is_fn = false;
    if (resolve_exact_symbol(vaddr, sym, sizeof(sym), &is_fn)) {
        ksnprintf(out_label, cap, "&%s", sym);
        return true;
    }

    for (int i = 0; i < g_target.symbol_count; i++) {
        const re_symbol_t *s = &g_target.symbols[i];
        if (s->type == STT_OBJECT_SYM && s->size > 0 &&
            vaddr > s->vaddr && vaddr < s->vaddr + s->size &&
            s->name[0] != '.' && s->name[0] != '$') {
            ksnprintf(out_label, cap, "&%s+0x%llx",
                      s->name, (unsigned long long)(vaddr - s->vaddr));
            return true;
        }
    }
    return false;
}

void resolve_call_target_name(uint64_t target_vaddr, char *out_name, size_t cap) {
    if (resolve_pe_iat_name(target_vaddr, out_name, cap)) {
        return;
    }
    for (int i = 0; i < g_target.function_count; i++) {
        if (g_target.functions[i].start_addr == target_vaddr &&
            g_target.functions[i].name[0] != '\0') {
            copy_trunc(out_name, cap, g_target.functions[i].name);
            return;
        }
    }
    bool dummy_fn = false;
    if (resolve_exact_symbol(target_vaddr, out_name, cap, &dummy_fn)) {
        return;
    }
    ksnprintf(out_name, cap, "sub_%llx", (unsigned long long)target_vaddr);
}

// ============================================================================
// Multi-Arch Register & Immediate Token Parsing
// ============================================================================

uint8_t split_operands_clean(const char *raw_operands, char out_ops[4][40]) {
    for (int k = 0; k < 4; k++) out_ops[k][0] = '\0';
    if (!raw_operands || !raw_operands[0]) return 0;

    char clean[56];
    copy_trunc(clean, sizeof(clean), raw_operands);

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

bool parse_int_token(const char *tok, int64_t *out_sval, uint64_t *out_uval) {
    if (!tok || !tok[0]) return false;
    const char *p = tok;
    while (*p && kisspace(*p)) p++;
    if (*p == '#') p++;
    while (*p && kisspace(*p)) p++;
    if (!*p) return false;

    if (*p == '-') {
        const char *endp = nullptr;
        int64_t sv = kstrtoll(p, &endp, 0);
        if (endp && *endp == '\0' && endp != p) {
            if (out_sval) *out_sval = sv;
            if (out_uval) *out_uval = (uint64_t)sv;
            return true;
        }
        return false;
    }
    if (kisdigit(*p)) {
        const char *endp = nullptr;
        uint64_t uv = kstrtoull(p, &endp, 0);
        if (endp && *endp == '\0' && endp != p) {
            if (out_sval) *out_sval = (int64_t)uv;
            if (out_uval) *out_uval = uv;
            return true;
        }
    }
    return false;
}

bool match_x86_gpr(const char *s, uint8_t *out_reg, uint8_t *out_sz) {
    if (!s || !s[0]) return false;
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

    for (uint8_t i = 0; i < 16U; i++) {
        if (kstrcmp(s, kX86Canon64[i]) == 0) { *out_reg = i; *out_sz = 8; return true; }
        if (kstrcmp(s, r32[i]) == 0)         { *out_reg = i; *out_sz = 4; return true; }
        if (kstrcmp(s, r16[i]) == 0)         { *out_reg = i; *out_sz = 2; return true; }
        if (kstrcmp(s, r8[i])  == 0)         { *out_reg = i; *out_sz = 1; return true; }
    }
    for (uint8_t i = 0; i < 4U; i++) {
        if (kstrcmp(s, r8_hi[i]) == 0)       { *out_reg = i; *out_sz = 1; return true; }
    }
    return false;
}

bool parse_arch_reg(ssa_isa_t isa,
                    const char *tok,
                    uint8_t *out_reg,
                    uint8_t *out_sz,
                    bool *out_is_zero) {
    if (out_is_zero) *out_is_zero = false;
    if (!tok || !tok[0]) return false;

    if (isa == ISA_X86_64_SYSV || isa == ISA_X86_64_WIN64) {
        return match_x86_gpr(tok, out_reg, out_sz);
    }

    if (isa == ISA_ARM64) {
        if (kstrcmp(tok, "xzr") == 0) {
            if (out_is_zero) *out_is_zero = true;
            *out_reg = SSA_REG_NONE;
            *out_sz  = 8;
            return true;
        }
        if (kstrcmp(tok, "wzr") == 0) {
            if (out_is_zero) *out_is_zero = true;
            *out_reg = SSA_REG_NONE;
            *out_sz  = 4;
            return true;
        }
        if (kstrcmp(tok, "sp") == 0)  { *out_reg = 31; *out_sz = 8; return true; }
        if (kstrcmp(tok, "wsp") == 0) { *out_reg = 31; *out_sz = 4; return true; }
        if (kstrcmp(tok, "fp") == 0)  { *out_reg = 29; *out_sz = 8; return true; }
        if (kstrcmp(tok, "lr") == 0)  { *out_reg = 30; *out_sz = 8; return true; }
        if ((tok[0] == 'x' || tok[0] == 'w') && kisdigit(tok[1])) {
            const char *endp = nullptr;
            uint64_t idx = kstrtoull(tok + 1, &endp, 10);
            if (endp && *endp == '\0' && idx <= 30ULL) {
                *out_reg = (uint8_t)idx;
                *out_sz  = (tok[0] == 'w') ? 4 : 8;
                return true;
            }
        }
        return false;
    }

    // RISC-V 64
    if (kstrcmp(tok, "zero") == 0 || kstrcmp(tok, "x0") == 0) {
        if (out_is_zero) *out_is_zero = true;
        *out_reg = SSA_REG_NONE;
        *out_sz  = 8;
        return true;
    }
    if (kstrcmp(tok, "fp") == 0) {
        *out_reg = 8;
        *out_sz  = 8;
        return true;
    }
    for (uint8_t i = 1; i < 32U; i++) {
        if (kstrcmp(tok, kRiscvCanon64[i]) == 0) {
            *out_reg = i;
            *out_sz  = 8;
            return true;
        }
    }
    if (tok[0] == 'x' && kisdigit(tok[1])) {
        const char *endp = nullptr;
        uint64_t idx = kstrtoull(tok + 1, &endp, 10);
        if (endp && *endp == '\0' && idx >= 1ULL && idx <= 31ULL) {
            *out_reg = (uint8_t)idx;
            *out_sz  = 8;
            return true;
        }
    }
    return false;
}

nxir_val_t make_reg_val(uint8_t reg_id) {
    nxir_val_t v;
    kmemset(&v, 0, sizeof(v));
    v.kind   = VAL_REG;
    v.reg_id = reg_id;
    return v;
}

nxir_val_t make_const_val(uint64_t imm, bool is_neg, bool allow_str_label) {
    nxir_val_t v;
    kmemset(&v, 0, sizeof(v));
    v.kind          = VAL_CONST;
    v.imm           = imm;
    v.is_signed_neg = is_neg;
    if (!is_neg && imm >= 0x10000ULL) {
        resolve_data_label(imm, allow_str_label, v.label, sizeof(v.label));
    }
    return v;
}

nxir_val_t parse_value_operand(ssa_isa_t isa, const char *tok, bool allow_str_label) {
    nxir_val_t v;
    kmemset(&v, 0, sizeof(v));
    if (!tok || !tok[0]) return v;

    uint8_t reg = SSA_REG_NONE;
    uint8_t sz  = 0;
    bool    izr = false;
    if (parse_arch_reg(isa, tok, &reg, &sz, &izr)) {
        if (izr) {
            return make_const_val(0ULL, false, false);
        }
        return make_reg_val(reg);
    }

    int64_t  sv = 0;
    uint64_t uv = 0;
    if (parse_int_token(tok, &sv, &uv)) {
        bool is_neg = (sv < 0 && kstrchr(tok, '-') != nullptr);
        return make_const_val(uv, is_neg, allow_str_label);
    }

    v.kind = VAL_RAW;
    copy_trunc(v.label, sizeof(v.label), tok);
    return v;
}

// ============================================================================
// CFG Block Lookup, Predecessor Construction & RPO Ordering
// ============================================================================

int find_block_index(const ssa_workspace_t *ws, uint64_t vaddr) {
    if (vaddr == 0) return -1;
    for (int b = 0; b < ws->num_blocks; b++) {
        if (ws->blocks[b].start_addr == vaddr) return b;
    }
    for (int b = 0; b < ws->num_blocks; b++) {
        if (vaddr > ws->blocks[b].start_addr && vaddr < ws->blocks[b].end_addr) {
            return b;
        }
    }
    return -1;
}

void add_block_pred(ssa_workspace_t *ws, int blk, int pred) {
    if (blk < 0 || blk >= ws->num_blocks || pred < 0 || pred >= ws->num_blocks) return;
    uint8_t cnt = ws->pred_cnt[blk];
    for (uint8_t i = 0; i < cnt; i++) {
        if (ws->preds[blk][i] == (uint8_t)pred) return;
    }
    if (cnt < SSA_MAX_PREDS) {
        ws->preds[blk][cnt] = (uint8_t)pred;
        ws->pred_cnt[blk]   = (uint8_t)(cnt + 1U);
    }
}

void compute_cfg_edges_and_rpo(ssa_workspace_t *ws) {
    for (int b = 0; b < ws->num_blocks; b++) {
        ws->succ_true[b]  = (int16_t)find_block_index(ws, ws->blocks[b].out_true);
        ws->succ_false[b] = (int16_t)find_block_index(ws, ws->blocks[b].out_false);
        ws->pred_cnt[b]   = 0;
    }
    for (int b = 0; b < ws->num_blocks; b++) {
        if (ws->succ_true[b] >= 0)  add_block_pred(ws, ws->succ_true[b], b);
        if (ws->succ_false[b] >= 0) add_block_pred(ws, ws->succ_false[b], b);
    }

    // Iterative post-order DFS stack (zero recursion -> tiny stack frame!)
    uint8_t post_order[SSA_MAX_BLOCKS];
    int     post_cnt = 0;

    uint8_t stk_blk[SSA_MAX_BLOCKS];
    uint8_t stk_stage[SSA_MAX_BLOCKS];
    int     sp = 0;

    if (ws->num_blocks > 0) {
        ws->rpo_visited[0] = true;
        stk_blk[sp]        = 0;
        stk_stage[sp]      = 0;
        sp++;
    }

    while (sp > 0) {
        int top = sp - 1;
        uint8_t u = stk_blk[top];
        uint8_t st = stk_stage[top];

        if (st == 0) {
            stk_stage[top] = 1;
            int16_t s0 = ws->succ_false[u];
            if (s0 >= 0 && !ws->rpo_visited[s0]) {
                ws->rpo_visited[s0] = true;
                stk_blk[sp]         = (uint8_t)s0;
                stk_stage[sp]       = 0;
                sp++;
            }
        } else if (st == 1) {
            stk_stage[top] = 2;
            int16_t s1 = ws->succ_true[u];
            if (s1 >= 0 && !ws->rpo_visited[s1]) {
                ws->rpo_visited[s1] = true;
                stk_blk[sp]         = (uint8_t)s1;
                stk_stage[sp]       = 0;
                sp++;
            }
        } else {
            sp--;
            if (post_cnt < SSA_MAX_BLOCKS) {
                post_order[post_cnt++] = u;
            }
        }
    }

    ws->rpo_count = 0;
    for (int i = post_cnt - 1; i >= 0; i--) {
        ws->rpo_order[ws->rpo_count++] = post_order[i];
    }
    // Append any disconnected blocks in linear order
    for (int b = 0; b < ws->num_blocks; b++) {
        if (!ws->rpo_visited[b]) {
            ws->rpo_order[ws->rpo_count++] = (uint8_t)b;
        }
    }
}

// ============================================================================
// Callee Arity Probe & Memory Address Parsing
// ============================================================================

void scan_token_reg_reads(ssa_isa_t isa, const char *tok, uint32_t killed, uint32_t *read_params) {
    if (!tok || !tok[0]) return;

    uint8_t r = SSA_REG_NONE, sz = 0;
    bool iz = false;
    if (parse_arch_reg(isa, tok, &r, &sz, &iz) && !iz && r < 32U) {
        int slot = isa_arg_reg_slot(isa, r);
        if (slot >= 0 && (killed & (1U << r)) == 0U) {
            *read_params |= (1U << slot);
        }
        return;
    }

    // Scan registers embedded inside `[base + idx*scale + disp]` or `disp(base)`
    const char *p = tok;
    while (*p) {
        while (*p && !kisprint(*p)) p++;
        while (*p && !(kisdigit(*p) || (*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z'))) p++;
        if (!*p) break;

        char sub[20];
        size_t si = 0;
        while (*p && (kisdigit(*p) || (*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z'))) {
            if (si + 1 < sizeof(sub)) sub[si++] = *p;
            p++;
        }
        sub[si] = '\0';
        if (parse_arch_reg(isa, sub, &r, &sz, &iz) && !iz && r < 32U) {
            int slot = isa_arg_reg_slot(isa, r);
            if (slot >= 0 && (killed & (1U << r)) == 0U) {
                *read_params |= (1U << slot);
            }
        }
    }
}

int inspect_callee_arity(ssa_isa_t isa, uint64_t callee_addr) {
    if (callee_addr == 0 || !is_exec_target_vaddr(callee_addr)) return -1;
    if (g_target.is_pe64) {
        char dummy[48];
        if (resolve_pe_iat_name(callee_addr, dummy, sizeof(dummy))) return -1;
    }

    uint32_t killed      = 0;
    uint32_t read_params = 0;
    uint64_t pc          = callee_addr;

    for (int step = 0; step < 18; step++) {
        nexus_insn_t ins;
        int len = re_disasm_one(pc, &ins);
        if (len <= 0) break;

        char ops[4][40];
        uint8_t cnt = split_operands_clean(ins.operands, ops);
        const char *m = ins.mnemonic;

        if (kstrcmp(m, "syscall") == 0 ||
            (kstrcmp(m, "int") == 0 && cnt >= 1 && kstrstr(ops[0], "80") != nullptr) ||
            kstrcmp(m, "svc") == 0 || kstrcmp(m, "ecall") == 0) {
            for (int s = 0; s < 3; s++) {
                uint8_t ar = isa_arg_reg_by_slot(isa, s);
                if ((killed & (1U << ar)) == 0U) {
                    read_params |= (1U << s);
                }
            }
            break;
        }

        if (ins.is_call || ins.is_ret) break;

        // 1) Read source operands (`k >= 1`) first
        for (uint8_t k = 1; k < cnt; k++) {
            scan_token_reg_reads(isa, ops[k], killed, &read_params);
        }

        // 2) Inspect operand 0 (either read-only, memory store address, RMW, or pure destination write)
        if (cnt >= 1) {
            uint8_t r0 = SSA_REG_NONE, sz0 = 0;
            bool iz0 = false;
            bool op0_is_reg = parse_arch_reg(isa, ops[0], &r0, &sz0, &iz0) && !iz0 && r0 < 32U;

            bool op0_is_pure_read =
                ins.is_cond_branch ||
                kstrcmp(m, "cmp") == 0 || kstrcmp(m, "cmn") == 0 ||
                kstrcmp(m, "test") == 0 || kstrcmp(m, "tst") == 0 ||
                kstrcmp(m, "bt") == 0 || kstrcmp(m, "push") == 0 ||
                kstrncmp(m, "str", 3) == 0 || kstrncmp(m, "stur", 4) == 0 ||
                kstrcmp(m, "sd") == 0 || kstrcmp(m, "sw") == 0 ||
                kstrcmp(m, "sh") == 0 || kstrcmp(m, "sb") == 0;

            if (!op0_is_reg || op0_is_pure_read) {
                scan_token_reg_reads(isa, ops[0], killed, &read_params);
            } else {
                bool is_x86_rmw = (isa == ISA_X86_64_SYSV || isa == ISA_X86_64_WIN64) &&
                                  (kstrcmp(m, "add") == 0 || kstrcmp(m, "sub") == 0 ||
                                   kstrcmp(m, "and") == 0 || kstrcmp(m, "or")  == 0 ||
                                   kstrcmp(m, "xor") == 0 || kstrcmp(m, "shl") == 0 ||
                                   kstrcmp(m, "shr") == 0 || kstrcmp(m, "sar") == 0 ||
                                   kstrcmp(m, "inc") == 0 || kstrcmp(m, "dec") == 0 ||
                                   (kstrcmp(m, "imul") == 0 && cnt == 2));
                if (is_x86_rmw) {
                    uint8_t r1 = SSA_REG_NONE, sz1 = 0;
                    bool zero_id = (cnt == 2 &&
                                    (kstrcmp(m, "xor") == 0 || kstrcmp(m, "sub") == 0) &&
                                    match_x86_gpr(ops[1], &r1, &sz1) && r0 == r1);
                    if (!zero_id) {
                        scan_token_reg_reads(isa, ops[0], killed, &read_params);
                    }
                }
                killed |= (1U << r0);
            }
        }

        if (ins.is_branch && !ins.is_cond_branch) break;
        pc += (uint64_t)len;
    }

    int max_slots = isa_max_arg_slots(isa);
    int arity = 0;
    for (int s = 0; s < max_slots; s++) {
        if (read_params & (1U << s)) arity = s + 1;
    }
    return arity;
}

bool is_x86_mem_token(const char *tok) {
    if (!tok) return false;
    const char *l = kstrchr(tok, '[');
    const char *r = l ? kstrchr(l, ']') : nullptr;
    return (l != nullptr && r != nullptr && r > l);
}

void parse_x86_mem_into_op(const char *raw_op,
                           const nexus_insn_t *insn,
                           uint8_t fallback_bytes,
                           nxir_op_t *op) {
    uint8_t bytes = fallback_bytes ? fallback_bytes : 8;
    if (kstrncmp(raw_op, "byte ptr ", 9) == 0)       bytes = 1;
    else if (kstrncmp(raw_op, "word ptr ", 9) == 0)  bytes = 2;
    else if (kstrncmp(raw_op, "dword ptr ", 10) == 0) bytes = 4;
    else if (kstrncmp(raw_op, "qword ptr ", 10) == 0) bytes = 8;

    op->mem_bits   = (uint8_t)(bytes * 8U);
    op->addr_scale = 1;
    op->addr_disp  = 0;
    kmemset(&op->addr_base, 0, sizeof(op->addr_base));
    kmemset(&op->addr_index, 0, sizeof(op->addr_index));

    const char *lbr = kstrchr(raw_op, '[');
    const char *rbr = lbr ? kstrchr(lbr, ']') : nullptr;
    if (!lbr || !rbr || rbr <= lbr + 1) return;

    char inner[40];
    size_t ilen = (size_t)(rbr - (lbr + 1));
    if (ilen >= sizeof(inner)) ilen = sizeof(inner) - 1;
    kmemcpy(inner, lbr + 1, ilen);
    inner[ilen] = '\0';
    trim_inplace(inner);

    if (kstrncmp(inner, "rip", 3) == 0 || kstrncmp(inner, "eip", 3) == 0) {
        if (insn && insn->has_target) {
            op->addr_disp = (int64_t)insn->target_addr;
        }
        return;
    }

    const char *p = inner;
    while (*p) {
        while (*p && kisspace(*p)) p++;
        if (!*p) break;

        char sign = '+';
        if (*p == '+' || *p == '-') {
            sign = *p++;
            while (*p && kisspace(*p)) p++;
        }

        char tok[28];
        size_t ti = 0;
        while (*p && !kisspace(*p) && *p != '+' && *p != '-') {
            if (ti + 1 < sizeof(tok)) tok[ti++] = *p;
            p++;
        }
        tok[ti] = '\0';
        if (!tok[0]) break;

        const char *star = kstrchr(tok, '*');
        if (star) {
            char rpart[16];
            size_t rlen = (size_t)(star - tok);
            if (rlen >= sizeof(rpart)) rlen = sizeof(rpart) - 1;
            kmemcpy(rpart, tok, rlen);
            rpart[rlen] = '\0';

            uint8_t rg = SSA_REG_NONE, rsz = 0;
            if (match_x86_gpr(rpart, &rg, &rsz)) {
                op->addr_index = make_reg_val(rg);
                int64_t sc_s = 1;
                uint64_t sc_u = 1;
                if (parse_int_token(star + 1, &sc_s, &sc_u) && sc_u >= 1 && sc_u <= 8) {
                    op->addr_scale = (uint8_t)sc_u;
                }
            }
            continue;
        }

        uint8_t rg = SSA_REG_NONE, rsz = 0;
        if (match_x86_gpr(tok, &rg, &rsz)) {
            if (op->addr_base.kind == VAL_NONE) {
                op->addr_base = make_reg_val(rg);
            } else if (op->addr_index.kind == VAL_NONE) {
                op->addr_index = make_reg_val(rg);
                op->addr_scale = 1;
            }
            continue;
        }

        int64_t  sv = 0;
        uint64_t uv = 0;
        if (parse_int_token(tok, &sv, &uv)) {
            op->addr_disp += (sign == '-') ? -(int64_t)uv : (int64_t)uv;
        }
    }
}

uint32_t parse_arm64_shift_amount(const char *shift_tok) {
    if (!shift_tok || !shift_tok[0]) return 0;
    const char *p = shift_tok;
    if (kstrncmp(p, "lsl", 3) == 0 || kstrncmp(p, "uxtw", 4) == 0 || kstrncmp(p, "sxtw", 4) == 0) {
        while (*p && !kisdigit(*p) && *p != '#') p++;
        int64_t  sv = 0;
        uint64_t uv = 0;
        if (parse_int_token(p, &sv, &uv) && uv < 64ULL) {
            return (uint32_t)uv;
        }
    }
    return 0;
}

void parse_arm64_mem_into_op(const char *mem_op, uint8_t bits, bool is_signed, nxir_op_t *op) {
    op->mem_bits   = bits;
    op->mem_signed = is_signed;
    op->addr_scale = 1;
    op->addr_disp  = 0;
    kmemset(&op->addr_base, 0, sizeof(op->addr_base));
    kmemset(&op->addr_index, 0, sizeof(op->addr_index));

    const char *lbr = kstrchr(mem_op, '[');
    const char *rbr = lbr ? kstrchr(lbr, ']') : nullptr;
    if (!lbr || !rbr || rbr <= lbr + 1) {
        int64_t sv = 0;
        uint64_t uv = 0;
        if (parse_int_token(mem_op, &sv, &uv)) {
            op->addr_disp = sv;
        }
        return;
    }

    char inner[40];
    size_t ilen = (size_t)(rbr - (lbr + 1));
    if (ilen >= sizeof(inner)) ilen = sizeof(inner) - 1;
    kmemcpy(inner, lbr + 1, ilen);
    inner[ilen] = '\0';

    char parts[4][40];
    uint8_t pcnt = split_operands_clean(inner, parts);
    if (pcnt == 0) return;

    uint8_t b_reg = SSA_REG_NONE, b_sz = 0;
    bool b_zr = false;
    if (parse_arch_reg(ISA_ARM64, parts[0], &b_reg, &b_sz, &b_zr) && !b_zr) {
        op->addr_base = make_reg_val(b_reg);
    }

    if (pcnt >= 2) {
        int64_t sv = 0;
        uint64_t uv = 0;
        if (parse_int_token(parts[1], &sv, &uv)) {
            op->addr_disp = sv;
        } else {
            uint8_t idx_reg = SSA_REG_NONE, idx_sz = 0;
            bool idx_zr = false;
            if (parse_arch_reg(ISA_ARM64, parts[1], &idx_reg, &idx_sz, &idx_zr) && !idx_zr) {
                op->addr_index = make_reg_val(idx_reg);
                uint32_t sh = (pcnt >= 3) ? parse_arm64_shift_amount(parts[2]) : 0U;
                op->addr_scale = (sh <= 3U) ? (uint8_t)(1U << sh) : 1U;
            }
        }
    }
}

void parse_riscv_mem_into_op(const char *mem_op, uint8_t bits, bool is_signed, nxir_op_t *op) {
    op->mem_bits   = bits;
    op->mem_signed = is_signed;
    op->addr_scale = 1;
    op->addr_disp  = 0;
    kmemset(&op->addr_base, 0, sizeof(op->addr_base));
    kmemset(&op->addr_index, 0, sizeof(op->addr_index));

    const char *lp = kstrchr(mem_op, '(');
    const char *rp = lp ? kstrchr(lp, ')') : nullptr;
    if (!lp || !rp || rp <= lp + 1) {
        int64_t sv = 0;
        uint64_t uv = 0;
        if (parse_int_token(mem_op, &sv, &uv)) {
            if (sv >= 0 && sv < 0x1000) {
                op->addr_base = make_reg_val(2); // sp
                op->addr_disp = sv;
            } else {
                op->addr_disp = sv;
            }
        }
        return;
    }

    char off_str[24];
    size_t olen = (size_t)(lp - mem_op);
    if (olen >= sizeof(off_str)) olen = sizeof(off_str) - 1;
    kmemcpy(off_str, mem_op, olen);
    off_str[olen] = '\0';
    trim_inplace(off_str);

    char base_str[20];
    size_t blen = (size_t)(rp - (lp + 1));
    if (blen >= sizeof(base_str)) blen = sizeof(base_str) - 1;
    kmemcpy(base_str, lp + 1, blen);
    base_str[blen] = '\0';
    trim_inplace(base_str);

    if (off_str[0] != '\0') {
        int64_t sv = 0;
        uint64_t uv = 0;
        if (parse_int_token(off_str, &sv, &uv)) {
            op->addr_disp = sv;
        }
    }

    uint8_t b_reg = SSA_REG_NONE, b_sz = 0;
    bool b_zr = false;
    if (parse_arch_reg(ISA_RISCV64, base_str, &b_reg, &b_sz, &b_zr) && !b_zr) {
        op->addr_base = make_reg_val(b_reg);
    }
}

// ============================================================================
// Stage 1: ISA-Specific Machine Instruction -> Canonical NXIR Microcode Lifter
// ============================================================================

nxir_op_t *alloc_ir_op(ssa_workspace_t *ws, uint8_t blk_idx, nxir_op_kind_t kind, uint64_t addr) {
    if (ws->num_ops >= SSA_MAX_OPS) return nullptr;
    nxir_op_t *op = &ws->ops[ws->num_ops++];
    kmemset(op, 0, sizeof(*op));
    op->kind            = kind;
    op->block_idx       = blk_idx;
    op->dst_reg         = SSA_REG_NONE;
    op->addr_scale      = 1;
    op->target_bb_true  = -1;
    op->target_bb_false = -1;
    op->addr            = addr;
    return op;
}

void emit_flags_def(ssa_workspace_t *ws, uint8_t blk_idx, uint64_t addr, uint8_t res_reg, bool is_patched) {
    nxir_op_t *fl = alloc_ir_op(ws, blk_idx, IR_FLAGS_RES, addr);
    if (!fl) return;
    fl->dst_reg    = SSA_REG_FLAGS;
    fl->src1       = make_reg_val(res_reg);
    fl->is_patched = is_patched;
}

void lift_call_common(ssa_workspace_t *ws,
                      uint8_t blk_idx,
                      const decoded_insn_t *di,
                      uint32_t *arg_written_mask) {
    nxir_op_t *op = alloc_ir_op(ws, blk_idx, IR_CALL, di->insn.addr);
    if (!op) return;

    op->is_patched = di->is_patched;
    op->dst_reg    = isa_return_reg(ws->isa);

    int arity = -1;
    if (di->insn.has_target) {
        op->call_is_direct = true;
        resolve_call_target_name(di->insn.target_addr, op->sym_str, sizeof(op->sym_str));
        arity = inspect_callee_arity(ws->isa, di->insn.target_addr);
    } else if (di->op_cnt >= 1) {
        if ((ws->isa == ISA_X86_64_SYSV || ws->isa == ISA_X86_64_WIN64) &&
            is_x86_mem_token(di->ops[0])) {
            op->call_is_direct = true;
            copy_trunc(op->sym_str, sizeof(op->sym_str), di->ops[0]);
        } else {
            const char *t_tok = (ws->isa == ISA_RISCV64 && di->op_cnt >= 2) ? di->ops[1] : di->ops[0];
            op->call_is_direct = false;
            op->src1           = parse_value_operand(ws->isa, t_tok, false);
        }
    } else {
        op->call_is_direct = true;
        copy_trunc(op->sym_str, sizeof(op->sym_str), "unknown_fn");
    }

    int max_slots = isa_max_arg_slots(ws->isa);
    int caller_arity = 0;
    for (int s = 0; s < max_slots; s++) {
        if ((*arg_written_mask & (1U << s)) != 0) {
            caller_arity = s + 1;
        }
    }
    if (arity < 0 || caller_arity > arity) {
        // Cap inferred caller arity to 4 if callee was external/IAT
        if (arity < 0) {
            arity = (caller_arity <= 4) ? caller_arity : 4;
        } else {
            arity = caller_arity;
        }
    }

    op->call_argc = 0;
    for (int s = 0; s < arity && s < SSA_MAX_CALL_ARGS; s++) {
        op->call_args[op->call_argc++] = make_reg_val(isa_arg_reg_by_slot(ws->isa, s));
    }

    *arg_written_mask = 0;
}

void note_reg_write_for_call_args(ssa_isa_t isa, uint8_t reg_id, uint32_t *arg_written_mask) {
    int slot = isa_arg_reg_slot(isa, reg_id);
    if (slot >= 0) {
        *arg_written_mask |= (1U << slot);
    }
}

void lift_x86_64_insn(ssa_workspace_t *ws,
                      uint8_t b,
                      const decoded_insn_t *di,
                      uint32_t *arg_written_mask) {
    const char *m   = di->insn.mnemonic;
    uint8_t     cnt = di->op_cnt;
    const char *op0 = di->ops[0];
    const char *op1 = di->ops[1];
    const char *op2 = di->ops[2];

    if (kstrcmp(m, "nop") == 0 || kstrcmp(m, "endbr64") == 0 ||
        kstrcmp(m, "endbr32") == 0 || kstrcmp(m, "pause") == 0) {
        if (di->is_patched && kstrcmp(m, "nop") == 0) {
            nxir_op_t *op = alloc_ir_op(ws, b, IR_TRAP, di->insn.addr);
            if (op) {
                op->is_patched = true;
                copy_trunc(op->sym_str, sizeof(op->sym_str), "nop /* LIVE PATCH */");
            }
        }
        return;
    }

    if (di->is_boilerplate) return;

    // Syscalls: `syscall` or `int 0x80`
    if (kstrcmp(m, "syscall") == 0 ||
        (kstrcmp(m, "int") == 0 && cnt >= 1 && kstrstr(op0, "80") != nullptr)) {
        nxir_op_t *op = alloc_ir_op(ws, b, IR_SYSCALL, di->insn.addr);
        if (!op) return;
        op->is_patched   = di->is_patched;
        op->dst_reg      = GPR_RAX;
        op->call_argc    = 4;
        op->call_args[0] = make_reg_val(GPR_RAX);
        op->call_args[1] = make_reg_val(GPR_RDI);
        op->call_args[2] = make_reg_val(GPR_RSI);
        op->call_args[3] = make_reg_val(GPR_RDX);
        *arg_written_mask = 0;
        return;
    }

    // Return
    if (di->insn.is_ret || kstrcmp(m, "ret") == 0) {
        nxir_op_t *op = alloc_ir_op(ws, b, IR_RET, di->insn.addr);
        if (!op) return;
        op->is_patched = di->is_patched;
        op->src1       = make_reg_val(GPR_RAX);
        return;
    }

    // Call
    if (di->insn.is_call) {
        lift_call_common(ws, b, di, arg_written_mask);
        return;
    }

    // Conditional branches
    if (di->insn.is_cond_branch) {
        nxir_op_t *op = alloc_ir_op(ws, b, IR_BR_COND, di->insn.addr);
        if (!op) return;
        op->is_patched      = di->is_patched;
        op->target_bb_true  = ws->succ_true[b];
        op->target_bb_false = ws->succ_false[b];
        op->target_abs_addr = di->insn.has_target ? di->insn.target_addr : 0ULL;

        if (kstrcmp(m, "jrcxz") == 0 || kstrcmp(m, "jecxz") == 0) {
            op->br_uses_flags = false;
            copy_trunc(op->op_str, sizeof(op->op_str), "==");
            op->src1 = make_reg_val(GPR_RCX);
            op->src2 = make_const_val(0ULL, false, false);
        } else {
            op->br_uses_flags = true;
            copy_trunc(op->op_str, sizeof(op->op_str), m);
            op->src1 = make_reg_val(SSA_REG_FLAGS);
        }
        return;
    }

    // Unconditional jump
    if (di->insn.is_branch && !di->insn.is_cond_branch) {
        nxir_op_t *op = alloc_ir_op(ws, b, IR_JMP, di->insn.addr);
        if (!op) return;
        op->is_patched      = di->is_patched;
        op->target_bb_true  = ws->succ_true[b];
        op->target_abs_addr = di->insn.has_target ? di->insn.target_addr : 0ULL;
        if (!di->insn.has_target && cnt >= 1) {
            op->src1 = parse_value_operand(ws->isa, op0, false);
        }
        return;
    }

    // `cmp` & `bt`
    if ((kstrcmp(m, "cmp") == 0 || kstrcmp(m, "bt") == 0) && cnt == 2) {
        nxir_op_t *op = alloc_ir_op(ws, b, IR_CMP, di->insn.addr);
        if (!op) return;
        op->is_patched = di->is_patched;
        op->dst_reg    = SSA_REG_FLAGS;
        copy_trunc(op->op_str, sizeof(op->op_str), m);

        uint8_t r0 = SSA_REG_NONE, sz0 = 0, r1 = SSA_REG_NONE, sz1 = 0;
        bool m0 = is_x86_mem_token(op0);
        bool m1 = is_x86_mem_token(op1);
        match_x86_gpr(op0, &r0, &sz0);
        match_x86_gpr(op1, &r1, &sz1);
        uint8_t fbsz = sz0 ? sz0 : (sz1 ? sz1 : 8);

        if (m0) {
            op->lhs_is_mem = true;
            parse_x86_mem_into_op(op0, &di->insn, fbsz, op);
        } else {
            op->src1 = parse_value_operand(ws->isa, op0, false);
        }
        if (m1) {
            op->rhs_is_mem = true;
            parse_x86_mem_into_op(op1, &di->insn, fbsz, op);
        } else {
            op->src2 = parse_value_operand(ws->isa, op1, false);
        }
        return;
    }

    // `test`
    if (kstrcmp(m, "test") == 0 && cnt == 2) {
        nxir_op_t *op = alloc_ir_op(ws, b, IR_TEST, di->insn.addr);
        if (!op) return;
        op->is_patched = di->is_patched;
        op->dst_reg    = SSA_REG_FLAGS;

        uint8_t r0 = SSA_REG_NONE, sz0 = 0, r1 = SSA_REG_NONE, sz1 = 0;
        bool g0 = match_x86_gpr(op0, &r0, &sz0);
        bool g1 = match_x86_gpr(op1, &r1, &sz1);

        if (is_x86_mem_token(op0)) {
            op->lhs_is_mem = true;
            parse_x86_mem_into_op(op0, &di->insn, sz1 ? sz1 : 8, op);
            op->src2 = parse_value_operand(ws->isa, op1, false);
        } else if (g0 && g1 && r0 == r1) {
            op->src1 = make_reg_val(r0);
        } else {
            op->src1 = parse_value_operand(ws->isa, op0, false);
            op->src2 = parse_value_operand(ws->isa, op1, false);
        }
        return;
    }

    // `setcc`
    if (kstrncmp(m, "set", 3) == 0 && cnt == 1) {
        uint8_t dr = SSA_REG_NONE, dsz = 0;
        if (match_x86_gpr(op0, &dr, &dsz)) {
            nxir_op_t *op = alloc_ir_op(ws, b, IR_SETCC, di->insn.addr);
            if (!op) return;
            op->is_patched = di->is_patched;
            op->dst_reg    = dr;
            op->src1       = make_reg_val(SSA_REG_FLAGS);
            copy_trunc(op->op_str, sizeof(op->op_str), m);
            note_reg_write_for_call_args(ws->isa, dr, arg_written_mask);
            return;
        }
    }

    // `cmovcc`
    if (kstrncmp(m, "cmov", 4) == 0 && cnt == 2) {
        uint8_t dr = SSA_REG_NONE, dsz = 0;
        if (match_x86_gpr(op0, &dr, &dsz)) {
            uint8_t src_reg = dr;
            nxir_val_t true_val;
            if (is_x86_mem_token(op1)) {
                nxir_op_t *ld = alloc_ir_op(ws, b, IR_LOAD, di->insn.addr);
                if (!ld) return;
                ld->dst_reg = dr;
                parse_x86_mem_into_op(op1, &di->insn, dsz, ld);
                true_val = make_reg_val(dr);
            } else {
                true_val = parse_value_operand(ws->isa, op1, false);
            }
            nxir_op_t *op = alloc_ir_op(ws, b, IR_CMOV, di->insn.addr);
            if (!op) return;
            op->is_patched = di->is_patched;
            op->dst_reg    = dr;
            op->src1       = make_reg_val(SSA_REG_FLAGS);
            op->src2       = true_val;
            op->src3       = make_reg_val(src_reg);
            copy_trunc(op->op_str, sizeof(op->op_str), m);
            note_reg_write_for_call_args(ws->isa, dr, arg_written_mask);
            return;
        }
    }

    // `mov`, `movabs`, `movzx`, `movsx`, `movsxd`
    if ((kstrcmp(m, "mov") == 0 || kstrcmp(m, "movabs") == 0 ||
         kstrcmp(m, "movzx") == 0 || kstrcmp(m, "movsx") == 0 ||
         kstrcmp(m, "movsxd") == 0) && cnt == 2) {
        uint8_t dr = SSA_REG_NONE, dsz = 0;
        uint8_t sr = SSA_REG_NONE, ssz = 0;
        bool dst_is_reg = match_x86_gpr(op0, &dr, &dsz);
        bool src_is_reg = match_x86_gpr(op1, &sr, &ssz);
        bool is_signed  = (m[3] == 's');

        if (dst_is_reg && src_is_reg && dr == sr &&
            (kstrcmp(m, "mov") == 0) && dsz >= ssz && !di->is_patched) {
            return;
        }

        if (dst_is_reg) {
            if (is_x86_mem_token(op1)) {
                uint8_t fbsz = ssz ? ssz : ((kstrcmp(m, "movsxd") == 0) ? 4 :
                                            ((kstrcmp(m, "movzx") == 0 || kstrcmp(m, "movsx") == 0) ? 1 : dsz));
                nxir_op_t *op = alloc_ir_op(ws, b, IR_LOAD, di->insn.addr);
                if (!op) return;
                op->is_patched = di->is_patched;
                op->dst_reg    = dr;
                op->mem_signed = is_signed;
                parse_x86_mem_into_op(op1, &di->insn, fbsz, op);
            } else if ((kstrcmp(m, "movzx") == 0 || kstrcmp(m, "movsx") == 0 || kstrcmp(m, "movsxd") == 0) &&
                       src_is_reg) {
                uint8_t ext_bits = (uint8_t)((ssz ? ssz : 4) * 8U);
                if (dr == sr && !is_signed && ext_bits <= 8U) {
                    // e.g. `movzx eax, al` after `sete al` -> mask/zext8
                }
                nxir_op_t *op = alloc_ir_op(ws, b, IR_UNOP, di->insn.addr);
                if (!op) return;
                op->is_patched = di->is_patched;
                op->dst_reg    = dr;
                op->src1       = make_reg_val(sr);
                ksnprintf(op->op_str, sizeof(op->op_str), "%s%u",
                          is_signed ? "sext" : "zext", (unsigned)ext_bits);
            } else {
                nxir_op_t *op = alloc_ir_op(ws, b, IR_ASSIGN, di->insn.addr);
                if (!op) return;
                op->is_patched = di->is_patched;
                op->dst_reg    = dr;
                op->src1       = parse_value_operand(ws->isa, op1, true);
            }
            note_reg_write_for_call_args(ws->isa, dr, arg_written_mask);
            return;
        }

        if (is_x86_mem_token(op0)) {
            nxir_op_t *op = alloc_ir_op(ws, b, IR_STORE, di->insn.addr);
            if (!op) return;
            op->is_patched = di->is_patched;
            parse_x86_mem_into_op(op0, &di->insn, ssz ? ssz : 8, op);
            op->src1 = parse_value_operand(ws->isa, op1, true);
            return;
        }
    }

    // `lea`
    if (kstrcmp(m, "lea") == 0 && cnt == 2 && is_x86_mem_token(op1)) {
        uint8_t dr = SSA_REG_NONE, dsz = 0;
        if (match_x86_gpr(op0, &dr, &dsz)) {
            nxir_op_t &tmp_mem = ws->tmp_op;
            kmemset(&tmp_mem, 0, sizeof(tmp_mem));
            parse_x86_mem_into_op(op1, &di->insn, 8, &tmp_mem);

            if (tmp_mem.addr_base.kind == VAL_NONE && tmp_mem.addr_index.kind == VAL_NONE) {
                nxir_op_t *op = alloc_ir_op(ws, b, IR_ASSIGN, di->insn.addr);
                if (!op) return;
                op->is_patched = di->is_patched;
                op->dst_reg    = dr;
                op->src1       = make_const_val((uint64_t)tmp_mem.addr_disp, false, true);
            } else if (tmp_mem.addr_base.kind == VAL_REG && tmp_mem.addr_index.kind == VAL_NONE) {
                if (tmp_mem.addr_disp == 0) {
                    nxir_op_t *op = alloc_ir_op(ws, b, IR_ASSIGN, di->insn.addr);
                    if (!op) return;
                    op->is_patched = di->is_patched;
                    op->dst_reg    = dr;
                    op->src1       = tmp_mem.addr_base;
                } else {
                    nxir_op_t *op = alloc_ir_op(ws, b, IR_BINOP, di->insn.addr);
                    if (!op) return;
                    op->is_patched = di->is_patched;
                    op->dst_reg    = dr;
                    op->src1       = tmp_mem.addr_base;
                    if (tmp_mem.addr_disp < 0) {
                        copy_trunc(op->op_str, sizeof(op->op_str), "-");
                        op->src2 = make_const_val((uint64_t)(-tmp_mem.addr_disp), false, false);
                    } else {
                        copy_trunc(op->op_str, sizeof(op->op_str), "+");
                        op->src2 = make_const_val((uint64_t)tmp_mem.addr_disp, false, true);
                    }
                }
            } else {
                nxir_op_t *op = alloc_ir_op(ws, b, IR_LEA, di->insn.addr);
                if (!op) return;
                op->is_patched = di->is_patched;
                op->dst_reg    = dr;
                op->addr_base  = tmp_mem.addr_base;
                op->addr_index = tmp_mem.addr_index;
                op->addr_scale = tmp_mem.addr_scale;
                op->addr_disp  = tmp_mem.addr_disp;
            }
            note_reg_write_for_call_args(ws->isa, dr, arg_written_mask);
            return;
        }
    }

    // Zeroing idiom: `xor reg, same_reg` / `sub reg, same_reg` -> `reg#v = 0x0`
    if ((kstrcmp(m, "xor") == 0 || kstrcmp(m, "sub") == 0) && cnt == 2) {
        uint8_t r0 = SSA_REG_NONE, sz0 = 0, r1 = SSA_REG_NONE, sz1 = 0;
        if (match_x86_gpr(op0, &r0, &sz0) && match_x86_gpr(op1, &r1, &sz1) && r0 == r1) {
            nxir_op_t *op = alloc_ir_op(ws, b, IR_ASSIGN, di->insn.addr);
            if (!op) return;
            op->is_patched    = di->is_patched;
            op->is_zero_idiom = true;
            op->dst_reg       = r0;
            op->src1          = make_const_val(0ULL, false, false);
            note_reg_write_for_call_args(ws->isa, r0, arg_written_mask);
            emit_flags_def(ws, b, di->insn.addr, r0, di->is_patched);
            return;
        }
    }

    // Binary ALU & Shift ops
    const char *alu_sym = nullptr;
    if (kstrcmp(m, "add") == 0 || kstrcmp(m, "lock add") == 0 || kstrcmp(m, "adc") == 0)      alu_sym = "+";
    else if (kstrcmp(m, "sub") == 0 || kstrcmp(m, "lock sub") == 0 || kstrcmp(m, "sbb") == 0) alu_sym = "-";
    else if (kstrcmp(m, "xor") == 0 || kstrcmp(m, "lock xor") == 0)                           alu_sym = "^";
    else if (kstrcmp(m, "and") == 0 || kstrcmp(m, "lock and") == 0)                           alu_sym = "&";
    else if (kstrcmp(m, "or")  == 0 || kstrcmp(m, "lock or")  == 0)                           alu_sym = "|";
    else if (kstrcmp(m, "shl") == 0 || kstrcmp(m, "sal") == 0)                                alu_sym = "<<";
    else if (kstrcmp(m, "shr") == 0)                                                          alu_sym = ">>";
    else if (kstrcmp(m, "sar") == 0)                                                          alu_sym = "sar";
    else if (kstrcmp(m, "imul") == 0 && (cnt == 2 || cnt == 3))                               alu_sym = "*";

    if (alu_sym && (cnt == 2 || cnt == 3)) {
        uint8_t dr = SSA_REG_NONE, dsz = 0;
        if (match_x86_gpr(op0, &dr, &dsz)) {
            const char *lhs_tok = (cnt == 3) ? op1 : op0;
            const char *rhs_tok = (cnt == 3) ? op2 : op1;

            nxir_val_t lhs_val = parse_value_operand(ws->isa, lhs_tok, false);
            nxir_val_t rhs_val;

            if (is_x86_mem_token(lhs_tok)) {
                nxir_op_t *ld = alloc_ir_op(ws, b, IR_LOAD, di->insn.addr);
                if (!ld) return;
                ld->dst_reg = dr;
                parse_x86_mem_into_op(lhs_tok, &di->insn, dsz, ld);
                lhs_val = make_reg_val(dr);
            }

            if (is_x86_mem_token(rhs_tok)) {
                // If lhs is dr, emit load into temporary or fold via load+op
                // Use R11 only if dead, or decompose cleanly: if dr isn't used in address, load?
                // Even cleaner: use rhs_is_mem on IR_LOAD if cnt==3, else load into dr if lhs != dr!
                // If lhs == dr, keep lhs_reg = dr before load! In Stage 2 renaming, ops rename inputs BEFORE outputs:
                // Wait: if op1 `dr = load(mem)` overwrites `cur_ssa[dr]`, op2 would read new `dr`!
                // So support `rhs_is_mem` directly on `IR_BINOP`! That avoids clobbering any register!
                kmemset(&rhs_val, 0, sizeof(rhs_val));
                nxir_op_t *op = alloc_ir_op(ws, b, IR_BINOP, di->insn.addr);
                if (!op) return;
                op->is_patched = di->is_patched;
                op->dst_reg    = dr;
                op->src1       = lhs_val;
                op->rhs_is_mem = true;
                parse_x86_mem_into_op(rhs_tok, &di->insn, dsz, op);
                copy_trunc(op->op_str, sizeof(op->op_str), alu_sym);
                note_reg_write_for_call_args(ws->isa, dr, arg_written_mask);
                emit_flags_def(ws, b, di->insn.addr, dr, di->is_patched);
                return;
            }

            rhs_val = parse_value_operand(ws->isa, rhs_tok, false);
            if (alu_sym[0] == '+' && rhs_val.kind == VAL_CONST && rhs_val.is_signed_neg) {
                int64_t sv = (int64_t)rhs_val.imm;
                if (sv < 0) {
                    alu_sym = "-";
                    rhs_val = make_const_val((uint64_t)(-sv), false, false);
                }
            }

            nxir_op_t *op = alloc_ir_op(ws, b, IR_BINOP, di->insn.addr);
            if (!op) return;
            op->is_patched = di->is_patched;
            op->dst_reg    = dr;
            op->src1       = lhs_val;
            op->src2       = rhs_val;
            copy_trunc(op->op_str, sizeof(op->op_str), alu_sym);
            note_reg_write_for_call_args(ws->isa, dr, arg_written_mask);
            emit_flags_def(ws, b, di->insn.addr, dr, di->is_patched);
            return;
        }
    }

    // `inc` / `dec`
    if ((kstrcmp(m, "inc") == 0 || kstrcmp(m, "dec") == 0) && cnt == 1) {
        uint8_t dr = SSA_REG_NONE, dsz = 0;
        if (match_x86_gpr(op0, &dr, &dsz)) {
            nxir_op_t *op = alloc_ir_op(ws, b, IR_BINOP, di->insn.addr);
            if (!op) return;
            op->is_patched = di->is_patched;
            op->dst_reg    = dr;
            op->src1       = make_reg_val(dr);
            op->src2       = make_const_val(1ULL, false, false);
            copy_trunc(op->op_str, sizeof(op->op_str), (m[0] == 'i') ? "+" : "-");
            note_reg_write_for_call_args(ws->isa, dr, arg_written_mask);
            emit_flags_def(ws, b, di->insn.addr, dr, di->is_patched);
            return;
        }
    }

    // `neg`, `not`, `bswap`
    if ((kstrcmp(m, "neg") == 0 || kstrcmp(m, "not") == 0 || kstrcmp(m, "bswap") == 0) && cnt == 1) {
        uint8_t dr = SSA_REG_NONE, dsz = 0;
        if (match_x86_gpr(op0, &dr, &dsz)) {
            nxir_op_t *op = alloc_ir_op(ws, b, IR_UNOP, di->insn.addr);
            if (!op) return;
            op->is_patched = di->is_patched;
            op->dst_reg    = dr;
            op->src1       = make_reg_val(dr);
            copy_trunc(op->op_str, sizeof(op->op_str), m);
            note_reg_write_for_call_args(ws->isa, dr, arg_written_mask);
            if (kstrcmp(m, "neg") == 0) {
                emit_flags_def(ws, b, di->insn.addr, dr, di->is_patched);
            }
            return;
        }
    }

    // `cdqe` / `cwde`
    if (kstrcmp(m, "cdqe") == 0 || kstrcmp(m, "cwde") == 0) {
        nxir_op_t *op = alloc_ir_op(ws, b, IR_UNOP, di->insn.addr);
        if (!op) return;
        op->dst_reg = GPR_RAX;
        op->src1    = make_reg_val(GPR_RAX);
        copy_trunc(op->op_str, sizeof(op->op_str), (m[1] == 'd') ? "sext32" : "sext16");
        return;
    }

    // Non-boilerplate `push` / `pop`
    if (kstrcmp(m, "push") == 0 && cnt == 1) {
        nxir_op_t *sp_op = alloc_ir_op(ws, b, IR_BINOP, di->insn.addr);
        if (sp_op) {
            sp_op->dst_reg = GPR_RSP;
            sp_op->src1    = make_reg_val(GPR_RSP);
            sp_op->src2    = make_const_val(8ULL, false, false);
            copy_trunc(sp_op->op_str, sizeof(sp_op->op_str), "-");
        }
        nxir_op_t *st = alloc_ir_op(ws, b, IR_STORE, di->insn.addr);
        if (st) {
            st->mem_bits  = 64;
            st->addr_base = make_reg_val(GPR_RSP);
            st->src1      = parse_value_operand(ws->isa, op0, true);
        }
        return;
    }
    if (kstrcmp(m, "pop") == 0 && cnt == 1) {
        uint8_t dr = SSA_REG_NONE, dsz = 0;
        if (match_x86_gpr(op0, &dr, &dsz)) {
            nxir_op_t *ld = alloc_ir_op(ws, b, IR_LOAD, di->insn.addr);
            if (ld) {
                ld->dst_reg   = dr;
                ld->mem_bits  = 64;
                ld->addr_base = make_reg_val(GPR_RSP);
            }
            nxir_op_t *sp_op = alloc_ir_op(ws, b, IR_BINOP, di->insn.addr);
            if (sp_op) {
                sp_op->dst_reg = GPR_RSP;
                sp_op->src1    = make_reg_val(GPR_RSP);
                sp_op->src2    = make_const_val(8ULL, false, false);
                copy_trunc(sp_op->op_str, sizeof(sp_op->op_str), "+");
            }
            return;
        }
    }

    // Fallback trap / intrinsic (`rdtsc`, `cpuid`, `ud2`, `int3`, etc.)
    nxir_op_t *op = alloc_ir_op(ws, b, IR_TRAP, di->insn.addr);
    if (!op) return;
    op->is_patched = di->is_patched;
    if (kstrcmp(m, "rdtsc") == 0) {
        op->dst_reg = GPR_RAX;
        copy_trunc(op->sym_str, sizeof(op->sym_str), "rdtsc()");
    } else if (di->insn.operands[0]) {
        ksnprintf(op->sym_str, sizeof(op->sym_str), "%s %s", m, di->insn.operands);
    } else {
        copy_trunc(op->sym_str, sizeof(op->sym_str), m);
    }
}

void lift_arm64_insn(ssa_workspace_t *ws,
                     uint8_t b,
                     const decoded_insn_t *di,
                     uint32_t *arg_written_mask) {
    const char *m   = di->insn.mnemonic;
    uint8_t     cnt = di->op_cnt;
    const char *op0 = di->ops[0];
    const char *op1 = di->ops[1];
    const char *op2 = di->ops[2];
    const char *op3 = di->ops[3];

    if (kstrcmp(m, "nop") == 0 || kstrcmp(m, "paciasp") == 0 ||
        kstrcmp(m, "autiasp") == 0 || kstrncmp(m, "bti", 3) == 0) {
        return;
    }
    if (di->is_boilerplate) return;

    if (kstrcmp(m, "svc") == 0) {
        nxir_op_t *op = alloc_ir_op(ws, b, IR_SYSCALL, di->insn.addr);
        if (!op) return;
        op->is_patched   = di->is_patched;
        op->dst_reg      = 0; // x0
        op->call_argc    = 4;
        op->call_args[0] = make_reg_val(8); // x8 = syscall nr
        op->call_args[1] = make_reg_val(0); // x0
        op->call_args[2] = make_reg_val(1); // x1
        op->call_args[3] = make_reg_val(2); // x2
        *arg_written_mask = 0;
        return;
    }

    if (di->insn.is_ret || kstrcmp(m, "ret") == 0) {
        nxir_op_t *op = alloc_ir_op(ws, b, IR_RET, di->insn.addr);
        if (!op) return;
        op->is_patched = di->is_patched;
        op->src1       = make_reg_val(0); // x0
        return;
    }

    if (di->insn.is_call || kstrcmp(m, "bl") == 0 || kstrcmp(m, "blr") == 0) {
        lift_call_common(ws, b, di, arg_written_mask);
        return;
    }

    if ((kstrcmp(m, "cmp") == 0 || kstrcmp(m, "cmn") == 0) && cnt >= 2) {
        nxir_op_t *op = alloc_ir_op(ws, b, IR_CMP, di->insn.addr);
        if (!op) return;
        op->is_patched = di->is_patched;
        op->dst_reg    = SSA_REG_FLAGS;
        copy_trunc(op->op_str, sizeof(op->op_str), m);
        op->src1       = parse_value_operand(ISA_ARM64, op0, false);
        op->src2       = parse_value_operand(ISA_ARM64, op1, false);
        return;
    }

    if (kstrcmp(m, "tst") == 0 && cnt >= 2) {
        nxir_op_t *op = alloc_ir_op(ws, b, IR_TEST, di->insn.addr);
        if (!op) return;
        op->is_patched = di->is_patched;
        op->dst_reg    = SSA_REG_FLAGS;
        op->src1       = parse_value_operand(ISA_ARM64, op0, false);
        if (kstrcmp(op0, op1) != 0) {
            op->src2 = parse_value_operand(ISA_ARM64, op1, false);
        }
        return;
    }

    if ((kstrcmp(m, "cbz") == 0 || kstrcmp(m, "cbnz") == 0) && cnt >= 2) {
        nxir_op_t *op = alloc_ir_op(ws, b, IR_BR_COND, di->insn.addr);
        if (!op) return;
        op->is_patched      = di->is_patched;
        op->br_uses_flags   = false;
        op->target_bb_true  = ws->succ_true[b];
        op->target_bb_false = ws->succ_false[b];
        op->target_abs_addr = di->insn.has_target ? di->insn.target_addr : 0ULL;
        copy_trunc(op->op_str, sizeof(op->op_str), (m[2] == 'n') ? "!=" : "==");
        op->src1            = parse_value_operand(ISA_ARM64, op0, false);
        op->src2            = make_const_val(0ULL, false, false);
        return;
    }

    if ((kstrcmp(m, "tbz") == 0 || kstrcmp(m, "tbnz") == 0) && cnt >= 3) {
        nxir_op_t *op = alloc_ir_op(ws, b, IR_BR_COND, di->insn.addr);
        if (!op) return;
        op->is_patched      = di->is_patched;
        op->br_uses_flags   = false;
        op->target_bb_true  = ws->succ_true[b];
        op->target_bb_false = ws->succ_false[b];
        op->target_abs_addr = di->insn.has_target ? di->insn.target_addr : 0ULL;
        copy_trunc(op->op_str, sizeof(op->op_str), m);
        op->src1            = parse_value_operand(ISA_ARM64, op0, false);
        op->src2            = parse_value_operand(ISA_ARM64, op1, false);
        return;
    }

    if (kstrncmp(m, "b.", 2) == 0 ||
        (di->insn.is_cond_branch && m[0] == 'b' && kstrlen(m) == 3)) {
        nxir_op_t *op = alloc_ir_op(ws, b, IR_BR_COND, di->insn.addr);
        if (!op) return;
        op->is_patched      = di->is_patched;
        op->br_uses_flags   = true;
        op->target_bb_true  = ws->succ_true[b];
        op->target_bb_false = ws->succ_false[b];
        op->target_abs_addr = di->insn.has_target ? di->insn.target_addr : 0ULL;
        const char *cc = (m[1] == '.') ? (m + 2) : (m + 1);
        copy_trunc(op->op_str, sizeof(op->op_str), cc);
        op->src1            = make_reg_val(SSA_REG_FLAGS);
        return;
    }

    if (kstrcmp(m, "b") == 0 || (di->insn.is_branch && !di->insn.is_cond_branch)) {
        nxir_op_t *op = alloc_ir_op(ws, b, IR_JMP, di->insn.addr);
        if (!op) return;
        op->is_patched      = di->is_patched;
        op->target_bb_true  = ws->succ_true[b];
        op->target_abs_addr = di->insn.has_target ? di->insn.target_addr : 0ULL;
        return;
    }

    // `adr` / `adrp`
    if ((kstrcmp(m, "adr") == 0 || kstrcmp(m, "adrp") == 0) && cnt >= 2) {
        uint8_t dr = SSA_REG_NONE, dsz = 0;
        bool dz = false;
        if (parse_arch_reg(ISA_ARM64, op0, &dr, &dsz, &dz) && !dz) {
            int64_t sv = 0;
            uint64_t uv = 0;
            uint64_t tgt = di->insn.has_target
                               ? di->insn.target_addr
                               : (parse_int_token(op1, &sv, &uv) ? uv : 0ULL);
            nxir_op_t *op = alloc_ir_op(ws, b, IR_ASSIGN, di->insn.addr);
            if (!op) return;
            op->is_patched = di->is_patched;
            op->dst_reg    = dr;
            op->src1       = make_const_val(tgt, false, kstrcmp(m, "adr") == 0);
            note_reg_write_for_call_args(ISA_ARM64, dr, arg_written_mask);
            return;
        }
    }

    // `mov`, `movz`, `movn`, `movk`
    if ((kstrcmp(m, "mov") == 0 || kstrcmp(m, "movz") == 0 ||
         kstrcmp(m, "movn") == 0 || kstrcmp(m, "movk") == 0) && cnt >= 2) {
        uint8_t dr = SSA_REG_NONE, dsz = 0;
        bool dz = false;
        if (parse_arch_reg(ISA_ARM64, op0, &dr, &dsz, &dz) && !dz) {
            int64_t sv = 0;
            uint64_t uv = 0;
            uint32_t sh = (cnt >= 3) ? parse_arm64_shift_amount(op2) : 0U;

            if (parse_int_token(op1, &sv, &uv)) {
                uint64_t val = (uv << sh);
                if (kstrcmp(m, "movn") == 0) {
                    val = ~val;
                    if (dsz == 4) val &= 0xFFFFFFFFULL;
                }
                if (kstrcmp(m, "movk") == 0) {
                    // Two micro-ops: mask & OR so Pass A folds `movz + movk` cleanly!
                    uint64_t mask = ~(0xFFFFULL << sh);
                    nxir_op_t *m_op = alloc_ir_op(ws, b, IR_BINOP, di->insn.addr);
                    if (m_op) {
                        m_op->dst_reg = dr;
                        m_op->src1    = make_reg_val(dr);
                        m_op->src2    = make_const_val(mask, false, false);
                        copy_trunc(m_op->op_str, sizeof(m_op->op_str), "&");
                    }
                    nxir_op_t *o_op = alloc_ir_op(ws, b, IR_BINOP, di->insn.addr);
                    if (o_op) {
                        o_op->dst_reg = dr;
                        o_op->src1    = make_reg_val(dr);
                        o_op->src2    = make_const_val((uv & 0xFFFFULL) << sh, false, false);
                        copy_trunc(o_op->op_str, sizeof(o_op->op_str), "|");
                    }
                } else {
                    nxir_op_t *op = alloc_ir_op(ws, b, IR_ASSIGN, di->insn.addr);
                    if (!op) return;
                    op->is_patched = di->is_patched;
                    op->dst_reg    = dr;
                    op->src1       = make_const_val(val, false, true);
                }
            } else {
                nxir_op_t *op = alloc_ir_op(ws, b, IR_ASSIGN, di->insn.addr);
                if (!op) return;
                op->is_patched = di->is_patched;
                op->dst_reg    = dr;
                op->src1       = parse_value_operand(ISA_ARM64, op1, true);
            }
            note_reg_write_for_call_args(ISA_ARM64, dr, arg_written_mask);
            return;
        }
    }

    // Loads (`ldr*`, `ldur*`, `ldar*`)
    if ((kstrncmp(m, "ldr", 3) == 0 || kstrncmp(m, "ldur", 4) == 0 ||
         kstrncmp(m, "ldar", 4) == 0) && cnt >= 2) {
        uint8_t dr = SSA_REG_NONE, dsz = 0;
        bool dz = false;
        if (parse_arch_reg(ISA_ARM64, op0, &dr, &dsz, &dz) && !dz) {
            const char *suf = (m[2] == 'u' || m[2] == 'a') ? (m + 4) : (m + 3);
            uint8_t bits = (dsz == 4) ? 32 : 64;
            bool is_signed = false;
            if (kstrcmp(suf, "b") == 0)       { bits = 8;  is_signed = false; }
            else if (kstrcmp(suf, "sb") == 0) { bits = 8;  is_signed = true;  }
            else if (kstrcmp(suf, "h") == 0)  { bits = 16; is_signed = false; }
            else if (kstrcmp(suf, "sh") == 0) { bits = 16; is_signed = true;  }
            else if (kstrcmp(suf, "sw") == 0) { bits = 32; is_signed = true;  }

            nxir_op_t *op = alloc_ir_op(ws, b, IR_LOAD, di->insn.addr);
            if (!op) return;
            op->is_patched = di->is_patched;
            op->dst_reg    = dr;
            parse_arm64_mem_into_op(op1, bits, is_signed, op);
            note_reg_write_for_call_args(ISA_ARM64, dr, arg_written_mask);
            return;
        }
    }

    // Stores (`str*`, `stur*`, `stlr*`)
    if ((kstrncmp(m, "str", 3) == 0 || kstrncmp(m, "stur", 4) == 0 ||
         kstrncmp(m, "stlr", 4) == 0) && cnt >= 2) {
        uint8_t sr = SSA_REG_NONE, ssz = 8;
        bool szr = false;
        parse_arch_reg(ISA_ARM64, op0, &sr, &ssz, &szr);
        const char *suf = (m[2] == 'u' || m[2] == 'l') ? (m + 4) : (m + 3);
        uint8_t bits = (ssz == 4) ? 32 : 64;
        if (kstrcmp(suf, "b") == 0)      bits = 8;
        else if (kstrcmp(suf, "h") == 0) bits = 16;

        nxir_op_t *op = alloc_ir_op(ws, b, IR_STORE, di->insn.addr);
        if (!op) return;
        op->is_patched = di->is_patched;
        op->src1       = parse_value_operand(ISA_ARM64, op0, true);
        parse_arm64_mem_into_op(op1, bits, false, op);
        return;
    }

    // Binary ALU
    const char *alu_sym = nullptr;
    bool sets_flags = false;
    if (kstrcmp(m, "add") == 0 || kstrcmp(m, "adds") == 0)      { alu_sym = "+";  sets_flags = (m[3] == 's'); }
    else if (kstrcmp(m, "sub") == 0 || kstrcmp(m, "subs") == 0) { alu_sym = "-";  sets_flags = (m[3] == 's'); }
    else if (kstrcmp(m, "eor") == 0)                            { alu_sym = "^"; }
    else if (kstrcmp(m, "orr") == 0)                            { alu_sym = "|"; }
    else if (kstrcmp(m, "and") == 0 || kstrcmp(m, "ands") == 0) { alu_sym = "&";  sets_flags = (m[3] == 's'); }
    else if (kstrcmp(m, "lsl") == 0)                            { alu_sym = "<<"; }
    else if (kstrcmp(m, "lsr") == 0)                            { alu_sym = ">>"; }
    else if (kstrcmp(m, "asr") == 0)                            { alu_sym = "sar"; }
    else if (kstrcmp(m, "mul") == 0)                            { alu_sym = "*"; }
    else if (kstrcmp(m, "udiv") == 0 || kstrcmp(m, "sdiv") == 0){ alu_sym = "/"; }

    if (alu_sym && cnt >= 3) {
        uint8_t dr = SSA_REG_NONE, dsz = 0;
        bool dz = false;
        if (parse_arch_reg(ISA_ARM64, op0, &dr, &dsz, &dz) && !dz) {
            uint8_t r1 = SSA_REG_NONE, s1 = 0, r2 = SSA_REG_NONE, s2 = 0;
            bool z1 = false, z2 = false;
            bool g1 = parse_arch_reg(ISA_ARM64, op1, &r1, &s1, &z1);
            bool g2 = parse_arch_reg(ISA_ARM64, op2, &r2, &s2, &z2);

            if ((alu_sym[0] == '^' || alu_sym[0] == '-') &&
                g1 && g2 && !z1 && !z2 && r1 == r2 && cnt == 3) {
                nxir_op_t *op = alloc_ir_op(ws, b, IR_ASSIGN, di->insn.addr);
                if (!op) return;
                op->is_patched    = di->is_patched;
                op->is_zero_idiom = true;
                op->dst_reg       = dr;
                op->src1          = make_const_val(0ULL, false, false);
            } else {
                nxir_val_t rhs = parse_value_operand(ISA_ARM64, op2, false);
                uint32_t sh = (cnt >= 4) ? parse_arm64_shift_amount(op3) : 0U;
                if (sh > 0 && rhs.kind == VAL_CONST) {
                    rhs = make_const_val(rhs.imm << sh, false, false);
                }
                nxir_op_t *op = alloc_ir_op(ws, b, IR_BINOP, di->insn.addr);
                if (!op) return;
                op->is_patched = di->is_patched;
                op->dst_reg    = dr;
                op->src1       = parse_value_operand(ISA_ARM64, op1, false);
                op->src2       = rhs;
                copy_trunc(op->op_str, sizeof(op->op_str), alu_sym);
            }
            note_reg_write_for_call_args(ISA_ARM64, dr, arg_written_mask);
            if (sets_flags) {
                emit_flags_def(ws, b, di->insn.addr, dr, di->is_patched);
            }
            return;
        }
    }

    // `cset` / `csel` / unary
    if (kstrcmp(m, "cset") == 0 && cnt >= 2) {
        uint8_t dr = SSA_REG_NONE, dsz = 0;
        bool dz = false;
        if (parse_arch_reg(ISA_ARM64, op0, &dr, &dsz, &dz) && !dz) {
            nxir_op_t *op = alloc_ir_op(ws, b, IR_SETCC, di->insn.addr);
            if (!op) return;
            op->dst_reg = dr;
            op->src1    = make_reg_val(SSA_REG_FLAGS);
            ksnprintf(op->op_str, sizeof(op->op_str), "cset_%s", op1);
            note_reg_write_for_call_args(ISA_ARM64, dr, arg_written_mask);
            return;
        }
    }

    if (kstrcmp(m, "csel") == 0 && cnt >= 4) {
        uint8_t dr = SSA_REG_NONE, dsz = 0;
        bool dz = false;
        if (parse_arch_reg(ISA_ARM64, op0, &dr, &dsz, &dz) && !dz) {
            nxir_op_t *op = alloc_ir_op(ws, b, IR_CMOV, di->insn.addr);
            if (!op) return;
            op->dst_reg = dr;
            op->src1    = make_reg_val(SSA_REG_FLAGS);
            op->src2    = parse_value_operand(ISA_ARM64, op1, false);
            op->src3    = parse_value_operand(ISA_ARM64, op2, false);
            ksnprintf(op->op_str, sizeof(op->op_str), "csel_%s", op3);
            note_reg_write_for_call_args(ISA_ARM64, dr, arg_written_mask);
            return;
        }
    }

    if ((kstrcmp(m, "uxtb") == 0 || kstrcmp(m, "uxth") == 0 ||
         kstrcmp(m, "sxtb") == 0 || kstrcmp(m, "sxth") == 0 ||
         kstrcmp(m, "sxtw") == 0 || kstrcmp(m, "mvn") == 0 ||
         kstrcmp(m, "neg") == 0) && cnt >= 2) {
        uint8_t dr = SSA_REG_NONE, dsz = 0;
        bool dz = false;
        if (parse_arch_reg(ISA_ARM64, op0, &dr, &dsz, &dz) && !dz) {
            nxir_op_t *op = alloc_ir_op(ws, b, IR_UNOP, di->insn.addr);
            if (!op) return;
            op->dst_reg = dr;
            op->src1    = parse_value_operand(ISA_ARM64, op1, false);
            if (kstrcmp(m, "mvn") == 0)       copy_trunc(op->op_str, sizeof(op->op_str), "not");
            else if (kstrcmp(m, "uxtb") == 0) copy_trunc(op->op_str, sizeof(op->op_str), "zext8");
            else if (kstrcmp(m, "uxth") == 0) copy_trunc(op->op_str, sizeof(op->op_str), "zext16");
            else if (kstrcmp(m, "sxtb") == 0) copy_trunc(op->op_str, sizeof(op->op_str), "sext8");
            else if (kstrcmp(m, "sxth") == 0) copy_trunc(op->op_str, sizeof(op->op_str), "sext16");
            else if (kstrcmp(m, "sxtw") == 0) copy_trunc(op->op_str, sizeof(op->op_str), "sext32");
            else                              copy_trunc(op->op_str, sizeof(op->op_str), "neg");
            note_reg_write_for_call_args(ISA_ARM64, dr, arg_written_mask);
            return;
        }
    }

    nxir_op_t *op = alloc_ir_op(ws, b, IR_TRAP, di->insn.addr);
    if (op) {
        if (di->insn.operands[0]) ksnprintf(op->sym_str, sizeof(op->sym_str), "%s %s", m, di->insn.operands);
        else copy_trunc(op->sym_str, sizeof(op->sym_str), m);
    }
}

void lift_riscv64_insn(ssa_workspace_t *ws,
                       uint8_t b,
                       const decoded_insn_t *di,
                       uint32_t *arg_written_mask) {
    const char *raw_m = di->insn.mnemonic;
    const char *m     = (kstrncmp(raw_m, "c.", 2) == 0) ? (raw_m + 2) : raw_m;
    uint8_t     cnt   = di->op_cnt;
    const char *op0   = di->ops[0];
    const char *op1   = di->ops[1];
    const char *op2   = di->ops[2];

    if (kstrcmp(m, "nop") == 0) return;
    if (di->is_boilerplate) return;

    if (kstrcmp(m, "ecall") == 0) {
        nxir_op_t *op = alloc_ir_op(ws, b, IR_SYSCALL, di->insn.addr);
        if (!op) return;
        op->is_patched   = di->is_patched;
        op->dst_reg      = 10; // a0
        op->call_argc    = 4;
        op->call_args[0] = make_reg_val(17); // a7 = syscall nr
        op->call_args[1] = make_reg_val(10); // a0
        op->call_args[2] = make_reg_val(11); // a1
        op->call_args[3] = make_reg_val(12); // a2
        *arg_written_mask = 0;
        return;
    }

    uint8_t r0_chk = SSA_REG_NONE, r0_sz = 0;
    bool r0_zr = false;
    bool has_r0 = (cnt >= 1) && parse_arch_reg(ISA_RISCV64, op0, &r0_chk, &r0_sz, &r0_zr);

    if (di->insn.is_ret || kstrcmp(m, "ret") == 0 ||
        (kstrcmp(m, "jr") == 0 && has_r0 && r0_chk == 1U)) {
        nxir_op_t *op = alloc_ir_op(ws, b, IR_RET, di->insn.addr);
        if (!op) return;
        op->is_patched = di->is_patched;
        op->src1       = make_reg_val(10); // a0
        return;
    }

    bool is_jal_jump = (kstrcmp(m, "jal") == 0 && cnt >= 2 && has_r0 && r0_zr);
    if (!is_jal_jump &&
        (di->insn.is_call || kstrcmp(m, "call") == 0 || kstrcmp(m, "jal") == 0 ||
         (kstrcmp(m, "jalr") == 0 && (cnt == 1 || (has_r0 && r0_chk == 1U))))) {
        lift_call_common(ws, b, di, arg_written_mask);
        return;
    }

    // Zero-compare conditional branches (`beqz`, `bnez`, `bltz`, `bgez`, `blez`, `bgtz`)
    const char *zcmp = nullptr;
    if (kstrcmp(m, "beqz") == 0)      zcmp = "==";
    else if (kstrcmp(m, "bnez") == 0) zcmp = "!=";
    else if (kstrcmp(m, "bltz") == 0) zcmp = "<";
    else if (kstrcmp(m, "bgez") == 0) zcmp = ">=";
    else if (kstrcmp(m, "blez") == 0) zcmp = "<=";
    else if (kstrcmp(m, "bgtz") == 0) zcmp = ">";

    if (zcmp && cnt >= 2) {
        nxir_op_t *op = alloc_ir_op(ws, b, IR_BR_COND, di->insn.addr);
        if (!op) return;
        op->is_patched      = di->is_patched;
        op->br_uses_flags   = false;
        op->target_bb_true  = ws->succ_true[b];
        op->target_bb_false = ws->succ_false[b];
        op->target_abs_addr = di->insn.has_target ? di->insn.target_addr : 0ULL;
        copy_trunc(op->op_str, sizeof(op->op_str), zcmp);
        op->src1            = parse_value_operand(ISA_RISCV64, op0, false);
        op->src2            = make_const_val(0ULL, false, false);
        return;
    }

    // Two-register conditional branches (`beq`, `bne`, `blt`, `bge`, `bltu`, `bgeu`, `ble`, `bgt`)
    const char *bcmp = nullptr;
    if (kstrcmp(m, "beq") == 0)       bcmp = "==";
    else if (kstrcmp(m, "bne") == 0)  bcmp = "!=";
    else if (kstrcmp(m, "blt") == 0)  bcmp = "<";
    else if (kstrcmp(m, "bge") == 0)  bcmp = ">=";
    else if (kstrcmp(m, "ble") == 0)  bcmp = "<=";
    else if (kstrcmp(m, "bgt") == 0)  bcmp = ">";
    else if (kstrcmp(m, "bltu") == 0) bcmp = "u<";
    else if (kstrcmp(m, "bgeu") == 0) bcmp = "u>=";
    else if (kstrcmp(m, "bleu") == 0) bcmp = "u<=";
    else if (kstrcmp(m, "bgtu") == 0) bcmp = "u>";

    if (bcmp && cnt >= 3) {
        nxir_op_t *op = alloc_ir_op(ws, b, IR_BR_COND, di->insn.addr);
        if (!op) return;
        op->is_patched      = di->is_patched;
        op->br_uses_flags   = false;
        op->target_bb_true  = ws->succ_true[b];
        op->target_bb_false = ws->succ_false[b];
        op->target_abs_addr = di->insn.has_target ? di->insn.target_addr : 0ULL;
        copy_trunc(op->op_str, sizeof(op->op_str), bcmp);
        op->src1            = parse_value_operand(ISA_RISCV64, op0, false);
        op->src2            = parse_value_operand(ISA_RISCV64, op1, false);
        return;
    }

    if (kstrcmp(m, "j") == 0 || is_jal_jump ||
        (di->insn.is_branch && !di->insn.is_cond_branch)) {
        nxir_op_t *op = alloc_ir_op(ws, b, IR_JMP, di->insn.addr);
        if (!op) return;
        op->is_patched      = di->is_patched;
        op->target_bb_true  = ws->succ_true[b];
        op->target_abs_addr = di->insn.has_target ? di->insn.target_addr : 0ULL;
        return;
    }

    if ((kstrcmp(m, "li") == 0 || kstrcmp(m, "mv") == 0) && cnt >= 2 && has_r0 && !r0_zr) {
        nxir_op_t *op = alloc_ir_op(ws, b, IR_ASSIGN, di->insn.addr);
        if (!op) return;
        op->is_patched = di->is_patched;
        op->dst_reg    = r0_chk;
        op->src1       = parse_value_operand(ISA_RISCV64, op1, true);
        note_reg_write_for_call_args(ISA_RISCV64, r0_chk, arg_written_mask);
        return;
    }

    if ((kstrcmp(m, "lui") == 0 || kstrcmp(m, "auipc") == 0) && cnt >= 2 && has_r0 && !r0_zr) {
        int64_t sv = 0;
        uint64_t uv = 0;
        uint64_t val = 0;
        if (kstrcmp(m, "auipc") == 0 && di->insn.has_target) {
            val = di->insn.target_addr;
        } else if (parse_int_token(op1, &sv, &uv)) {
            uint64_t shifted = ((uv & 0xFFFULL) == 0 && uv >= 0x100000ULL)
                                   ? uv
                                   : (uint64_t)(int64_t)(int32_t)((uint32_t)uv << 12);
            val = (kstrcmp(m, "auipc") == 0)
                      ? (uint64_t)((int64_t)di->insn.addr + (int64_t)shifted)
                      : shifted;
        }
        nxir_op_t *op = alloc_ir_op(ws, b, IR_ASSIGN, di->insn.addr);
        if (!op) return;
        op->is_patched = di->is_patched;
        op->dst_reg    = r0_chk;
        op->src1       = make_const_val(val, false, false);
        note_reg_write_for_call_args(ISA_RISCV64, r0_chk, arg_written_mask);
        return;
    }

    // Loads
    uint8_t ld_bits = 0;
    bool ld_signed = false;
    if (kstrcmp(m, "ld") == 0 || kstrcmp(m, "ldsp") == 0)      { ld_bits = 64; ld_signed = false; }
    else if (kstrcmp(m, "lw") == 0 || kstrcmp(m, "lwsp") == 0) { ld_bits = 32; ld_signed = true;  }
    else if (kstrcmp(m, "lwu") == 0)                           { ld_bits = 32; ld_signed = false; }
    else if (kstrcmp(m, "lh") == 0)                            { ld_bits = 16; ld_signed = true;  }
    else if (kstrcmp(m, "lhu") == 0)                           { ld_bits = 16; ld_signed = false; }
    else if (kstrcmp(m, "lb") == 0)                            { ld_bits = 8;  ld_signed = true;  }
    else if (kstrcmp(m, "lbu") == 0)                           { ld_bits = 8;  ld_signed = false; }

    if (ld_bits > 0 && cnt >= 2 && has_r0 && !r0_zr) {
        nxir_op_t *op = alloc_ir_op(ws, b, IR_LOAD, di->insn.addr);
        if (!op) return;
        op->is_patched = di->is_patched;
        op->dst_reg    = r0_chk;
        parse_riscv_mem_into_op(op1, ld_bits, ld_signed, op);
        note_reg_write_for_call_args(ISA_RISCV64, r0_chk, arg_written_mask);
        return;
    }

    // Stores
    uint8_t st_bits = 0;
    if (kstrcmp(m, "sd") == 0 || kstrcmp(m, "sdsp") == 0)      st_bits = 64;
    else if (kstrcmp(m, "sw") == 0 || kstrcmp(m, "swsp") == 0) st_bits = 32;
    else if (kstrcmp(m, "sh") == 0)                            st_bits = 16;
    else if (kstrcmp(m, "sb") == 0)                            st_bits = 8;

    if (st_bits > 0 && cnt >= 2) {
        nxir_op_t *op = alloc_ir_op(ws, b, IR_STORE, di->insn.addr);
        if (!op) return;
        op->is_patched = di->is_patched;
        op->src1       = parse_value_operand(ISA_RISCV64, op0, true);
        parse_riscv_mem_into_op(op1, st_bits, false, op);
        return;
    }

    // Unary / Pseudo
    if ((kstrcmp(m, "neg") == 0 || kstrcmp(m, "negw") == 0 ||
         kstrcmp(m, "not") == 0 || kstrcmp(m, "sext.w") == 0 ||
         kstrcmp(m, "zext.b") == 0 || kstrcmp(m, "seqz") == 0 ||
         kstrcmp(m, "snez") == 0) && cnt >= 2 && has_r0 && !r0_zr) {
        nxir_op_t *op = alloc_ir_op(ws, b, IR_UNOP, di->insn.addr);
        if (!op) return;
        op->dst_reg = r0_chk;
        op->src1    = parse_value_operand(ISA_RISCV64, op1, false);
        if (kstrcmp(m, "sext.w") == 0)      copy_trunc(op->op_str, sizeof(op->op_str), "sext32");
        else if (kstrcmp(m, "zext.b") == 0) copy_trunc(op->op_str, sizeof(op->op_str), "zext8");
        else if (kstrncmp(m, "neg", 3) == 0) copy_trunc(op->op_str, sizeof(op->op_str), "neg");
        else                                copy_trunc(op->op_str, sizeof(op->op_str), m);
        note_reg_write_for_call_args(ISA_RISCV64, r0_chk, arg_written_mask);
        return;
    }

    // Binary ALU (both 3-operand RV64I and 2-operand RVC forms)
    const char *alu_sym = nullptr;
    if (kstrcmp(m, "add") == 0 || kstrcmp(m, "addi") == 0 ||
        kstrcmp(m, "addw") == 0 || kstrcmp(m, "addiw") == 0 ||
        kstrcmp(m, "addi4spn") == 0 || kstrcmp(m, "addi16sp") == 0) alu_sym = "+";
    else if (kstrcmp(m, "sub") == 0 || kstrcmp(m, "subw") == 0)     alu_sym = "-";
    else if (kstrcmp(m, "xor") == 0 || kstrcmp(m, "xori") == 0)     alu_sym = "^";
    else if (kstrcmp(m, "or")  == 0 || kstrcmp(m, "ori")  == 0)     alu_sym = "|";
    else if (kstrcmp(m, "and") == 0 || kstrcmp(m, "andi") == 0)     alu_sym = "&";
    else if (kstrncmp(m, "sll", 3) == 0)                            alu_sym = "<<";
    else if (kstrncmp(m, "srl", 3) == 0)                            alu_sym = ">>";
    else if (kstrncmp(m, "sra", 3) == 0)                            alu_sym = "sar";
    else if (kstrcmp(m, "mul") == 0 || kstrcmp(m, "mulw") == 0)     alu_sym = "*";
    else if (kstrncmp(m, "div", 3) == 0)                            alu_sym = "/";
    else if (kstrncmp(m, "rem", 3) == 0)                            alu_sym = "%";
    else if (kstrncmp(m, "slt", 3) == 0)                            alu_sym = "<";

    if (alu_sym && cnt >= 2 && has_r0 && !r0_zr) {
        const char *lhs_tok = (cnt >= 3) ? op1 : op0;
        const char *rhs_tok = (cnt >= 3) ? op2 : op1;

        nxir_val_t lhs_v = parse_value_operand(ISA_RISCV64, lhs_tok, false);
        nxir_val_t rhs_v = parse_value_operand(ISA_RISCV64, rhs_tok, false);

        if ((alu_sym[0] == '^' || alu_sym[0] == '-') &&
            lhs_v.kind == VAL_REG && rhs_v.kind == VAL_REG && lhs_v.reg_id == rhs_v.reg_id) {
            nxir_op_t *op = alloc_ir_op(ws, b, IR_ASSIGN, di->insn.addr);
            if (!op) return;
            op->is_patched    = di->is_patched;
            op->is_zero_idiom = true;
            op->dst_reg       = r0_chk;
            op->src1          = make_const_val(0ULL, false, false);
            note_reg_write_for_call_args(ISA_RISCV64, r0_chk, arg_written_mask);
            return;
        }

        if (alu_sym[0] == '+' && lhs_v.kind == VAL_CONST && lhs_v.imm == 0ULL) {
            nxir_op_t *op = alloc_ir_op(ws, b, IR_ASSIGN, di->insn.addr);
            if (!op) return;
            op->is_patched = di->is_patched;
            op->dst_reg    = r0_chk;
            op->src1       = rhs_v;
            note_reg_write_for_call_args(ISA_RISCV64, r0_chk, arg_written_mask);
            return;
        }

        if (alu_sym[0] == '+' && rhs_v.kind == VAL_CONST && rhs_v.is_signed_neg) {
            int64_t sv = (int64_t)rhs_v.imm;
            if (sv < 0) {
                alu_sym = "-";
                rhs_v = make_const_val((uint64_t)(-sv), false, false);
            }
        }

        nxir_op_t *op = alloc_ir_op(ws, b, IR_BINOP, di->insn.addr);
        if (!op) return;
        op->is_patched = di->is_patched;
        op->dst_reg    = r0_chk;
        op->src1       = lhs_v;
        op->src2       = rhs_v;
        copy_trunc(op->op_str, sizeof(op->op_str), alu_sym);
        note_reg_write_for_call_args(ISA_RISCV64, r0_chk, arg_written_mask);
        return;
    }

    nxir_op_t *op = alloc_ir_op(ws, b, IR_TRAP, di->insn.addr);
    if (op) {
        if (di->insn.operands[0]) ksnprintf(op->sym_str, sizeof(op->sym_str), "%s %s", raw_m, di->insn.operands);
        else copy_trunc(op->sym_str, sizeof(op->sym_str), raw_m);
    }
}

void decode_all_cfg_blocks(ssa_workspace_t *ws) {
    ws->num_insns = 0;

    for (int b = 0; b < ws->num_blocks; b++) {
        ws->blk_insn_start[b] = (uint16_t)ws->num_insns;
        uint64_t pc  = ws->blocks[b].start_addr;
        uint64_t end = ws->blocks[b].end_addr;

        while (pc < end && ws->num_insns < SSA_MAX_INSNS) {
            decoded_insn_t *di = &ws->insns[ws->num_insns];
            kmemset(di, 0, sizeof(*di));
            int len = re_disasm_one(pc, &di->insn);
            if (len <= 0 || pc + (uint64_t)len > end) break;

            for (int k = 0; k < len; k++) {
                if (re_is_byte_patched(pc + (uint64_t)k, nullptr)) {
                    di->is_patched = true;
                    break;
                }
            }
            di->op_cnt = split_operands_clean(di->insn.operands, di->ops);

            if ((di->insn.is_branch || di->insn.is_call) && !di->insn.has_target && di->op_cnt >= 1) {
                const char *last_op = di->ops[di->op_cnt - 1];
                int64_t sv = 0;
                uint64_t uv = 0;
                if (parse_int_token(last_op, &sv, &uv) && sv > 0) {
                    di->insn.has_target  = true;
                    di->insn.target_addr = uv;
                }
            }

            ws->num_insns++;
            pc += (uint64_t)len;
        }
        ws->blk_insn_end[b] = (uint16_t)ws->num_insns;
    }

    // Mark pure callee-saved register save/restore boilerplate in entry/exit blocks
    uint16_t x86_saved_mask = 0;
    if (ws->isa == ISA_X86_64_SYSV || ws->isa == ISA_X86_64_WIN64) {
        if (ws->num_blocks > 0) {
            for (uint16_t i = ws->blk_insn_start[0]; i < ws->blk_insn_end[0]; i++) {
                decoded_insn_t *di = &ws->insns[i];
                if (di->insn.is_call || di->insn.is_branch || di->insn.is_ret) break;
                if (di->is_patched) continue;
                if (kstrcmp(di->insn.mnemonic, "push") == 0 && di->op_cnt == 1) {
                    uint8_t rg = SSA_REG_NONE, rsz = 0;
                    bool is_cs = match_x86_gpr(di->ops[0], &rg, &rsz) &&
                                 (rg == GPR_RBX || rg == GPR_RBP ||
                                  (rg >= GPR_R12 && rg <= GPR_R15) ||
                                  (ws->isa == ISA_X86_64_WIN64 && (rg == GPR_RSI || rg == GPR_RDI)));
                    if (is_cs) {
                        x86_saved_mask |= (uint16_t)(1U << rg);
                        di->is_boilerplate = true;
                    }
                }
            }
        }
        for (int i = 0; i < ws->num_insns; i++) {
            decoded_insn_t *di = &ws->insns[i];
            if (di->is_patched) continue;
            if (kstrcmp(di->insn.mnemonic, "pop") == 0 && di->op_cnt == 1) {
                uint8_t rg = SSA_REG_NONE, rsz = 0;
                if (match_x86_gpr(di->ops[0], &rg, &rsz) &&
                    (x86_saved_mask & (1U << rg)) != 0) {
                    di->is_boilerplate = true;
                }
            } else if (kstrcmp(di->insn.mnemonic, "leave") == 0) {
                di->is_boilerplate = true;
            }
        }
    } else if (ws->isa == ISA_ARM64) {
        for (int i = 0; i < ws->num_insns; i++) {
            decoded_insn_t *di = &ws->insns[i];
            if (di->is_patched) continue;
            const char *m = di->insn.mnemonic;
            if ((kstrcmp(m, "stp") == 0 || kstrcmp(m, "ldp") == 0) && di->op_cnt >= 3 &&
                (kstrcmp(di->ops[0], "x29") == 0 || kstrcmp(di->ops[0], "fp") == 0) &&
                (kstrcmp(di->ops[1], "x30") == 0 || kstrcmp(di->ops[1], "lr") == 0)) {
                di->is_boilerplate = true;
            } else if (kstrcmp(m, "mov") == 0 && di->op_cnt >= 2 &&
                       (kstrcmp(di->ops[0], "x29") == 0 || kstrcmp(di->ops[0], "fp") == 0) &&
                       kstrcmp(di->ops[1], "sp") == 0) {
                di->is_boilerplate = true;
            }
        }
    } else if (ws->isa == ISA_RISCV64) {
        for (int i = 0; i < ws->num_insns; i++) {
            decoded_insn_t *di = &ws->insns[i];
            if (di->is_patched) continue;
            const char *raw_m = di->insn.mnemonic;
            const char *m     = (kstrncmp(raw_m, "c.", 2) == 0) ? (raw_m + 2) : raw_m;
            if ((kstrcmp(m, "sd") == 0 || kstrcmp(m, "ld") == 0 ||
                 kstrcmp(m, "sdsp") == 0 || kstrcmp(m, "ldsp") == 0) && di->op_cnt >= 2) {
                uint8_t rg = SSA_REG_NONE, rsz = 0;
                bool rzr = false;
                if (parse_arch_reg(ISA_RISCV64, di->ops[0], &rg, &rsz, &rzr) &&
                    (rg == 1U || rg == 8U) &&
                    (kstrstr(di->ops[1], "(sp)") != nullptr || kstrstr(m, "sp") != nullptr)) {
                    di->is_boilerplate = true;
                }
            }
        }
    }
}

void lift_all_blocks_pre_ssa(ssa_workspace_t *ws) {
    ws->num_ops = 0;
    for (int b = 0; b < ws->num_blocks; b++) {
        ws->blk_body_start[b] = (uint16_t)ws->num_ops;
        ws->blk_phi_cnt[b]    = 0;
        uint32_t arg_written  = 0;

        for (uint16_t i = ws->blk_insn_start[b]; i < ws->blk_insn_end[b]; i++) {
            const decoded_insn_t *di = &ws->insns[i];
            if (ws->isa == ISA_ARM64) {
                lift_arm64_insn(ws, (uint8_t)b, di, &arg_written);
            } else if (ws->isa == ISA_RISCV64) {
                lift_riscv64_insn(ws, (uint8_t)b, di, &arg_written);
            } else {
                lift_x86_64_insn(ws, (uint8_t)b, di, &arg_written);
            }
        }
        ws->blk_body_end[b] = (uint16_t)ws->num_ops;
    }
}

// ============================================================================
// Stage 2: Exact Liveness, Pruned SSA PHI Placement & Trivial PHI Removal
// ============================================================================

void mark_val_reg_read(const nxir_val_t *v, uint32_t killed, uint32_t *ue) {
    if (v->kind == VAL_REG && v->reg_id < SSA_REG_GPR_COUNT) {
        uint32_t bit = (1U << v->reg_id);
        if ((killed & bit) == 0U) {
            *ue |= bit;
        }
    }
}

void compute_pruned_phi_placement(ssa_workspace_t *ws) {
    for (int b = 0; b < ws->num_blocks; b++) {
        uint32_t ue   = 0;
        uint32_t kill = 0;

        for (uint16_t idx = ws->blk_body_start[b]; idx < ws->blk_body_end[b]; idx++) {
            const nxir_op_t *op = &ws->ops[idx];
            mark_val_reg_read(&op->src1, kill, &ue);
            mark_val_reg_read(&op->src2, kill, &ue);
            mark_val_reg_read(&op->src3, kill, &ue);
            mark_val_reg_read(&op->addr_base, kill, &ue);
            mark_val_reg_read(&op->addr_index, kill, &ue);
            for (uint8_t a = 0; a < op->call_argc; a++) {
                mark_val_reg_read(&op->call_args[a], kill, &ue);
            }

            if (op->dst_reg < SSA_REG_GPR_COUNT) {
                kill |= (1U << op->dst_reg);
            }
        }

        ws->ue_var[b]   = ue;
        ws->var_kill[b] = kill;
        ws->live_in[b]  = ue;
        ws->live_out[b] = 0;
    }

    // Backward dataflow fixed-point for exact live_in[b]
    bool changed = true;
    int  guard   = 0;
    while (changed && guard++ < 64) {
        changed = false;
        for (int b = ws->num_blocks - 1; b >= 0; b--) {
            uint32_t out_m = 0;
            if (ws->succ_true[b] >= 0)  out_m |= ws->live_in[ws->succ_true[b]];
            if (ws->succ_false[b] >= 0) out_m |= ws->live_in[ws->succ_false[b]];
            uint32_t in_m = ws->ue_var[b] | (out_m & ~ws->var_kill[b]);
            if (out_m != ws->live_out[b] || in_m != ws->live_in[b]) {
                ws->live_out[b] = out_m;
                ws->live_in[b]  = in_m;
                changed = true;
            }
        }
    }

    // Forward reaching-modification fixed-point for merge blocks (`pred_cnt >= 2`)
    changed = true;
    guard   = 0;
    while (changed && guard++ < 64) {
        changed = false;
        for (int b = 0; b < ws->num_blocks; b++) {
            uint32_t in_d = 0;
            for (uint8_t p = 0; p < ws->pred_cnt[b]; p++) {
                in_d |= ws->out_def_mask[ws->preds[b][p]];
            }
            uint32_t p_mask = (ws->pred_cnt[b] >= 2U) ? (in_d & ws->live_in[b]) : 0U;
            uint32_t out_d  = in_d | ws->var_kill[b] | p_mask;
            if (in_d != ws->in_def_mask[b] || out_d != ws->out_def_mask[b] || p_mask != ws->phi_mask[b]) {
                ws->in_def_mask[b]  = in_d;
                ws->out_def_mask[b] = out_d;
                ws->phi_mask[b]     = p_mask;
                changed = true;
            }
        }
    }
}

uint16_t alloc_ssa_val(ssa_workspace_t *ws, uint8_t reg_id, uint16_t ver, int16_t def_op_idx) {
    if (ws->ssa_count >= SSA_MAX_VALS) {
        return (uint16_t)(SSA_MAX_VALS - 1);
    }
    uint16_t id = ws->ssa_count++;
    ssa_val_info_t *sv = &ws->ssa_vals[id];
    kmemset(sv, 0, sizeof(*sv));
    sv->reg_id     = reg_id;
    sv->ver        = ver;
    sv->def_op_idx = def_op_idx;
    return id;
}

void rename_val_to_ssa(const ssa_workspace_t *ws, nxir_val_t *v) {
    if (v->kind == VAL_REG && v->reg_id < SSA_NUM_REGS) {
        v->kind   = VAL_SSA;
        v->ssa_id = ws->cur_ssa[v->reg_id];
    }
}

void replace_ssa_id_in_val(nxir_val_t *v, uint16_t old_id, uint16_t new_id) {
    if (v->kind == VAL_SSA && v->ssa_id == old_id) {
        v->ssa_id = new_id;
    }
}

void replace_all_ssa_uses(ssa_workspace_t *ws, uint16_t old_id, uint16_t new_id) {
    if (old_id == new_id || old_id == 0) return;
    for (int i = 0; i < ws->num_ops; i++) {
        nxir_op_t *op = &ws->ops[i];
        if (op->eliminated) continue;
        if (op->kind == IR_PHI) {
            for (uint8_t k = 0; k < op->phi_argc; k++) {
                if (op->phi_vals[k] == old_id) op->phi_vals[k] = new_id;
            }
        } else {
            replace_ssa_id_in_val(&op->src1, old_id, new_id);
            replace_ssa_id_in_val(&op->src2, old_id, new_id);
            replace_ssa_id_in_val(&op->src3, old_id, new_id);
            replace_ssa_id_in_val(&op->addr_base, old_id, new_id);
            replace_ssa_id_in_val(&op->addr_index, old_id, new_id);
            for (uint8_t a = 0; a < op->call_argc; a++) {
                replace_ssa_id_in_val(&op->call_args[a], old_id, new_id);
            }
        }
    }
}

void build_ssa_and_wire_phis(ssa_workspace_t *ws) {
    // Slot 0 reserved as invalid/none
    ws->ssa_count = 1;

    for (uint8_t r = 0; r < SSA_NUM_REGS; r++) {
        ws->entry_ssa[r]    = alloc_ssa_val(ws, r, 0, -1);
        ws->next_reg_ver[r] = 1;
    }

    // Create candidate PHI ops at merge blocks (`pred_cnt >= 2`)
    for (int b = 0; b < ws->num_blocks; b++) {
        ws->blk_phi_cnt[b] = 0;
        if (ws->pred_cnt[b] < 2U) continue;

        uint32_t pm = ws->phi_mask[b];
        for (uint8_t r = 0; r < SSA_REG_GPR_COUNT; r++) {
            if ((pm & (1U << r)) == 0U) continue;
            if (ws->blk_phi_cnt[b] >= SSA_MAX_BLOCK_PHIS) break;

            int op_idx = ws->num_ops;
            nxir_op_t *phi = alloc_ir_op(ws, (uint8_t)b, IR_PHI, 0ULL);
            if (!phi) break;
            phi->dst_reg = r;
            phi->dst_ssa = alloc_ssa_val(ws, r, ws->next_reg_ver[r]++, (int16_t)op_idx);
            ws->blk_phis[b][ws->blk_phi_cnt[b]++] = (uint16_t)op_idx;
        }
    }

    // Rename blocks in Reverse Post-Order (RPO)
    for (int ri = 0; ri < ws->rpo_count; ri++) {
        uint8_t b = ws->rpo_order[ri];

        // Seed cur_ssa[] from an already-renamed predecessor (or entry_ssa for BB0)
        int seed_pred = -1;
        for (uint8_t k = 0; k < ws->pred_cnt[b]; k++) {
            uint8_t p = ws->preds[b][k];
            if (ws->blk_renamed[p]) {
                seed_pred = (int)p;
                break;
            }
        }

        for (uint8_t r = 0; r < SSA_NUM_REGS; r++) {
            ws->cur_ssa[r] = (seed_pred >= 0)
                                 ? ws->blk_out_ssa[seed_pred][r]
                                 : ws->entry_ssa[r];
        }

        // Activate block's own PHI definitions before renaming body instructions
        for (uint8_t k = 0; k < ws->blk_phi_cnt[b]; k++) {
            const nxir_op_t *phi = &ws->ops[ws->blk_phis[b][k]];
            ws->cur_ssa[phi->dst_reg] = phi->dst_ssa;
        }

        for (uint16_t idx = ws->blk_body_start[b]; idx < ws->blk_body_end[b]; idx++) {
            nxir_op_t *op = &ws->ops[idx];
            rename_val_to_ssa(ws, &op->src1);
            rename_val_to_ssa(ws, &op->src2);
            rename_val_to_ssa(ws, &op->src3);
            rename_val_to_ssa(ws, &op->addr_base);
            rename_val_to_ssa(ws, &op->addr_index);
            for (uint8_t a = 0; a < op->call_argc; a++) {
                rename_val_to_ssa(ws, &op->call_args[a]);
            }

            if (op->dst_reg < SSA_NUM_REGS) {
                uint16_t new_id = alloc_ssa_val(ws, op->dst_reg, ws->next_reg_ver[op->dst_reg]++, (int16_t)idx);
                op->dst_ssa = new_id;
                ws->cur_ssa[op->dst_reg] = new_id;
            }
        }

        for (uint8_t r = 0; r < SSA_NUM_REGS; r++) {
            ws->blk_out_ssa[b][r] = ws->cur_ssa[r];
        }
        ws->blk_renamed[b] = true;
    }

    // Wire incoming `(BB_pred: ssa_val)` operands on all PHI nodes
    for (int b = 0; b < ws->num_blocks; b++) {
        for (uint8_t k = 0; k < ws->blk_phi_cnt[b]; k++) {
            nxir_op_t *phi = &ws->ops[ws->blk_phis[b][k]];
            phi->phi_argc  = ws->pred_cnt[b];
            for (uint8_t p = 0; p < ws->pred_cnt[b]; p++) {
                uint8_t pred_blk = ws->preds[b][p];
                phi->phi_blocks[p] = pred_blk;
                phi->phi_vals[p]   = ws->blk_out_ssa[pred_blk][phi->dst_reg];
            }
        }
    }

    // Braun et al. Trivial PHI Elimination: remove any PHI whose non-self inputs are identical
    bool simplified = true;
    int  guard      = 0;
    while (simplified && guard++ < 64) {
        simplified = false;
        for (int b = 0; b < ws->num_blocks; b++) {
            for (uint8_t k = 0; k < ws->blk_phi_cnt[b]; k++) {
                nxir_op_t *phi = &ws->ops[ws->blk_phis[b][k]];
                if (phi->eliminated) continue;

                uint16_t same = 0;
                bool     non_trivial = false;
                for (uint8_t p = 0; p < phi->phi_argc; p++) {
                    uint16_t arg_v = phi->phi_vals[p];
                    if (arg_v == phi->dst_ssa || arg_v == same) {
                        continue;
                    }
                    if (same == 0) {
                        same = arg_v;
                    } else {
                        non_trivial = true;
                        break;
                    }
                }

                if (!non_trivial && same != 0) {
                    uint16_t old_phi_id = phi->dst_ssa;
                    phi->eliminated     = true;
                    replace_all_ssa_uses(ws, old_phi_id, same);
                    simplified = true;
                }
            }
        }
    }

    // Compact surviving PHIs in each block & assign clean sequential SSA versions 1, 2, 3...
    for (uint8_t r = 0; r < SSA_NUM_REGS; r++) {
        ws->next_reg_ver[r] = 1;
    }
    for (int b = 0; b < ws->num_blocks; b++) {
        uint8_t write_k = 0;
        for (uint8_t k = 0; k < ws->blk_phi_cnt[b]; k++) {
            uint16_t op_idx = ws->blk_phis[b][k];
            nxir_op_t *phi  = &ws->ops[op_idx];
            if (phi->eliminated) continue;
            ws->blk_phis[b][write_k++] = op_idx;
            ws->ssa_vals[phi->dst_ssa].ver = ws->next_reg_ver[phi->dst_reg]++;
        }
        ws->blk_phi_cnt[b] = write_k;

        for (uint16_t idx = ws->blk_body_start[b]; idx < ws->blk_body_end[b]; idx++) {
            const nxir_op_t *op = &ws->ops[idx];
            if (!op->eliminated && op->dst_ssa != 0 && op->dst_reg < SSA_NUM_REGS) {
                ws->ssa_vals[op->dst_ssa].ver = ws->next_reg_ver[op->dst_reg]++;
            }
        }
    }
}

// ============================================================================
// Stage 3: Pass A (O2) — SSA Constant/Copy Propagation & Algebraic Folding
// ============================================================================

void mark_ssa_constant(ssa_workspace_t *ws, uint16_t ssa_id, uint64_t val, const char *label) {
    if (ssa_id == 0 || ssa_id >= ws->ssa_count) return;
    ssa_val_info_t *sv = &ws->ssa_vals[ssa_id];
    sv->is_const  = true;
    sv->const_val = val;
    sv->copy_src  = 0;
    if (label && label[0]) {
        copy_trunc(sv->const_label, sizeof(sv->const_label), label);
    } else if (val >= 0x10000ULL) {
        resolve_data_label(val, true, sv->const_label, sizeof(sv->const_label));
    } else {
        sv->const_label[0] = '\0';
    }
}

void propagate_into_val(ssa_workspace_t *ws,
                        nxir_val_t *v,
                        bool allow_const_sub,
                        uint32_t *out_folded) {
    if (v->kind != VAL_SSA) return;

    // Follow SSA copy chain (`rcx#1 = rdx#1` -> `rdx#1`)
    int hops = 0;
    while (v->ssa_id != 0 && v->ssa_id < ws->ssa_count &&
           ws->ssa_vals[v->ssa_id].copy_src != 0 && hops++ < 16) {
        v->ssa_id = ws->ssa_vals[v->ssa_id].copy_src;
    }

    if (allow_const_sub && v->ssa_id != 0 && v->ssa_id < ws->ssa_count &&
        ws->ssa_vals[v->ssa_id].is_const) {
        const ssa_val_info_t *sv = &ws->ssa_vals[v->ssa_id];
        v->kind          = VAL_CONST;
        v->imm           = sv->const_val;
        v->is_signed_neg = false;
        copy_trunc(v->label, sizeof(v->label), sv->const_label);
        (*out_folded)++;
    }
}

void fold_mem_address_consts(nxir_op_t *op) {
    if (op->addr_index.kind == VAL_CONST) {
        op->addr_disp += (int64_t)(op->addr_index.imm * (uint64_t)op->addr_scale);
        kmemset(&op->addr_index, 0, sizeof(op->addr_index));
        op->addr_scale = 1;
    }
    if (op->addr_base.kind == VAL_CONST) {
        op->addr_disp += (int64_t)op->addr_base.imm;
        if (op->addr_index.kind != VAL_NONE && op->addr_scale == 1) {
            op->addr_base = op->addr_index;
            kmemset(&op->addr_index, 0, sizeof(op->addr_index));
        } else {
            kmemset(&op->addr_base, 0, sizeof(op->addr_base));
        }
    }
}

bool eval_const_binop(const char *op_str, uint64_t c1, uint64_t c2, uint64_t *out_res) {
    if (kstrcmp(op_str, "+") == 0)   { *out_res = c1 + c2; return true; }
    if (kstrcmp(op_str, "-") == 0)   { *out_res = c1 - c2; return true; }
    if (kstrcmp(op_str, "^") == 0)   { *out_res = c1 ^ c2; return true; }
    if (kstrcmp(op_str, "&") == 0)   { *out_res = c1 & c2; return true; }
    if (kstrcmp(op_str, "|") == 0)   { *out_res = c1 | c2; return true; }
    if (kstrcmp(op_str, "<<") == 0)  { *out_res = (c2 < 64ULL) ? (c1 << c2) : 0ULL; return true; }
    if (kstrcmp(op_str, ">>") == 0)  { *out_res = (c2 < 64ULL) ? (c1 >> c2) : 0ULL; return true; }
    if (kstrcmp(op_str, "sar") == 0) {
        *out_res = (c2 < 64ULL) ? (uint64_t)((int64_t)c1 >> c2)
                                : (uint64_t)((int64_t)c1 >> 63);
        return true;
    }
    if (kstrcmp(op_str, "*") == 0)   { *out_res = c1 * c2; return true; }
    if (kstrcmp(op_str, "/") == 0 && c2 != 0ULL) { *out_res = c1 / c2; return true; }
    if (kstrcmp(op_str, "%") == 0 && c2 != 0ULL) { *out_res = c1 % c2; return true; }
    if (kstrcmp(op_str, "<") == 0)   { *out_res = ((int64_t)c1 < (int64_t)c2) ? 1ULL : 0ULL; return true; }
    return false;
}

bool eval_const_unop(const char *op_str, uint64_t c, uint64_t *out_res) {
    if (kstrcmp(op_str, "neg") == 0)    { *out_res = 0ULL - c; return true; }
    if (kstrcmp(op_str, "not") == 0)    { *out_res = ~c; return true; }
    if (kstrcmp(op_str, "zext8") == 0)  { *out_res = c & 0xFFULL; return true; }
    if (kstrcmp(op_str, "zext16") == 0) { *out_res = c & 0xFFFFULL; return true; }
    if (kstrcmp(op_str, "zext32") == 0) { *out_res = c & 0xFFFFFFFFULL; return true; }
    if (kstrcmp(op_str, "sext8") == 0)  { *out_res = (uint64_t)(int64_t)(int8_t)(c & 0xFFULL); return true; }
    if (kstrcmp(op_str, "sext16") == 0) { *out_res = (uint64_t)(int64_t)(int16_t)(c & 0xFFFFULL); return true; }
    if (kstrcmp(op_str, "sext32") == 0) { *out_res = (uint64_t)(int64_t)(int32_t)(c & 0xFFFFFFFFULL); return true; }
    if (kstrcmp(op_str, "seqz") == 0)   { *out_res = (c == 0ULL) ? 1ULL : 0ULL; return true; }
    if (kstrcmp(op_str, "snez") == 0)   { *out_res = (c != 0ULL) ? 1ULL : 0ULL; return true; }
    return false;
}

void optimize_single_op_pass_a(ssa_workspace_t *ws, nxir_op_t *op, uint32_t *folded_consts) {
    if (op->eliminated) return;

    if (op->kind == IR_PHI) {
        // Check if all non-self incoming values of PHI are the exact same constant
        bool     all_const = (op->phi_argc > 0);
        bool     has_val   = false;
        uint64_t cval      = 0;
        const char *clbl   = nullptr;

        for (uint8_t p = 0; p < op->phi_argc; p++) {
            uint16_t vid = op->phi_vals[p];
            if (vid == op->dst_ssa) continue;
            if (!ws->ssa_vals[vid].is_const) {
                all_const = false;
                break;
            }
            if (!has_val) {
                has_val = true;
                cval    = ws->ssa_vals[vid].const_val;
                clbl    = ws->ssa_vals[vid].const_label;
            } else if (ws->ssa_vals[vid].const_val != cval) {
                all_const = false;
                break;
            }
        }
        if (all_const && has_val && !ws->ssa_vals[op->dst_ssa].is_const) {
            mark_ssa_constant(ws, op->dst_ssa, cval, clbl);
            (*folded_consts)++;
        }
        return;
    }

    // Do not substitute constants into dead-flag wrapper `FLAGS#f = flags(dst#v)`
    if (op->kind == IR_FLAGS_RES) {
        return;
    }

    // Substitute known SSA constants & copies into instruction uses
    if (op->kind == IR_CALL) {
        if (!op->call_is_direct && op->src1.kind == VAL_SSA) {
            uint16_t sid = op->src1.ssa_id;
            if (ws->ssa_vals[sid].is_const && ws->ssa_vals[sid].const_val != 0ULL) {
                // Upgrade constant indirect call to readable call symbol!
                op->call_is_direct = true;
                resolve_call_target_name(ws->ssa_vals[sid].const_val, op->sym_str, sizeof(op->sym_str));
                kmemset(&op->src1, 0, sizeof(op->src1));
                (*folded_consts)++;
            } else {
                propagate_into_val(ws, &op->src1, false, folded_consts);
            }
        }
        for (uint8_t a = 0; a < op->call_argc; a++) {
            propagate_into_val(ws, &op->call_args[a], true, folded_consts);
        }
        return;
    }

    if (op->kind == IR_SYSCALL) {
        for (uint8_t a = 0; a < op->call_argc; a++) {
            propagate_into_val(ws, &op->call_args[a], true, folded_consts);
        }
        return;
    }

    propagate_into_val(ws, &op->src1, true, folded_consts);
    propagate_into_val(ws, &op->src2, true, folded_consts);
    propagate_into_val(ws, &op->src3, true, folded_consts);
    propagate_into_val(ws, &op->addr_base, true, folded_consts);
    propagate_into_val(ws, &op->addr_index, true, folded_consts);

    if (op->kind == IR_LOAD || op->kind == IR_STORE || op->kind == IR_LEA ||
        op->lhs_is_mem || op->rhs_is_mem) {
        fold_mem_address_consts(op);
        if (op->kind == IR_LEA && op->addr_base.kind == VAL_NONE && op->addr_index.kind == VAL_NONE) {
            op->kind      = IR_ASSIGN;
            op->src1      = make_const_val((uint64_t)op->addr_disp, false, true);
            op->op_folded = true;
            mark_ssa_constant(ws, op->dst_ssa, op->src1.imm, op->src1.label);
            (*folded_consts)++;
            return;
        }
    }

    if (op->kind == IR_ASSIGN) {
        if (op->is_zero_idiom && !op->zero_counted) {
            op->zero_counted = true;
            op->op_folded    = true;
            (*folded_consts)++;
        }
        if (op->src1.kind == VAL_CONST && op->dst_ssa != 0) {
            mark_ssa_constant(ws, op->dst_ssa, op->src1.imm, op->src1.label);
        } else if (op->src1.kind == VAL_SSA && op->dst_ssa != 0 && op->src1.ssa_id != op->dst_ssa) {
            ws->ssa_vals[op->dst_ssa].copy_src = op->src1.ssa_id;
        }
        return;
    }

    if (op->kind == IR_UNOP && op->src1.kind == VAL_CONST) {
        uint64_t res = 0;
        if (eval_const_unop(op->op_str, op->src1.imm, &res)) {
            op->kind      = IR_ASSIGN;
            op->src1      = make_const_val(res, false, true);
            op->op_folded = true;
            mark_ssa_constant(ws, op->dst_ssa, res, op->src1.label);
            (*folded_consts)++;
        }
        return;
    }

    if (op->kind == IR_BINOP && !op->rhs_is_mem) {
        const char *bop = op->op_str;

        // 1) Fold binary op on two constants (`c1 + c2`, `c1 ^ c2`, `c1 - c2`, `c1 << c2`, ...)
        if (op->src1.kind == VAL_CONST && op->src2.kind == VAL_CONST) {
            uint64_t res = 0;
            if (eval_const_binop(bop, op->src1.imm, op->src2.imm, &res)) {
                op->kind      = IR_ASSIGN;
                op->src1      = make_const_val(res, false, true);
                kmemset(&op->src2, 0, sizeof(op->src2));
                op->op_folded = true;
                mark_ssa_constant(ws, op->dst_ssa, res, op->src1.label);
                (*folded_consts)++;
                return;
            }
        }

        // 2) Algebraic identities on identical SSA operands (`x ^ x -> 0`, `x - x -> 0`, `x & x -> x`, `x | x -> x`)
        if (op->src1.kind == VAL_SSA && op->src2.kind == VAL_SSA &&
            op->src1.ssa_id == op->src2.ssa_id) {
            if (kstrcmp(bop, "^") == 0 || kstrcmp(bop, "-") == 0) {
                op->kind      = IR_ASSIGN;
                op->src1      = make_const_val(0ULL, false, false);
                kmemset(&op->src2, 0, sizeof(op->src2));
                op->op_folded = true;
                mark_ssa_constant(ws, op->dst_ssa, 0ULL, nullptr);
                (*folded_consts)++;
                return;
            }
            if (kstrcmp(bop, "&") == 0 || kstrcmp(bop, "|") == 0) {
                op->kind = IR_ASSIGN;
                kmemset(&op->src2, 0, sizeof(op->src2));
                op->op_folded = true;
                ws->ssa_vals[op->dst_ssa].copy_src = op->src1.ssa_id;
                (*folded_consts)++;
                return;
            }
        }

        // 3) Algebraic identities with 0 / 1 / ~0 (`x + 0 -> x`, `x ^ 0 -> x`, `x - 0 -> x`, `x << 0 -> x`, `x * 0 -> 0`, `x & 0 -> 0`)
        bool s1_zero = (op->src1.kind == VAL_CONST && op->src1.imm == 0ULL);
        bool s2_zero = (op->src2.kind == VAL_CONST && op->src2.imm == 0ULL);
        bool s1_one  = (op->src1.kind == VAL_CONST && op->src1.imm == 1ULL);
        bool s2_one  = (op->src2.kind == VAL_CONST && op->src2.imm == 1ULL);
        bool s2_all1 = (op->src2.kind == VAL_CONST && op->src2.imm == ~0ULL);

        if ((s2_zero && (kstrcmp(bop, "+") == 0 || kstrcmp(bop, "-") == 0 ||
                         kstrcmp(bop, "^") == 0 || kstrcmp(bop, "|") == 0 ||
                         kstrcmp(bop, "<<") == 0 || kstrcmp(bop, ">>") == 0 ||
                         kstrcmp(bop, "sar") == 0)) ||
            (s2_one && (kstrcmp(bop, "*") == 0 || kstrcmp(bop, "/") == 0)) ||
            (s2_all1 && kstrcmp(bop, "&") == 0)) {
            op->kind = IR_ASSIGN;
            kmemset(&op->src2, 0, sizeof(op->src2));
            op->op_folded = true;
            if (op->src1.kind == VAL_SSA) {
                ws->ssa_vals[op->dst_ssa].copy_src = op->src1.ssa_id;
            }
            (*folded_consts)++;
            return;
        }

        if ((s1_zero && (kstrcmp(bop, "+") == 0 || kstrcmp(bop, "^") == 0 || kstrcmp(bop, "|") == 0)) ||
            (s1_one && kstrcmp(bop, "*") == 0)) {
            op->kind = IR_ASSIGN;
            op->src1 = op->src2;
            kmemset(&op->src2, 0, sizeof(op->src2));
            op->op_folded = true;
            if (op->src1.kind == VAL_SSA) {
                ws->ssa_vals[op->dst_ssa].copy_src = op->src1.ssa_id;
            }
            (*folded_consts)++;
            return;
        }

        if (((s1_zero || s2_zero) && (kstrcmp(bop, "&") == 0 || kstrcmp(bop, "*") == 0)) ||
            (s1_zero && (kstrcmp(bop, "<<") == 0 || kstrcmp(bop, ">>") == 0 || kstrcmp(bop, "sar") == 0))) {
            op->kind      = IR_ASSIGN;
            op->src1      = make_const_val(0ULL, false, false);
            kmemset(&op->src2, 0, sizeof(op->src2));
            op->op_folded = true;
            mark_ssa_constant(ws, op->dst_ssa, 0ULL, nullptr);
            (*folded_consts)++;
            return;
        }
    }
}

uint32_t run_pass_a_const_prop_and_fold(ssa_workspace_t *ws) {
    uint32_t folded_consts = 0;

    // Two RPO passes handle multi-step constant assembly & constant PHI confluence
    for (int pass = 0; pass < 2; pass++) {
        for (int ri = 0; ri < ws->rpo_count; ri++) {
            uint8_t b = ws->rpo_order[ri];
            for (uint8_t k = 0; k < ws->blk_phi_cnt[b]; k++) {
                optimize_single_op_pass_a(ws, &ws->ops[ws->blk_phis[b][k]], &folded_consts);
            }
            for (uint16_t idx = ws->blk_body_start[b]; idx < ws->blk_body_end[b]; idx++) {
                optimize_single_op_pass_a(ws, &ws->ops[idx], &folded_consts);
            }
        }
    }
    return folded_consts;
}

// ============================================================================
// Stage 4: Pass B (O2) — Iterative Dead-Flag & Dead-Store Elimination (DSE)
// ============================================================================

void bump_val_use(ssa_workspace_t *ws, const nxir_val_t *v) {
    if (v->kind == VAL_SSA && v->ssa_id != 0 && v->ssa_id < ws->ssa_count) {
        ws->ssa_vals[v->ssa_id].use_count++;
    }
}

void recompute_ssa_use_counts(ssa_workspace_t *ws) {
    for (uint16_t id = 0; id < ws->ssa_count; id++) {
        ws->ssa_vals[id].use_count = 0;
    }

    for (int b = 0; b < ws->num_blocks; b++) {
        for (uint8_t k = 0; k < ws->blk_phi_cnt[b]; k++) {
            const nxir_op_t *phi = &ws->ops[ws->blk_phis[b][k]];
            if (phi->eliminated) continue;
            for (uint8_t p = 0; p < phi->phi_argc; p++) {
                uint16_t vid = phi->phi_vals[p];
                if (vid != 0 && vid < ws->ssa_count) {
                    ws->ssa_vals[vid].use_count++;
                }
            }
        }

        for (uint16_t idx = ws->blk_body_start[b]; idx < ws->blk_body_end[b]; idx++) {
            const nxir_op_t *op = &ws->ops[idx];
            if (op->eliminated) continue;

            bump_val_use(ws, &op->src1);
            bump_val_use(ws, &op->src2);
            bump_val_use(ws, &op->src3);
            bump_val_use(ws, &op->addr_base);
            bump_val_use(ws, &op->addr_index);
            for (uint8_t a = 0; a < op->call_argc; a++) {
                bump_val_use(ws, &op->call_args[a]);
            }
        }
    }
}

bool is_dse_eliminable_pure_or_flag_op(const nxir_op_t *op) {
    if (op->dst_ssa == 0) return false;
    switch (op->kind) {
        case IR_FLAGS_RES:
        case IR_ASSIGN:
        case IR_UNOP:
        case IR_LEA:
        case IR_CMOV:
        case IR_SETCC:
            return true;
        case IR_BINOP:
            return !op->rhs_is_mem;
        case IR_CMP:
        case IR_TEST:
            return !op->lhs_is_mem && !op->rhs_is_mem;
        default:
            return false;
    }
}

uint32_t run_pass_b_dead_store_elim(ssa_workspace_t *ws) {
    uint32_t dead_eliminated = 0;
    bool     changed         = true;
    int      guard           = 0;

    while (changed && guard++ < 32) {
        changed = false;
        recompute_ssa_use_counts(ws);

        for (int b = 0; b < ws->num_blocks; b++) {
            for (uint16_t idx = ws->blk_body_start[b]; idx < ws->blk_body_end[b]; idx++) {
                nxir_op_t *op = &ws->ops[idx];
                if (op->eliminated) continue;

                if (is_dse_eliminable_pure_or_flag_op(op) &&
                    ws->ssa_vals[op->dst_ssa].use_count == 0U) {
                    op->eliminated = true;
                    dead_eliminated++;
                    changed = true;
                }
            }
        }
    }

    recompute_ssa_use_counts(ws);
    return dead_eliminated;
}

// ============================================================================
// Stage 5: Syntax-Colored NXIR SSA Microcode Line Formatting
// ============================================================================

void format_ssa_id(const ssa_workspace_t *ws, uint16_t ssa_id, char *out, size_t cap) {
    if (ssa_id == 0 || ssa_id >= ws->ssa_count) {
        copy_trunc(out, cap, "undef#0");
        return;
    }
    const ssa_val_info_t *sv = &ws->ssa_vals[ssa_id];
    if (sv->reg_id == SSA_REG_FLAGS) {
        ksnprintf(out, cap, "FLAGS#%u", (unsigned)sv->ver);
        return;
    }
    const char *raw_reg = canon_reg_name(ws->isa, sv->reg_id);
    const char *alias   = proj_lookup_var_alias(ws->func_start, raw_reg);
    const char *rname   = (alias && alias[0]) ? alias : raw_reg;
    ksnprintf(out, cap, "%s#%u", rname, (unsigned)sv->ver);
}

void format_nxir_val(const ssa_workspace_t *ws, const nxir_val_t *v, char *out, size_t cap) {
    if (v->kind == VAL_SSA) {
        format_ssa_id(ws, v->ssa_id, out, cap);
        return;
    }
    if (v->kind == VAL_REG) {
        const char *raw_reg = canon_reg_name(ws->isa, v->reg_id);
        const char *alias   = proj_lookup_var_alias(ws->func_start, raw_reg);
        copy_trunc(out, cap, (alias && alias[0]) ? alias : raw_reg);
        return;
    }
    if (v->kind == VAL_CONST) {
        if (v->label[0] != '\0') {
            copy_trunc(out, cap, v->label);
        } else if (v->is_signed_neg && (int64_t)v->imm < 0) {
            ksnprintf(out, cap, "-0x%llx", (unsigned long long)(-(int64_t)v->imm));
        } else {
            ksnprintf(out, cap, "0x%llx", (unsigned long long)v->imm);
        }
        return;
    }
    if (v->kind == VAL_RAW) {
        copy_trunc(out, cap, v->label);
        return;
    }
    copy_trunc(out, cap, "0x0");
}

void format_mem_addr_expr(const ssa_workspace_t *ws, const nxir_op_t *op, char *out, size_t cap) {
    // Check C struct field overlay if base is an SSA register with zero index
    if (op->addr_base.kind == VAL_SSA && op->addr_index.kind == VAL_NONE) {
        uint8_t breg = ws->ssa_vals[op->addr_base.ssa_id].reg_id;
        if (breg < SSA_REG_GPR_COUNT) {
            char field_expr[48];
            const char *bname = canon_reg_name(ws->isa, breg);
            if (proj_lookup_field_access(ws->func_start, bname, op->addr_disp,
                                         field_expr, sizeof(field_expr)) != nullptr) {
                char b_ssa[24];
                format_ssa_id(ws, op->addr_base.ssa_id, b_ssa, sizeof(b_ssa));
                const char *arrow = kstrstr(field_expr, "->");
                if (arrow) {
                    ksnprintf(out, cap, "%s%s", b_ssa, arrow);
                    return;
                }
            }
        }
    }

    if (op->addr_base.kind == VAL_NONE && op->addr_index.kind == VAL_NONE) {
        uint64_t abs_a = (uint64_t)op->addr_disp;
        char lbl[36];
        if (resolve_data_label(abs_a, false, lbl, sizeof(lbl))) {
            copy_trunc(out, cap, lbl);
        } else {
            ksnprintf(out, cap, "0x%llx", (unsigned long long)abs_a);
        }
        return;
    }

    char base_s[28];
    base_s[0] = '\0';
    if (op->addr_base.kind != VAL_NONE) {
        format_nxir_val(ws, &op->addr_base, base_s, sizeof(base_s));
    }

    char idx_s[32];
    idx_s[0] = '\0';
    if (op->addr_index.kind != VAL_NONE) {
        char raw_i[24];
        format_nxir_val(ws, &op->addr_index, raw_i, sizeof(raw_i));
        if (op->addr_scale > 1U) {
            ksnprintf(idx_s, sizeof(idx_s), "%s*%u", raw_i, (unsigned)op->addr_scale);
        } else {
            copy_trunc(idx_s, sizeof(idx_s), raw_i);
        }
    }

    char disp_s[36];
    disp_s[0] = '\0';
    char disp_sign = '+';
    if (op->addr_disp != 0) {
        if (op->addr_disp > 0 && (uint64_t)op->addr_disp >= 0x10000ULL &&
            resolve_data_label((uint64_t)op->addr_disp, false, disp_s, sizeof(disp_s))) {
            disp_sign = '+';
        } else if (op->addr_disp < 0) {
            disp_sign = '-';
            ksnprintf(disp_s, sizeof(disp_s), "0x%llx", (unsigned long long)(-op->addr_disp));
        } else {
            disp_sign = '+';
            ksnprintf(disp_s, sizeof(disp_s), "0x%llx", (unsigned long long)op->addr_disp);
        }
    }

    out[0] = '\0';
    if (base_s[0]) {
        copy_trunc(out, cap, base_s);
    }
    if (idx_s[0]) {
        size_t len = kstrlen(out);
        if (len > 0) {
            ksnprintf(out + len, (len < cap) ? (cap - len) : 0, " + %s", idx_s);
        } else {
            copy_trunc(out, cap, idx_s);
        }
    }
    if (disp_s[0]) {
        size_t len = kstrlen(out);
        if (len > 0) {
            ksnprintf(out + len, (len < cap) ? (cap - len) : 0, " %c %s", disp_sign, disp_s);
        } else if (disp_sign == '-') {
            ksnprintf(out, cap, "-%s", disp_s);
        } else {
            copy_trunc(out, cap, disp_s);
        }
    }
}

void format_mem_load_call(const ssa_workspace_t *ws, const nxir_op_t *op, char *out, size_t cap) {
    char aexpr[48];
    format_mem_addr_expr(ws, op, aexpr, sizeof(aexpr));
    ksnprintf(out, cap, "%s%u(%s)",
              op->mem_signed ? "sload" : "load",
              (unsigned)(op->mem_bits ? op->mem_bits : 64U),
              aexpr);
}

void append_use_tag(char *line_buf, size_t cap, uint16_t use_cnt, bool op_folded) {
    char tag[24];
    if (op_folded) {
        ksnprintf(tag, sizeof(tag), "  ; [u:%u, FOLD]", (unsigned)use_cnt);
    } else {
        ksnprintf(tag, sizeof(tag), "  ; [u:%u]", (unsigned)use_cnt);
    }
    size_t cur = kstrlen(line_buf);
    size_t tlen = kstrlen(tag);
    if (cur + tlen < cap) {
        kmemcpy(line_buf + cur, tag, tlen + 1);
    } else if (cap > tlen + 4) {
        size_t keep = cap - tlen - 3;
        line_buf[keep]     = '.';
        line_buf[keep + 1] = '.';
        kmemcpy(line_buf + keep + 2, tag, tlen + 1);
    }
}

void push_out_line(re_ssa_line_t *out_lines,
                   int max_lines,
                   int *io_cnt,
                   uint64_t addr,
                   uint32_t color,
                   const char *text) {
    if (!out_lines || max_lines <= 0 || *io_cnt >= max_lines) return;
    re_ssa_line_t *dst = &out_lines[(*io_cnt)++];
    dst->addr  = addr;
    dst->color = color;
    copy_trunc(dst->text, sizeof(dst->text), text);
}

int emit_formatted_ssa_lines(ssa_workspace_t *ws,
                             int opt_level,
                             re_ssa_line_t *out_lines,
                             int max_lines) {
    if (!out_lines || max_lines <= 0) return 0;
    int line_cnt = 0;

    for (int b = 0; b < ws->num_blocks && line_cnt < max_lines; b++) {
        // 1) Basic Block Header (`0xFF00F0FF` cyan, `addr = 0`)
        if (ws->pred_cnt[b] == 0) {
            ksnprintf(ws->fmt_line, sizeof(ws->fmt_line),
                      "BB#%d: [0x%08llx..0x%08llx]  ; entry",
                      b,
                      (unsigned long long)ws->blocks[b].start_addr,
                      (unsigned long long)ws->blocks[b].end_addr);
        } else {
            char p_list[44];
            p_list[0] = '\0';
            for (uint8_t p = 0; p < ws->pred_cnt[b]; p++) {
                char item[12];
                ksnprintf(item, sizeof(item), "%sBB%u", (p > 0) ? ", " : "", (unsigned)ws->preds[b][p]);
                if (kstrlen(p_list) + kstrlen(item) + 1 < sizeof(p_list)) {
                    kstrcat(p_list, item);
                }
            }
            ksnprintf(ws->fmt_line, sizeof(ws->fmt_line),
                      "BB#%d: [0x%08llx..0x%08llx]  ; preds: %s",
                      b,
                      (unsigned long long)ws->blocks[b].start_addr,
                      (unsigned long long)ws->blocks[b].end_addr,
                      p_list);
        }
        push_out_line(out_lines, max_lines, &line_cnt, 0ULL, COLOR_NEON_CYAN, ws->fmt_line);

        // 2) Synthesized PHI Nodes (`0xFFB86BFF` purple, `addr = 0`)
        for (uint8_t k = 0; k < ws->blk_phi_cnt[b] && line_cnt < max_lines; k++) {
            const nxir_op_t *phi = &ws->ops[ws->blk_phis[b][k]];
            if (phi->eliminated) continue;

            format_ssa_id(ws, phi->dst_ssa, ws->fmt_a, sizeof(ws->fmt_a));
            ws->fmt_b[0] = '\0';
            for (uint8_t p = 0; p < phi->phi_argc; p++) {
                char pv_str[24];
                format_ssa_id(ws, phi->phi_vals[p], pv_str, sizeof(pv_str));
                char piece[32];
                ksnprintf(piece, sizeof(piece), "%sBB%u: %s",
                          (p > 0) ? ", " : "",
                          (unsigned)phi->phi_blocks[p],
                          pv_str);
                if (kstrlen(ws->fmt_b) + kstrlen(piece) + 1 < sizeof(ws->fmt_b)) {
                    kstrcat(ws->fmt_b, piece);
                } else {
                    if (kstrlen(ws->fmt_b) + 4 < sizeof(ws->fmt_b)) kstrcat(ws->fmt_b, "..");
                    break;
                }
            }
            ksnprintf(ws->fmt_line, sizeof(ws->fmt_line), "  %s = phi(%s)", ws->fmt_a, ws->fmt_b);
            append_use_tag(ws->fmt_line, sizeof(ws->fmt_line),
                           ws->ssa_vals[phi->dst_ssa].use_count, false);
            push_out_line(out_lines, max_lines, &line_cnt, 0ULL, COLOR_NEON_PURPLE, ws->fmt_line);
        }

        // 3) Lifted / Optimized Block NXIR Operations
        for (uint16_t idx = ws->blk_body_start[b];
             idx < ws->blk_body_end[b] && line_cnt < max_lines;
             idx++) {
            const nxir_op_t *op = &ws->ops[idx];
            if (op->eliminated) continue;

            uint16_t ucnt = (op->dst_ssa != 0 && op->dst_ssa < ws->ssa_count)
                                ? ws->ssa_vals[op->dst_ssa].use_count
                                : 0U;
            uint32_t def_col = (opt_level < 2 && ucnt == 0U) ? COLOR_FG_DIM : COLOR_NEON_GREEN;
            if (op->is_patched) def_col = COLOR_NEON_MAGENTA;

            switch (op->kind) {
                case IR_ASSIGN: {
                    format_ssa_id(ws, op->dst_ssa, ws->fmt_a, sizeof(ws->fmt_a));
                    format_nxir_val(ws, &op->src1, ws->fmt_b, sizeof(ws->fmt_b));
                    ksnprintf(ws->fmt_line, sizeof(ws->fmt_line), "  %s = %s", ws->fmt_a, ws->fmt_b);
                    append_use_tag(ws->fmt_line, sizeof(ws->fmt_line), ucnt, op->op_folded);
                    push_out_line(out_lines, max_lines, &line_cnt, op->addr, def_col, ws->fmt_line);
                    break;
                }
                case IR_BINOP: {
                    format_ssa_id(ws, op->dst_ssa, ws->fmt_a, sizeof(ws->fmt_a));
                    format_nxir_val(ws, &op->src1, ws->fmt_b, sizeof(ws->fmt_b));
                    if (op->rhs_is_mem) {
                        format_mem_load_call(ws, op, ws->fmt_c, sizeof(ws->fmt_c));
                    } else {
                        format_nxir_val(ws, &op->src2, ws->fmt_c, sizeof(ws->fmt_c));
                    }
                    ksnprintf(ws->fmt_line, sizeof(ws->fmt_line),
                              "  %s = %s %s %s", ws->fmt_a, ws->fmt_b, op->op_str, ws->fmt_c);
                    append_use_tag(ws->fmt_line, sizeof(ws->fmt_line), ucnt, op->op_folded);
                    push_out_line(out_lines, max_lines, &line_cnt, op->addr, def_col, ws->fmt_line);
                    break;
                }
                case IR_UNOP: {
                    format_ssa_id(ws, op->dst_ssa, ws->fmt_a, sizeof(ws->fmt_a));
                    format_nxir_val(ws, &op->src1, ws->fmt_b, sizeof(ws->fmt_b));
                    ksnprintf(ws->fmt_line, sizeof(ws->fmt_line),
                              "  %s = %s(%s)", ws->fmt_a, op->op_str, ws->fmt_b);
                    append_use_tag(ws->fmt_line, sizeof(ws->fmt_line), ucnt, op->op_folded);
                    push_out_line(out_lines, max_lines, &line_cnt, op->addr, def_col, ws->fmt_line);
                    break;
                }
                case IR_LEA: {
                    format_ssa_id(ws, op->dst_ssa, ws->fmt_a, sizeof(ws->fmt_a));
                    format_mem_addr_expr(ws, op, ws->fmt_addr, sizeof(ws->fmt_addr));
                    ksnprintf(ws->fmt_line, sizeof(ws->fmt_line),
                              "  %s = &(%s)", ws->fmt_a, ws->fmt_addr);
                    append_use_tag(ws->fmt_line, sizeof(ws->fmt_line), ucnt, op->op_folded);
                    push_out_line(out_lines, max_lines, &line_cnt, op->addr, def_col, ws->fmt_line);
                    break;
                }
                case IR_LOAD: {
                    format_ssa_id(ws, op->dst_ssa, ws->fmt_a, sizeof(ws->fmt_a));
                    format_mem_load_call(ws, op, ws->fmt_b, sizeof(ws->fmt_b));
                    ksnprintf(ws->fmt_line, sizeof(ws->fmt_line), "  %s = %s", ws->fmt_a, ws->fmt_b);
                    append_use_tag(ws->fmt_line, sizeof(ws->fmt_line), ucnt, op->op_folded);
                    push_out_line(out_lines, max_lines, &line_cnt, op->addr, COLOR_NEON_GREEN, ws->fmt_line);
                    break;
                }
                case IR_STORE: {
                    format_mem_addr_expr(ws, op, ws->fmt_addr, sizeof(ws->fmt_addr));
                    format_nxir_val(ws, &op->src1, ws->fmt_b, sizeof(ws->fmt_b));
                    ksnprintf(ws->fmt_line, sizeof(ws->fmt_line),
                              "  store%u(%s, %s)",
                              (unsigned)(op->mem_bits ? op->mem_bits : 64U),
                              ws->fmt_addr,
                              ws->fmt_b);
                    push_out_line(out_lines, max_lines, &line_cnt, op->addr,
                                  op->is_patched ? COLOR_NEON_MAGENTA : COLOR_FG_PRIMARY,
                                  ws->fmt_line);
                    break;
                }
                case IR_FLAGS_RES: {
                    format_ssa_id(ws, op->dst_ssa, ws->fmt_a, sizeof(ws->fmt_a));
                    format_nxir_val(ws, &op->src1, ws->fmt_b, sizeof(ws->fmt_b));
                    ksnprintf(ws->fmt_line, sizeof(ws->fmt_line),
                              "  %s = flags(%s)", ws->fmt_a, ws->fmt_b);
                    append_use_tag(ws->fmt_line, sizeof(ws->fmt_line), ucnt, false);
                    push_out_line(out_lines, max_lines, &line_cnt, op->addr, def_col, ws->fmt_line);
                    break;
                }
                case IR_CMP: {
                    format_ssa_id(ws, op->dst_ssa, ws->fmt_a, sizeof(ws->fmt_a));
                    if (op->lhs_is_mem) format_mem_load_call(ws, op, ws->fmt_b, sizeof(ws->fmt_b));
                    else                format_nxir_val(ws, &op->src1, ws->fmt_b, sizeof(ws->fmt_b));

                    if (op->rhs_is_mem) format_mem_load_call(ws, op, ws->fmt_c, sizeof(ws->fmt_c));
                    else                format_nxir_val(ws, &op->src2, ws->fmt_c, sizeof(ws->fmt_c));

                    ksnprintf(ws->fmt_line, sizeof(ws->fmt_line),
                              "  %s = %s(%s, %s)",
                              ws->fmt_a,
                              (op->op_str[0] != '\0') ? op->op_str : "cmp",
                              ws->fmt_b,
                              ws->fmt_c);
                    append_use_tag(ws->fmt_line, sizeof(ws->fmt_line), ucnt, false);
                    push_out_line(out_lines, max_lines, &line_cnt, op->addr, def_col, ws->fmt_line);
                    break;
                }
                case IR_TEST: {
                    format_ssa_id(ws, op->dst_ssa, ws->fmt_a, sizeof(ws->fmt_a));
                    if (op->lhs_is_mem) format_mem_load_call(ws, op, ws->fmt_b, sizeof(ws->fmt_b));
                    else                format_nxir_val(ws, &op->src1, ws->fmt_b, sizeof(ws->fmt_b));

                    if (op->src2.kind != VAL_NONE) {
                        format_nxir_val(ws, &op->src2, ws->fmt_c, sizeof(ws->fmt_c));
                        ksnprintf(ws->fmt_line, sizeof(ws->fmt_line),
                                  "  %s = test(%s, %s)", ws->fmt_a, ws->fmt_b, ws->fmt_c);
                    } else {
                        ksnprintf(ws->fmt_line, sizeof(ws->fmt_line),
                                  "  %s = test(%s)", ws->fmt_a, ws->fmt_b);
                    }
                    append_use_tag(ws->fmt_line, sizeof(ws->fmt_line), ucnt, false);
                    push_out_line(out_lines, max_lines, &line_cnt, op->addr, def_col, ws->fmt_line);
                    break;
                }
                case IR_SETCC: {
                    format_ssa_id(ws, op->dst_ssa, ws->fmt_a, sizeof(ws->fmt_a));
                    format_nxir_val(ws, &op->src1, ws->fmt_b, sizeof(ws->fmt_b));
                    ksnprintf(ws->fmt_line, sizeof(ws->fmt_line),
                              "  %s = %s(%s)", ws->fmt_a, op->op_str, ws->fmt_b);
                    append_use_tag(ws->fmt_line, sizeof(ws->fmt_line), ucnt, false);
                    push_out_line(out_lines, max_lines, &line_cnt, op->addr, def_col, ws->fmt_line);
                    break;
                }
                case IR_CMOV: {
                    format_ssa_id(ws, op->dst_ssa, ws->fmt_a, sizeof(ws->fmt_a));
                    format_nxir_val(ws, &op->src1, ws->fmt_b, sizeof(ws->fmt_b));
                    format_nxir_val(ws, &op->src2, ws->fmt_c, sizeof(ws->fmt_c));
                    format_nxir_val(ws, &op->src3, ws->fmt_addr, sizeof(ws->fmt_addr));
                    ksnprintf(ws->fmt_line, sizeof(ws->fmt_line),
                              "  %s = %s(%s, %s, %s)",
                              ws->fmt_a, op->op_str, ws->fmt_b, ws->fmt_c, ws->fmt_addr);
                    append_use_tag(ws->fmt_line, sizeof(ws->fmt_line), ucnt, false);
                    push_out_line(out_lines, max_lines, &line_cnt, op->addr, def_col, ws->fmt_line);
                    break;
                }
                case IR_BR_COND: {
                    char t_lbl[20], f_lbl[20];
                    if (op->target_bb_true >= 0) {
                        ksnprintf(t_lbl, sizeof(t_lbl), "BB%d", (int)op->target_bb_true);
                    } else if (op->target_abs_addr != 0ULL) {
                        ksnprintf(t_lbl, sizeof(t_lbl), "0x%llx", (unsigned long long)op->target_abs_addr);
                    } else {
                        copy_trunc(t_lbl, sizeof(t_lbl), "BB?");
                    }

                    if (op->target_bb_false >= 0) {
                        ksnprintf(f_lbl, sizeof(f_lbl), "BB%d", (int)op->target_bb_false);
                    } else {
                        copy_trunc(f_lbl, sizeof(f_lbl), "exit");
                    }

                    if (op->br_uses_flags) {
                        format_nxir_val(ws, &op->src1, ws->fmt_a, sizeof(ws->fmt_a));
                        ksnprintf(ws->fmt_line, sizeof(ws->fmt_line),
                                  "  if (%s(%s)) goto %s else goto %s",
                                  op->op_str, ws->fmt_a, t_lbl, f_lbl);
                    } else if (kstrcmp(op->op_str, "tbz") == 0 || kstrcmp(op->op_str, "tbnz") == 0) {
                        format_nxir_val(ws, &op->src1, ws->fmt_a, sizeof(ws->fmt_a));
                        format_nxir_val(ws, &op->src2, ws->fmt_b, sizeof(ws->fmt_b));
                        ksnprintf(ws->fmt_line, sizeof(ws->fmt_line),
                                  "  if (%s(%s, %s)) goto %s else goto %s",
                                  op->op_str, ws->fmt_a, ws->fmt_b, t_lbl, f_lbl);
                    } else {
                        format_nxir_val(ws, &op->src1, ws->fmt_a, sizeof(ws->fmt_a));
                        format_nxir_val(ws, &op->src2, ws->fmt_b, sizeof(ws->fmt_b));
                        ksnprintf(ws->fmt_line, sizeof(ws->fmt_line),
                                  "  if (%s %s %s) goto %s else goto %s",
                                  ws->fmt_a, op->op_str, ws->fmt_b, t_lbl, f_lbl);
                    }
                    push_out_line(out_lines, max_lines, &line_cnt, op->addr,
                                  op->is_patched ? COLOR_NEON_MAGENTA : COLOR_NEON_AMBER,
                                  ws->fmt_line);
                    break;
                }
                case IR_JMP: {
                    if (op->target_bb_true >= 0) {
                        ksnprintf(ws->fmt_line, sizeof(ws->fmt_line),
                                  "  goto BB%d", (int)op->target_bb_true);
                    } else if (op->target_abs_addr != 0ULL) {
                        resolve_call_target_name(op->target_abs_addr, ws->fmt_a, sizeof(ws->fmt_a));
                        ksnprintf(ws->fmt_line, sizeof(ws->fmt_line),
                                  "  goto %s", ws->fmt_a);
                    } else {
                        format_nxir_val(ws, &op->src1, ws->fmt_a, sizeof(ws->fmt_a));
                        ksnprintf(ws->fmt_line, sizeof(ws->fmt_line),
                                  "  goto *%s", ws->fmt_a);
                    }
                    push_out_line(out_lines, max_lines, &line_cnt, op->addr,
                                  op->is_patched ? COLOR_NEON_MAGENTA : COLOR_NEON_AMBER,
                                  ws->fmt_line);
                    break;
                }
                case IR_CALL: {
                    format_ssa_id(ws, op->dst_ssa, ws->fmt_a, sizeof(ws->fmt_a));
                    if (op->call_is_direct) {
                        copy_trunc(ws->fmt_b, sizeof(ws->fmt_b), op->sym_str);
                    } else {
                        char t_s[32];
                        format_nxir_val(ws, &op->src1, t_s, sizeof(t_s));
                        ksnprintf(ws->fmt_b, sizeof(ws->fmt_b), "*%s", t_s);
                    }

                    ws->fmt_c[0] = '\0';
                    for (uint8_t a = 0; a < op->call_argc; a++) {
                        char av[28];
                        format_nxir_val(ws, &op->call_args[a], av, sizeof(av));
                        char piece[32];
                        ksnprintf(piece, sizeof(piece), "%s%s", (a > 0) ? ", " : "", av);
                        if (kstrlen(ws->fmt_c) + kstrlen(piece) + 1 < sizeof(ws->fmt_c)) {
                            kstrcat(ws->fmt_c, piece);
                        } else {
                            if (kstrlen(ws->fmt_c) + 4 < sizeof(ws->fmt_c)) kstrcat(ws->fmt_c, "..");
                            break;
                        }
                    }

                    ksnprintf(ws->fmt_line, sizeof(ws->fmt_line),
                              "  %s = call %s(%s)", ws->fmt_a, ws->fmt_b, ws->fmt_c);
                    append_use_tag(ws->fmt_line, sizeof(ws->fmt_line), ucnt, false);
                    push_out_line(out_lines, max_lines, &line_cnt, op->addr,
                                  op->is_patched ? COLOR_NEON_MAGENTA : COLOR_NEON_AMBER,
                                  ws->fmt_line);
                    break;
                }
                case IR_SYSCALL: {
                    format_ssa_id(ws, op->dst_ssa, ws->fmt_a, sizeof(ws->fmt_a));
                    ws->fmt_c[0] = '\0';
                    for (uint8_t a = 0; a < op->call_argc; a++) {
                        char av[24];
                        format_nxir_val(ws, &op->call_args[a], av, sizeof(av));
                        char piece[28];
                        ksnprintf(piece, sizeof(piece), "%s%s", (a > 0) ? ", " : "", av);
                        if (kstrlen(ws->fmt_c) + kstrlen(piece) + 1 < sizeof(ws->fmt_c)) {
                            kstrcat(ws->fmt_c, piece);
                        }
                    }
                    ksnprintf(ws->fmt_line, sizeof(ws->fmt_line),
                              "  %s = syscall(%s)", ws->fmt_a, ws->fmt_c);
                    append_use_tag(ws->fmt_line, sizeof(ws->fmt_line), ucnt, false);
                    push_out_line(out_lines, max_lines, &line_cnt, op->addr,
                                  op->is_patched ? COLOR_NEON_MAGENTA : COLOR_NEON_AMBER,
                                  ws->fmt_line);
                    break;
                }
                case IR_RET: {
                    format_nxir_val(ws, &op->src1, ws->fmt_a, sizeof(ws->fmt_a));
                    ksnprintf(ws->fmt_line, sizeof(ws->fmt_line), "  return %s", ws->fmt_a);
                    push_out_line(out_lines, max_lines, &line_cnt, op->addr,
                                  op->is_patched ? COLOR_NEON_MAGENTA : COLOR_NEON_AMBER,
                                  ws->fmt_line);
                    break;
                }
                case IR_TRAP: {
                    if (op->dst_ssa != 0) {
                        format_ssa_id(ws, op->dst_ssa, ws->fmt_a, sizeof(ws->fmt_a));
                        ksnprintf(ws->fmt_line, sizeof(ws->fmt_line),
                                  "  %s = %s", ws->fmt_a, op->sym_str);
                        append_use_tag(ws->fmt_line, sizeof(ws->fmt_line), ucnt, false);
                    } else {
                        ksnprintf(ws->fmt_line, sizeof(ws->fmt_line), "  trap(%s)", op->sym_str);
                    }
                    push_out_line(out_lines, max_lines, &line_cnt, op->addr,
                                  op->is_patched ? COLOR_NEON_MAGENTA : COLOR_FG_DIM,
                                  ws->fmt_line);
                    break;
                }
                default:
                    break;
            }
        }
    }

    return line_cnt;
}

void resolve_function_identity(ssa_workspace_t *ws, uint64_t query_addr) {
    ws->func_start  = 0;
    ws->func_end    = 0;
    ws->func_name[0] = '\0';

    for (int i = 0; i < g_target.function_count; i++) {
        const re_function_t *fn = &g_target.functions[i];
        if (query_addr == fn->start_addr ||
            (query_addr > fn->start_addr && query_addr < fn->end_addr)) {
            ws->func_start = fn->start_addr;
            ws->func_end   = fn->end_addr;
            copy_trunc(ws->func_name, sizeof(ws->func_name), fn->name);
            break;
        }
    }

    if (ws->func_start == 0) {
        const re_section_t *qsec = re_section_for_vaddr(query_addr);
        int best_sym = -1;
        for (int i = 0; i < g_target.symbol_count; i++) {
            const re_symbol_t *s = &g_target.symbols[i];
            if (s->vaddr <= query_addr && s->name[0] != '\0' &&
                s->name[0] != '.' && s->name[0] != '$') {
                if (qsec == nullptr || re_section_for_vaddr(s->vaddr) == qsec) {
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
                ws->func_start = s->vaddr;
                if (s->size > 0 && s->vaddr + s->size <= ws->exec_end) {
                    ws->func_end = s->vaddr + s->size;
                }
                copy_trunc(ws->func_name, sizeof(ws->func_name), s->name);
            }
        }
    }

    if (ws->func_start == 0) {
        ws->func_start = query_addr;
    }

    if (ws->func_name[0] == '\0' || ws->func_name[0] == '$') {
        bool dummy_fn = false;
        if (!resolve_exact_symbol(ws->func_start, ws->func_name, sizeof(ws->func_name), &dummy_fn)) {
            ksnprintf(ws->func_name, sizeof(ws->func_name),
                      "sub_%llx", (unsigned long long)ws->func_start);
        }
    }
}

void build_fallback_adhoc_block(ssa_workspace_t *ws) {
    uint64_t pc  = ws->func_start;
    uint64_t lim = ws->exec_end;
    for (int i = 0; i < g_target.function_count; i++) {
        if (g_target.functions[i].start_addr > ws->func_start &&
            g_target.functions[i].start_addr < lim) {
            lim = g_target.functions[i].start_addr;
            break;
        }
    }

    uint32_t cnt = 0;
    uint64_t last_end = pc;
    while (pc < lim && cnt < 32U) {
        nexus_insn_t ins;
        int len = re_disasm_one(pc, &ins);
        if (len <= 0 || pc + (uint64_t)len > lim) break;
        cnt++;
        last_end = pc + (uint64_t)len;
        if (ins.is_ret) break;
        pc += (uint64_t)len;
    }
    if (cnt > 0) {
        ws->num_blocks            = 1;
        ws->blocks[0].start_addr  = ws->func_start;
        ws->blocks[0].end_addr    = last_end;
        ws->blocks[0].insn_count  = cnt;
        ws->blocks[0].out_true    = 0;
        ws->blocks[0].out_false   = 0;
    }
}

bool resolve_sym_or_addr_arg(const char *sym_or_addr, uint64_t *out_vaddr) {
    if (!sym_or_addr) {
        *out_vaddr = (g_ui.disasm_cursor != 0ULL) ? g_ui.disasm_cursor : g_target.entry_vaddr;
        return (*out_vaddr != 0ULL);
    }

    char tok[64];
    copy_trunc(tok, sizeof(tok), sym_or_addr);
    trim_inplace(tok);

    if (tok[0] == '\0' || kstrcmp(tok, ".") == 0 || kstrcmp(tok, "$") == 0) {
        *out_vaddr = (g_ui.disasm_cursor != 0ULL) ? g_ui.disasm_cursor : g_target.entry_vaddr;
        return (*out_vaddr != 0ULL);
    }

    if (re_find_symbol(tok, out_vaddr)) {
        return true;
    }

    for (int i = 0; i < g_target.function_count; i++) {
        if (kstrcmp(g_target.functions[i].name, tok) == 0 ||
            kstrcasecmp(g_target.functions[i].name, tok) == 0) {
            *out_vaddr = g_target.functions[i].start_addr;
            return true;
        }
    }

    const char *endp = nullptr;
    uint64_t val = kstrtoull(tok, &endp, 0);
    if (endp && *endp == '\0' && endp != tok && val != 0ULL) {
        *out_vaddr = val;
        return true;
    }

    val = kstrtoull(tok, &endp, 16);
    if (endp && *endp == '\0' && endp != tok && val != 0ULL) {
        *out_vaddr = val;
        return true;
    }

    return false;
}

const char *ansi_for_ssa_color(uint32_t argb) {
    switch (argb) {
        case COLOR_NEON_CYAN:    return "\x1b[96m";
        case COLOR_NEON_PURPLE:  return "\x1b[95m";
        case COLOR_NEON_GREEN:   return "\x1b[92m";
        case COLOR_NEON_AMBER:   return "\x1b[93m";
        case COLOR_NEON_MAGENTA: return "\x1b[95m";
        case COLOR_FG_DIM:       return "\x1b[90m";
        default:                 return "\x1b[97m";
    }
}

} // namespace

// ============================================================================
// Public NXIR Medium-Level SSA Microcode & Optimizer API
// ============================================================================

EXTERN_C_BEGIN

int re_lift_function_ssa(uint64_t func_or_cursor_addr,
                         int opt_level,
                         re_ssa_line_t *out_lines,
                         int max_lines,
                         char *out_header,
                         size_t hdr_size,
                         re_ssa_stats_t *out_stats) {
    if (out_header && hdr_size > 0) {
        out_header[0] = '\0';
    }
    if (out_stats) {
        kmemset(out_stats, 0, sizeof(*out_stats));
    }
    if (!g_target.loaded) {
        return 0;
    }

    uint64_t query_addr = (func_or_cursor_addr != 0ULL) ? func_or_cursor_addr : g_target.entry_vaddr;
    uint64_t exec_start = 0, exec_end = 0;
    if (!get_exec_range_for_addr(query_addr, &exec_start, &exec_end)) {
        if (!get_exec_range_for_addr(g_target.entry_vaddr, &exec_start, &exec_end)) {
            return 0;
        }
        query_addr = g_target.entry_vaddr;
    }

    ssa_workspace_t *ws = (ssa_workspace_t *)kzalloc(sizeof(ssa_workspace_t));
    if (!ws) {
        return 0;
    }

    ws->isa        = detect_target_isa();
    ws->exec_start = exec_start;
    ws->exec_end   = exec_end;

    // 1. Resolve containing function (or ad-hoc window around cursor) & build basic-block CFG
    resolve_function_identity(ws, query_addr);
    ws->num_blocks = re_build_function_cfg(ws->func_start, ws->blocks, SSA_MAX_BLOCKS);
    if (ws->num_blocks <= 0) {
        build_fallback_adhoc_block(ws);
    }
    if (ws->num_blocks <= 0) {
        kfree(ws);
        return 0;
    }

    // 2. Compute CFG predecessors & RPO order, decode instructions, and lift to canonical NXIR
    compute_cfg_edges_and_rpo(ws);
    decode_all_cfg_blocks(ws);
    if (ws->num_insns <= 0) {
        kfree(ws);
        return 0;
    }
    lift_all_blocks_pre_ssa(ws);

    // 3. Pruned SSA PHI Synthesis & Monotonic SSA Versioning (`reg#0` entry -> `reg#1`, `reg#2`...)
    compute_pruned_phi_placement(ws);
    build_ssa_and_wire_phis(ws);

    uint32_t phi_total = 0;
    uint32_t raw_total = 0;
    for (int b = 0; b < ws->num_blocks; b++) {
        phi_total += (uint32_t)ws->blk_phi_cnt[b];
        raw_total += (uint32_t)ws->blk_phi_cnt[b];
        for (uint16_t idx = ws->blk_body_start[b]; idx < ws->blk_body_end[b]; idx++) {
            if (!ws->ops[idx].eliminated) {
                raw_total++;
            }
        }
    }

    // 4. Optimization Passes (`opt_level >= 2`: Pass A Const-Prop/Fold + Pass B DSE)
    uint32_t folded_consts   = 0;
    uint32_t dead_eliminated = 0;
    if (opt_level >= 2) {
        folded_consts   = run_pass_a_const_prop_and_fold(ws);
        dead_eliminated = run_pass_b_dead_store_elim(ws);
    } else {
        recompute_ssa_use_counts(ws);
    }

    uint32_t opt_total = 0;
    for (int b = 0; b < ws->num_blocks; b++) {
        for (uint8_t k = 0; k < ws->blk_phi_cnt[b]; k++) {
            if (!ws->ops[ws->blk_phis[b][k]].eliminated) opt_total++;
        }
        for (uint16_t idx = ws->blk_body_start[b]; idx < ws->blk_body_end[b]; idx++) {
            if (!ws->ops[idx].eliminated) opt_total++;
        }
    }

    // 5. Populate Telemetry & Summary Header
    if (out_stats) {
        out_stats->block_count     = (uint32_t)ws->num_blocks;
        out_stats->raw_ir_ops      = raw_total;
        out_stats->opt_ir_ops      = opt_total;
        out_stats->phi_count       = phi_total;
        out_stats->folded_consts   = folded_consts;
        out_stats->dead_eliminated = dead_eliminated;
    }

    if (out_header && hdr_size > 0) {
        if (opt_level >= 2) {
            ksnprintf(out_header, hdr_size,
                      "fn %s [NXIR-SSA O%d: %u BBs | %u->%u ops | %u phi | %u DSE]",
                      ws->func_name,
                      opt_level,
                      (unsigned)ws->num_blocks,
                      (unsigned)raw_total,
                      (unsigned)opt_total,
                      (unsigned)phi_total,
                      (unsigned)dead_eliminated);
        } else {
            ksnprintf(out_header, hdr_size,
                      "fn %s [NXIR-SSA O%d: %u BBs | %u ops | %u phi | raw]",
                      ws->func_name,
                      opt_level,
                      (unsigned)ws->num_blocks,
                      (unsigned)raw_total,
                      (unsigned)phi_total);
        }
    }

    // 6. Emit Syntax-Colored SSA Microcode Lines
    int emitted = emit_formatted_ssa_lines(ws, opt_level, out_lines, max_lines);
    kfree(ws);
    return emitted;
}

void re_print_function_ssa(const char *sym_or_addr, int opt_level) {
    if (!g_target.loaded) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[!] NXIR-SSA: No target binary loaded. Use 'open <path>' first.\n");
        return;
    }

    uint64_t target_addr = 0ULL;
    if (!resolve_sym_or_addr_arg(sym_or_addr, &target_addr)) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[!] NXIR-SSA: Invalid function symbol or address: %s\n",
                      sym_or_addr ? sym_or_addr : "<null>");
        return;
    }

    ssa_print_buf_t *pbuf = (ssa_print_buf_t *)kzalloc(sizeof(ssa_print_buf_t));
    if (!pbuf) {
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[!] NXIR-SSA: Out of kernel heap memory allocating SSA buffer.\n");
        return;
    }

    int eff_opt  = (opt_level < 0) ? 0 : opt_level;
    int line_cnt = re_lift_function_ssa(target_addr,
                                        eff_opt,
                                        pbuf->lines,
                                        SSA_MAX_VIEW_LINES,
                                        pbuf->header,
                                        sizeof(pbuf->header),
                                        &pbuf->stats);
    if (line_cnt <= 0) {
        kfree(pbuf);
        kprintf_color(COLOR_NEON_RED, "\x1b[91m",
                      "[!] NXIR-SSA: Could not lift executable function @ 0x%08llx\n",
                      (unsigned long long)target_addr);
        return;
    }

    // Synchronize 1280x800 Graphical HUD Pane 1 to NXIR SSA Microcode View
    g_ui.disasm_cursor        = target_addr;
    g_ui.left_pane_mode       = 1;
    g_ui.left_pane_decompiler = false;
    g_ui.dirty                = true;

    ssa_isa_t isa = detect_target_isa();

    kprintf_color(COLOR_NEON_CYAN, "\x1b[96m",
                  "=== NXIR v6.0 // MEDIUM-LEVEL SSA MICROCODE & OPTIMIZER (O%d | %s) ===\n",
                  eff_opt, isa_short_tag(isa));
    if (pbuf->header[0] != '\0') {
        kprintf_color(COLOR_NEON_AMBER, "\x1b[93m",
                      "// %s\n", pbuf->header);
    }

    kprintf_color(COLOR_NEON_GREEN, "\x1b[92m",
                  "  Basic Blocks             : %u\n"
                  "  Raw IR Ops               : %u\n"
                  "  Optimized SSA Ops        : %u\n"
                  "  PHI Nodes Inserted       : %u\n"
                  "  Constants Folded         : %u\n"
                  "  Dead Defs/Flags Eliminated: %u\n",
                  (unsigned)pbuf->stats.block_count,
                  (unsigned)pbuf->stats.raw_ir_ops,
                  (unsigned)pbuf->stats.opt_ir_ops,
                  (unsigned)pbuf->stats.phi_count,
                  (unsigned)pbuf->stats.folded_consts,
                  (unsigned)pbuf->stats.dead_eliminated);

    kprintf_color(COLOR_FG_DIM, "\x1b[90m",
                  " LN   ADDRESS   | NXIR STATIC SINGLE ASSIGNMENT (SSA) MICROCODE\n");
    kprintf_color(COLOR_FG_DIM, "\x1b[90m",
                  "----------------+---------------------------------------------------------------\n");

    for (int i = 0; i < line_cnt; i++) {
        const re_ssa_line_t &sl = pbuf->lines[i];
        const bool is_rip = (sl.addr != 0ULL && g_sandbox.regs.rip != 0ULL &&
                             sl.addr == g_sandbox.regs.rip);

        char addr_col[12];
        if (sl.addr != 0ULL) {
            ksnprintf(addr_col, sizeof(addr_col), "%08llx",
                      (unsigned long long)(sl.addr & 0xFFFFFFFFULL));
        } else {
            kstrcpy(addr_col, "        ");
        }

        uint32_t fg = is_rip ? COLOR_NEON_GREEN : ((sl.color != 0U) ? sl.color : COLOR_FG_PRIMARY);
        const char *ansi = ansi_for_ssa_color(fg);
        kprintf_color(fg, ansi,
                      " %02d %c %s | %s\n",
                      i + 1,
                      is_rip ? '>' : ' ',
                      addr_col,
                      sl.text);
    }

    kfree(pbuf);
}

EXTERN_C_END
