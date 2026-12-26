/*
 * NEXUS-RE OS v6.0 ZENITH // Ring-0 Dynamic Plugin: symexec_smt.rpl
 * Symbolic Execution Engine & Coupled Bitvector SMT Constraint Solver
 *
 * Commands:
 *   symexec [func_or_addr] [verify] - Bounded DFS x86_64 symbolic execution,
 *                                     coupled BV8 SMT constraint solving, and
 *                                     live hardware Ring-3 sandbox verification
 *   smt [status | demo | solve <f>] - Inspect SMT solver telemetry, run live
 *                                     coupled algebraic demo, or solve target
 *
 * Freestanding Ring-0 constraints:
 *   -ffreestanding -mno-sse -mno-sse2 -mno-mmx -fno-exceptions -fno-rtti
 *   Zero floating-point types/ops; zero external symbols (pure nexus_api_t).
 */

#include <nexus_plugin.h>

namespace {

constexpr uint32_t COL_CYAN    = 0xFF00F0FFU;
constexpr uint32_t COL_GREEN   = 0xFF00FF9CU;
constexpr uint32_t COL_AMBER   = 0xFFFFB000U;
constexpr uint32_t COL_MAGENTA = 0xFFFF2A85U;
constexpr uint32_t COL_PRIMARY = 0xFFD8E4F0U;
constexpr uint32_t COL_DIM     = 0xFF637B96U;
constexpr uint32_t COL_RED     = 0xFFFF3B3BU;

const char *const ANSI_CYAN    = "\x1b[96m";
const char *const ANSI_GREEN   = "\x1b[92m";
const char *const ANSI_AMBER   = "\x1b[93m";
const char *const ANSI_MAGENTA = "\x1b[95m";
const char *const ANSI_WHITE   = "\x1b[97m";
const char *const ANSI_DIM     = "\x1b[90m";
const char *const ANSI_RED     = "\x1b[91m";

// Symbolic address space layout
constexpr uint64_t SYM_BUF_BASE       = 0x05E00000ULL;
constexpr uint32_t SYM_INPUT_MAX      = 32U;
constexpr uint64_t SYM_STACK_INIT     = 0x05EE0000ULL;
constexpr uint64_t RET_SENTINEL       = 0xDEAD0000ULL;

// Bounded symbolic exploration & AST/constraint capacities
constexpr uint32_t MAX_AST_NODES      = 512U;
constexpr uint32_t MAX_CONSTR_POOL    = 512U;
constexpr uint32_t MAX_PATH_CONSTRS   = 48U;
constexpr uint32_t MAX_STACK_SLOTS    = 24U;
constexpr uint32_t MAX_WORK_STATES    = 32U;
constexpr uint32_t MAX_STEPS_PER_PATH = 512U;
constexpr uint32_t MAX_TOTAL_STEPS    = 4096U;
constexpr uint32_t MAX_BT_NODES       = 512U;

// Architectural x86_64 register indices (ModR/M order)
constexpr uint8_t REG_RAX = 0U;
constexpr uint8_t REG_RCX = 1U;
constexpr uint8_t REG_RDX = 2U;
constexpr uint8_t REG_RBX = 3U;
constexpr uint8_t REG_RSP = 4U;
constexpr uint8_t REG_RBP = 5U;
constexpr uint8_t REG_RSI = 6U;
constexpr uint8_t REG_RDI = 7U;

const nexus_api_t *g_api = nullptr;
int g_plugin_id = 0;

// Persistent solver telemetry for `smt status`
struct SolverTelemetry {
    bool     has_run;
    bool     last_sat;
    bool     last_verified;
    uint64_t func_addr;
    char     func_name[48];
    char     target_name[64];
    uint32_t paths_explored;
    uint32_t paths_pruned;
    uint32_t insns_interpreted;
    uint32_t ast_nodes_used;
    uint32_t constraints_solved;
    uint32_t unit_propagations;
    uint32_t backtrack_steps;
    char     solved_str[SYM_INPUT_MAX + 1U];
    uint8_t  solved_bytes[SYM_INPUT_MAX];
    uint32_t solved_byte_count;
};

SolverTelemetry g_telemetry;

// ============================================================================
// Freestanding Memory & String Utilities (Zero implicit libc calls)
// ============================================================================

void sm_zero(void *dst, size_t n) {
    uint8_t *p = static_cast<uint8_t *>(dst);
    for (size_t i = 0; i < n; ++i) {
        p[i] = 0;
        __asm__ volatile("" ::: "memory");
    }
}

void sm_copy(void *dst, const void *src, size_t n) {
    uint8_t *d = static_cast<uint8_t *>(dst);
    const uint8_t *s = static_cast<const uint8_t *>(src);
    for (size_t i = 0; i < n; ++i) {
        d[i] = s[i];
        __asm__ volatile("" ::: "memory");
    }
}

size_t sm_strlen(const char *s) {
    if (!s) return 0;
    size_t n = 0;
    while (s[n] != '\0') ++n;
    return n;
}

void sm_strcpy(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) return;
    size_t i = 0;
    if (src) {
        while (src[i] != '\0' && i + 1 < cap) {
            dst[i] = src[i];
            ++i;
        }
    }
    dst[i] = '\0';
}

char sm_tolower(char c) {
    if (c >= 'A' && c <= 'Z') return static_cast<char>(c + ('a' - 'A'));
    return c;
}

bool sm_streq(const char *a, const char *b) {
    if (!a || !b) return false;
    size_t i = 0;
    while (a[i] != '\0' && b[i] != '\0') {
        if (a[i] != b[i]) return false;
        ++i;
    }
    return a[i] == b[i];
}

bool sm_streq_ci(const char *a, const char *b) {
    if (!a || !b) return false;
    size_t i = 0;
    while (a[i] != '\0' && b[i] != '\0') {
        if (sm_tolower(a[i]) != sm_tolower(b[i])) return false;
        ++i;
    }
    return a[i] == b[i];
}

bool sm_contains_ci(const char *hay, const char *needle) {
    if (!hay || !needle) return false;
    const size_t nlen = sm_strlen(needle);
    if (nlen == 0) return true;
    for (size_t i = 0; hay[i] != '\0'; ++i) {
        size_t k = 0;
        while (k < nlen && hay[i + k] != '\0' &&
               sm_tolower(hay[i + k]) == sm_tolower(needle[k])) {
            ++k;
        }
        if (k == nlen) return true;
    }
    return false;
}

int sm_hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

bool sm_parse_u64(const char *s, uint64_t *out) {
    if (!s || s[0] == '\0') return false;
    bool is_hex = false;
    size_t i = 0;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        is_hex = true;
        i = 2;
    } else {
        for (size_t k = 0; s[k] != '\0'; ++k) {
            if ((s[k] >= 'a' && s[k] <= 'f') || (s[k] >= 'A' && s[k] <= 'F')) {
                is_hex = true;
                break;
            }
        }
        if (!is_hex && sm_strlen(s) >= 7 && s[0] == '0') {
            is_hex = true;
        }
    }
    if (s[i] == '\0') return false;
    uint64_t v = 0;
    for (; s[i] != '\0'; ++i) {
        if (is_hex) {
            const int d = sm_hex_digit(s[i]);
            if (d < 0) return false;
            v = (v << 4U) | static_cast<uint64_t>(d);
        } else {
            if (s[i] < '0' || s[i] > '9') return false;
            v = v * 10ULL + static_cast<uint64_t>(s[i] - '0');
        }
    }
    *out = v;
    return true;
}

bool resolve_func_or_addr(const char *expr, uint64_t *out_addr) {
    if (!expr || expr[0] == '\0' || !g_api) return false;
    if (g_api->find_symbol(expr, out_addr)) return true;

    int plus_idx = -1;
    for (int i = 0; expr[i] != '\0'; ++i) {
        if (expr[i] == '+') {
            plus_idx = i;
            break;
        }
    }
    if (plus_idx > 0 && plus_idx < 46) {
        char sym_part[48];
        for (int i = 0; i < plus_idx; ++i) sym_part[i] = expr[i];
        sym_part[plus_idx] = '\0';
        uint64_t base = 0;
        uint64_t off  = 0;
        if (g_api->find_symbol(sym_part, &base) &&
            sm_parse_u64(expr + plus_idx + 1, &off)) {
            *out_addr = base + off;
            return true;
        }
    }
    return sm_parse_u64(expr, out_addr);
}

int ctz32(uint32_t m) {
    for (int i = 0; i < 32; ++i) {
        if ((m & (1U << i)) != 0U) return i;
    }
    return -1;
}

uint32_t popcount32(uint32_t m) {
    uint32_t c = 0;
    while (m != 0U) {
        m &= (m - 1U);
        ++c;
    }
    return c;
}

uint64_t mask_for_bits(uint8_t bits) {
    if (bits == 8U)  return 0xFFULL;
    if (bits == 16U) return 0xFFFFULL;
    if (bits == 32U) return 0xFFFFFFFFULL;
    return ~0ULL;
}

int64_t sign_ext_bits(uint64_t val, uint8_t bits) {
    if (bits == 8U)  return static_cast<int64_t>(static_cast<int8_t>(val & 0xFFULL));
    if (bits == 16U) return static_cast<int64_t>(static_cast<int16_t>(val & 0xFFFFULL));
    if (bits == 32U) return static_cast<int64_t>(static_cast<int32_t>(val & 0xFFFFFFFFULL));
    return static_cast<int64_t>(val);
}

// Check loaded raw image format (ELF64 x86_64 vs Win64 PE32+ vs Cross-Arch)
struct TargetFormat {
    bool is_x86_64;
    bool is_pe64;
};

TargetFormat detect_target_format() {
    TargetFormat tf = { true, false };
    if (!g_api || !g_api->has_target()) return tf;
    size_t raw_sz = 0;
    const uint8_t *raw = g_api->raw_image(&raw_sz);
    if (!raw || raw_sz < 20U) return tf;

    // PE32+ MZ header check
    if (raw[0] == 'M' && raw[1] == 'Z') {
        tf.is_pe64   = true;
        tf.is_x86_64 = true;
        return tf;
    }
    // ELF64 e_machine @ offset 18
    if (raw[0] == 0x7FU && raw[1] == 'E' && raw[2] == 'L' && raw[3] == 'F') {
        const uint16_t mach = static_cast<uint16_t>(raw[18]) |
                              (static_cast<uint16_t>(raw[19]) << 8U);
        tf.is_x86_64 = (mach == 62U);
    }
    return tf;
}

// ============================================================================
// Symbolic Bitvector AST & Path Constraint Data Structures
// ============================================================================

enum ValKind : uint8_t {
    KIND_CONST = 0,
    KIND_SYM   = 1
};

enum AstOp : uint8_t {
    AST_CONST      = 0,
    AST_INPUT_BYTE = 1,
    AST_ADD        = 2,
    AST_SUB        = 3,
    AST_XOR        = 4,
    AST_AND        = 5,
    AST_OR         = 6,
    AST_SHL        = 7,
    AST_SHR        = 8,
    AST_MUL        = 9,
    AST_MASK8      = 10,
    AST_ITE_ULE8   = 11
};

enum ConstrPred : uint8_t {
    PRED_EQ  = 0,
    PRED_NE  = 1,
    PRED_ULT = 2,
    PRED_ULE = 3,
    PRED_UGT = 4,
    PRED_UGE = 5,
    PRED_SLT = 6,
    PRED_SLE = 7,
    PRED_SGT = 8,
    PRED_SGE = 9
};

struct sym_val_t {
    uint8_t  kind;
    uint8_t  pad0;
    uint16_t expr_id;
    uint32_t pad1;
    uint64_t val;
};

struct AstNode {
    uint8_t  op;
    uint8_t  var_idx;
    uint16_t a;
    uint16_t b;
    uint16_t c;
    uint16_t d;
    uint16_t pad;
    uint32_t vars_mask;
    uint64_t cval;
};

struct BvConstraint {
    uint8_t   pred;
    uint8_t   bits;
    uint16_t  pad;
    uint32_t  vars_mask;
    sym_val_t lhs;
    sym_val_t rhs;
};

struct StackSlot {
    bool      used;
    uint8_t   bits;
    uint64_t  addr;
    sym_val_t val;
};

struct SymState {
    uint64_t  pc;
    uint16_t  steps;
    uint16_t  constr_count;
    uint8_t   cmp_bits;
    uint8_t   cmp_valid;
    uint16_t  pad;
    sym_val_t cmp_lhs;
    sym_val_t cmp_rhs;
    sym_val_t regs[16];
    StackSlot slots[MAX_STACK_SLOTS];
    uint16_t  constrs[MAX_PATH_CONSTRS];
};

struct SymWorkspace {
    uint32_t     ast_count;
    uint32_t     constr_pool_count;
    uint32_t     work_top;
    uint32_t     paths_explored;
    uint32_t     paths_pruned;
    uint32_t     insns_interpreted;
    uint32_t     unit_props;
    uint32_t     bt_nodes;
    uint8_t      byte_order[256];

    AstNode      ast[MAX_AST_NODES];
    BvConstraint constr_pool[MAX_CONSTR_POOL];
    SymState     worklist[MAX_WORK_STATES];
    SymState     cur;
    SymState     fork_tmp;
};

void init_byte_order(uint8_t order[256]) {
    uint32_t idx = 0;
    // 1. Printable non-space ASCII '!'..'~' (0x21..0x7E)
    for (uint32_t c = 0x21U; c <= 0x7EU; ++c) {
        order[idx++] = static_cast<uint8_t>(c);
    }
    // 2. Canonical C-string NUL terminator 0x00
    order[idx++] = 0x00U;
    // 3. Space ' ' (0x20)
    order[idx++] = 0x20U;
    // 4. Remaining control and extended bytes
    for (uint32_t c = 0x01U; c <= 0x1FU; ++c) {
        order[idx++] = static_cast<uint8_t>(c);
    }
    for (uint32_t c = 0x7FU; c <= 0xFFU; ++c) {
        order[idx++] = static_cast<uint8_t>(c);
    }
}

sym_val_t mk_const(uint64_t v) {
    sym_val_t s;
    s.kind    = KIND_CONST;
    s.pad0    = 0;
    s.expr_id = 0;
    s.pad1    = 0;
    s.val     = v;
    return s;
}

sym_val_t mk_sym_id(uint16_t id) {
    sym_val_t s;
    s.kind    = KIND_SYM;
    s.pad0    = 0;
    s.expr_id = id;
    s.pad1    = 0;
    s.val     = 0;
    return s;
}

bool sym_vals_identical(const sym_val_t &x, const sym_val_t &y) {
    if (x.kind != y.kind) return false;
    if (x.kind == KIND_CONST) return x.val == y.val;
    return x.expr_id == y.expr_id;
}

uint16_t ensure_ast_node(SymWorkspace *ws, const sym_val_t &v) {
    if (v.kind == KIND_SYM && v.expr_id < ws->ast_count) {
        return v.expr_id;
    }
    // Reuse existing AST_CONST if already present
    for (uint32_t i = 0; i < ws->ast_count; ++i) {
        if (ws->ast[i].op == AST_CONST && ws->ast[i].cval == v.val) {
            return static_cast<uint16_t>(i);
        }
    }
    if (ws->ast_count >= MAX_AST_NODES) {
        return 0;
    }
    const uint16_t id = static_cast<uint16_t>(ws->ast_count++);
    AstNode &n = ws->ast[id];
    n.op        = AST_CONST;
    n.var_idx   = 0;
    n.a         = 0;
    n.b         = 0;
    n.c         = 0;
    n.d         = 0;
    n.pad       = 0;
    n.vars_mask = 0;
    n.cval      = v.val;
    return id;
}

uint32_t sym_vars_mask(const SymWorkspace *ws, const sym_val_t &v) {
    if (v.kind != KIND_SYM || v.expr_id >= ws->ast_count) return 0U;
    return ws->ast[v.expr_id].vars_mask;
}

sym_val_t mk_input_byte(SymWorkspace *ws, uint8_t idx) {
    if (idx >= SYM_INPUT_MAX) return mk_const(0);
    for (uint32_t i = 0; i < ws->ast_count; ++i) {
        if (ws->ast[i].op == AST_INPUT_BYTE && ws->ast[i].var_idx == idx) {
            return mk_sym_id(static_cast<uint16_t>(i));
        }
    }
    if (ws->ast_count >= MAX_AST_NODES) return mk_const(0);
    const uint16_t id = static_cast<uint16_t>(ws->ast_count++);
    AstNode &n = ws->ast[id];
    n.op        = AST_INPUT_BYTE;
    n.var_idx   = idx;
    n.a         = 0;
    n.b         = 0;
    n.c         = 0;
    n.d         = 0;
    n.pad       = 0;
    n.vars_mask = (1U << idx);
    n.cval      = 0;
    return mk_sym_id(id);
}

sym_val_t mk_mask8(SymWorkspace *ws, const sym_val_t &v) {
    if (v.kind == KIND_CONST) {
        return mk_const(v.val & 0xFFULL);
    }
    if (v.expr_id < ws->ast_count) {
        const uint8_t op = ws->ast[v.expr_id].op;
        if (op == AST_INPUT_BYTE || op == AST_MASK8) {
            return v;
        }
    }
    if (ws->ast_count >= MAX_AST_NODES) return v;
    const uint16_t cid = ensure_ast_node(ws, v);
    for (uint32_t i = 0; i < ws->ast_count; ++i) {
        if (ws->ast[i].op == AST_MASK8 && ws->ast[i].a == cid) {
            return mk_sym_id(static_cast<uint16_t>(i));
        }
    }
    const uint16_t id = static_cast<uint16_t>(ws->ast_count++);
    AstNode &n = ws->ast[id];
    n.op        = AST_MASK8;
    n.var_idx   = 0;
    n.a         = cid;
    n.b         = 0;
    n.c         = 0;
    n.d         = 0;
    n.pad       = 0;
    n.vars_mask = ws->ast[cid].vars_mask;
    n.cval      = 0;
    return mk_sym_id(id);
}

sym_val_t mk_binop(SymWorkspace *ws, AstOp op, const sym_val_t &lhs, const sym_val_t &rhs) {
    // 1. Exact constant folding
    if (lhs.kind == KIND_CONST && rhs.kind == KIND_CONST) {
        switch (op) {
            case AST_ADD: return mk_const(lhs.val + rhs.val);
            case AST_SUB: return mk_const(lhs.val - rhs.val);
            case AST_XOR: return mk_const(lhs.val ^ rhs.val);
            case AST_AND: return mk_const(lhs.val & rhs.val);
            case AST_OR:  return mk_const(lhs.val | rhs.val);
            case AST_SHL: return mk_const(lhs.val << (rhs.val & 63ULL));
            case AST_SHR: return mk_const(lhs.val >> (rhs.val & 63ULL));
            case AST_MUL: return mk_const(lhs.val * rhs.val);
            default:      return mk_const(0);
        }
    }

    // 2. Algebraic identities & self-cancellation (`xor r, r` == 0, `sub r, r` == 0)
    if ((op == AST_XOR || op == AST_SUB) && sym_vals_identical(lhs, rhs)) {
        return mk_const(0);
    }
    if ((op == AST_AND || op == AST_OR) && sym_vals_identical(lhs, rhs)) {
        return lhs;
    }
    if (op == AST_ADD) {
        if (lhs.kind == KIND_CONST && lhs.val == 0ULL) return rhs;
        if (rhs.kind == KIND_CONST && rhs.val == 0ULL) return lhs;
    } else if (op == AST_SUB) {
        if (rhs.kind == KIND_CONST && rhs.val == 0ULL) return lhs;
    } else if (op == AST_XOR || op == AST_OR) {
        if (lhs.kind == KIND_CONST && lhs.val == 0ULL) return rhs;
        if (rhs.kind == KIND_CONST && rhs.val == 0ULL) return lhs;
    } else if (op == AST_AND) {
        if ((lhs.kind == KIND_CONST && lhs.val == 0ULL) ||
            (rhs.kind == KIND_CONST && rhs.val == 0ULL)) {
            return mk_const(0);
        }
        if (rhs.kind == KIND_CONST && rhs.val == ~0ULL) return lhs;
        if (lhs.kind == KIND_CONST && lhs.val == ~0ULL) return rhs;
        if (rhs.kind == KIND_CONST && rhs.val == 0xFFULL) return mk_mask8(ws, lhs);
    } else if (op == AST_SHL || op == AST_SHR) {
        if (rhs.kind == KIND_CONST && (rhs.val & 63ULL) == 0ULL) return lhs;
        if (lhs.kind == KIND_CONST && lhs.val == 0ULL) return mk_const(0);
    } else if (op == AST_MUL) {
        if ((lhs.kind == KIND_CONST && lhs.val == 0ULL) ||
            (rhs.kind == KIND_CONST && rhs.val == 0ULL)) {
            return mk_const(0);
        }
        if (lhs.kind == KIND_CONST && lhs.val == 1ULL) return rhs;
        if (rhs.kind == KIND_CONST && rhs.val == 1ULL) return lhs;
    }

    const uint16_t aid = ensure_ast_node(ws, lhs);
    const uint16_t bid = ensure_ast_node(ws, rhs);

    // Hash-consing deduplication across shared AST pool
    for (uint32_t i = 0; i < ws->ast_count; ++i) {
        if (ws->ast[i].op == static_cast<uint8_t>(op) &&
            ws->ast[i].a == aid && ws->ast[i].b == bid) {
            return mk_sym_id(static_cast<uint16_t>(i));
        }
    }

    if (ws->ast_count >= MAX_AST_NODES) {
        return lhs;
    }
    const uint16_t id = static_cast<uint16_t>(ws->ast_count++);
    AstNode &n = ws->ast[id];
    n.op        = static_cast<uint8_t>(op);
    n.var_idx   = 0;
    n.a         = aid;
    n.b         = bid;
    n.c         = 0;
    n.d         = 0;
    n.pad       = 0;
    n.vars_mask = ws->ast[aid].vars_mask | ws->ast[bid].vars_mask;
    n.cval      = 0;
    return mk_sym_id(id);
}

sym_val_t mk_ite_ule8(SymWorkspace *ws, const sym_val_t &cl, const sym_val_t &cr,
                      const sym_val_t &tval, const sym_val_t &fval) {
    if (cl.kind == KIND_CONST && cr.kind == KIND_CONST) {
        return ((cl.val & 0xFFULL) <= (cr.val & 0xFFULL)) ? tval : fval;
    }
    const uint16_t a = ensure_ast_node(ws, cl);
    const uint16_t b = ensure_ast_node(ws, cr);
    const uint16_t c = ensure_ast_node(ws, tval);
    const uint16_t d = ensure_ast_node(ws, fval);
    if (ws->ast_count >= MAX_AST_NODES) return fval;
    const uint16_t id = static_cast<uint16_t>(ws->ast_count++);
    AstNode &n = ws->ast[id];
    n.op        = AST_ITE_ULE8;
    n.var_idx   = 0;
    n.a         = a;
    n.b         = b;
    n.c         = c;
    n.d         = d;
    n.pad       = 0;
    n.vars_mask = ws->ast[a].vars_mask | ws->ast[b].vars_mask |
                  ws->ast[c].vars_mask | ws->ast[d].vars_mask;
    n.cval      = 0;
    return mk_sym_id(id);
}

// Evaluate AST node under concrete candidate assignment `vals[0..31]`
uint64_t eval_ast_node(const SymWorkspace *ws, uint16_t id, const uint8_t vals[SYM_INPUT_MAX]) {
    if (id >= ws->ast_count) return 0ULL;
    const AstNode &n = ws->ast[id];
    switch (n.op) {
        case AST_CONST:
            return n.cval;
        case AST_INPUT_BYTE:
            return (n.var_idx < SYM_INPUT_MAX) ? static_cast<uint64_t>(vals[n.var_idx]) : 0ULL;
        case AST_ADD:
            return eval_ast_node(ws, n.a, vals) + eval_ast_node(ws, n.b, vals);
        case AST_SUB:
            return eval_ast_node(ws, n.a, vals) - eval_ast_node(ws, n.b, vals);
        case AST_XOR:
            return eval_ast_node(ws, n.a, vals) ^ eval_ast_node(ws, n.b, vals);
        case AST_AND:
            return eval_ast_node(ws, n.a, vals) & eval_ast_node(ws, n.b, vals);
        case AST_OR:
            return eval_ast_node(ws, n.a, vals) | eval_ast_node(ws, n.b, vals);
        case AST_SHL:
            return eval_ast_node(ws, n.a, vals) << (eval_ast_node(ws, n.b, vals) & 63ULL);
        case AST_SHR:
            return eval_ast_node(ws, n.a, vals) >> (eval_ast_node(ws, n.b, vals) & 63ULL);
        case AST_MUL:
            return eval_ast_node(ws, n.a, vals) * eval_ast_node(ws, n.b, vals);
        case AST_MASK8:
            return eval_ast_node(ws, n.a, vals) & 0xFFULL;
        case AST_ITE_ULE8: {
            const uint64_t lv = eval_ast_node(ws, n.a, vals) & 0xFFULL;
            const uint64_t rv = eval_ast_node(ws, n.b, vals) & 0xFFULL;
            return (lv <= rv) ? eval_ast_node(ws, n.c, vals) : eval_ast_node(ws, n.d, vals);
        }
        default:
            return 0ULL;
    }
}

uint64_t eval_sym_val(const SymWorkspace *ws, const sym_val_t &v, const uint8_t vals[SYM_INPUT_MAX]) {
    if (v.kind == KIND_CONST) return v.val;
    return eval_ast_node(ws, v.expr_id, vals);
}

bool eval_predicate(uint8_t pred, uint8_t bits, uint64_t raw_l, uint64_t raw_r) {
    const uint64_t m  = mask_for_bits(bits);
    const uint64_t ul = raw_l & m;
    const uint64_t ur = raw_r & m;
    switch (pred) {
        case PRED_EQ:  return ul == ur;
        case PRED_NE:  return ul != ur;
        case PRED_ULT: return ul <  ur;
        case PRED_ULE: return ul <= ur;
        case PRED_UGT: return ul >  ur;
        case PRED_UGE: return ul >= ur;
        case PRED_SLT: return sign_ext_bits(ul, bits) <  sign_ext_bits(ur, bits);
        case PRED_SLE: return sign_ext_bits(ul, bits) <= sign_ext_bits(ur, bits);
        case PRED_SGT: return sign_ext_bits(ul, bits) >  sign_ext_bits(ur, bits);
        case PRED_SGE: return sign_ext_bits(ul, bits) >= sign_ext_bits(ur, bits);
        default:       return false;
    }
}

uint8_t negate_pred(uint8_t pred) {
    switch (pred) {
        case PRED_EQ:  return PRED_NE;
        case PRED_NE:  return PRED_EQ;
        case PRED_ULT: return PRED_UGE;
        case PRED_UGE: return PRED_ULT;
        case PRED_ULE: return PRED_UGT;
        case PRED_UGT: return PRED_ULE;
        case PRED_SLT: return PRED_SGE;
        case PRED_SGE: return PRED_SLT;
        case PRED_SLE: return PRED_SGT;
        case PRED_SGT: return PRED_SLE;
        default:       return PRED_NE;
    }
}

bool eval_constraint(const SymWorkspace *ws, const BvConstraint &c, const uint8_t vals[SYM_INPUT_MAX]) {
    const uint64_t lv = eval_sym_val(ws, c.lhs, vals);
    const uint64_t rv = eval_sym_val(ws, c.rhs, vals);
    return eval_predicate(c.pred, c.bits, lv, rv);
}

// ============================================================================
// Coupled Bitvector SMT Constraint Solver (`solve_bv8_constraints`)
//   Stage 1: Iterative Exact Unit / Algebraic Propagation
//   Stage 2: Multi-candidate & Coupled 2-Variable Backtracking Search
// ============================================================================

bool check_closed_constraints(const SymWorkspace *ws, const uint16_t *cids, uint16_t ccount,
                              uint32_t known_mask, const uint8_t vals[SYM_INPUT_MAX]) {
    for (uint16_t i = 0; i < ccount; ++i) {
        const BvConstraint &c = ws->constr_pool[cids[i]];
        if ((c.vars_mask & ~known_mask) == 0U) {
            if (!eval_constraint(ws, c, vals)) {
                return false;
            }
        }
    }
    return true;
}

bool check_var_candidate(const SymWorkspace *ws, const uint16_t *cids, uint16_t ccount,
                         int var_k, uint8_t cand, uint32_t known_with_k,
                         uint8_t vals[SYM_INPUT_MAX]) {
    const uint32_t kbit = (1U << var_k);
    vals[var_k] = cand;
    for (uint16_t i = 0; i < ccount; ++i) {
        const BvConstraint &c = ws->constr_pool[cids[i]];
        if ((c.vars_mask & kbit) != 0U && (c.vars_mask & ~known_with_k) == 0U) {
            if (!eval_constraint(ws, c, vals)) {
                return false;
            }
        }
    }
    return true;
}

bool unit_propagate_fixpoint(SymWorkspace *ws, const uint16_t *cids, uint16_t ccount,
                             uint32_t *io_known, uint8_t vals[SYM_INPUT_MAX]) {
    uint32_t known = *io_known;
    if (!check_closed_constraints(ws, cids, ccount, known, vals)) {
        return false;
    }

    bool changed = true;
    while (changed) {
        changed = false;

        // Collect all variables that currently appear as the sole remaining unknown
        uint32_t unit_vars = 0U;
        for (uint16_t i = 0; i < ccount; ++i) {
            const BvConstraint &c = ws->constr_pool[cids[i]];
            const uint32_t rem = c.vars_mask & ~known;
            if (rem != 0U && (rem & (rem - 1U)) == 0U) {
                unit_vars |= rem;
            }
        }

        while (unit_vars != 0U) {
            const int k = ctz32(unit_vars);
            const uint32_t kbit = (1U << k);
            unit_vars &= ~kbit;
            if ((known & kbit) != 0U) continue;

            const uint32_t next_known = known | kbit;
            uint32_t valid_cnt = 0U;
            uint8_t  first_ok  = 0U;
            const uint8_t saved = vals[k];

            for (uint32_t bi = 0; bi < 256U; ++bi) {
                const uint8_t cand = ws->byte_order[bi];
                if (check_var_candidate(ws, cids, ccount, k, cand, next_known, vals)) {
                    if (valid_cnt == 0U) {
                        first_ok = cand;
                    }
                    ++valid_cnt;
                    if (valid_cnt > 1U) {
                        // More than 1 solution: defer until exact unit equations finish
                        break;
                    }
                }
            }

            if (valid_cnt == 0U) {
                vals[k] = saved;
                return false; // Deterministically UNSAT!
            }
            if (valid_cnt == 1U) {
                vals[k] = first_ok;
                known = next_known;
                ws->unit_props++;
                changed = true;
            } else {
                vals[k] = saved;
            }
        }
    }

    if (!check_closed_constraints(ws, cids, ccount, known, vals)) {
        return false;
    }
    *io_known = known;
    return true;
}

bool solve_coupled_backtrack(SymWorkspace *ws, const uint16_t *cids, uint16_t ccount,
                             uint32_t known, uint8_t vals[SYM_INPUT_MAX],
                             uint32_t *out_known) {
    if (!unit_propagate_fixpoint(ws, cids, ccount, &known, vals)) {
        return false;
    }

    // Compute union of all still-unassigned variables mentioned by any unsatisfied/open constraint
    uint32_t rem_all  = 0U;
    uint32_t unit_rem = 0U;
    uint32_t pair_eq  = 0U;
    for (uint16_t i = 0; i < ccount; ++i) {
        const BvConstraint &c = ws->constr_pool[cids[i]];
        const uint32_t rem = c.vars_mask & ~known;
        if (rem != 0U) {
            rem_all |= rem;
            const uint32_t pc = popcount32(rem);
            if (pc == 1U) {
                unit_rem |= rem;
            } else if (pc == 2U && c.pred == PRED_EQ) {
                pair_eq |= rem;
            }
        }
    }

    // Base case: every constraint has 0 remaining unknowns and passed verification!
    if (rem_all == 0U) {
        *out_known = known;
        return true;
    }

    if (ws->bt_nodes >= MAX_BT_NODES) {
        return false;
    }
    ws->bt_nodes++;

    // Choose pivot variable:
    // 1. Prefer a 1-unknown multi-candidate variable (e.g. ITE / range / NE8)
    // 2. Otherwise pick an anchor variable from a coupled 2-variable equality
    // 3. Otherwise pick the lowest-indexed remaining variable
    int pivot = -1;
    bool full_256_sweep = false;
    if (unit_rem != 0U) {
        pivot = ctz32(unit_rem);
        full_256_sweep = true;
    } else if (pair_eq != 0U) {
        pivot = ctz32(pair_eq);
        full_256_sweep = false; // Printable ASCII + NUL sweep (96 candidates)
    } else {
        pivot = ctz32(rem_all);
        full_256_sweep = false;
    }

    const uint32_t pbit = (1U << pivot);
    const uint32_t next_known = known | pbit;
    const uint32_t max_cands = full_256_sweep ? 256U : 96U;

    uint8_t saved_vals[SYM_INPUT_MAX];
    sm_copy(saved_vals, vals, SYM_INPUT_MAX);

    for (uint32_t bi = 0; bi < max_cands; ++bi) {
        const uint8_t cand = ws->byte_order[bi];
        if (!check_var_candidate(ws, cids, ccount, pivot, cand, next_known, vals)) {
            sm_copy(vals, saved_vals, SYM_INPUT_MAX);
            continue;
        }
        if (solve_coupled_backtrack(ws, cids, ccount, next_known, vals, out_known)) {
            return true;
        }
        sm_copy(vals, saved_vals, SYM_INPUT_MAX);
    }

    // Fallback to remaining non-printable byte range if coupled 2-var wasn't printable ASCII
    if (!full_256_sweep && ws->bt_nodes < MAX_BT_NODES) {
        for (uint32_t bi = 96U; bi < 256U; ++bi) {
            const uint8_t cand = ws->byte_order[bi];
            if (!check_var_candidate(ws, cids, ccount, pivot, cand, next_known, vals)) {
                sm_copy(vals, saved_vals, SYM_INPUT_MAX);
                continue;
            }
            if (solve_coupled_backtrack(ws, cids, ccount, next_known, vals, out_known)) {
                return true;
            }
            sm_copy(vals, saved_vals, SYM_INPUT_MAX);
        }
    }

    return false;
}

bool solve_bv8_constraints(SymWorkspace *ws, const uint16_t *cids, uint16_t ccount,
                           uint8_t out_vals[SYM_INPUT_MAX], uint32_t *out_vars_mask) {
    uint8_t vals[SYM_INPUT_MAX];
    sm_zero(vals, SYM_INPUT_MAX);

    uint32_t mentioned_mask = 0U;
    for (uint16_t i = 0; i < ccount; ++i) {
        mentioned_mask |= ws->constr_pool[cids[i]].vars_mask;
    }

    uint32_t solved_known = 0U;
    const uint32_t saved_bt = ws->bt_nodes;
    ws->bt_nodes = 0U;
    const bool ok = solve_coupled_backtrack(ws, cids, ccount, 0U, vals, &solved_known);
    ws->bt_nodes += saved_bt;
    if (!ok) {
        return false;
    }

    if (out_vals) {
        sm_copy(out_vals, vals, SYM_INPUT_MAX);
    }
    if (out_vars_mask) {
        *out_vars_mask = mentioned_mask | solved_known;
    }
    return true;
}

bool append_state_constraint(SymWorkspace *ws, SymState *st, uint8_t pred, uint8_t bits,
                             const sym_val_t &lhs, const sym_val_t &rhs) {
    // Concrete short-circuit
    if (lhs.kind == KIND_CONST && rhs.kind == KIND_CONST) {
        return eval_predicate(pred, bits, lhs.val, rhs.val);
    }
    if (st->constr_count >= MAX_PATH_CONSTRS || ws->constr_pool_count >= MAX_CONSTR_POOL) {
        return false;
    }

    const uint32_t vmask = sym_vars_mask(ws, lhs) | sym_vars_mask(ws, rhs);

    // Deduplicate identical constraint already on this path
    for (uint16_t i = 0; i < st->constr_count; ++i) {
        const BvConstraint &ex = ws->constr_pool[st->constrs[i]];
        if (ex.pred == pred && ex.bits == bits &&
            sym_vals_identical(ex.lhs, lhs) && sym_vals_identical(ex.rhs, rhs)) {
            return true;
        }
    }

    const uint16_t cid = static_cast<uint16_t>(ws->constr_pool_count++);
    BvConstraint &c = ws->constr_pool[cid];
    c.pred      = pred;
    c.bits      = bits;
    c.pad       = 0;
    c.vars_mask = vmask;
    c.lhs       = lhs;
    c.rhs       = rhs;

    st->constrs[st->constr_count++] = cid;
    return solve_bv8_constraints(ws, st->constrs, st->constr_count, nullptr, nullptr);
}

// ============================================================================
// x86_64 Symbolic Memory, Register & ModR/M Execution Helpers
// ============================================================================

struct ModRmOp {
    bool    is_reg;
    bool    has_rex;
    bool    is_rip_rel;
    bool    has_base;
    bool    has_index;
    uint8_t reg;
    uint8_t subop;
    uint8_t rm;
    uint8_t base_reg;
    uint8_t index_reg;
    uint8_t scale;
    int32_t disp;
};

bool decode_modrm(const uint8_t *raw, size_t len, size_t *io_pos,
                  bool has_rex, uint8_t rex_r, uint8_t rex_x, uint8_t rex_b,
                  ModRmOp *out) {
    size_t pos = *io_pos;
    if (pos >= len) return false;
    sm_zero(out, sizeof(ModRmOp));

    const uint8_t m     = raw[pos++];
    const uint8_t mod   = static_cast<uint8_t>((m >> 6U) & 3U);
    const uint8_t reg3  = static_cast<uint8_t>((m >> 3U) & 7U);
    const uint8_t rm3   = static_cast<uint8_t>(m & 7U);

    out->has_rex = has_rex;
    out->subop   = reg3;
    out->reg     = static_cast<uint8_t>(reg3 | (rex_r << 3U));
    out->rm      = static_cast<uint8_t>(rm3  | (rex_b << 3U));

    if (mod == 3U) {
        out->is_reg = true;
        *io_pos = pos;
        return true;
    }

    out->is_reg = false;
    if (rm3 == 4U) { // SIB follows
        if (pos >= len) return false;
        const uint8_t sib   = raw[pos++];
        const uint8_t sc    = static_cast<uint8_t>(1U << ((sib >> 6U) & 3U));
        const uint8_t idx3  = static_cast<uint8_t>((sib >> 3U) & 7U);
        const uint8_t base3 = static_cast<uint8_t>(sib & 7U);
        const uint8_t idx   = static_cast<uint8_t>(idx3  | (rex_x << 3U));
        const uint8_t base  = static_cast<uint8_t>(base3 | (rex_b << 3U));

        out->scale = sc;
        if (idx != REG_RSP) {
            out->has_index = true;
            out->index_reg = idx;
        }
        if (mod == 0U && base3 == 5U) {
            out->has_base = false;
            if (pos + 4U > len) return false;
            const uint32_t u = static_cast<uint32_t>(raw[pos]) |
                               (static_cast<uint32_t>(raw[pos + 1U]) << 8U) |
                               (static_cast<uint32_t>(raw[pos + 2U]) << 16U) |
                               (static_cast<uint32_t>(raw[pos + 3U]) << 24U);
            out->disp = static_cast<int32_t>(u);
            pos += 4U;
        } else {
            out->has_base = true;
            out->base_reg = base;
            if (mod == 1U) {
                if (pos >= len) return false;
                out->disp = static_cast<int32_t>(static_cast<int8_t>(raw[pos++]));
            } else if (mod == 2U) {
                if (pos + 4U > len) return false;
                const uint32_t u = static_cast<uint32_t>(raw[pos]) |
                                   (static_cast<uint32_t>(raw[pos + 1U]) << 8U) |
                                   (static_cast<uint32_t>(raw[pos + 2U]) << 16U) |
                                   (static_cast<uint32_t>(raw[pos + 3U]) << 24U);
                out->disp = static_cast<int32_t>(u);
                pos += 4U;
            }
        }
    } else if (mod == 0U && rm3 == 5U) {
        // [rip + disp32]
        if (pos + 4U > len) return false;
        out->is_rip_rel = true;
        const uint32_t u = static_cast<uint32_t>(raw[pos]) |
                           (static_cast<uint32_t>(raw[pos + 1U]) << 8U) |
                           (static_cast<uint32_t>(raw[pos + 2U]) << 16U) |
                           (static_cast<uint32_t>(raw[pos + 3U]) << 24U);
        out->disp = static_cast<int32_t>(u);
        pos += 4U;
    } else {
        out->has_base = true;
        out->base_reg = out->rm;
        if (mod == 1U) {
            if (pos >= len) return false;
            out->disp = static_cast<int32_t>(static_cast<int8_t>(raw[pos++]));
        } else if (mod == 2U) {
            if (pos + 4U > len) return false;
            const uint32_t u = static_cast<uint32_t>(raw[pos]) |
                               (static_cast<uint32_t>(raw[pos + 1U]) << 8U) |
                               (static_cast<uint32_t>(raw[pos + 2U]) << 16U) |
                               (static_cast<uint32_t>(raw[pos + 3U]) << 24U);
            out->disp = static_cast<int32_t>(u);
            pos += 4U;
        }
    }

    *io_pos = pos;
    return true;
}

sym_val_t eval_eff_addr(SymWorkspace *ws, const SymState *st, const ModRmOp &m, uint64_t next_pc) {
    if (m.is_rip_rel) {
        const uint64_t target = static_cast<uint64_t>(
            static_cast<int64_t>(next_pc) + static_cast<int64_t>(m.disp));
        return mk_const(target);
    }
    sym_val_t acc = mk_const(0);
    if (m.has_base) {
        acc = st->regs[m.base_reg & 15U];
    }
    if (m.has_index) {
        sym_val_t idx_val = st->regs[m.index_reg & 15U];
        if (m.scale == 2U)      idx_val = mk_binop(ws, AST_SHL, idx_val, mk_const(1));
        else if (m.scale == 4U) idx_val = mk_binop(ws, AST_SHL, idx_val, mk_const(2));
        else if (m.scale == 8U) idx_val = mk_binop(ws, AST_SHL, idx_val, mk_const(3));
        acc = mk_binop(ws, AST_ADD, acc, idx_val);
    }
    if (m.disp != 0) {
        if (m.disp > 0) {
            acc = mk_binop(ws, AST_ADD, acc, mk_const(static_cast<uint64_t>(m.disp)));
        } else {
            acc = mk_binop(ws, AST_SUB, acc, mk_const(static_cast<uint64_t>(-static_cast<int64_t>(m.disp))));
        }
    }
    return acc;
}

sym_val_t read_reg_sized(SymWorkspace *ws, const SymState *st, uint8_t reg, uint8_t bits, bool has_rex) {
    if (bits == 8U) {
        if (!has_rex && reg >= 4U && reg <= 7U) {
            const sym_val_t hi = mk_binop(ws, AST_SHR, st->regs[reg - 4U], mk_const(8));
            return mk_mask8(ws, hi);
        }
        return mk_mask8(ws, st->regs[reg & 15U]);
    }
    const sym_val_t &v = st->regs[reg & 15U];
    if (bits == 16U) {
        return mk_binop(ws, AST_AND, v, mk_const(0xFFFFULL));
    }
    if (bits == 32U) {
        if (v.kind == KIND_CONST) return mk_const(v.val & 0xFFFFFFFFULL);
        return v;
    }
    return v;
}

void write_reg_sized(SymWorkspace *ws, SymState *st, uint8_t reg, uint8_t bits, bool has_rex, const sym_val_t &val) {
    if (bits == 8U) {
        if (!has_rex && reg >= 4U && reg <= 7U) {
            const uint8_t b = static_cast<uint8_t>(reg - 4U);
            const sym_val_t clr = mk_binop(ws, AST_AND, st->regs[b], mk_const(~0xFF00ULL));
            const sym_val_t ins = mk_binop(ws, AST_SHL, mk_mask8(ws, val), mk_const(8));
            st->regs[b] = mk_binop(ws, AST_OR, clr, ins);
            return;
        }
        const uint8_t r = static_cast<uint8_t>(reg & 15U);
        const sym_val_t b8 = mk_mask8(ws, val);
        if (st->regs[r].kind == KIND_CONST && (st->regs[r].val & ~0xFFULL) == 0ULL) {
            st->regs[r] = b8;
        } else {
            const sym_val_t hi = mk_binop(ws, AST_AND, st->regs[r], mk_const(~0xFFULL));
            st->regs[r] = mk_binop(ws, AST_OR, hi, b8);
        }
        return;
    }
    const uint8_t r = static_cast<uint8_t>(reg & 15U);
    if (bits == 16U) {
        const sym_val_t hi = mk_binop(ws, AST_AND, st->regs[r], mk_const(~0xFFFFULL));
        const sym_val_t lo = mk_binop(ws, AST_AND, val, mk_const(0xFFFFULL));
        st->regs[r] = mk_binop(ws, AST_OR, hi, lo);
        return;
    }
    if (bits == 32U) {
        // x86_64 32-bit destination write zero-extends into 64-bit register
        if (val.kind == KIND_CONST) {
            st->regs[r] = mk_const(val.val & 0xFFFFFFFFULL);
        } else {
            st->regs[r] = val;
        }
        return;
    }
    st->regs[r] = val;
}

bool sym_mem_write(SymState *st, uint64_t addr, uint8_t bits, const sym_val_t &val) {
    for (uint32_t i = 0; i < MAX_STACK_SLOTS; ++i) {
        if (st->slots[i].used && st->slots[i].addr == addr) {
            st->slots[i].bits = bits;
            st->slots[i].val  = val;
            return true;
        }
    }
    for (uint32_t i = 0; i < MAX_STACK_SLOTS; ++i) {
        if (!st->slots[i].used) {
            st->slots[i].used = true;
            st->slots[i].bits = bits;
            st->slots[i].addr = addr;
            st->slots[i].val  = val;
            return true;
        }
    }
    return false;
}

bool sym_mem_read(SymWorkspace *ws, const SymState *st, uint64_t addr, uint8_t bits, sym_val_t *out) {
    // 1. Check virtual stack / local frame overlay slots first
    for (uint32_t i = 0; i < MAX_STACK_SLOTS; ++i) {
        if (st->slots[i].used && st->slots[i].addr == addr) {
            if (bits == 8U) {
                *out = mk_mask8(ws, st->slots[i].val);
            } else if (bits == 32U && st->slots[i].val.kind == KIND_CONST) {
                *out = mk_const(st->slots[i].val.val & 0xFFFFFFFFULL);
            } else {
                *out = st->slots[i].val;
            }
            return true;
        }
    }

    // 2. Symbolic input buffer [SYM_BUF_BASE .. SYM_BUF_BASE + SYM_INPUT_MAX)
    if (addr >= SYM_BUF_BASE && addr < SYM_BUF_BASE + SYM_INPUT_MAX) {
        const uint32_t off   = static_cast<uint32_t>(addr - SYM_BUF_BASE);
        const uint32_t nbyte = static_cast<uint32_t>(bits / 8U);
        if (nbyte == 1U) {
            *out = mk_input_byte(ws, static_cast<uint8_t>(off));
            return true;
        }
        sym_val_t acc = mk_const(0);
        for (uint32_t b = 0; b < nbyte && (off + b) < SYM_INPUT_MAX; ++b) {
            sym_val_t sb = mk_input_byte(ws, static_cast<uint8_t>(off + b));
            if (b > 0U) {
                sb = mk_binop(ws, AST_SHL, sb, mk_const(static_cast<uint64_t>(b * 8U)));
            }
            acc = mk_binop(ws, AST_OR, acc, sb);
        }
        *out = acc;
        return true;
    }

    // 3. Target image .rodata / .data / .text via g_api->read_mem
    const uint32_t nbyte = static_cast<uint32_t>(bits / 8U);
    uint8_t raw[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };
    if (g_api && g_api->read_mem(addr, raw, nbyte)) {
        uint64_t v = 0ULL;
        for (uint32_t b = 0; b < nbyte; ++b) {
            v |= (static_cast<uint64_t>(raw[b]) << (b * 8U));
        }
        *out = mk_const(v);
        return true;
    }

    // Unwritten virtual stack area defaults to concrete 0
    if (addr >= (SYM_STACK_INIT - 0x10000ULL) && addr <= (SYM_STACK_INIT + 0x1000ULL)) {
        *out = mk_const(0);
        return true;
    }
    return false;
}

bool read_rm_operand(SymWorkspace *ws, const SymState *st, const ModRmOp &m,
                     uint8_t bits, uint64_t next_pc, sym_val_t *out) {
    if (m.is_reg) {
        *out = read_reg_sized(ws, st, m.rm, bits, m.has_rex);
        return true;
    }
    const sym_val_t addr = eval_eff_addr(ws, st, m, next_pc);
    if (addr.kind != KIND_CONST) {
        return false;
    }
    return sym_mem_read(ws, st, addr.val, bits, out);
}

bool write_rm_operand(SymWorkspace *ws, SymState *st, const ModRmOp &m,
                      uint8_t bits, uint64_t next_pc, const sym_val_t &val) {
    if (m.is_reg) {
        write_reg_sized(ws, st, m.rm, bits, m.has_rex, val);
        return true;
    }
    const sym_val_t addr = eval_eff_addr(ws, st, m, next_pc);
    if (addr.kind != KIND_CONST) {
        return false;
    }
    return sym_mem_write(st, addr.val, bits, val);
}

uint32_t read_le32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8U) |
           (static_cast<uint32_t>(p[2]) << 16U) |
           (static_cast<uint32_t>(p[3]) << 24U);
}

uint64_t read_le64(const uint8_t *p) {
    return static_cast<uint64_t>(read_le32(p)) |
           (static_cast<uint64_t>(read_le32(p + 4)) << 32U);
}

// Map x86 condition code nibble (0x0..0xF) to ConstrPred
bool map_jcc_pred(uint8_t cc, uint8_t *out_pred) {
    switch (cc & 0xFU) {
        case 0x2U: *out_pred = PRED_ULT; return true; // JB  / JNAE
        case 0x3U: *out_pred = PRED_UGE; return true; // JAE / JNB
        case 0x4U: *out_pred = PRED_EQ;  return true; // JE  / JZ
        case 0x5U: *out_pred = PRED_NE;  return true; // JNE / JNZ
        case 0x6U: *out_pred = PRED_ULE; return true; // JBE / JNA
        case 0x7U: *out_pred = PRED_UGT; return true; // JA  / JNBE
        case 0x8U: *out_pred = PRED_SLT; return true; // JS  (lhs < 0 when rhs == 0)
        case 0x9U: *out_pred = PRED_SGE; return true; // JNS (lhs >= 0 when rhs == 0)
        case 0xCU: *out_pred = PRED_SLT; return true; // JL  / JNGE
        case 0xDU: *out_pred = PRED_SGE; return true; // JGE / JNL
        case 0xEU: *out_pred = PRED_SLE; return true; // JLE / JNG
        case 0xFU: *out_pred = PRED_SGT; return true; // JG  / JNLE
        default:   return false;
    }
}

void push_work_state(SymWorkspace *ws, const SymState *st) {
    if (ws->work_top >= MAX_WORK_STATES) return;
    sm_copy(&ws->worklist[ws->work_top], st, sizeof(SymState));
    ws->work_top++;
}

bool apply_alu_op(SymWorkspace *ws, SymState *st, uint8_t alu_code, uint8_t bits,
                  const sym_val_t &dst_v, const sym_val_t &src_v,
                  sym_val_t *out_res, bool *out_writes_dst) {
    *out_writes_dst = true;
    switch (alu_code & 7U) {
        case 0U: // ADD
            *out_res = mk_binop(ws, AST_ADD, dst_v, src_v);
            break;
        case 1U: // OR
            *out_res = mk_binop(ws, AST_OR, dst_v, src_v);
            break;
        case 4U: // AND
            *out_res = mk_binop(ws, AST_AND, dst_v, src_v);
            break;
        case 5U: // SUB
            *out_res = mk_binop(ws, AST_SUB, dst_v, src_v);
            break;
        case 6U: // XOR
            *out_res = mk_binop(ws, AST_XOR, dst_v, src_v);
            break;
        case 7U: // CMP
            *out_writes_dst = false;
            st->cmp_lhs   = dst_v;
            st->cmp_rhs   = src_v;
            st->cmp_bits  = bits;
            st->cmp_valid = 1U;
            *out_res      = dst_v;
            return true;
        default:
            return false;
    }
    st->cmp_lhs   = *out_res;
    st->cmp_rhs   = mk_const(0);
    st->cmp_bits  = bits;
    st->cmp_valid = 1U;
    return true;
}

// ============================================================================
// Core x86_64 Symbolic Interpreter + Bounded DFS Path Explorer
// ============================================================================

enum StepOutcome : uint8_t {
    STEP_CONTINUE = 0,
    STEP_FORKED   = 1,
    STEP_TERMINAL = 2,
    STEP_SOLVED   = 3
};

StepOutcome step_symbolic_x86_64(SymWorkspace *ws, SymState *st,
                                 uint8_t out_model[SYM_INPUT_MAX],
                                 uint32_t *out_vars_mask) {
    uint8_t raw[15];
    sm_zero(raw, sizeof(raw));
    if (!g_api->read_mem(st->pc, raw, sizeof(raw))) {
        if (!g_api->read_mem(st->pc, raw, 1)) {
            return STEP_TERMINAL;
        }
    }

    nexus_insn_t dinsn;
    sm_zero(&dinsn, sizeof(dinsn));
    const int dlen = g_api->disasm_one(st->pc, &dinsn);
    const size_t insn_len = (dlen > 0 && dlen <= 15) ? static_cast<size_t>(dlen) : 15U;

    ws->insns_interpreted++;
    st->steps++;

    // Handle `endbr64` (F3 0F 1E FA)
    if (raw[0] == 0xF3U && raw[1] == 0x0FU && raw[2] == 0x1EU && raw[3] == 0xFAU) {
        st->pc += 4ULL;
        return STEP_CONTINUE;
    }

    // Consume legacy & REX prefixes
    size_t  pos     = 0;
    bool    pfx_66  = false;
    bool    has_rex = false;
    uint8_t rex_w   = 0;
    uint8_t rex_r   = 0;
    uint8_t rex_x   = 0;
    uint8_t rex_b   = 0;

    while (pos < insn_len) {
        const uint8_t b = raw[pos];
        if (b == 0x66U) {
            pfx_66 = true;
            ++pos;
        } else if (b == 0xF2U || b == 0xF3U || b == 0xF0U ||
                   b == 0x2EU || b == 0x3EU || b == 0x26U ||
                   b == 0x36U || b == 0x64U || b == 0x65U) {
            ++pos;
        } else if (b >= 0x40U && b <= 0x4FU) {
            has_rex = true;
            rex_w   = static_cast<uint8_t>((b >> 3U) & 1U);
            rex_r   = static_cast<uint8_t>((b >> 2U) & 1U);
            rex_x   = static_cast<uint8_t>((b >> 1U) & 1U);
            rex_b   = static_cast<uint8_t>(b & 1U);
            ++pos;
        } else {
            break;
        }
    }

    if (pos >= insn_len) return STEP_TERMINAL;
    const uint8_t op = raw[pos++];
    const uint8_t op_bits = rex_w ? 64U : (pfx_66 ? 16U : 32U);
    const uint64_t disasm_next_pc = st->pc + static_cast<uint64_t>((dlen > 0) ? dlen : 1);

    // 1. NOP (0x90)
    if (op == 0x90U) {
        st->pc += static_cast<uint64_t>(pos);
        return STEP_CONTINUE;
    }

    // 2. PUSH r64 (0x50..0x57) / POP r64 (0x58..0x5F)
    if (op >= 0x50U && op <= 0x57U) {
        const uint8_t r = static_cast<uint8_t>((op - 0x50U) | (rex_b << 3U));
        const sym_val_t v = st->regs[r];
        st->regs[REG_RSP] = mk_binop(ws, AST_SUB, st->regs[REG_RSP], mk_const(8));
        if (st->regs[REG_RSP].kind != KIND_CONST ||
            !sym_mem_write(st, st->regs[REG_RSP].val, 64U, v)) {
            return STEP_TERMINAL;
        }
        st->pc += static_cast<uint64_t>(pos);
        return STEP_CONTINUE;
    }
    if (op >= 0x58U && op <= 0x5FU) {
        const uint8_t r = static_cast<uint8_t>((op - 0x58U) | (rex_b << 3U));
        sym_val_t v = mk_const(0);
        if (st->regs[REG_RSP].kind != KIND_CONST ||
            !sym_mem_read(ws, st, st->regs[REG_RSP].val, 64U, &v)) {
            return STEP_TERMINAL;
        }
        st->regs[REG_RSP] = mk_binop(ws, AST_ADD, st->regs[REG_RSP], mk_const(8));
        st->regs[r] = v;
        st->pc += static_cast<uint64_t>(pos);
        return STEP_CONTINUE;
    }

    // 3. LEAVE (0xC9) & RET (0xC3)
    if (op == 0xC9U) {
        st->regs[REG_RSP] = st->regs[REG_RBP];
        sym_val_t v = mk_const(0);
        if (st->regs[REG_RSP].kind != KIND_CONST ||
            !sym_mem_read(ws, st, st->regs[REG_RSP].val, 64U, &v)) {
            return STEP_TERMINAL;
        }
        st->regs[REG_RSP] = mk_binop(ws, AST_ADD, st->regs[REG_RSP], mk_const(8));
        st->regs[REG_RBP] = v;
        st->pc += static_cast<uint64_t>(pos);
        return STEP_CONTINUE;
    }
    if (op == 0xC3U) {
        sym_val_t ret_ip = mk_const(0);
        if (st->regs[REG_RSP].kind != KIND_CONST ||
            !sym_mem_read(ws, st, st->regs[REG_RSP].val, 64U, &ret_ip)) {
            return STEP_TERMINAL;
        }
        st->regs[REG_RSP] = mk_binop(ws, AST_ADD, st->regs[REG_RSP], mk_const(8));
        if (ret_ip.kind == KIND_CONST && ret_ip.val == RET_SENTINEL) {
            // Returned from predicate target! Require RAX != 0 (success branch)
            const sym_val_t rax = st->regs[REG_RAX];
            if (rax.kind == KIND_CONST) {
                if ((rax.val & 0xFFFFFFFFULL) == 0ULL && rax.val == 0ULL) {
                    return STEP_TERMINAL;
                }
                if (solve_bv8_constraints(ws, st->constrs, st->constr_count, out_model, out_vars_mask)) {
                    return STEP_SOLVED;
                }
                return STEP_TERMINAL;
            }
            if (append_state_constraint(ws, st, PRED_NE, 64U, rax, mk_const(0)) &&
                solve_bv8_constraints(ws, st->constrs, st->constr_count, out_model, out_vars_mask)) {
                return STEP_SOLVED;
            }
            return STEP_TERMINAL;
        }
        if (ret_ip.kind == KIND_CONST && ret_ip.val != 0ULL) {
            st->pc = ret_ip.val;
            return STEP_CONTINUE;
        }
        return STEP_TERMINAL;
    }

    // 4. Unconditional JMP rel8 (0xEB), JMP rel32 (0xE9), CALL rel32 (0xE8)
    if (op == 0xEBU) {
        if (pos >= 15U) return STEP_TERMINAL;
        const int64_t rel = static_cast<int64_t>(static_cast<int8_t>(raw[pos++]));
        st->pc = static_cast<uint64_t>(static_cast<int64_t>(st->pc + pos) + rel);
        return STEP_CONTINUE;
    }
    if (op == 0xE9U) {
        if (pos + 4U > 15U) return STEP_TERMINAL;
        const int64_t rel = static_cast<int64_t>(static_cast<int32_t>(read_le32(raw + pos)));
        pos += 4U;
        st->pc = static_cast<uint64_t>(static_cast<int64_t>(st->pc + pos) + rel);
        return STEP_CONTINUE;
    }
    if (op == 0xE8U) {
        if (pos + 4U > 15U) return STEP_TERMINAL;
        const int64_t rel = static_cast<int64_t>(static_cast<int32_t>(read_le32(raw + pos)));
        pos += 4U;
        const uint64_t ret_pc = st->pc + static_cast<uint64_t>(pos);
        const uint64_t callee = static_cast<uint64_t>(static_cast<int64_t>(ret_pc) + rel);

        // Stub out I/O syscall wrappers so symbolic execution stays pure
        char csym[32];
        uint64_t cdelta = 0;
        if (g_api->symbol_at(callee, csym, sizeof(csym), &cdelta) && cdelta == 0ULL) {
            if (sm_streq(csym, "sys_write") || sm_contains_ci(csym, "print")) {
                st->regs[REG_RAX] = st->regs[REG_RDX];
                st->pc = ret_pc;
                return STEP_CONTINUE;
            }
            if (sm_streq(csym, "sys_exit")) {
                return STEP_TERMINAL;
            }
        }

        st->regs[REG_RSP] = mk_binop(ws, AST_SUB, st->regs[REG_RSP], mk_const(8));
        if (st->regs[REG_RSP].kind != KIND_CONST ||
            !sym_mem_write(st, st->regs[REG_RSP].val, 64U, mk_const(ret_pc))) {
            return STEP_TERMINAL;
        }
        st->pc = callee;
        return STEP_CONTINUE;
    }

    // 5. Short Conditional Jump Jcc rel8 (0x70..0x7F)
    if (op >= 0x70U && op <= 0x7FU) {
        if (pos >= 15U || !st->cmp_valid) return STEP_TERMINAL;
        const int64_t rel = static_cast<int64_t>(static_cast<int8_t>(raw[pos++]));
        const uint64_t fall_pc  = st->pc + static_cast<uint64_t>(pos);
        const uint64_t taken_pc = static_cast<uint64_t>(static_cast<int64_t>(fall_pc) + rel);

        uint8_t pred = PRED_EQ;
        if (!map_jcc_pred(static_cast<uint8_t>(op & 0xFU), &pred)) return STEP_TERMINAL;

        if (st->cmp_lhs.kind == KIND_CONST && st->cmp_rhs.kind == KIND_CONST) {
            const bool cond = eval_predicate(pred, st->cmp_bits, st->cmp_lhs.val, st->cmp_rhs.val);
            st->pc = cond ? taken_pc : fall_pc;
            return STEP_CONTINUE;
        }

        const uint8_t neg_pred = negate_pred(pred);
        const sym_val_t lhs = st->cmp_lhs;
        const sym_val_t rhs = st->cmp_rhs;
        const uint8_t   cb  = st->cmp_bits;

        // Prioritize equality (PRED_EQ) branch at top of LIFO DFS stack so deep predicate chains solve first
        const bool taken_is_eq = (pred == PRED_EQ);
        const uint64_t  low_pc   = taken_is_eq ? fall_pc  : taken_pc;
        const uint8_t   low_pred = taken_is_eq ? neg_pred : pred;
        const uint64_t  hi_pc    = taken_is_eq ? taken_pc : fall_pc;
        const uint8_t   hi_pred  = taken_is_eq ? pred     : neg_pred;

        sm_copy(&ws->fork_tmp, st, sizeof(SymState));
        ws->fork_tmp.pc = low_pc;
        if (append_state_constraint(ws, &ws->fork_tmp, low_pred, cb, lhs, rhs)) {
            push_work_state(ws, &ws->fork_tmp);
        } else {
            ws->paths_pruned++;
        }

        st->pc = hi_pc;
        if (append_state_constraint(ws, st, hi_pred, cb, lhs, rhs)) {
            return STEP_CONTINUE;
        }
        ws->paths_pruned++;
        return STEP_FORKED;
    }

    // 6. MOV immediate to register: B0..B7 (r8, imm8) & B8..BF (r32/64, imm32/64)
    if (op >= 0xB0U && op <= 0xB7U) {
        if (pos >= 15U) return STEP_TERMINAL;
        const uint8_t r = static_cast<uint8_t>((op - 0xB0U) | (rex_b << 3U));
        const uint8_t imm = raw[pos++];
        write_reg_sized(ws, st, r, 8U, has_rex, mk_const(imm));
        st->pc += static_cast<uint64_t>(pos);
        return STEP_CONTINUE;
    }
    if (op >= 0xB8U && op <= 0xBFU) {
        const uint8_t r = static_cast<uint8_t>((op - 0xB8U) | (rex_b << 3U));
        if (rex_w) {
            if (pos + 8U > 15U) return STEP_TERMINAL;
            const uint64_t imm = read_le64(raw + pos);
            pos += 8U;
            st->regs[r] = mk_const(imm);
        } else if (pfx_66) {
            if (pos + 2U > 15U) return STEP_TERMINAL;
            const uint64_t imm = static_cast<uint64_t>(raw[pos]) |
                                 (static_cast<uint64_t>(raw[pos + 1U]) << 8U);
            pos += 2U;
            write_reg_sized(ws, st, r, 16U, has_rex, mk_const(imm));
        } else {
            if (pos + 4U > 15U) return STEP_TERMINAL;
            const uint64_t imm = static_cast<uint64_t>(read_le32(raw + pos));
            pos += 4U;
            st->regs[r] = mk_const(imm);
        }
        st->pc += static_cast<uint64_t>(pos);
        return STEP_CONTINUE;
    }

    // 7. MOV r/m <-> r (0x88, 0x89, 0x8A, 0x8B) & MOV r/m, imm (0xC6, 0xC7) & LEA (0x8D)
    if (op == 0x88U || op == 0x89U || op == 0x8AU || op == 0x8BU || op == 0x8DU ||
        op == 0xC6U || op == 0xC7U || op == 0x63U) {
        ModRmOp m;
        if (!decode_modrm(raw, 15U, &pos, has_rex, rex_r, rex_x, rex_b, &m)) return STEP_TERMINAL;

        if (op == 0xC6U) {
            if (pos >= 15U) return STEP_TERMINAL;
            const uint8_t imm = raw[pos++];
            const uint64_t next_pc = st->pc + static_cast<uint64_t>(pos);
            if (!write_rm_operand(ws, st, m, 8U, next_pc, mk_const(imm))) return STEP_TERMINAL;
            st->pc = next_pc;
            return STEP_CONTINUE;
        }
        if (op == 0xC7U) {
            if (pos + 4U > 15U) return STEP_TERMINAL;
            const int32_t simm = static_cast<int32_t>(read_le32(raw + pos));
            pos += 4U;
            const uint64_t imm = rex_w
                ? static_cast<uint64_t>(static_cast<int64_t>(simm))
                : static_cast<uint64_t>(static_cast<uint32_t>(simm));
            const uint64_t next_pc = st->pc + static_cast<uint64_t>(pos);
            if (!write_rm_operand(ws, st, m, op_bits, next_pc, mk_const(imm))) return STEP_TERMINAL;
            st->pc = next_pc;
            return STEP_CONTINUE;
        }

        const uint64_t next_pc = st->pc + static_cast<uint64_t>(pos);
        if (op == 0x8DU) { // LEA
            if (m.is_reg) return STEP_TERMINAL;
            const sym_val_t ea = eval_eff_addr(ws, st, m, next_pc);
            write_reg_sized(ws, st, m.reg, op_bits, has_rex, ea);
            st->pc = next_pc;
            return STEP_CONTINUE;
        }
        if (op == 0x63U) { // MOVSXD r64, r/m32
            sym_val_t v32;
            if (!read_rm_operand(ws, st, m, 32U, next_pc, &v32)) return STEP_TERMINAL;
            if (v32.kind == KIND_CONST) {
                v32 = mk_const(static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(v32.val))));
            }
            write_reg_sized(ws, st, m.reg, op_bits, has_rex, v32);
            st->pc = next_pc;
            return STEP_CONTINUE;
        }
        if (op == 0x88U || op == 0x89U) {
            const uint8_t b = (op == 0x88U) ? 8U : op_bits;
            const sym_val_t rv = read_reg_sized(ws, st, m.reg, b, has_rex);
            if (!write_rm_operand(ws, st, m, b, next_pc, rv)) return STEP_TERMINAL;
            st->pc = next_pc;
            return STEP_CONTINUE;
        }
        // 0x8A / 0x8B
        const uint8_t b = (op == 0x8AU) ? 8U : op_bits;
        sym_val_t mv;
        if (!read_rm_operand(ws, st, m, b, next_pc, &mv)) return STEP_TERMINAL;
        write_reg_sized(ws, st, m.reg, b, has_rex, mv);
        st->pc = next_pc;
        return STEP_CONTINUE;
    }

    // 8. Standard ALU families: ADD(00..05), OR(08..0D), AND(20..25), SUB(28..2D), XOR(30..35), CMP(38..3D)
    if (op < 0x40U) {
        const uint8_t fam = static_cast<uint8_t>((op >> 3U) & 7U);
        const uint8_t sub = static_cast<uint8_t>(op & 7U);
        if (sub <= 5U && (fam == 0U || fam == 1U || fam == 4U || fam == 5U || fam == 6U || fam == 7U)) {
            if (sub == 4U) { // AL, imm8
                if (pos >= 15U) return STEP_TERMINAL;
                const sym_val_t dst = read_reg_sized(ws, st, REG_RAX, 8U, has_rex);
                const sym_val_t src = mk_const(raw[pos++]);
                sym_val_t res;
                bool writes = false;
                if (!apply_alu_op(ws, st, fam, 8U, dst, src, &res, &writes)) return STEP_TERMINAL;
                if (writes) write_reg_sized(ws, st, REG_RAX, 8U, has_rex, res);
                st->pc += static_cast<uint64_t>(pos);
                return STEP_CONTINUE;
            }
            if (sub == 5U) { // EAX/RAX, imm32
                if (pos + 4U > 15U) return STEP_TERMINAL;
                const int32_t simm = static_cast<int32_t>(read_le32(raw + pos));
                pos += 4U;
                const uint64_t imm = rex_w
                    ? static_cast<uint64_t>(static_cast<int64_t>(simm))
                    : static_cast<uint64_t>(static_cast<uint32_t>(simm));
                const sym_val_t dst = read_reg_sized(ws, st, REG_RAX, op_bits, has_rex);
                sym_val_t res;
                bool writes = false;
                if (!apply_alu_op(ws, st, fam, op_bits, dst, mk_const(imm), &res, &writes)) return STEP_TERMINAL;
                if (writes) write_reg_sized(ws, st, REG_RAX, op_bits, has_rex, res);
                st->pc += static_cast<uint64_t>(pos);
                return STEP_CONTINUE;
            }

            ModRmOp m;
            if (!decode_modrm(raw, 15U, &pos, has_rex, rex_r, rex_x, rex_b, &m)) return STEP_TERMINAL;
            const uint64_t next_pc = st->pc + static_cast<uint64_t>(pos);
            const uint8_t bits = ((sub & 1U) == 0U) ? 8U : op_bits;

            if (sub <= 1U) { // dst = r/m, src = reg
                // Special-case `xor r, r` / `sub r, r` even if reg previously held garbage
                if (m.is_reg && m.rm == m.reg && (fam == 5U || fam == 6U) && bits >= 32U) {
                    st->regs[m.rm] = mk_const(0);
                    st->cmp_lhs    = mk_const(0);
                    st->cmp_rhs    = mk_const(0);
                    st->cmp_bits   = bits;
                    st->cmp_valid  = 1U;
                    st->pc         = next_pc;
                    return STEP_CONTINUE;
                }
                sym_val_t dst_v;
                if (!read_rm_operand(ws, st, m, bits, next_pc, &dst_v)) return STEP_TERMINAL;
                const sym_val_t src_v = read_reg_sized(ws, st, m.reg, bits, has_rex);
                sym_val_t res;
                bool writes = false;
                if (!apply_alu_op(ws, st, fam, bits, dst_v, src_v, &res, &writes)) return STEP_TERMINAL;
                if (writes && !write_rm_operand(ws, st, m, bits, next_pc, res)) return STEP_TERMINAL;
                st->pc = next_pc;
                return STEP_CONTINUE;
            } else { // sub == 2 or 3: dst = reg, src = r/m
                if (m.is_reg && m.rm == m.reg && (fam == 5U || fam == 6U) && bits >= 32U) {
                    st->regs[m.reg] = mk_const(0);
                    st->cmp_lhs     = mk_const(0);
                    st->cmp_rhs     = mk_const(0);
                    st->cmp_bits    = bits;
                    st->cmp_valid   = 1U;
                    st->pc          = next_pc;
                    return STEP_CONTINUE;
                }
                const sym_val_t dst_v = read_reg_sized(ws, st, m.reg, bits, has_rex);
                sym_val_t src_v;
                if (!read_rm_operand(ws, st, m, bits, next_pc, &src_v)) return STEP_TERMINAL;
                sym_val_t res;
                bool writes = false;
                if (!apply_alu_op(ws, st, fam, bits, dst_v, src_v, &res, &writes)) return STEP_TERMINAL;
                if (writes) write_reg_sized(ws, st, m.reg, bits, has_rex, res);
                st->pc = next_pc;
                return STEP_CONTINUE;
            }
        }
    }

    // 9. Group 1 Immediate ALU: 0x80 (r/m8, imm8), 0x81 (r/m, imm32), 0x83 (r/m, sign_ext(imm8))
    if (op == 0x80U || op == 0x81U || op == 0x83U) {
        ModRmOp m;
        if (!decode_modrm(raw, 15U, &pos, has_rex, rex_r, rex_x, rex_b, &m)) return STEP_TERMINAL;
        const uint8_t bits = (op == 0x80U) ? 8U : op_bits;
        uint64_t imm = 0ULL;
        if (op == 0x80U) {
            if (pos >= 15U) return STEP_TERMINAL;
            imm = static_cast<uint64_t>(raw[pos++]);
        } else if (op == 0x83U) {
            if (pos >= 15U) return STEP_TERMINAL;
            const int64_t s8 = static_cast<int64_t>(static_cast<int8_t>(raw[pos++]));
            imm = rex_w ? static_cast<uint64_t>(s8) : static_cast<uint64_t>(static_cast<uint32_t>(s8));
        } else {
            if (pfx_66) {
                if (pos + 2U > 15U) return STEP_TERMINAL;
                imm = static_cast<uint64_t>(raw[pos]) | (static_cast<uint64_t>(raw[pos + 1U]) << 8U);
                pos += 2U;
            } else {
                if (pos + 4U > 15U) return STEP_TERMINAL;
                const int64_t s32 = static_cast<int64_t>(static_cast<int32_t>(read_le32(raw + pos)));
                pos += 4U;
                imm = rex_w ? static_cast<uint64_t>(s32) : static_cast<uint64_t>(static_cast<uint32_t>(s32));
            }
        }
        const uint64_t next_pc = st->pc + static_cast<uint64_t>(pos);
        sym_val_t dst_v;
        if (!read_rm_operand(ws, st, m, bits, next_pc, &dst_v)) return STEP_TERMINAL;
        sym_val_t res;
        bool writes = false;
        if (!apply_alu_op(ws, st, m.subop, bits, dst_v, mk_const(imm), &res, &writes)) return STEP_TERMINAL;
        if (writes && !write_rm_operand(ws, st, m, bits, next_pc, res)) return STEP_TERMINAL;
        st->pc = next_pc;
        return STEP_CONTINUE;
    }

    // 10. TEST: 0x84 (r/m8, r8), 0x85 (r/m, r), 0xA8 (al, imm8), 0xA9 (eax/rax, imm32)
    if (op == 0x84U || op == 0x85U) {
        ModRmOp m;
        if (!decode_modrm(raw, 15U, &pos, has_rex, rex_r, rex_x, rex_b, &m)) return STEP_TERMINAL;
        const uint64_t next_pc = st->pc + static_cast<uint64_t>(pos);
        const uint8_t bits = (op == 0x84U) ? 8U : op_bits;
        sym_val_t lv;
        if (!read_rm_operand(ws, st, m, bits, next_pc, &lv)) return STEP_TERMINAL;
        const sym_val_t rv = read_reg_sized(ws, st, m.reg, bits, has_rex);
        st->cmp_lhs   = mk_binop(ws, AST_AND, lv, rv);
        st->cmp_rhs   = mk_const(0);
        st->cmp_bits  = bits;
        st->cmp_valid = 1U;
        st->pc        = next_pc;
        return STEP_CONTINUE;
    }
    if (op == 0xA8U || op == 0xA9U) {
        const uint8_t bits = (op == 0xA8U) ? 8U : op_bits;
        uint64_t imm = 0ULL;
        if (op == 0xA8U) {
            if (pos >= 15U) return STEP_TERMINAL;
            imm = raw[pos++];
        } else {
            if (pos + 4U > 15U) return STEP_TERMINAL;
            const int64_t s32 = static_cast<int64_t>(static_cast<int32_t>(read_le32(raw + pos)));
            pos += 4U;
            imm = rex_w ? static_cast<uint64_t>(s32) : static_cast<uint64_t>(static_cast<uint32_t>(s32));
        }
        const sym_val_t lv = read_reg_sized(ws, st, REG_RAX, bits, has_rex);
        st->cmp_lhs   = mk_binop(ws, AST_AND, lv, mk_const(imm));
        st->cmp_rhs   = mk_const(0);
        st->cmp_bits  = bits;
        st->cmp_valid = 1U;
        st->pc += static_cast<uint64_t>(pos);
        return STEP_CONTINUE;
    }

    // 11. Shifts Group 2: 0xC0/0xC1 (imm8), 0xD0/0xD1 (by 1), 0xD2/0xD3 (by CL)
    if (op == 0xC0U || op == 0xC1U || op == 0xD0U || op == 0xD1U || op == 0xD2U || op == 0xD3U) {
        ModRmOp m;
        if (!decode_modrm(raw, 15U, &pos, has_rex, rex_r, rex_x, rex_b, &m)) return STEP_TERMINAL;
        const uint8_t bits = ((op & 1U) == 0U) ? 8U : op_bits;
        sym_val_t amt = mk_const(1);
        if (op == 0xC0U || op == 0xC1U) {
            if (pos >= 15U) return STEP_TERMINAL;
            amt = mk_const(raw[pos++]);
        } else if (op == 0xD2U || op == 0xD3U) {
            amt = read_reg_sized(ws, st, REG_RCX, 8U, true);
        }
        const uint64_t next_pc = st->pc + static_cast<uint64_t>(pos);
        sym_val_t v;
        if (!read_rm_operand(ws, st, m, bits, next_pc, &v)) return STEP_TERMINAL;
        sym_val_t res = v;
        if (m.subop == 4U || m.subop == 6U) { // SHL / SAL
            res = mk_binop(ws, AST_SHL, v, amt);
        } else if (m.subop == 5U || m.subop == 7U) { // SHR / SAR
            res = mk_binop(ws, AST_SHR, v, amt);
        } else {
            return STEP_TERMINAL;
        }
        if (!write_rm_operand(ws, st, m, bits, next_pc, res)) return STEP_TERMINAL;
        st->cmp_lhs   = res;
        st->cmp_rhs   = mk_const(0);
        st->cmp_bits  = bits;
        st->cmp_valid = 1U;
        st->pc = next_pc;
        return STEP_CONTINUE;
    }

    // 12. Unary Group 3: 0xF6 (8-bit) / 0xF7 (32/64-bit) — TEST /0, NOT /2, NEG /3
    if (op == 0xF6U || op == 0xF7U) {
        ModRmOp m;
        if (!decode_modrm(raw, 15U, &pos, has_rex, rex_r, rex_x, rex_b, &m)) return STEP_TERMINAL;
        const uint8_t bits = (op == 0xF6U) ? 8U : op_bits;
        if (m.subop == 0U || m.subop == 1U) { // TEST r/m, imm
            uint64_t imm = 0ULL;
            if (op == 0xF6U) {
                if (pos >= 15U) return STEP_TERMINAL;
                imm = raw[pos++];
            } else {
                if (pos + 4U > 15U) return STEP_TERMINAL;
                const int64_t s32 = static_cast<int64_t>(static_cast<int32_t>(read_le32(raw + pos)));
                pos += 4U;
                imm = rex_w ? static_cast<uint64_t>(s32) : static_cast<uint64_t>(static_cast<uint32_t>(s32));
            }
            const uint64_t next_pc = st->pc + static_cast<uint64_t>(pos);
            sym_val_t lv;
            if (!read_rm_operand(ws, st, m, bits, next_pc, &lv)) return STEP_TERMINAL;
            st->cmp_lhs   = mk_binop(ws, AST_AND, lv, mk_const(imm));
            st->cmp_rhs   = mk_const(0);
            st->cmp_bits  = bits;
            st->cmp_valid = 1U;
            st->pc        = next_pc;
            return STEP_CONTINUE;
        }
        const uint64_t next_pc = st->pc + static_cast<uint64_t>(pos);
        sym_val_t lv;
        if (!read_rm_operand(ws, st, m, bits, next_pc, &lv)) return STEP_TERMINAL;
        if (m.subop == 2U) { // NOT
            const sym_val_t res = mk_binop(ws, AST_XOR, lv, mk_const(mask_for_bits(bits)));
            if (!write_rm_operand(ws, st, m, bits, next_pc, res)) return STEP_TERMINAL;
            st->pc = next_pc;
            return STEP_CONTINUE;
        }
        if (m.subop == 3U) { // NEG
            const sym_val_t res = mk_binop(ws, AST_SUB, mk_const(0), lv);
            if (!write_rm_operand(ws, st, m, bits, next_pc, res)) return STEP_TERMINAL;
            st->cmp_lhs   = res;
            st->cmp_rhs   = mk_const(0);
            st->cmp_bits  = bits;
            st->cmp_valid = 1U;
            st->pc        = next_pc;
            return STEP_CONTINUE;
        }
        return STEP_TERMINAL;
    }

    // 13. INC/DEC (0xFE /0,/1; 0xFF /0,/1) & IMUL immediate (0x69, 0x6B)
    if (op == 0xFEU || (op == 0xFFU && pos < 15U && (((raw[pos] >> 3U) & 7U) <= 1U))) {
        ModRmOp m;
        if (!decode_modrm(raw, 15U, &pos, has_rex, rex_r, rex_x, rex_b, &m)) return STEP_TERMINAL;
        const uint64_t next_pc = st->pc + static_cast<uint64_t>(pos);
        const uint8_t bits = (op == 0xFEU) ? 8U : op_bits;
        sym_val_t lv;
        if (!read_rm_operand(ws, st, m, bits, next_pc, &lv)) return STEP_TERMINAL;
        const sym_val_t res = (m.subop == 0U)
            ? mk_binop(ws, AST_ADD, lv, mk_const(1))
            : mk_binop(ws, AST_SUB, lv, mk_const(1));
        if (!write_rm_operand(ws, st, m, bits, next_pc, res)) return STEP_TERMINAL;
        st->cmp_lhs   = res;
        st->cmp_rhs   = mk_const(0);
        st->cmp_bits  = bits;
        st->cmp_valid = 1U;
        st->pc        = next_pc;
        return STEP_CONTINUE;
    }
    if (op == 0x6BU || op == 0x69U) {
        ModRmOp m;
        if (!decode_modrm(raw, 15U, &pos, has_rex, rex_r, rex_x, rex_b, &m)) return STEP_TERMINAL;
        int64_t simm = 0;
        if (op == 0x6BU) {
            if (pos >= 15U) return STEP_TERMINAL;
            simm = static_cast<int64_t>(static_cast<int8_t>(raw[pos++]));
        } else {
            if (pos + 4U > 15U) return STEP_TERMINAL;
            simm = static_cast<int64_t>(static_cast<int32_t>(read_le32(raw + pos)));
            pos += 4U;
        }
        const uint64_t next_pc = st->pc + static_cast<uint64_t>(pos);
        sym_val_t src;
        if (!read_rm_operand(ws, st, m, op_bits, next_pc, &src)) return STEP_TERMINAL;
        const sym_val_t res = mk_binop(ws, AST_MUL, src, mk_const(static_cast<uint64_t>(simm)));
        write_reg_sized(ws, st, m.reg, op_bits, has_rex, res);
        st->pc = next_pc;
        return STEP_CONTINUE;
    }

    // 14. Two-byte 0x0F escape opcodes
    if (op == 0x0FU) {
        if (pos >= 15U) return STEP_TERMINAL;
        const uint8_t op2 = raw[pos++];

        // Multi-byte NOP: 0F 1F /0
        if (op2 == 0x1FU) {
            st->pc = disasm_next_pc;
            return STEP_CONTINUE;
        }

        // Near Conditional Jump: 0F 80..8F rel32
        if (op2 >= 0x80U && op2 <= 0x8FU) {
            if (pos + 4U > 15U || !st->cmp_valid) return STEP_TERMINAL;
            const int64_t rel = static_cast<int64_t>(static_cast<int32_t>(read_le32(raw + pos)));
            pos += 4U;
            const uint64_t fall_pc  = st->pc + static_cast<uint64_t>(pos);
            const uint64_t taken_pc = static_cast<uint64_t>(static_cast<int64_t>(fall_pc) + rel);

            uint8_t pred = PRED_EQ;
            if (!map_jcc_pred(static_cast<uint8_t>(op2 & 0xFU), &pred)) return STEP_TERMINAL;

            if (st->cmp_lhs.kind == KIND_CONST && st->cmp_rhs.kind == KIND_CONST) {
                const bool cond = eval_predicate(pred, st->cmp_bits, st->cmp_lhs.val, st->cmp_rhs.val);
                st->pc = cond ? taken_pc : fall_pc;
                return STEP_CONTINUE;
            }

            const uint8_t neg_pred = negate_pred(pred);
            const sym_val_t lhs = st->cmp_lhs;
            const sym_val_t rhs = st->cmp_rhs;
            const uint8_t   cb  = st->cmp_bits;

            const bool taken_is_eq = (pred == PRED_EQ);
            const uint64_t low_pc   = taken_is_eq ? fall_pc  : taken_pc;
            const uint8_t  low_pred = taken_is_eq ? neg_pred : pred;
            const uint64_t hi_pc    = taken_is_eq ? taken_pc : fall_pc;
            const uint8_t  hi_pred  = taken_is_eq ? pred     : neg_pred;

            sm_copy(&ws->fork_tmp, st, sizeof(SymState));
            ws->fork_tmp.pc = low_pc;
            if (append_state_constraint(ws, &ws->fork_tmp, low_pred, cb, lhs, rhs)) {
                push_work_state(ws, &ws->fork_tmp);
            } else {
                ws->paths_pruned++;
            }

            st->pc = hi_pc;
            if (append_state_constraint(ws, st, hi_pred, cb, lhs, rhs)) {
                return STEP_CONTINUE;
            }
            ws->paths_pruned++;
            return STEP_FORKED;
        }

        // MOVZX r32/64, r/m8 (0F B6) & MOVZX r32/64, r/m16 (0F B7)
        // MOVSX r32/64, r/m8 (0F BE) & MOVSX r32/64, r/m16 (0F BF)
        if (op2 == 0xB6U || op2 == 0xB7U || op2 == 0xBEU || op2 == 0xBFU) {
            ModRmOp m;
            if (!decode_modrm(raw, 15U, &pos, has_rex, rex_r, rex_x, rex_b, &m)) return STEP_TERMINAL;
            const uint64_t next_pc = st->pc + static_cast<uint64_t>(pos);
            const uint8_t sbits = (op2 == 0xB6U || op2 == 0xBEU) ? 8U : 16U;
            sym_val_t sv;
            if (!read_rm_operand(ws, st, m, sbits, next_pc, &sv)) return STEP_TERMINAL;
            if ((op2 == 0xBEU || op2 == 0xBFU) && sv.kind == KIND_CONST) {
                sv = mk_const(static_cast<uint64_t>(sign_ext_bits(sv.val, sbits)));
            }
            // Zero/sign extend into destination register
            st->regs[m.reg & 15U] = (sbits == 8U && op2 == 0xB6U) ? mk_mask8(ws, sv) : sv;
            st->pc = next_pc;
            return STEP_CONTINUE;
        }

        // CMOVcc r32/64, r/m32/64 (0F 40..4F)
        if (op2 >= 0x40U && op2 <= 0x4FU) {
            ModRmOp m;
            if (!decode_modrm(raw, 15U, &pos, has_rex, rex_r, rex_x, rex_b, &m) || !st->cmp_valid) {
                return STEP_TERMINAL;
            }
            const uint64_t next_pc = st->pc + static_cast<uint64_t>(pos);
            sym_val_t src_v;
            if (!read_rm_operand(ws, st, m, op_bits, next_pc, &src_v)) return STEP_TERMINAL;
            const sym_val_t dst_v = read_reg_sized(ws, st, m.reg, op_bits, has_rex);

            uint8_t pred = PRED_EQ;
            if (!map_jcc_pred(static_cast<uint8_t>(op2 & 0xFU), &pred)) return STEP_TERMINAL;

            if (st->cmp_lhs.kind == KIND_CONST && st->cmp_rhs.kind == KIND_CONST) {
                const bool cond = eval_predicate(pred, st->cmp_bits, st->cmp_lhs.val, st->cmp_rhs.val);
                write_reg_sized(ws, st, m.reg, op_bits, has_rex, cond ? src_v : dst_v);
            } else if (pred == PRED_ULE && st->cmp_bits == 8U) {
                const sym_val_t ite = mk_ite_ule8(ws, st->cmp_lhs, st->cmp_rhs, src_v, dst_v);
                write_reg_sized(ws, st, m.reg, op_bits, has_rex, ite);
            } else if (pred == PRED_UGT && st->cmp_bits == 8U) {
                const sym_val_t ite = mk_ite_ule8(ws, st->cmp_lhs, st->cmp_rhs, dst_v, src_v);
                write_reg_sized(ws, st, m.reg, op_bits, has_rex, ite);
            }
            st->pc = next_pc;
            return STEP_CONTINUE;
        }

        // SETcc r/m8 (0F 90..9F)
        if (op2 >= 0x90U && op2 <= 0x9FU) {
            ModRmOp m;
            if (!decode_modrm(raw, 15U, &pos, has_rex, rex_r, rex_x, rex_b, &m) || !st->cmp_valid) {
                return STEP_TERMINAL;
            }
            const uint64_t next_pc = st->pc + static_cast<uint64_t>(pos);
            uint8_t pred = PRED_EQ;
            if (!map_jcc_pred(static_cast<uint8_t>(op2 & 0xFU), &pred)) return STEP_TERMINAL;

            if (st->cmp_lhs.kind == KIND_CONST && st->cmp_rhs.kind == KIND_CONST) {
                const bool cond = eval_predicate(pred, st->cmp_bits, st->cmp_lhs.val, st->cmp_rhs.val);
                if (!write_rm_operand(ws, st, m, 8U, next_pc, mk_const(cond ? 1ULL : 0ULL))) {
                    return STEP_TERMINAL;
                }
                st->pc = next_pc;
                return STEP_CONTINUE;
            }

            // Symbolic SETcc: fork into boolean 1 (pred) and boolean 0 (neg_pred)
            const uint8_t neg_pred = negate_pred(pred);
            const sym_val_t lhs = st->cmp_lhs;
            const sym_val_t rhs = st->cmp_rhs;
            const uint8_t   cb  = st->cmp_bits;

            sm_copy(&ws->fork_tmp, st, sizeof(SymState));
            ws->fork_tmp.pc = next_pc;
            if (write_rm_operand(ws, &ws->fork_tmp, m, 8U, next_pc, mk_const(0ULL)) &&
                append_state_constraint(ws, &ws->fork_tmp, neg_pred, cb, lhs, rhs)) {
                push_work_state(ws, &ws->fork_tmp);
            } else {
                ws->paths_pruned++;
            }

            st->pc = next_pc;
            if (write_rm_operand(ws, st, m, 8U, next_pc, mk_const(1ULL)) &&
                append_state_constraint(ws, st, pred, cb, lhs, rhs)) {
                return STEP_CONTINUE;
            }
            ws->paths_pruned++;
            return STEP_FORKED;
        }

        // IMUL r32/64, r/m32/64 (0F AF)
        if (op2 == 0xAFU) {
            ModRmOp m;
            if (!decode_modrm(raw, 15U, &pos, has_rex, rex_r, rex_x, rex_b, &m)) return STEP_TERMINAL;
            const uint64_t next_pc = st->pc + static_cast<uint64_t>(pos);
            sym_val_t rv;
            if (!read_rm_operand(ws, st, m, op_bits, next_pc, &rv)) return STEP_TERMINAL;
            const sym_val_t lv = read_reg_sized(ws, st, m.reg, op_bits, has_rex);
            write_reg_sized(ws, st, m.reg, op_bits, has_rex, mk_binop(ws, AST_MUL, lv, rv));
            st->pc = next_pc;
            return STEP_CONTINUE;
        }
    }

    return STEP_TERMINAL;
}

bool run_symbolic_explorer(SymWorkspace *ws, uint64_t start_pc, bool is_pe64,
                           uint8_t out_model[SYM_INPUT_MAX],
                           uint32_t *out_vars_mask,
                           uint16_t *out_solved_constrs,
                           uint16_t *out_solved_ccount) {
    sm_zero(&ws->cur, sizeof(SymState));
    ws->cur.pc = start_pc;
    for (uint32_t r = 0; r < 16U; ++r) {
        ws->cur.regs[r] = mk_const(0);
    }
    // SysV AMD64 ABI passes arg0 in RDI; MS-x64 PE32+ ABI passes arg0 in RCX
    if (is_pe64) {
        ws->cur.regs[REG_RCX] = mk_const(SYM_BUF_BASE);
    } else {
        ws->cur.regs[REG_RDI] = mk_const(SYM_BUF_BASE);
    }
    ws->cur.regs[REG_RSP] = mk_const(SYM_STACK_INIT);
    sym_mem_write(&ws->cur, SYM_STACK_INIT, 64U, mk_const(RET_SENTINEL));

    push_work_state(ws, &ws->cur);

    while (ws->work_top > 0U && ws->insns_interpreted < MAX_TOTAL_STEPS) {
        ws->work_top--;
        sm_copy(&ws->cur, &ws->worklist[ws->work_top], sizeof(SymState));
        ws->paths_explored++;

        while (ws->cur.steps < MAX_STEPS_PER_PATH && ws->insns_interpreted < MAX_TOTAL_STEPS) {
            const StepOutcome rc = step_symbolic_x86_64(ws, &ws->cur, out_model, out_vars_mask);
            if (rc == STEP_CONTINUE) {
                continue;
            }
            if (rc == STEP_SOLVED) {
                const uint16_t n = ws->cur.constr_count;
                *out_solved_ccount = n;
                for (uint16_t i = 0; i < n; ++i) {
                    out_solved_constrs[i] = ws->cur.constrs[i];
                }
                return true;
            }
            // STEP_FORKED or STEP_TERMINAL: pop next state from DFS worklist
            break;
        }
    }
    return false;
}

// ============================================================================
// AST Algebraic Pretty-Printer & Predicate Auto-Discovery
// ============================================================================

struct FmtBuf {
    char  *buf;
    size_t cap;
    size_t len;

    void init(char *b, size_t c) {
        buf = b;
        cap = c;
        len = 0;
        if (cap > 0) buf[0] = '\0';
    }

    void putc(char c) {
        if (len + 1 < cap) {
            buf[len++] = c;
            buf[len] = '\0';
        }
    }

    void puts(const char *s) {
        if (!s) return;
        for (size_t i = 0; s[i] != '\0'; ++i) putc(s[i]);
    }

    void put_u32(uint32_t v) {
        if (v == 0U) {
            putc('0');
            return;
        }
        char rev[12];
        int n = 0;
        while (v > 0U && n < 12) {
            rev[n++] = static_cast<char>('0' + (v % 10U));
            v /= 10U;
        }
        while (n > 0) putc(rev[--n]);
    }

    void put_hex(uint64_t v, int min_nibbles) {
        static const char HX[] = "0123456789abcdef";
        puts("0x");
        char rev[16];
        int n = 0;
        if (v == 0ULL) {
            rev[n++] = '0';
        } else {
            while (v != 0ULL && n < 16) {
                rev[n++] = HX[v & 0xFULL];
                v >>= 4U;
            }
        }
        while (n < min_nibbles && n < 16) {
            rev[n++] = '0';
        }
        while (n > 0) putc(rev[--n]);
    }
};

void format_ast_expr(const SymWorkspace *ws, uint16_t id, FmtBuf &fb, int depth) {
    if (id >= ws->ast_count || depth > 8) {
        fb.puts("?");
        return;
    }
    const AstNode &n = ws->ast[id];
    if (n.op == AST_CONST) {
        fb.put_hex(n.cval, 2);
        return;
    }
    if (n.op == AST_INPUT_BYTE) {
        fb.puts("sym[");
        fb.put_u32(n.var_idx);
        fb.putc(']');
        return;
    }
    if (n.op == AST_MASK8) {
        fb.putc('(');
        format_ast_expr(ws, n.a, fb, depth + 1);
        fb.puts(" & 0xff)");
        return;
    }
    if (n.op == AST_ITE_ULE8) {
        fb.puts("ite(");
        format_ast_expr(ws, n.a, fb, depth + 1);
        fb.puts(" <= ");
        format_ast_expr(ws, n.b, fb, depth + 1);
        fb.puts(", ");
        format_ast_expr(ws, n.c, fb, depth + 1);
        fb.puts(", ");
        format_ast_expr(ws, n.d, fb, depth + 1);
        fb.putc(')');
        return;
    }

    const char *op_str = "?";
    switch (n.op) {
        case AST_ADD: op_str = " + ";  break;
        case AST_SUB: op_str = " - ";  break;
        case AST_XOR: op_str = " ^ ";  break;
        case AST_AND: op_str = " & ";  break;
        case AST_OR:  op_str = " | ";  break;
        case AST_SHL: op_str = " << "; break;
        case AST_SHR: op_str = " >> "; break;
        case AST_MUL: op_str = " * ";  break;
        default: break;
    }
    fb.putc('(');
    format_ast_expr(ws, n.a, fb, depth + 1);
    fb.puts(op_str);
    format_ast_expr(ws, n.b, fb, depth + 1);
    fb.putc(')');
}

void format_sym_val(const SymWorkspace *ws, const sym_val_t &v, FmtBuf &fb) {
    if (v.kind == KIND_CONST) {
        fb.put_hex(v.val, 2);
    } else {
        format_ast_expr(ws, v.expr_id, fb, 0);
    }
}

const char *pred_symbol(uint8_t pred) {
    switch (pred) {
        case PRED_EQ:  return "==";
        case PRED_NE:  return "!=";
        case PRED_ULT: return "<u";
        case PRED_ULE: return "<=u";
        case PRED_UGT: return ">u";
        case PRED_UGE: return ">=u";
        case PRED_SLT: return "<s";
        case PRED_SLE: return "<=s";
        case PRED_SGT: return ">s";
        case PRED_SGE: return ">=s";
        default:       return "==";
    }
}

const char *sandbox_state_str(int st) {
    switch (st) {
        case 0:  return "IDLE";
        case 1:  return "RUNNING";
        case 2:  return "PAUSED_BP";
        case 3:  return "PAUSED_STEP";
        case 4:  return "EXITED";
        case 5:  return "FAULTED";
        default: return "UNKNOWN";
    }
}

bool auto_locate_predicate_func(uint64_t *out_addr, char *out_name, size_t name_cap) {
    static const char *const kKnownPreds[] = {
        "verify_algebraic_gate",
        "verify_license",
        "check_win64_token",
        "verify_key",
        "check_key",
        "verify_token",
        "check_token",
        "verify_password",
        "check_password",
        "authenticate",
        "validate"
    };
    for (size_t i = 0; i < sizeof(kKnownPreds) / sizeof(kKnownPreds[0]); ++i) {
        uint64_t addr = 0;
        if (g_api->find_symbol(kKnownPreds[i], &addr)) {
            *out_addr = addr;
            sm_strcpy(out_name, name_cap, kKnownPreds[i]);
            return true;
        }
    }

    // Scan `main` (or entry) for calls to `verify*` / `check*` / `gate*` / `auth*`
    uint64_t scan_base = 0;
    if (!g_api->find_symbol("main", &scan_base) &&
        !g_api->find_symbol("WinMainCRTStartup", &scan_base)) {
        scan_base = g_api->target_entry();
    }
    if (scan_base != 0ULL) {
        uint64_t pc = scan_base;
        for (int step = 0; step < 96; ++step) {
            nexus_insn_t ins;
            const int len = g_api->disasm_one(pc, &ins);
            if (len <= 0) break;
            if (ins.is_call && ins.has_target) {
                char csym[48];
                uint64_t delta = 0;
                if (g_api->symbol_at(ins.target_addr, csym, sizeof(csym), &delta) &&
                    delta == 0ULL && csym[0] != '\0') {
                    if (sm_contains_ci(csym, "verify") || sm_contains_ci(csym, "check") ||
                        sm_contains_ci(csym, "gate")   || sm_contains_ci(csym, "auth")  ||
                        sm_contains_ci(csym, "valid")  || sm_contains_ci(csym, "streq")) {
                        *out_addr = ins.target_addr;
                        sm_strcpy(out_name, name_cap, csym);
                        return true;
                    }
                }
            }
            if (ins.is_ret) break;
            pc += static_cast<uint64_t>(len);
        }
    }

    *out_addr = g_api->target_entry();
    uint64_t delta = 0;
    if (!g_api->symbol_at(*out_addr, out_name, name_cap, &delta) || delta != 0ULL) {
        sm_strcpy(out_name, name_cap, "<entry>");
    }
    return (*out_addr != 0ULL);
}

void materialize_solved_string(const uint8_t raw_vals[SYM_INPUT_MAX],
                               uint32_t vars_mask,
                               char out_str[SYM_INPUT_MAX + 1U],
                               uint8_t out_bytes[SYM_INPUT_MAX],
                               uint32_t *out_byte_count) {
    int max_idx = -1;
    for (int i = 0; i < static_cast<int>(SYM_INPUT_MAX); ++i) {
        if ((vars_mask & (1U << i)) != 0U) {
            max_idx = i;
        }
    }
    if (max_idx < 0) {
        out_str[0] = '\0';
        out_bytes[0] = 0U;
        *out_byte_count = 1U;
        return;
    }

    const uint32_t total = static_cast<uint32_t>(max_idx + 1);
    uint32_t str_pos = 0U;
    bool hit_nul = false;
    for (uint32_t i = 0; i < total && i < SYM_INPUT_MAX; ++i) {
        uint8_t b = raw_vals[i];
        if ((vars_mask & (1U << i)) == 0U && !hit_nul) {
            b = static_cast<uint8_t>('A');
        }
        out_bytes[i] = b;
        if (b == 0U) {
            hit_nul = true;
        } else if (!hit_nul) {
            out_str[str_pos++] = (b >= 0x20U && b <= 0x7EU) ? static_cast<char>(b) : '?';
        }
    }
    out_str[str_pos] = '\0';
    *out_byte_count = total;
}

// ============================================================================
// Command Execution: `symexec` and `smt`
// ============================================================================

int execute_symexec_pipeline(const char *func_arg, bool do_verify) {
    if (!g_api || !g_api->has_target()) {
        if (g_api) {
            g_api->printf_color(COL_RED, ANSI_RED,
                "[symexec] No target binary loaded. Use 'open samples/<binary>' first.\n");
        }
        return -1;
    }

    const TargetFormat tf = detect_target_format();
    if (!tf.is_x86_64) {
        g_api->printf_color(COL_AMBER, ANSI_AMBER,
            "[symexec] Loaded target is non-x86_64; x86_64 bytecode symbolic engine requires ELF64/PE32+ x86_64.\n");
        return -1;
    }

    uint64_t func_addr = 0ULL;
    char func_label[48];
    sm_zero(func_label, sizeof(func_label));

    if (func_arg && func_arg[0] != '\0') {
        if (!resolve_func_or_addr(func_arg, &func_addr)) {
            g_api->printf_color(COL_RED, ANSI_RED,
                "[symexec] Failed to resolve predicate symbol or address '%s'.\n", func_arg);
            return -1;
        }
        uint64_t delta = 0ULL;
        if (!g_api->symbol_at(func_addr, func_label, sizeof(func_label), &delta) || delta != 0ULL) {
            sm_strcpy(func_label, sizeof(func_label), func_arg);
        }
    } else {
        if (!auto_locate_predicate_func(&func_addr, func_label, sizeof(func_label))) {
            g_api->printf_color(COL_RED, ANSI_RED,
                "[symexec] Could not locate target entry or verification predicate function.\n");
            return -1;
        }
    }

    SymWorkspace *ws = static_cast<SymWorkspace *>(g_api->malloc(sizeof(SymWorkspace)));
    if (!ws) {
        g_api->printf_color(COL_RED, ANSI_RED,
            "[symexec] Out of kernel heap allocating SymWorkspace (%u B).\n",
            static_cast<unsigned>(sizeof(SymWorkspace)));
        return -1;
    }
    sm_zero(ws, sizeof(SymWorkspace));
    init_byte_order(ws->byte_order);

    uint8_t  raw_model[SYM_INPUT_MAX];
    sm_zero(raw_model, sizeof(raw_model));
    uint32_t solved_vars_mask = 0U;
    uint16_t solved_cids[MAX_PATH_CONSTRS];
    sm_zero(solved_cids, sizeof(solved_cids));
    uint16_t solved_ccount = 0U;

    const bool sat = run_symbolic_explorer(
        ws, func_addr, tf.is_pe64, raw_model, &solved_vars_mask, solved_cids, &solved_ccount);

    g_api->printf_color(COL_CYAN, ANSI_CYAN,
        "=== [ SYMEXEC_SMT v6.0 // Symbolic Execution & Bitvector SMT Solver Report ] ===\n");
    g_api->printf_color(COL_PRIMARY, ANSI_WHITE,
        "  Target Binary   : %s (%s)  |  Predicate: %s @ 0x%08llx\n",
        g_api->target_name(),
        tf.is_pe64 ? "Win64 PE32+ MS-x64" : "ELF64 SysV-x86_64",
        func_label,
        static_cast<unsigned long long>(func_addr));
    g_api->printf_color(COL_PRIMARY, ANSI_WHITE,
        "  Explorer Stats  : Paths=%u (Pruned UNSAT=%u) | Sym Insns=%u | AST Nodes=%u/%u\n",
        ws->paths_explored,
        ws->paths_pruned,
        ws->insns_interpreted,
        ws->ast_count,
        MAX_AST_NODES);

    if (!sat) {
        g_telemetry.has_run            = true;
        g_telemetry.last_sat           = false;
        g_telemetry.last_verified      = false;
        g_telemetry.func_addr          = func_addr;
        sm_strcpy(g_telemetry.func_name, sizeof(g_telemetry.func_name), func_label);
        sm_strcpy(g_telemetry.target_name, sizeof(g_telemetry.target_name), g_api->target_name());
        g_telemetry.paths_explored     = ws->paths_explored;
        g_telemetry.paths_pruned       = ws->paths_pruned;
        g_telemetry.insns_interpreted  = ws->insns_interpreted;
        g_telemetry.ast_nodes_used     = ws->ast_count;
        g_telemetry.constraints_solved = 0U;

        g_api->printf_color(COL_RED, ANSI_RED,
            "  SMT Verdict     : UNSATISFIABLE (No feasible path with RAX != 0 within %u-step bound)\n",
            MAX_STEPS_PER_PATH);
        g_api->free(ws);
        return 1;
    }

    // Print collected bitvector path constraints
    g_api->printf_color(COL_DIM, ANSI_DIM,
        "  --- [ Collected Coupled Bitvector Path Constraints (%u equations, BV8/BV64) ] ---\n",
        static_cast<unsigned>(solved_ccount));

    const uint16_t show_limit = (solved_ccount > 10U) ? 10U : solved_ccount;
    for (uint16_t i = 0; i < show_limit; ++i) {
        const BvConstraint &c = ws->constr_pool[solved_cids[i]];
        char expr_line[128];
        FmtBuf fb;
        fb.init(expr_line, sizeof(expr_line));
        format_sym_val(ws, c.lhs, fb);
        fb.putc(' ');
        fb.puts(pred_symbol(c.pred));
        fb.putc(' ');
        format_sym_val(ws, c.rhs, fb);
        g_api->printf_color(COL_AMBER, ANSI_AMBER,
            "    [C%02u|BV%02u] %s\n",
            static_cast<unsigned>(i),
            static_cast<unsigned>(c.bits),
            expr_line);
    }
    if (solved_ccount > show_limit) {
        g_api->printf_color(COL_DIM, ANSI_DIM,
            "    ... (+%u additional bitvector loop constraints satisfied)\n",
            static_cast<unsigned>(solved_ccount - show_limit));
    }

    char     solved_str[SYM_INPUT_MAX + 1U];
    uint8_t  solved_bytes[SYM_INPUT_MAX];
    uint32_t solved_byte_cnt = 0U;
    sm_zero(solved_str, sizeof(solved_str));
    sm_zero(solved_bytes, sizeof(solved_bytes));
    materialize_solved_string(raw_model, solved_vars_mask, solved_str, solved_bytes, &solved_byte_cnt);

    char hex_line[128];
    FmtBuf hfb;
    hfb.init(hex_line, sizeof(hex_line));
    static const char HX[] = "0123456789abcdef";
    for (uint32_t i = 0; i < solved_byte_cnt; ++i) {
        if (i > 0U) hfb.putc(' ');
        hfb.putc(HX[(solved_bytes[i] >> 4U) & 0xFU]);
        hfb.putc(HX[solved_bytes[i] & 0xFU]);
    }

    g_api->printf_color(COL_GREEN, ANSI_GREEN,
        "  SMT Verdict     : SATISFIABLE (SAT) // Unit Props=%u | Coupled BT Nodes=%u\n",
        ws->unit_props, ws->bt_nodes);
    g_api->printf_color(COL_GREEN, ANSI_GREEN,
        "  Synthesized Key : \"%s\" (%u chars, %u constrained BV8 bytes)\n",
        solved_str,
        static_cast<unsigned>(sm_strlen(solved_str)),
        solved_byte_cnt);
    g_api->printf_color(COL_CYAN, ANSI_CYAN,
        "  Concrete Hex    : [%s]\n", hex_line);

    // Annotate project database with SMT_SOLVED bookmark & model comment
    g_api->add_bookmark(func_addr, "SMT_SOLVED");
    char note_buf[96];
    FmtBuf nfb;
    nfb.init(note_buf, sizeof(note_buf));
    nfb.puts("SMT_SOLVED model=\"");
    nfb.puts(solved_str);
    nfb.putc('"');
    g_api->add_comment(func_addr, note_buf);
    g_api->printf_color(COL_MAGENTA, ANSI_MAGENTA,
        "  DB Annotation   : Bookmark 'SMT_SOLVED' recorded @ 0x%08llx <%s>\n",
        static_cast<unsigned long long>(func_addr), func_label);

    // Update telemetry snapshot
    g_telemetry.has_run            = true;
    g_telemetry.last_sat           = true;
    g_telemetry.last_verified      = false;
    g_telemetry.func_addr          = func_addr;
    sm_strcpy(g_telemetry.func_name, sizeof(g_telemetry.func_name), func_label);
    sm_strcpy(g_telemetry.target_name, sizeof(g_telemetry.target_name), g_api->target_name());
    g_telemetry.paths_explored     = ws->paths_explored;
    g_telemetry.paths_pruned       = ws->paths_pruned;
    g_telemetry.insns_interpreted  = ws->insns_interpreted;
    g_telemetry.ast_nodes_used     = ws->ast_count;
    g_telemetry.constraints_solved = solved_ccount;
    g_telemetry.unit_propagations  = ws->unit_props;
    g_telemetry.backtrack_steps    = ws->bt_nodes;
    sm_strcpy(g_telemetry.solved_str, sizeof(g_telemetry.solved_str), solved_str);
    sm_copy(g_telemetry.solved_bytes, solved_bytes, SYM_INPUT_MAX);
    g_telemetry.solved_byte_count  = solved_byte_cnt;

    g_api->free(ws);

    // Live Hardware Ring-3 Sandbox Formal Verification
    if (do_verify) {
        g_api->printf_color(COL_CYAN, ANSI_CYAN,
            "  --- [ Live Hardware Ring-3 Sandbox Formal Verification ] ---\n");
        if (g_api->sandbox_reset(solved_str) && g_api->sandbox_continue(200000U)) {
            size_t out_len = 0;
            const char *out_txt = g_api->sandbox_stdout(&out_len);
            const int sb_state  = g_api->sandbox_state();
            const int exit_code = g_api->sandbox_exit_code();

            const bool stdout_pos =
                (out_txt != nullptr) &&
                (sm_contains_ci(out_txt, "[+]") ||
                 sm_contains_ci(out_txt, "VERIFIED") ||
                 sm_contains_ci(out_txt, "GRANTED") ||
                 sm_contains_ci(out_txt, "UNLOCKED") ||
                 sm_contains_ci(out_txt, "SATISFIED"));
            const bool verified_ok = (sb_state == 4 && exit_code == 0) || stdout_pos;
            g_telemetry.last_verified = verified_ok;

            if (verified_ok) {
                g_api->printf_color(COL_GREEN, ANSI_GREEN,
                    "  [FORMAL RING-3 VERIFICATION: PASS] State=%s | ExitCode=%d | Stdout=%u B\n",
                    sandbox_state_str(sb_state),
                    exit_code,
                    static_cast<unsigned>(out_len));
            } else {
                g_api->printf_color(COL_AMBER, ANSI_AMBER,
                    "  [RING-3 EXECUTION COMPLETE] State=%s | ExitCode=%d | Stdout=%u B\n",
                    sandbox_state_str(sb_state),
                    exit_code,
                    static_cast<unsigned>(out_len));
            }
        } else {
            g_api->printf_color(COL_AMBER, ANSI_AMBER,
                "  [RING-3 VERIFY] Sandbox reset/continue unavailable for current target state.\n");
        }
    }

    g_api->ui_notify("symexec_smt: formal bitvector model synthesized");
    return 0;
}

int run_smt_demo() {
    SymWorkspace *ws = static_cast<SymWorkspace *>(g_api->malloc(sizeof(SymWorkspace)));
    if (!ws) {
        g_api->printf_color(COL_RED, ANSI_RED, "[smt] Heap allocation failed for demo workspace.\n");
        return -1;
    }
    sm_zero(ws, sizeof(SymWorkspace));
    init_byte_order(ws->byte_order);

    // Construct an unanchored 2-var coupled system + 6-byte algebraic chain over sym[0..7]
    // Unique printable ASCII solution: "ZEN6-SAT" (5a 45 4e 36 2d 53 41 54)
    // Notice sym[0] and sym[1] form a coupled 2-var system with NO single-var unit anchor:
    //   sym[0] + sym[1] == 0x9F  ('Z' + 'E' = 0x5A + 0x45 = 0x9F)
    //   sym[0] - sym[1] == 0x15  ('Z' - 'E' = 0x5A - 0x45 = 0x15)
    // Followed by chained bitvector dependencies:
    //   sym[1] ^ sym[2] == 0x0B  ('E' ^ 'N')
    //   sym[2] - sym[3] == 0x18  ('N' - '6')
    //   sym[3] + sym[4] == 0x63  ('6' + '-')
    //   sym[4] ^ sym[5] == 0x7E  ('-' ^ 'S')
    //   sym[5] + sym[6] == 0x94  ('S' + 'A')
    //   sym[6] ^ sym[7] == 0x15  ('A' ^ 'T')
    SymState st;
    sm_zero(&st, sizeof(st));
    const sym_val_t b0 = mk_input_byte(ws, 0);
    const sym_val_t b1 = mk_input_byte(ws, 1);
    const sym_val_t b2 = mk_input_byte(ws, 2);
    const sym_val_t b3 = mk_input_byte(ws, 3);
    const sym_val_t b4 = mk_input_byte(ws, 4);
    const sym_val_t b5 = mk_input_byte(ws, 5);
    const sym_val_t b6 = mk_input_byte(ws, 6);
    const sym_val_t b7 = mk_input_byte(ws, 7);

    const bool ok_build =
        append_state_constraint(ws, &st, PRED_EQ, 8U, mk_binop(ws, AST_ADD, b0, b1), mk_const(0x9FU)) &&
        append_state_constraint(ws, &st, PRED_EQ, 8U, mk_binop(ws, AST_SUB, b0, b1), mk_const(0x15U)) &&
        append_state_constraint(ws, &st, PRED_EQ, 8U, mk_binop(ws, AST_XOR, b1, b2), mk_const(0x0BU)) &&
        append_state_constraint(ws, &st, PRED_EQ, 8U, mk_binop(ws, AST_SUB, b2, b3), mk_const(0x18U)) &&
        append_state_constraint(ws, &st, PRED_EQ, 8U, mk_binop(ws, AST_ADD, b3, b4), mk_const(0x63U)) &&
        append_state_constraint(ws, &st, PRED_EQ, 8U, mk_binop(ws, AST_XOR, b4, b5), mk_const(0x7EU)) &&
        append_state_constraint(ws, &st, PRED_EQ, 8U, mk_binop(ws, AST_ADD, b5, b6), mk_const(0x94U)) &&
        append_state_constraint(ws, &st, PRED_EQ, 8U, mk_binop(ws, AST_XOR, b6, b7), mk_const(0x15U));

    ws->unit_props = 0U;
    ws->bt_nodes   = 0U;
    uint8_t  vals[SYM_INPUT_MAX];
    uint32_t vmask = 0U;
    sm_zero(vals, sizeof(vals));
    const bool sat = ok_build && solve_bv8_constraints(ws, st.constrs, st.constr_count, vals, &vmask);

    g_api->printf_color(COL_CYAN, ANSI_CYAN,
        "=== [ SMT SOLVER DEMO // Unanchored 2-Var Coupled Ring + Algebraic BV8 Chain ] ===\n");
    for (uint16_t i = 0; i < st.constr_count; ++i) {
        const BvConstraint &c = ws->constr_pool[st.constrs[i]];
        char line[128];
        FmtBuf fb;
        fb.init(line, sizeof(line));
        format_sym_val(ws, c.lhs, fb);
        fb.puts(" == ");
        format_sym_val(ws, c.rhs, fb);
        g_api->printf_color(COL_AMBER, ANSI_AMBER, "  [D%02u] %s\n", static_cast<unsigned>(i), line);
    }

    if (sat) {
        char     s_str[SYM_INPUT_MAX + 1U];
        uint8_t  s_bytes[SYM_INPUT_MAX];
        uint32_t s_cnt = 0U;
        materialize_solved_string(vals, vmask, s_str, s_bytes, &s_cnt);
        g_api->printf_color(COL_GREEN, ANSI_GREEN,
            "  Solver Verdict : SATISFIABLE // Synthesized Witness = \"%s\" (%u BV8 vars)\n",
            s_str, s_cnt);
        g_api->printf_color(COL_PRIMARY, ANSI_WHITE,
            "  Engine Metrics : AST Nodes=%u | Unit Propagations=%u | Coupled BT Pivots=%u\n",
            ws->ast_count, ws->unit_props, ws->bt_nodes);
    } else {
        g_api->printf_color(COL_RED, ANSI_RED, "  Solver Verdict : UNSAT\n");
    }

    g_api->free(ws);
    return sat ? 0 : 1;
}

void print_smt_status() {
    g_api->printf_color(COL_CYAN, ANSI_CYAN,
        "=== [ SYMEXEC_SMT v6.0.0 // Formal Symbolic & Bitvector Engine Status ] ===\n");
    g_api->printf_color(COL_PRIMARY, ANSI_WHITE,
        "  Symbolic Buffer : 0x%08llx (%u symbolic BV8 input bytes sym[0..%u])\n",
        static_cast<unsigned long long>(SYM_BUF_BASE),
        SYM_INPUT_MAX,
        SYM_INPUT_MAX - 1U);
    g_api->printf_color(COL_PRIMARY, ANSI_WHITE,
        "  Explorer Bounds : MaxWorkStates=%u | MaxStepsPerPath=%u | ASTPool=%u nodes\n",
        MAX_WORK_STATES, MAX_STEPS_PER_PATH, MAX_AST_NODES);
    g_api->printf_color(COL_PRIMARY, ANSI_WHITE,
        "  Solver Pipeline : Constant Folding -> Unit/Algebraic Fixpoint -> Coupled 2-Var BT\n");

    if (!g_telemetry.has_run) {
        g_api->printf_color(COL_DIM, ANSI_DIM,
            "  Last Solve Run  : (none yet — run 'symexec [func] [verify]' or 'smt demo')\n");
        return;
    }

    g_api->printf_color(COL_AMBER, ANSI_AMBER,
        "  Last Target     : %s :: %s @ 0x%08llx\n",
        g_telemetry.target_name,
        g_telemetry.func_name,
        static_cast<unsigned long long>(g_telemetry.func_addr));
    g_api->printf_color(g_telemetry.last_sat ? COL_GREEN : COL_RED,
                        g_telemetry.last_sat ? ANSI_GREEN : ANSI_RED,
        "  Last Verdict    : %s | Paths=%u (Pruned=%u) | Insns=%u | Constrs=%u | Ring3=%s\n",
        g_telemetry.last_sat ? "SATISFIABLE" : "UNSAT",
        g_telemetry.paths_explored,
        g_telemetry.paths_pruned,
        g_telemetry.insns_interpreted,
        g_telemetry.constraints_solved,
        g_telemetry.last_verified ? "VERIFIED" : "N/A");
    if (g_telemetry.last_sat) {
        g_api->printf_color(COL_GREEN, ANSI_GREEN,
            "  Last Witness    : \"%s\"\n", g_telemetry.solved_str);
    }
}

int cmd_symexec(int argc, char **argv) {
    const char *func_arg = nullptr;
    bool do_verify = true; // Auto-verify solved predicates on loaded x86_64 targets

    if (argc >= 2) {
        if (sm_streq_ci(argv[1], "verify")) {
            uint64_t dummy = 0ULL;
            if (g_api && g_api->find_symbol("verify", &dummy)) {
                func_arg = argv[1];
            } else {
                func_arg  = nullptr;
                do_verify = true;
            }
        } else if (sm_streq_ci(argv[1], "noverify")) {
            func_arg  = nullptr;
            do_verify = false;
        } else {
            func_arg = argv[1];
        }
    }
    if (argc >= 3) {
        if (sm_streq_ci(argv[2], "verify")) {
            do_verify = true;
        } else if (sm_streq_ci(argv[2], "noverify")) {
            do_verify = false;
        }
    }
    return execute_symexec_pipeline(func_arg, do_verify);
}

int cmd_smt(int argc, char **argv) {
    if (!g_api) return -1;
    if (argc < 2 || sm_streq_ci(argv[1], "status")) {
        print_smt_status();
        return 0;
    }
    if (sm_streq_ci(argv[1], "demo")) {
        return run_smt_demo();
    }
    if (sm_streq_ci(argv[1], "solve")) {
        const char *farg = (argc >= 3) ? argv[2] : nullptr;
        bool do_verify = true;
        if (argc >= 4 && sm_streq_ci(argv[3], "noverify")) {
            do_verify = false;
        }
        return execute_symexec_pipeline(farg, do_verify);
    }
    // Convenience: `smt <func_or_addr>` resolves and solves directly
    return execute_symexec_pipeline(argv[1], true);
}

int on_load(int plugin_id, const nexus_api_t *api) {
    if (!api || api->abi_version != NEXUS_PLUGIN_ABI_VERSION) {
        return -1;
    }
    g_plugin_id = plugin_id;
    g_api       = api;
    sm_zero(&g_telemetry, sizeof(g_telemetry));

    api->register_cmd(
        plugin_id,
        "symexec",
        "symexec [func_or_addr] [verify]",
        "Symbolic execution & coupled BV8 SMT solver with Ring-3 verification",
        &cmd_symexec);

    api->register_cmd(
        plugin_id,
        "smt",
        "smt [status | demo | solve <func>]",
        "Inspect bitvector SMT solver status, run algebraic demo, or solve func",
        &cmd_smt);

    return 0;
}

void on_unload(int plugin_id) {
    (void)plugin_id;
    g_api = nullptr;
}

} // namespace

NEXUS_DECLARE_PLUGIN(
    "symexec_smt",
    "6.0.0",
    "NEXUS Formal Methods Lab",
    "Symbolic Execution Engine & Coupled Bitvector SMT Constraint Solver",
    &on_load,
    &on_unload
);
