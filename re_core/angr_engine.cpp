#include "angr_engine.h"
#include "ata_disk.h"
#include "cross_arch.h"
#include "klibc.h"
#include "memory.h"
#include "re_core.h"
#include "scale_index.h"
#include "tarfs.h"

// ============================================================================
// NEXUS-RE OS v8.0 ENTERPRISE // angr-Style Symbolic Execution & Claripy Solver
// ============================================================================
// Strictly freestanding Ring-0 implementation (-mno-sse, zero FPU, zero stdlib,
// all stack frames < 512 bytes; AST pools, SimStates & DPLL-BV workspaces live
// inside the 128 MiB Enterprise Arena via enterprise_zalloc).
// ============================================================================

namespace {

// ----------------------------------------------------------------------------
// ANSI & Architecture Constants
// ----------------------------------------------------------------------------
constexpr const char *kAnsiCyan    = "\x1b[96m";
constexpr const char *kAnsiGreen   = "\x1b[92m";
constexpr const char *kAnsiAmber   = "\x1b[93m";
constexpr const char *kAnsiMagenta = "\x1b[95m";
constexpr const char *kAnsiRed     = "\x1b[91m";

constexpr uint64_t kSymBufAddr     = 0x20000000ULL; // BVS("stdin", 64 bytes)
constexpr uint32_t kSymBufCap      = 64U;
constexpr uint64_t kArgvBaseAddr   = 0x20000080ULL; // argv[0..2] array
constexpr uint64_t kProgNameAddr   = 0x20000100ULL; // "./target\0"
constexpr uint64_t kSimStackTop    = 0x7FFF0000ULL;
constexpr uint64_t kMagicRetAddr   = 0xDEAD0000ULL;

constexpr uint16_t kMaxAstNodes    = 16384U;
constexpr uint32_t kAstHashBuckets = 32768U; // 2x power-of-two open hash table

constexpr uint32_t kMaxSimMemCells = 256U;
constexpr uint32_t kMaxPathPreds   = 128U;
constexpr uint32_t kMaxActivePool  = 48U;
constexpr uint32_t kMaxExploreStep = 2048U;

constexpr uint32_t kSolverVars     = 72U;    // 0..63: stdin[0..63], 64..71: arg0[0..7]
constexpr uint32_t kMaxDpllDepth   = 72U;
constexpr uint32_t kMaxInvertSols  = 16U;

constexpr uint8_t  kArchX86_64     = 0U;
constexpr uint8_t  kArchArm64      = 1U;

constexpr uint8_t  kSymKindBuf     = 0U;     // 8-bit stdin[idx]
constexpr uint8_t  kSymKindArg0    = 1U;     // 64-bit arg0 register

// ----------------------------------------------------------------------------
// Pure-Integer Ring-0 Bit Manipulation Helpers (No libgcc builtins!)
// ----------------------------------------------------------------------------
static inline uint64_t bv_mask(uint8_t bits) {
    if (bits >= 64U) return ~0ULL;
    if (bits == 0U)  return 0ULL;
    return (1ULL << bits) - 1ULL;
}

static inline int64_t bv_sext(uint64_t val, uint8_t bits) {
    if (bits == 0U || bits >= 64U) return (int64_t)val;
    const uint64_t m = (1ULL << bits) - 1ULL;
    const uint64_t s = 1ULL << (bits - 1U);
    val &= m;
    return (int64_t)((val ^ s) - s);
}

static inline uint32_t popcount64(uint64_t x) {
    x = x - ((x >> 1) & 0x5555555555555555ULL);
    x = (x & 0x3333333333333333ULL) + ((x >> 2) & 0x3333333333333333ULL);
    x = (x + (x >> 4)) & 0x0F0F0F0F0F0F0F0FULL;
    return (uint32_t)((x * 0x0101010101010101ULL) >> 56);
}

static inline uint32_t ctz64(uint64_t x) {
    if (x == 0ULL) return 64U;
    uint32_t n = 0U;
    if ((x & 0x00000000FFFFFFFFULL) == 0ULL) { n += 32U; x >>= 32; }
    if ((x & 0x000000000000FFFFULL) == 0ULL) { n += 16U; x >>= 16; }
    if ((x & 0x00000000000000FFULL) == 0ULL) { n += 8U;  x >>= 8;  }
    if ((x & 0x000000000000000FULL) == 0ULL) { n += 4U;  x >>= 4;  }
    if ((x & 0x0000000000000003ULL) == 0ULL) { n += 2U;  x >>= 2;  }
    if ((x & 0x0000000000000001ULL) == 0ULL) { n += 1U; }
    return n;
}

static inline uint64_t bv_rol_val(uint64_t v, uint32_t amt, uint8_t bits) {
    if (bits == 0U) return 0ULL;
    const uint64_t m = bv_mask(bits);
    v &= m;
    amt %= bits;
    if (amt == 0U) return v;
    return ((v << amt) | (v >> (bits - amt))) & m;
}

static inline uint64_t bv_ror_val(uint64_t v, uint32_t amt, uint8_t bits) {
    if (bits == 0U) return 0ULL;
    const uint64_t m = bv_mask(bits);
    v &= m;
    amt %= bits;
    if (amt == 0U) return v;
    return ((v >> amt) | (v << (bits - amt))) & m;
}

static void copy_str_safe(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0U) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0U;
    while (i + 1U < cap && src[i] != '\0') {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

static bool str_contains_ci(const char *hay, const char *needle) {
    if (!hay || !needle || needle[0] == '\0') return false;
    const size_t nlen = kstrlen(needle);
    for (size_t i = 0U; hay[i] != '\0'; ++i) {
        size_t j = 0U;
        while (j < nlen && hay[i + j] != '\0' &&
               ktolower(hay[i + j]) == ktolower(needle[j])) {
            ++j;
        }
        if (j == nlen) return true;
    }
    return false;
}

static bool str_ends_with(const char *s, const char *suffix) {
    if (!s || !suffix) return false;
    const size_t sl = kstrlen(s);
    const size_t fl = kstrlen(suffix);
    if (fl > sl) return false;
    return kstrcmp(s + (sl - fl), suffix) == 0;
}

// ----------------------------------------------------------------------------
// Section 1: Claripy BitVector & Relational Predicate AST Pool
// ----------------------------------------------------------------------------
enum ClaripyOp : uint8_t {
    BV_INVALID = 0,
    BV_CONST,
    BV_SYM,
    // Unary BitVector ops
    BV_NOT,
    BV_NEG,
    BV_ZEXT,
    BV_SEXT,
    BV_EXTRACT,
    // Binary / Ternary BitVector ops
    BV_ADD,
    BV_SUB,
    BV_MUL,
    BV_XOR,
    BV_AND,
    BV_OR,
    BV_SHL,
    BV_LSHR,
    BV_ASHR,
    BV_ROL,
    BV_ROR,
    BV_CONCAT,
    BV_ITE,
    // Relational Predicates (1-bit output)
    BV_EQ,
    BV_NE,
    BV_ULT,
    BV_ULE,
    BV_UGT,
    BV_UGE,
    BV_SLT,
    BV_SLE
};

struct ClaripyNode {
    uint8_t  op;
    uint8_t  bits;
    uint8_t  ext_hi;     // BV_EXTRACT: hi; BV_SYM: sym_kind
    uint8_t  ext_lo;     // BV_EXTRACT: lo; BV_SYM: byte_idx
    uint16_t lhs;
    uint16_t rhs;
    uint16_t aux;        // BV_ITE: condition node ID
    uint16_t next_hash;  // Hash-consing bucket chain
    uint8_t  is_sym;     // Non-zero if subtree references any BV_SYM
    uint8_t  pad[3];
    uint64_t val;        // BV_CONST masked value
};

struct ClaripyPool {
    uint16_t    count;
    uint16_t    sym_arg0_id;
    uint16_t    sym_buf_ids[kSymBufCap];
    uint16_t    buckets[kAstHashBuckets];
    ClaripyNode nodes[kMaxAstNodes];
};

static inline bool op_is_commutative(uint8_t op) {
    return (op == BV_ADD || op == BV_MUL || op == BV_XOR ||
            op == BV_AND || op == BV_OR  || op == BV_EQ  || op == BV_NE);
}

static inline bool op_is_predicate(uint8_t op) {
    return (op >= BV_EQ && op <= BV_SLE);
}

static uint32_t hash_ast_key(uint8_t op, uint8_t bits, uint8_t hi, uint8_t lo,
                             uint16_t lhs, uint16_t rhs, uint16_t aux, uint64_t val) {
    uint64_t h = 0xCBF29CE484222325ULL;
    h = (h ^ op)   * 0x100000001B3ULL;
    h = (h ^ bits) * 0x100000001B3ULL;
    h = (h ^ hi)   * 0x100000001B3ULL;
    h = (h ^ lo)   * 0x100000001B3ULL;
    h = (h ^ lhs)  * 0x100000001B3ULL;
    h = (h ^ rhs)  * 0x100000001B3ULL;
    h = (h ^ aux)  * 0x100000001B3ULL;
    h = (h ^ val)  * 0x100000001B3ULL;
    h ^= (h >> 32);
    return (uint32_t)(h & (kAstHashBuckets - 1U));
}

static uint16_t pool_intern(ClaripyPool *pool, uint8_t op, uint8_t bits,
                            uint8_t hi, uint8_t lo, uint16_t lhs, uint16_t rhs,
                            uint16_t aux, uint64_t val) {
    if (op == BV_CONST) {
        val &= bv_mask(bits);
    } else {
        val = 0ULL;
    }

    const uint32_t bkt = hash_ast_key(op, bits, hi, lo, lhs, rhs, aux, val);
    uint16_t cur = pool->buckets[bkt];
    while (cur != 0U) {
        const ClaripyNode &n = pool->nodes[cur];
        if (n.op == op && n.bits == bits && n.ext_hi == hi && n.ext_lo == lo &&
            n.lhs == lhs && n.rhs == rhs && n.aux == aux && n.val == val) {
            return cur;
        }
        cur = n.next_hash;
    }

    if (pool->count >= kMaxAstNodes - 1U) {
        // Pool saturated: return last valid node or zero const fallback
        return 1U;
    }

    const uint16_t id = ++pool->count;
    ClaripyNode &nd   = pool->nodes[id];
    nd.op        = op;
    nd.bits      = bits;
    nd.ext_hi    = hi;
    nd.ext_lo    = lo;
    nd.lhs       = lhs;
    nd.rhs       = rhs;
    nd.aux       = aux;
    nd.val       = val;
    nd.is_sym    = (op == BV_SYM) ? 1U :
                   (uint8_t)((lhs ? pool->nodes[lhs].is_sym : 0U) |
                             (rhs ? pool->nodes[rhs].is_sym : 0U) |
                             (aux ? pool->nodes[aux].is_sym : 0U));
    nd.next_hash = pool->buckets[bkt];
    pool->buckets[bkt] = id;
    return id;
}

static inline uint16_t mk_bvv(ClaripyPool *pool, uint64_t val, uint8_t bits) {
    return pool_intern(pool, BV_CONST, bits, 0U, 0U, 0U, 0U, 0U, val & bv_mask(bits));
}

static inline uint16_t mk_bvs(ClaripyPool *pool, uint8_t sym_kind, uint8_t idx, uint8_t bits) {
    return pool_intern(pool, BV_SYM, bits, sym_kind, idx, 0U, 0U, 0U, 0ULL);
}

static void pool_reset(ClaripyPool *pool) {
    pool->count = 0U;
    kmemset(pool->buckets, 0, sizeof(pool->buckets));
    // Node 1 is always BVV(0, 64) for safe fallback
    (void)mk_bvv(pool, 0ULL, 64U);
    pool->sym_arg0_id = mk_bvs(pool, kSymKindArg0, 0U, 64U);
    for (uint32_t i = 0U; i < kSymBufCap; ++i) {
        pool->sym_buf_ids[i] = mk_bvs(pool, kSymKindBuf, (uint8_t)i, 8U);
    }
}

// Forward declarations for mutually recursive smart constructors
static uint16_t mk_unary(ClaripyPool *pool, uint8_t op, uint16_t a, uint8_t out_bits);
static uint16_t mk_extract(ClaripyPool *pool, uint16_t a, uint8_t hi, uint8_t lo);
static uint16_t mk_bin(ClaripyPool *pool, uint8_t op, uint16_t a, uint16_t b);
static uint16_t mk_pred(ClaripyPool *pool, uint8_t op, uint16_t a, uint16_t b);
static uint16_t mk_ite(ClaripyPool *pool, uint16_t cond, uint16_t t_id, uint16_t f_id);

static uint16_t mk_unary(ClaripyPool *pool, uint8_t op, uint16_t a, uint8_t out_bits) {
    const ClaripyNode na = pool->nodes[a];
    const uint64_t m     = bv_mask(out_bits);

    if (op == BV_ZEXT) {
        if (out_bits <= na.bits) {
            return (out_bits == na.bits) ? a : mk_extract(pool, a, out_bits - 1U, 0U);
        }
        if (na.op == BV_CONST) {
            return mk_bvv(pool, na.val, out_bits);
        }
        if (na.op == BV_ZEXT) {
            return mk_unary(pool, BV_ZEXT, na.lhs, out_bits);
        }
        return pool_intern(pool, BV_ZEXT, out_bits, 0U, 0U, a, 0U, 0U, 0ULL);
    }

    if (op == BV_SEXT) {
        if (out_bits <= na.bits) {
            return (out_bits == na.bits) ? a : mk_extract(pool, a, out_bits - 1U, 0U);
        }
        if (na.op == BV_CONST) {
            const uint64_t sx = (uint64_t)bv_sext(na.val, na.bits);
            return mk_bvv(pool, sx & m, out_bits);
        }
        if (na.op == BV_SEXT) {
            return mk_unary(pool, BV_SEXT, na.lhs, out_bits);
        }
        if (na.op == BV_ZEXT) {
            // High bit of zero-extended value is guaranteed 0!
            return mk_unary(pool, BV_ZEXT, na.lhs, out_bits);
        }
        return pool_intern(pool, BV_SEXT, out_bits, 0U, 0U, a, 0U, 0U, 0ULL);
    }

    if (op == BV_NOT) {
        if (na.op == BV_CONST) {
            return mk_bvv(pool, (~na.val) & m, out_bits);
        }
        if (na.op == BV_NOT) {
            return na.lhs;
        }
        if (op_is_predicate(na.op) && out_bits == 1U) {
            // Push logical negation directly into relational predicate
            switch (na.op) {
                case BV_EQ:  return mk_pred(pool, BV_NE,  na.lhs, na.rhs);
                case BV_NE:  return mk_pred(pool, BV_EQ,  na.lhs, na.rhs);
                case BV_ULT: return mk_pred(pool, BV_UGE, na.lhs, na.rhs);
                case BV_UGE: return mk_pred(pool, BV_ULT, na.lhs, na.rhs);
                case BV_ULE: return mk_pred(pool, BV_UGT, na.lhs, na.rhs);
                case BV_UGT: return mk_pred(pool, BV_ULE, na.lhs, na.rhs);
                case BV_SLT: return mk_pred(pool, BV_SLE, na.rhs, na.lhs);
                case BV_SLE: return mk_pred(pool, BV_SLT, na.rhs, na.lhs);
                default: break;
            }
        }
        return pool_intern(pool, BV_NOT, out_bits, 0U, 0U, a, 0U, 0U, 0ULL);
    }

    if (op == BV_NEG) {
        if (na.op == BV_CONST) {
            return mk_bvv(pool, (0ULL - na.val) & m, out_bits);
        }
        if (na.op == BV_NEG) {
            return na.lhs;
        }
        return pool_intern(pool, BV_NEG, out_bits, 0U, 0U, a, 0U, 0U, 0ULL);
    }

    return pool_intern(pool, op, out_bits, 0U, 0U, a, 0U, 0U, 0ULL);
}

static uint16_t mk_extract(ClaripyPool *pool, uint16_t a, uint8_t hi, uint8_t lo) {
    const ClaripyNode na = pool->nodes[a];
    if (hi < lo) hi = lo;
    const uint8_t width = (uint8_t)(hi - lo + 1U);

    if (lo == 0U && width == na.bits) {
        return a;
    }
    if (na.op == BV_CONST) {
        return mk_bvv(pool, (na.val >> lo) & bv_mask(width), width);
    }
    if (na.op == BV_ZEXT) {
        const ClaripyNode inner = pool->nodes[na.lhs];
        if (hi < inner.bits) {
            return mk_extract(pool, na.lhs, hi, lo);
        }
        if (lo >= inner.bits) {
            return mk_bvv(pool, 0ULL, width);
        }
        if (lo == 0U) {
            return mk_unary(pool, BV_ZEXT, na.lhs, width);
        }
    }
    if (na.op == BV_SEXT) {
        const ClaripyNode inner = pool->nodes[na.lhs];
        if (hi < inner.bits) {
            return mk_extract(pool, na.lhs, hi, lo);
        }
        if (lo == 0U) {
            return mk_unary(pool, BV_SEXT, na.lhs, width);
        }
    }
    if (na.op == BV_EXTRACT) {
        return mk_extract(pool, na.lhs, (uint8_t)(na.ext_lo + hi), (uint8_t)(na.ext_lo + lo));
    }
    if (na.op == BV_CONCAT) {
        const ClaripyNode hi_part = pool->nodes[na.lhs];
        const ClaripyNode lo_part = pool->nodes[na.rhs];
        if (hi < lo_part.bits) {
            return mk_extract(pool, na.rhs, hi, lo);
        }
        if (lo >= lo_part.bits) {
            return mk_extract(pool, na.lhs,
                              (uint8_t)(hi - lo_part.bits),
                              (uint8_t)(lo - lo_part.bits));
        }
        if (lo == 0U && hi >= lo_part.bits && hi < (uint8_t)(lo_part.bits + hi_part.bits)) {
            const uint16_t top_slice =
                mk_extract(pool, na.lhs, (uint8_t)(hi - lo_part.bits), 0U);
            return mk_bin(pool, BV_CONCAT, top_slice, na.rhs);
        }
    }

    // Low-bit modular homomorphism: EXTRACT(w-1, 0, A op B) == EXTRACT(A) op EXTRACT(B)
    // Apply when operands originate from zero-extended sub-registers or constants
    // so 8/16/32-bit register arithmetic on symbolic bytes collapses cleanly!
    if (lo == 0U && (na.op == BV_ADD || na.op == BV_SUB || na.op == BV_MUL ||
                     na.op == BV_XOR || na.op == BV_AND || na.op == BV_OR)) {
        const ClaripyNode nl = pool->nodes[na.lhs];
        const ClaripyNode nr = pool->nodes[na.rhs];
        if (nl.op == BV_ZEXT || nr.op == BV_ZEXT ||
            nl.op == BV_CONST || nr.op == BV_CONST ||
            nl.op == BV_CONCAT || nr.op == BV_CONCAT) {
            const uint16_t el = mk_extract(pool, na.lhs, hi, 0U);
            const uint16_t er = mk_extract(pool, na.rhs, hi, 0U);
            return mk_bin(pool, na.op, el, er);
        }
    }
    if (lo == 0U && (na.op == BV_XOR || na.op == BV_AND || na.op == BV_OR)) {
        // Bitwise operations also preserve arbitrary [hi:lo] slices
        const uint16_t el = mk_extract(pool, na.lhs, hi, 0U);
        const uint16_t er = mk_extract(pool, na.rhs, hi, 0U);
        return mk_bin(pool, na.op, el, er);
    }
    if ((na.op == BV_XOR || na.op == BV_AND || na.op == BV_OR) &&
        (pool->nodes[na.lhs].op == BV_CONST || pool->nodes[na.rhs].op == BV_CONST)) {
        const uint16_t el = mk_extract(pool, na.lhs, hi, lo);
        const uint16_t er = mk_extract(pool, na.rhs, hi, lo);
        return mk_bin(pool, na.op, el, er);
    }

    return pool_intern(pool, BV_EXTRACT, width, hi, lo, a, 0U, 0U, 0ULL);
}

static uint16_t mk_bin(ClaripyPool *pool, uint8_t op, uint16_t a, uint16_t b) {
    ClaripyNode na = pool->nodes[a];
    ClaripyNode nb = pool->nodes[b];

    if (op == BV_CONCAT) {
        const uint8_t total_bits = (uint8_t)(na.bits + nb.bits);
        if (na.op == BV_CONST && nb.op == BV_CONST) {
            const uint64_t v = ((na.val << nb.bits) | (nb.val & bv_mask(nb.bits))) &
                               bv_mask(total_bits);
            return mk_bvv(pool, v, total_bits);
        }
        if (na.op == BV_CONST && na.val == 0ULL) {
            return mk_unary(pool, BV_ZEXT, b, total_bits);
        }
        // Reassemble adjacent EXTRACT slices of the exact same source node!
        if (na.op == BV_EXTRACT && nb.op == BV_EXTRACT &&
            na.lhs == nb.lhs && na.ext_lo == (uint8_t)(nb.ext_hi + 1U)) {
            return mk_extract(pool, na.lhs, na.ext_hi, nb.ext_lo);
        }
        return pool_intern(pool, BV_CONCAT, total_bits, 0U, 0U, a, b, 0U, 0ULL);
    }

    const uint8_t bits = na.bits;
    const uint64_t m   = bv_mask(bits);

    // Ensure matching widths for non-shift/concat binary ops
    if (nb.bits != bits) {
        if (nb.bits < bits) {
            b  = mk_unary(pool, BV_ZEXT, b, bits);
            nb = pool->nodes[b];
        } else {
            b  = mk_extract(pool, b, bits - 1U, 0U);
            nb = pool->nodes[b];
        }
    }

    // Constant folding
    if (na.op == BV_CONST && nb.op == BV_CONST) {
        uint64_t res = 0ULL;
        const uint32_t sh = (uint32_t)(nb.val & 63ULL);
        switch (op) {
            case BV_ADD:  res = (na.val + nb.val) & m; break;
            case BV_SUB:  res = (na.val - nb.val) & m; break;
            case BV_MUL:  res = (na.val * nb.val) & m; break;
            case BV_XOR:  res = (na.val ^ nb.val) & m; break;
            case BV_AND:  res = (na.val & nb.val) & m; break;
            case BV_OR:   res = (na.val | nb.val) & m; break;
            case BV_SHL:  res = (nb.val >= bits) ? 0ULL : ((na.val << sh) & m); break;
            case BV_LSHR: res = (nb.val >= bits) ? 0ULL : ((na.val >> sh) & m); break;
            case BV_ASHR: {
                const int64_t sv = bv_sext(na.val, bits);
                const uint32_t c = (nb.val >= bits) ? (uint32_t)(bits - 1U) : sh;
                res = ((uint64_t)(sv >> c)) & m;
                break;
            }
            case BV_ROL:  res = bv_rol_val(na.val, (uint32_t)nb.val, bits); break;
            case BV_ROR:  res = bv_ror_val(na.val, (uint32_t)nb.val, bits); break;
            default: break;
        }
        return mk_bvv(pool, res, bits);
    }

    // Canonicalize commutative operators: constants always on rhs; otherwise sort node IDs
    if (op_is_commutative(op)) {
        if (na.op == BV_CONST && nb.op != BV_CONST) {
            const uint16_t t = a; a = b; b = t;
            na = pool->nodes[a];
            nb = pool->nodes[b];
        } else if (na.op != BV_CONST && nb.op != BV_CONST && a > b) {
            const uint16_t t = a; a = b; b = t;
            na = pool->nodes[a];
            nb = pool->nodes[b];
        }
    }

    // Algebraic identities & associative simplifications
    switch (op) {
        case BV_ADD:
            if (nb.op == BV_CONST) {
                if (nb.val == 0ULL) return a;
                if (na.op == BV_ADD && pool->nodes[na.rhs].op == BV_CONST) {
                    const uint64_t c = (pool->nodes[na.rhs].val + nb.val) & m;
                    return mk_bin(pool, BV_ADD, na.lhs, mk_bvv(pool, c, bits));
                }
                if (na.op == BV_SUB && pool->nodes[na.rhs].op == BV_CONST) {
                    const uint64_t c = (nb.val - pool->nodes[na.rhs].val) & m;
                    return mk_bin(pool, BV_ADD, na.lhs, mk_bvv(pool, c, bits));
                }
            } else {
                // Float constants outward: (X + C) + Y -> (X + Y) + C
                if (na.op == BV_ADD && pool->nodes[na.rhs].op == BV_CONST) {
                    return mk_bin(pool, BV_ADD, mk_bin(pool, BV_ADD, na.lhs, b), na.rhs);
                }
                if (nb.op == BV_ADD && pool->nodes[nb.rhs].op == BV_CONST) {
                    return mk_bin(pool, BV_ADD, mk_bin(pool, BV_ADD, a, nb.lhs), nb.rhs);
                }
                // MBA fold: (X ^ Y) + ((X & Y) << 1) -> X + Y
                if (na.op == BV_XOR && nb.op == BV_SHL &&
                    pool->nodes[nb.rhs].op == BV_CONST && pool->nodes[nb.rhs].val == 1ULL &&
                    pool->nodes[nb.lhs].op == BV_AND) {
                    const ClaripyNode &and_n = pool->nodes[nb.lhs];
                    if ((na.lhs == and_n.lhs && na.rhs == and_n.rhs) ||
                        (na.lhs == and_n.rhs && na.rhs == and_n.lhs)) {
                        return mk_bin(pool, BV_ADD, na.lhs, na.rhs);
                    }
                }
                if (nb.op == BV_XOR && na.op == BV_SHL &&
                    pool->nodes[na.rhs].op == BV_CONST && pool->nodes[na.rhs].val == 1ULL &&
                    pool->nodes[na.lhs].op == BV_AND) {
                    const ClaripyNode &and_n = pool->nodes[na.lhs];
                    if ((nb.lhs == and_n.lhs && nb.rhs == and_n.rhs) ||
                        (nb.lhs == and_n.rhs && nb.rhs == and_n.lhs)) {
                        return mk_bin(pool, BV_ADD, nb.lhs, nb.rhs);
                    }
                }
            }
            break;

        case BV_SUB:
            if (a == b) return mk_bvv(pool, 0ULL, bits);
            if (nb.op == BV_CONST) {
                if (nb.val == 0ULL) return a;
                if (na.op == BV_ADD && pool->nodes[na.rhs].op == BV_CONST) {
                    const uint64_t c = (pool->nodes[na.rhs].val - nb.val) & m;
                    return mk_bin(pool, BV_ADD, na.lhs, mk_bvv(pool, c, bits));
                }
            }
            break;

        case BV_MUL:
            if (nb.op == BV_CONST) {
                if (nb.val == 0ULL) return mk_bvv(pool, 0ULL, bits);
                if (nb.val == 1ULL) return a;
                if (na.op == BV_MUL && pool->nodes[na.rhs].op == BV_CONST) {
                    const uint64_t c = (pool->nodes[na.rhs].val * nb.val) & m;
                    return mk_bin(pool, BV_MUL, na.lhs, mk_bvv(pool, c, bits));
                }
            }
            break;

        case BV_XOR:
            if (a == b) return mk_bvv(pool, 0ULL, bits);
            if (nb.op == BV_CONST) {
                if (nb.val == 0ULL) return a;
                if (na.op == BV_XOR && pool->nodes[na.rhs].op == BV_CONST) {
                    const uint64_t c = (pool->nodes[na.rhs].val ^ nb.val) & m;
                    return mk_bin(pool, BV_XOR, na.lhs, mk_bvv(pool, c, bits));
                }
            } else {
                if (na.op == BV_XOR) {
                    if (na.lhs == b) return na.rhs;
                    if (na.rhs == b) return na.lhs;
                    if (pool->nodes[na.rhs].op == BV_CONST) {
                        return mk_bin(pool, BV_XOR, mk_bin(pool, BV_XOR, na.lhs, b), na.rhs);
                    }
                }
                if (nb.op == BV_XOR) {
                    if (nb.lhs == a) return nb.rhs;
                    if (nb.rhs == a) return nb.lhs;
                    if (pool->nodes[nb.rhs].op == BV_CONST) {
                        return mk_bin(pool, BV_XOR, mk_bin(pool, BV_XOR, a, nb.lhs), nb.rhs);
                    }
                }
            }
            break;

        case BV_AND:
            if (a == b) return a;
            if (nb.op == BV_CONST) {
                if (nb.val == 0ULL) return mk_bvv(pool, 0ULL, bits);
                if (nb.val == m)    return a;
                if (nb.val == 0xFFULL && bits > 8U) {
                    return mk_unary(pool, BV_ZEXT, mk_extract(pool, a, 7U, 0U), bits);
                }
                if (nb.val == 0xFFFFULL && bits > 16U) {
                    return mk_unary(pool, BV_ZEXT, mk_extract(pool, a, 15U, 0U), bits);
                }
                if (nb.val == 0xFFFFFFFFULL && bits > 32U) {
                    return mk_unary(pool, BV_ZEXT, mk_extract(pool, a, 31U, 0U), bits);
                }
                if (na.op == BV_AND && pool->nodes[na.rhs].op == BV_CONST) {
                    const uint64_t c = (pool->nodes[na.rhs].val & nb.val) & m;
                    return mk_bin(pool, BV_AND, na.lhs, mk_bvv(pool, c, bits));
                }
            }
            break;

        case BV_OR:
            if (a == b) return a;
            if (nb.op == BV_CONST) {
                if (nb.val == 0ULL) return a;
                if (nb.val == m)    return mk_bvv(pool, m, bits);
            } else {
                // Recognize synthesized rotate: (U << k) | (U >> (bits - k)) -> BV_ROL(U, k)
                if (na.op == BV_SHL && nb.op == BV_LSHR && na.lhs == nb.lhs &&
                    pool->nodes[na.rhs].op == BV_CONST && pool->nodes[nb.rhs].op == BV_CONST) {
                    const uint64_t k1 = pool->nodes[na.rhs].val;
                    const uint64_t k2 = pool->nodes[nb.rhs].val;
                    if (k1 > 0ULL && k1 < bits && (k1 + k2) == bits) {
                        return mk_bin(pool, BV_ROL, na.lhs, mk_bvv(pool, k1, bits));
                    }
                }
                if (nb.op == BV_SHL && na.op == BV_LSHR && na.lhs == nb.lhs &&
                    pool->nodes[nb.rhs].op == BV_CONST && pool->nodes[na.rhs].op == BV_CONST) {
                    const uint64_t k1 = pool->nodes[nb.rhs].val;
                    const uint64_t k2 = pool->nodes[na.rhs].val;
                    if (k1 > 0ULL && k1 < bits && (k1 + k2) == bits) {
                        return mk_bin(pool, BV_ROL, nb.lhs, mk_bvv(pool, k1, bits));
                    }
                }
            }
            break;

        case BV_SHL:
        case BV_LSHR:
        case BV_ASHR:
            if (nb.op == BV_CONST) {
                if (nb.val == 0ULL) return a;
                if ((op == BV_SHL || op == BV_LSHR) && nb.val >= bits) {
                    return mk_bvv(pool, 0ULL, bits);
                }
                if (na.op == op && pool->nodes[na.rhs].op == BV_CONST) {
                    const uint64_t sum = pool->nodes[na.rhs].val + nb.val;
                    if ((op == BV_SHL || op == BV_LSHR) && sum >= bits) {
                        return mk_bvv(pool, 0ULL, bits);
                    }
                    if (sum < bits) {
                        return mk_bin(pool, op, na.lhs, mk_bvv(pool, sum, bits));
                    }
                }
            }
            break;

        case BV_ROL:
        case BV_ROR:
            if (nb.op == BV_CONST && (nb.val % bits) == 0ULL) {
                return a;
            }
            break;

        default:
            break;
    }

    return pool_intern(pool, op, bits, 0U, 0U, a, b, 0U, 0ULL);
}

static uint16_t mk_pred(ClaripyPool *pool, uint8_t op, uint16_t a, uint16_t b) {
    ClaripyNode na = pool->nodes[a];
    ClaripyNode nb = pool->nodes[b];

    if (na.bits != nb.bits) {
        const uint8_t w = (na.bits > nb.bits) ? na.bits : nb.bits;
        if (na.bits < w) { a = mk_unary(pool, BV_ZEXT, a, w); na = pool->nodes[a]; }
        if (nb.bits < w) { b = mk_unary(pool, BV_ZEXT, b, w); nb = pool->nodes[b]; }
    }
    const uint8_t bits = na.bits;

    // Constant evaluation
    if (na.op == BV_CONST && nb.op == BV_CONST) {
        bool r = false;
        const int64_t sa = bv_sext(na.val, bits);
        const int64_t sb = bv_sext(nb.val, bits);
        switch (op) {
            case BV_EQ:  r = (na.val == nb.val); break;
            case BV_NE:  r = (na.val != nb.val); break;
            case BV_ULT: r = (na.val <  nb.val); break;
            case BV_ULE: r = (na.val <= nb.val); break;
            case BV_UGT: r = (na.val >  nb.val); break;
            case BV_UGE: r = (na.val >= nb.val); break;
            case BV_SLT: r = (sa <  sb); break;
            case BV_SLE: r = (sa <= sb); break;
            default: break;
        }
        return mk_bvv(pool, r ? 1ULL : 0ULL, 1U);
    }

    // Reflexive identities (A == A, A < A, etc.)
    if (a == b) {
        const bool refl = (op == BV_EQ || op == BV_ULE || op == BV_UGE || op == BV_SLE);
        return mk_bvv(pool, refl ? 1ULL : 0ULL, 1U);
    }

    // Canonicalize EQ / NE so constants sit on rhs
    if ((op == BV_EQ || op == BV_NE) && na.op == BV_CONST && nb.op != BV_CONST) {
        const uint16_t t = a; a = b; b = t;
        na = pool->nodes[a];
        nb = pool->nodes[b];
    }

    // Strip redundant ZEXT in relational comparisons!
    if (na.op == BV_ZEXT && nb.op == BV_ZEXT &&
        pool->nodes[na.lhs].bits == pool->nodes[nb.lhs].bits &&
        (op == BV_EQ || op == BV_NE || op == BV_ULT ||
         op == BV_ULE || op == BV_UGT || op == BV_UGE)) {
        return mk_pred(pool, op, na.lhs, nb.lhs);
    }

    if (na.op == BV_ZEXT && nb.op == BV_CONST) {
        const uint8_t ib = pool->nodes[na.lhs].bits;
        const uint64_t max_inner = bv_mask(ib);
        if (op == BV_EQ) {
            if (nb.val > max_inner) return mk_bvv(pool, 0ULL, 1U);
            return mk_pred(pool, BV_EQ, na.lhs, mk_bvv(pool, nb.val, ib));
        }
        if (op == BV_NE) {
            if (nb.val > max_inner) return mk_bvv(pool, 1ULL, 1U);
            return mk_pred(pool, BV_NE, na.lhs, mk_bvv(pool, nb.val, ib));
        }
        if (op == BV_ULT) {
            if (nb.val > max_inner) return mk_bvv(pool, 1ULL, 1U);
            return mk_pred(pool, BV_ULT, na.lhs, mk_bvv(pool, nb.val, ib));
        }
        if (op == BV_ULE) {
            if (nb.val >= max_inner) return mk_bvv(pool, 1ULL, 1U);
            return mk_pred(pool, BV_ULE, na.lhs, mk_bvv(pool, nb.val, ib));
        }
        if (op == BV_UGT) {
            if (nb.val >= max_inner) return mk_bvv(pool, 0ULL, 1U);
            return mk_pred(pool, BV_UGT, na.lhs, mk_bvv(pool, nb.val, ib));
        }
        if (op == BV_UGE) {
            if (nb.val > max_inner) return mk_bvv(pool, 0ULL, 1U);
            return mk_pred(pool, BV_UGE, na.lhs, mk_bvv(pool, nb.val, ib));
        }
    }

    if (nb.op == BV_ZEXT && na.op == BV_CONST &&
        (op == BV_ULT || op == BV_ULE || op == BV_UGT || op == BV_UGE)) {
        const uint8_t ib = pool->nodes[nb.lhs].bits;
        const uint64_t max_inner = bv_mask(ib);
        if (na.val <= max_inner) {
            return mk_pred(pool, op, mk_bvv(pool, na.val, ib), nb.lhs);
        }
    }

    return pool_intern(pool, op, 1U, 0U, 0U, a, b, 0U, 0ULL);
}

static uint16_t mk_ite(ClaripyPool *pool, uint16_t cond, uint16_t t_id, uint16_t f_id) {
    if (t_id == f_id) return t_id;
    const ClaripyNode nc = pool->nodes[cond];
    if (nc.op == BV_CONST) {
        return (nc.val != 0ULL) ? t_id : f_id;
    }
    const uint8_t bits = pool->nodes[t_id].bits;
    if (pool->nodes[f_id].bits != bits) {
        f_id = mk_unary(pool, BV_ZEXT, f_id, bits);
    }
    return pool_intern(pool, BV_ITE, bits, 0U, 0U, t_id, f_id, cond, 0ULL);
}

// ----------------------------------------------------------------------------
// Concrete Claripy AST Evaluator (Zero-recursion iterative DAG post-order or
// shallow bounded evaluation with memoization in workspace)
// ----------------------------------------------------------------------------
struct ConcreteModel {
    uint64_t arg0;
    uint8_t  buf[kSymBufCap];
};

static uint64_t eval_ast_rec(const ClaripyPool *pool, uint16_t id,
                             const ConcreteModel *mdl, uint32_t depth) {
    if (id == 0U || id > pool->count || depth > 48U) return 0ULL;
    const ClaripyNode &n = pool->nodes[id];
    const uint64_t m     = bv_mask(n.bits);

    switch (n.op) {
        case BV_CONST:
            return n.val & m;
        case BV_SYM:
            if (n.ext_hi == kSymKindArg0) {
                return mdl->arg0 & m;
            }
            if (n.ext_hi == kSymKindBuf && n.ext_lo < kSymBufCap) {
                return ((uint64_t)mdl->buf[n.ext_lo]) & m;
            }
            return 0ULL;
        case BV_NOT:
            return (~eval_ast_rec(pool, n.lhs, mdl, depth + 1U)) & m;
        case BV_NEG:
            return (0ULL - eval_ast_rec(pool, n.lhs, mdl, depth + 1U)) & m;
        case BV_ZEXT:
            return eval_ast_rec(pool, n.lhs, mdl, depth + 1U) & m;
        case BV_SEXT: {
            const uint8_t cb = pool->nodes[n.lhs].bits;
            const uint64_t v = eval_ast_rec(pool, n.lhs, mdl, depth + 1U);
            return ((uint64_t)bv_sext(v, cb)) & m;
        }
        case BV_EXTRACT: {
            const uint64_t v = eval_ast_rec(pool, n.lhs, mdl, depth + 1U);
            return (v >> n.ext_lo) & m;
        }
        case BV_ITE: {
            const uint64_t c = eval_ast_rec(pool, n.aux, mdl, depth + 1U);
            return (c != 0ULL) ? (eval_ast_rec(pool, n.lhs, mdl, depth + 1U) & m)
                               : (eval_ast_rec(pool, n.rhs, mdl, depth + 1U) & m);
        }
        default:
            break;
    }

    const uint64_t lv = eval_ast_rec(pool, n.lhs, mdl, depth + 1U);
    const uint64_t rv = eval_ast_rec(pool, n.rhs, mdl, depth + 1U);
    const uint8_t  cb = pool->nodes[n.lhs].bits;

    switch (n.op) {
        case BV_ADD:    return (lv + rv) & m;
        case BV_SUB:    return (lv - rv) & m;
        case BV_MUL:    return (lv * rv) & m;
        case BV_XOR:    return (lv ^ rv) & m;
        case BV_AND:    return (lv & rv) & m;
        case BV_OR:     return (lv | rv) & m;
        case BV_SHL:    return (rv >= n.bits) ? 0ULL : ((lv << (rv & 63ULL)) & m);
        case BV_LSHR:   return (rv >= n.bits) ? 0ULL : ((lv >> (rv & 63ULL)) & m);
        case BV_ASHR: {
            const int64_t sv = bv_sext(lv, n.bits);
            const uint32_t c = (rv >= n.bits) ? (uint32_t)(n.bits - 1U) : (uint32_t)(rv & 63ULL);
            return ((uint64_t)(sv >> c)) & m;
        }
        case BV_ROL:    return bv_rol_val(lv, (uint32_t)rv, n.bits);
        case BV_ROR:    return bv_ror_val(lv, (uint32_t)rv, n.bits);
        case BV_CONCAT: {
            const uint8_t rb = pool->nodes[n.rhs].bits;
            return ((lv << rb) | (rv & bv_mask(rb))) & m;
        }
        case BV_EQ:     return (lv == rv) ? 1ULL : 0ULL;
        case BV_NE:     return (lv != rv) ? 1ULL : 0ULL;
        case BV_ULT:    return (lv <  rv) ? 1ULL : 0ULL;
        case BV_ULE:    return (lv <= rv) ? 1ULL : 0ULL;
        case BV_UGT:    return (lv >  rv) ? 1ULL : 0ULL;
        case BV_UGE:    return (lv >= rv) ? 1ULL : 0ULL;
        case BV_SLT:    return (bv_sext(lv, cb) <  bv_sext(rv, cb)) ? 1ULL : 0ULL;
        case BV_SLE:    return (bv_sext(lv, cb) <= bv_sext(rv, cb)) ? 1ULL : 0ULL;
        default:        return 0ULL;
    }
}

// ----------------------------------------------------------------------------
// Claripy Human-Readable AST Formatter (with Shared Sub-DAG `...` Elision)
// ----------------------------------------------------------------------------
struct AstFormatCtx {
    char     *dst;
    size_t    cap;
    size_t    pos;
    uint8_t   arch;
    bool      is_pe64;
    uint16_t  seen_ids[24];
    uint32_t  seen_count;
};

static void fmt_puts(AstFormatCtx *ctx, const char *s) {
    if (!s || ctx->pos + 1U >= ctx->cap) return;
    while (*s != '\0' && ctx->pos + 1U < ctx->cap) {
        ctx->dst[ctx->pos++] = *s++;
    }
    ctx->dst[ctx->pos] = '\0';
}

static void fmt_u64_dec(AstFormatCtx *ctx, uint64_t v) {
    char tmp[24];
    ksnprintf(tmp, sizeof(tmp), "%llu", (unsigned long long)v);
    fmt_puts(ctx, tmp);
}

static void fmt_u64_hex(AstFormatCtx *ctx, uint64_t v) {
    char tmp[24];
    if (v < 10ULL) {
        ksnprintf(tmp, sizeof(tmp), "0x%llx", (unsigned long long)v);
    } else {
        ksnprintf(tmp, sizeof(tmp), "0x%llx", (unsigned long long)v);
    }
    fmt_puts(ctx, tmp);
}

static void format_ast_node(const ClaripyPool *pool, uint16_t id,
                            AstFormatCtx *ctx, uint32_t depth) {
    if (id == 0U || id > pool->count) {
        fmt_puts(ctx, "0x0");
        return;
    }
    if (ctx->pos + 8U >= ctx->cap || depth > 14U) {
        fmt_puts(ctx, "...");
        return;
    }

    const ClaripyNode &n = pool->nodes[id];
    if (n.op == BV_CONST) {
        fmt_u64_hex(ctx, n.val);
        return;
    }
    if (n.op == BV_SYM) {
        if (n.ext_hi == kSymKindArg0) {
            if (ctx->arch == kArchArm64) {
                fmt_puts(ctx, "arg0_x0");
            } else if (ctx->is_pe64) {
                fmt_puts(ctx, "arg0_rcx");
            } else {
                fmt_puts(ctx, "arg0_rdi");
            }
        } else {
            fmt_puts(ctx, "stdin[");
            fmt_u64_dec(ctx, n.ext_lo);
            fmt_puts(ctx, "]");
        }
        return;
    }

    // Check if this compound sub-DAG was already printed earlier in the expression
    for (uint32_t i = 0U; i < ctx->seen_count; ++i) {
        if (ctx->seen_ids[i] == id) {
            fmt_puts(ctx, "...");
            return;
        }
    }

    switch (n.op) {
        case BV_NOT:
            fmt_puts(ctx, "~");
            format_ast_node(pool, n.lhs, ctx, depth + 1U);
            break;
        case BV_NEG:
            fmt_puts(ctx, "-");
            format_ast_node(pool, n.lhs, ctx, depth + 1U);
            break;
        case BV_ZEXT:
        case BV_SEXT:
            format_ast_node(pool, n.lhs, ctx, depth + 1U);
            break;
        case BV_EXTRACT:
            if (n.ext_lo == 0U && n.ext_hi == 7U) {
                format_ast_node(pool, n.lhs, ctx, depth + 1U);
                fmt_puts(ctx, "[7:0]");
            } else {
                format_ast_node(pool, n.lhs, ctx, depth + 1U);
                fmt_puts(ctx, "[");
                fmt_u64_dec(ctx, n.ext_hi);
                fmt_puts(ctx, ":");
                fmt_u64_dec(ctx, n.ext_lo);
                fmt_puts(ctx, "]");
            }
            break;
        case BV_LSHR:
        case BV_ASHR:
        case BV_ROL:
        case BV_ROR: {
            const char *fn = (n.op == BV_LSHR) ? "LSHR(" :
                             (n.op == BV_ASHR) ? "ASHR(" :
                             (n.op == BV_ROL)  ? "ROL("  : "ROR(";
            fmt_puts(ctx, fn);
            format_ast_node(pool, n.lhs, ctx, depth + 1U);
            fmt_puts(ctx, ", ");
            if (pool->nodes[n.rhs].op == BV_CONST) {
                fmt_u64_dec(ctx, pool->nodes[n.rhs].val);
            } else {
                format_ast_node(pool, n.rhs, ctx, depth + 1U);
            }
            fmt_puts(ctx, ")");
            break;
        }
        case BV_ITE:
            fmt_puts(ctx, "ITE(");
            format_ast_node(pool, n.aux, ctx, depth + 1U);
            fmt_puts(ctx, ", ");
            format_ast_node(pool, n.lhs, ctx, depth + 1U);
            fmt_puts(ctx, ", ");
            format_ast_node(pool, n.rhs, ctx, depth + 1U);
            fmt_puts(ctx, ")");
            break;
        default: {
            const char *infix = " ? ";
            switch (n.op) {
                case BV_ADD:    infix = " + ";  break;
                case BV_SUB:    infix = " - ";  break;
                case BV_MUL:    infix = " * ";  break;
                case BV_XOR:    infix = " ^ ";  break;
                case BV_AND:    infix = " & ";  break;
                case BV_OR:     infix = " | ";  break;
                case BV_SHL:    infix = " << "; break;
                case BV_CONCAT: infix = " .. "; break;
                case BV_EQ:     infix = " == "; break;
                case BV_NE:     infix = " != "; break;
                case BV_ULT:    infix = " <u "; break;
                case BV_ULE:    infix = " <=u "; break;
                case BV_UGT:    infix = " >u "; break;
                case BV_UGE:    infix = " >=u "; break;
                case BV_SLT:    infix = " <s "; break;
                case BV_SLE:    infix = " <=s "; break;
                default: break;
            }
            const bool wrap = (depth > 0U && !op_is_predicate(n.op));
            if (wrap) fmt_puts(ctx, "(");
            format_ast_node(pool, n.lhs, ctx, depth + 1U);
            fmt_puts(ctx, infix);
            format_ast_node(pool, n.rhs, ctx, depth + 1U);
            if (wrap) fmt_puts(ctx, ")");
            break;
        }
    }

    if (ctx->seen_count < 24U && n.op != BV_ZEXT && n.op != BV_SEXT) {
        ctx->seen_ids[ctx->seen_count++] = id;
    }
}

static void format_claripy_ast(const ClaripyPool *pool, uint16_t id,
                               uint8_t arch, bool is_pe64,
                               char *out_buf, size_t cap) {
    if (!out_buf || cap == 0U) return;
    out_buf[0] = '\0';
    if (id == 0U || id > pool->count) {
        copy_str_safe(out_buf, cap, "<BV64 0x0>");
        return;
    }

    AstFormatCtx ctx;
    ctx.dst        = out_buf;
    ctx.cap        = cap;
    ctx.pos        = 0U;
    ctx.arch       = arch;
    ctx.is_pe64    = is_pe64;
    ctx.seen_count = 0U;

    const ClaripyNode &root = pool->nodes[id];
    if (op_is_predicate(root.op) || root.bits == 1U) {
        fmt_puts(&ctx, "<Bool ");
    } else {
        fmt_puts(&ctx, "<BV");
        fmt_u64_dec(&ctx, root.bits);
        fmt_puts(&ctx, " ");
    }
    format_ast_node(pool, id, &ctx, 0U);
    if (ctx.pos + 2U < ctx.cap) {
        fmt_puts(&ctx, ">");
    } else if (cap >= 6U) {
        out_buf[cap - 5U] = '.';
        out_buf[cap - 4U] = '.';
        out_buf[cap - 3U] = '.';
        out_buf[cap - 2U] = '>';
        out_buf[cap - 1U] = '\0';
    }
}

// ============================================================================
// Section 2: Coupled Claripy/Z3-Lite BitVector SMT Solver
//   Engine A: Analytic BV64 Bijection & Modular Inverter (Newton-Raphson,
//             xorshift triangular & coupled ADD/MUL xorshift preimage lifter)
//   Engine B: 72-Byte 256-Bit Domain AC-3 Propagator & Iterative DPLL-BV Search
// ============================================================================

struct ByteDomain {
    uint64_t bits[4]; // 256-bit domain mask for byte values 0x00..0xFF
};

static inline void dom_set_all(ByteDomain *d) {
    d->bits[0] = ~0ULL;
    d->bits[1] = ~0ULL;
    d->bits[2] = ~0ULL;
    d->bits[3] = ~0ULL;
}

static inline void dom_clear_all(ByteDomain *d) {
    d->bits[0] = 0ULL;
    d->bits[1] = 0ULL;
    d->bits[2] = 0ULL;
    d->bits[3] = 0ULL;
}

static inline bool dom_test(const ByteDomain *d, uint32_t v) {
    return ((d->bits[(v >> 6) & 3U] >> (v & 63U)) & 1ULL) != 0ULL;
}

static inline void dom_set_bit(ByteDomain *d, uint32_t v) {
    d->bits[(v >> 6) & 3U] |= (1ULL << (v & 63U));
}

static inline void dom_set_singleton(ByteDomain *d, uint32_t v) {
    dom_clear_all(d);
    dom_set_bit(d, v);
}

static inline bool dom_is_empty(const ByteDomain *d) {
    return (d->bits[0] | d->bits[1] | d->bits[2] | d->bits[3]) == 0ULL;
}

static inline uint32_t dom_count(const ByteDomain *d) {
    return popcount64(d->bits[0]) + popcount64(d->bits[1]) +
           popcount64(d->bits[2]) + popcount64(d->bits[3]);
}

static inline uint32_t dom_first_val(const ByteDomain *d) {
    for (uint32_t w = 0U; w < 4U; ++w) {
        if (d->bits[w] != 0ULL) {
            return (w << 6) + ctz64(d->bits[w]);
        }
    }
    return 0U;
}

struct PredVarInfo {
    uint16_t pred_id;
    uint8_t  var_count;
    uint8_t  vars[16];
    uint64_t var_mask_lo; // vars 0..63
    uint8_t  var_mask_hi; // vars 64..71
};

struct DpllFrame {
    ByteDomain saved_doms[kSolverVars];
    uint8_t    branch_var;
    ByteDomain remaining_choices;
};

struct SolverWorkspace {
    // Engine A preimage buffers
    uint32_t    inv_sol_count;
    uint64_t    inv_sols[kMaxInvertSols];
    uint64_t    add_xs_states[16];
    uint64_t    add_xs_next[16];

    // Engine B AC-3 + DPLL-BV buffers
    uint32_t    pred_count;
    PredVarInfo preds[kMaxPathPreds + 2U];
    ByteDomain  doms[kSolverVars];
    uint64_t    active_mask_lo;
    uint8_t     active_mask_hi;
    ConcreteModel scratch_mdl;
    DpllFrame   trail[kMaxDpllDepth];
};

// --- Engine A: Analytic BV64 Bijection & Coupled Xorshift Preimage Inverter ---

static void invert_bv_rec(const ClaripyPool *pool, SolverWorkspace *sw,
                          uint16_t node_id, uint64_t target_val, uint32_t depth);

// Solve ((u + c) ^ (u >> k)) == y (mod 2^bits) via MSB-down chunk borrow propagation
static uint32_t solve_add_xorshift_r(SolverWorkspace *sw, uint64_t y, uint64_t c,
                                     uint32_t k, uint8_t bits, uint64_t *out_u, uint32_t max_out) {
    if (k == 0U || k >= bits) return 0U;
    const uint64_t m = bv_mask(bits);
    y &= m;
    c &= m;

    uint32_t pos = (uint32_t)bits - k;
    const uint64_t top_low_mask = (pos >= 64U) ? ~0ULL : ((1ULL << pos) - 1ULL);
    sw->add_xs_states[0] = (y & (~top_low_mask)) & m;
    uint32_t scount = 1U;

    while (pos > 0U) {
        const uint32_t nxt_pos = (pos > k) ? (pos - k) : 0U;
        const uint64_t pos_mask = (pos >= 64U) ? ~0ULL : ((1ULL << pos) - 1ULL);
        const uint64_t nxt_mask = (nxt_pos >= 64U) ? ~0ULL : ((1ULL << nxt_pos) - 1ULL);
        const uint64_t hi_mask    = (~pos_mask) & m;
        const uint64_t chunk_mask = (pos_mask ^ nxt_mask) & m;

        uint32_t ncount = 0U;
        for (uint32_t si = 0U; si < scount; ++si) {
            const uint64_t s_hi = sw->add_xs_states[si];
            for (uint64_t borrow = 0ULL; borrow <= 1ULL; ++borrow) {
                const uint64_t b_term = (pos >= 64U) ? 0ULL : (borrow << pos);
                const uint64_t u_hi   = (s_hi - (c & hi_mask) - b_term) & hi_mask;
                const uint64_t u_shr  = (u_hi >> k) & chunk_mask;
                const uint64_t s_next = (s_hi | ((y ^ u_shr) & chunk_mask)) & m;

                bool dup = false;
                for (uint32_t d = 0U; d < ncount; ++d) {
                    if (sw->add_xs_next[d] == s_next) { dup = true; break; }
                }
                if (!dup && ncount < 16U) {
                    sw->add_xs_next[ncount++] = s_next;
                }
            }
        }
        for (uint32_t i = 0U; i < ncount; ++i) {
            sw->add_xs_states[i] = sw->add_xs_next[i];
        }
        scount = ncount;
        pos    = nxt_pos;
    }

    uint32_t found = 0U;
    for (uint32_t si = 0U; si < scount && found < max_out; ++si) {
        const uint64_t u = (sw->add_xs_states[si] - c) & m;
        if (((((u + c) & m) ^ (u >> k)) & m) == y) {
            out_u[found++] = u;
        }
    }
    return found;
}

// Solve ((u * p) ^ (u >> k)) == y (mod 2^bits) via LSB-up k-bit chunk lifting
static uint32_t solve_mul_xorshift_r(uint64_t y, uint64_t p, uint32_t k,
                                     uint8_t bits, uint64_t *out_u, uint32_t max_out) {
    if (k == 0U || k > 20U || k >= bits) return 0U;
    const uint64_t m     = bv_mask(bits);
    const uint32_t limit = 1U << k;
    y &= m;
    p &= m;

    uint32_t found = 0U;
    for (uint32_t u0 = 0U; u0 < limit; ++u0) {
        uint64_t u     = (uint64_t)u0;
        uint32_t known = k;
        while (known < bits) {
            const uint64_t prod     = (u * p) & m;
            const uint64_t new_bits = ((y ^ prod) << k) & m;
            const uint32_t step_hi  = ((known + k) < (uint32_t)bits) ? (known + k) : (uint32_t)bits;
            const uint64_t hi_m     = (step_hi >= 64U) ? ~0ULL : ((1ULL << step_hi) - 1ULL);
            const uint64_t lo_m     = (known >= 64U)   ? ~0ULL : ((1ULL << known) - 1ULL);
            u |= (new_bits & (hi_m ^ lo_m));
            known = step_hi;
        }
        if (((((u * p) & m) ^ (u >> k)) & m) == y) {
            if (found < max_out) {
                out_u[found++] = u;
            }
        }
    }
    return found;
}

static bool try_invert_xor_pair(const ClaripyPool *pool, SolverWorkspace *sw,
                                uint16_t side1, uint16_t side2,
                                uint64_t target_val, uint8_t bits, uint32_t depth) {
    const ClaripyNode &n1 = pool->nodes[side1];
    const ClaripyNode &n2 = pool->nodes[side2];
    const uint64_t m      = bv_mask(bits);

    // 1) A ^ CONST C == target -> A == target ^ C
    if (n2.op == BV_CONST) {
        invert_bv_rec(pool, sw, side1, (target_val ^ n2.val) & m, depth + 1U);
        return true;
    }

    // 2) Right-xorshift family: side2 == BV_LSHR(U, CONST k)
    if (n2.op == BV_LSHR && pool->nodes[n2.rhs].op == BV_CONST) {
        const uint32_t k = (uint32_t)pool->nodes[n2.rhs].val;
        const uint16_t u_id = n2.lhs;
        if (k >= 1U && k < bits) {
            // 2a) Classic triangular bijection: U ^ (U >> k) == target
            if (side1 == u_id) {
                uint64_t u = target_val & m;
                for (uint32_t s = k; s < bits; s <<= 1) {
                    u = (u ^ (u >> s)) & m;
                }
                invert_bv_rec(pool, sw, u_id, u, depth + 1U);
                return true;
            }
            // 2b) Coupled (U + C) ^ (U >> k) == target
            if (n1.op == BV_ADD && n1.lhs == u_id && pool->nodes[n1.rhs].op == BV_CONST) {
                uint64_t cands[8];
                const uint32_t cnt = solve_add_xorshift_r(
                    sw, target_val, pool->nodes[n1.rhs].val, k, bits, cands, 8U);
                for (uint32_t i = 0U; i < cnt; ++i) {
                    invert_bv_rec(pool, sw, u_id, cands[i], depth + 1U);
                }
                return true;
            }
            // 2c) Coupled (U - C) ^ (U >> k) == target
            if (n1.op == BV_SUB && n1.lhs == u_id && pool->nodes[n1.rhs].op == BV_CONST) {
                uint64_t cands[8];
                const uint64_t neg_c = (0ULL - pool->nodes[n1.rhs].val) & m;
                const uint32_t cnt = solve_add_xorshift_r(
                    sw, target_val, neg_c, k, bits, cands, 8U);
                for (uint32_t i = 0U; i < cnt; ++i) {
                    invert_bv_rec(pool, sw, u_id, cands[i], depth + 1U);
                }
                return true;
            }
            // 2d) Coupled (U * P) ^ (U >> k) == target
            if (n1.op == BV_MUL && n1.lhs == u_id && pool->nodes[n1.rhs].op == BV_CONST && k <= 20U) {
                uint64_t cands[8];
                const uint32_t cnt = solve_mul_xorshift_r(
                    target_val, pool->nodes[n1.rhs].val, k, bits, cands, 8U);
                for (uint32_t i = 0U; i < cnt; ++i) {
                    invert_bv_rec(pool, sw, u_id, cands[i], depth + 1U);
                }
                return true;
            }
        }
    }

    // 3) Left-xorshift bijection: U ^ (U << k) == target
    if (n2.op == BV_SHL && pool->nodes[n2.rhs].op == BV_CONST) {
        const uint32_t k = (uint32_t)pool->nodes[n2.rhs].val;
        if (k >= 1U && k < bits && side1 == n2.lhs) {
            uint64_t u = target_val & m;
            for (uint32_t s = k; s < bits; s <<= 1) {
                u = (u ^ (u << s)) & m;
            }
            invert_bv_rec(pool, sw, n2.lhs, u, depth + 1U);
            return true;
        }
    }

    return false;
}

static void invert_bv_rec(const ClaripyPool *pool, SolverWorkspace *sw,
                          uint16_t node_id, uint64_t target_val, uint32_t depth) {
    if (node_id == 0U || node_id > pool->count || depth > 40U ||
        sw->inv_sol_count >= kMaxInvertSols) {
        return;
    }

    const ClaripyNode &n = pool->nodes[node_id];
    const uint64_t m     = bv_mask(n.bits);
    target_val &= m;

    switch (n.op) {
        case BV_SYM:
            if (n.ext_hi == kSymKindArg0) {
                for (uint32_t i = 0U; i < sw->inv_sol_count; ++i) {
                    if (sw->inv_sols[i] == target_val) return;
                }
                sw->inv_sols[sw->inv_sol_count++] = target_val;
            }
            return;

        case BV_ZEXT: {
            const uint8_t cb = pool->nodes[n.lhs].bits;
            if ((target_val & (~bv_mask(cb))) == 0ULL) {
                invert_bv_rec(pool, sw, n.lhs, target_val & bv_mask(cb), depth + 1U);
            }
            return;
        }

        case BV_SEXT: {
            const uint8_t cb = pool->nodes[n.lhs].bits;
            const uint64_t low = target_val & bv_mask(cb);
            if ((((uint64_t)bv_sext(low, cb)) & m) == target_val) {
                invert_bv_rec(pool, sw, n.lhs, low, depth + 1U);
            }
            return;
        }

        case BV_NOT:
            invert_bv_rec(pool, sw, n.lhs, (~target_val) & m, depth + 1U);
            return;

        case BV_NEG:
            invert_bv_rec(pool, sw, n.lhs, (0ULL - target_val) & m, depth + 1U);
            return;

        case BV_ADD:
            if (pool->nodes[n.rhs].op == BV_CONST) {
                invert_bv_rec(pool, sw, n.lhs, (target_val - pool->nodes[n.rhs].val) & m, depth + 1U);
            } else if (pool->nodes[n.lhs].op == BV_CONST) {
                invert_bv_rec(pool, sw, n.rhs, (target_val - pool->nodes[n.lhs].val) & m, depth + 1U);
            }
            return;

        case BV_SUB:
            if (pool->nodes[n.rhs].op == BV_CONST) {
                invert_bv_rec(pool, sw, n.lhs, (target_val + pool->nodes[n.rhs].val) & m, depth + 1U);
            } else if (pool->nodes[n.lhs].op == BV_CONST) {
                invert_bv_rec(pool, sw, n.rhs, (pool->nodes[n.lhs].val - target_val) & m, depth + 1U);
            }
            return;

        case BV_MUL: {
            uint16_t var_id = 0U;
            uint64_t c      = 0ULL;
            if (pool->nodes[n.rhs].op == BV_CONST) {
                var_id = n.lhs;
                c      = pool->nodes[n.rhs].val & m;
            } else if (pool->nodes[n.lhs].op == BV_CONST) {
                var_id = n.rhs;
                c      = pool->nodes[n.lhs].val & m;
            }
            if (var_id != 0U && c != 0ULL) {
                if ((c & 1ULL) == 1ULL) {
                    // 6-step Newton-Raphson multiplicative inverse mod 2^64
                    uint64_t inv = 1ULL;
                    for (int i = 0; i < 6; ++i) {
                        inv *= (2ULL - c * inv);
                    }
                    invert_bv_rec(pool, sw, var_id, (target_val * inv) & m, depth + 1U);
                } else {
                    const uint32_t tz = ctz64(c);
                    if (tz <= 4U && (target_val & ((1ULL << tz) - 1ULL)) == 0ULL) {
                        const uint64_t odd_c = c >> tz;
                        uint64_t inv = 1ULL;
                        for (int i = 0; i < 6; ++i) {
                            inv *= (2ULL - odd_c * inv);
                        }
                        const uint64_t base = ((target_val >> tz) * inv) & bv_mask(n.bits - (uint8_t)tz);
                        const uint32_t branches = 1U << tz;
                        for (uint32_t hi = 0U; hi < branches; ++hi) {
                            const uint64_t cand = base | ((uint64_t)hi << (n.bits - tz));
                            invert_bv_rec(pool, sw, var_id, cand & m, depth + 1U);
                        }
                    }
                }
            }
            return;
        }

        case BV_ROL:
            if (pool->nodes[n.rhs].op == BV_CONST) {
                const uint32_t k = (uint32_t)(pool->nodes[n.rhs].val % n.bits);
                invert_bv_rec(pool, sw, n.lhs, bv_ror_val(target_val, k, n.bits), depth + 1U);
            }
            return;

        case BV_ROR:
            if (pool->nodes[n.rhs].op == BV_CONST) {
                const uint32_t k = (uint32_t)(pool->nodes[n.rhs].val % n.bits);
                invert_bv_rec(pool, sw, n.lhs, bv_rol_val(target_val, k, n.bits), depth + 1U);
            }
            return;

        case BV_XOR:
            if (try_invert_xor_pair(pool, sw, n.lhs, n.rhs, target_val, n.bits, depth)) {
                return;
            }
            (void)try_invert_xor_pair(pool, sw, n.rhs, n.lhs, target_val, n.bits, depth);
            return;

        default:
            return;
    }
}

static bool invert_bv64_ast(const ClaripyPool *pool, SolverWorkspace *sw,
                            uint16_t node_id, uint64_t target_val,
                            const uint16_t *path_preds, uint32_t pred_count,
                            uint64_t *out_solved_val) {
    sw->inv_sol_count = 0U;
    invert_bv_rec(pool, sw, node_id, target_val, 0U);
    if (sw->inv_sol_count == 0U) return false;

    bool     has_best = false;
    uint64_t best_val = ~0ULL;

    kmemset(&sw->scratch_mdl, 0, sizeof(sw->scratch_mdl));
    for (uint32_t i = 0U; i < sw->inv_sol_count; ++i) {
        const uint64_t cand = sw->inv_sols[i];
        sw->scratch_mdl.arg0 = cand;
        if (eval_ast_rec(pool, node_id, &sw->scratch_mdl, 0U) !=
            (target_val & bv_mask(pool->nodes[node_id].bits))) {
            continue;
        }
        bool preds_ok = true;
        for (uint32_t p = 0U; p < pred_count; ++p) {
            if (eval_ast_rec(pool, path_preds[p], &sw->scratch_mdl, 0U) == 0ULL) {
                preds_ok = false;
                break;
            }
        }
        if (!preds_ok) continue;

        if (!has_best || cand < best_val) {
            has_best = true;
            best_val = cand;
        }
    }

    if (has_best && out_solved_val) {
        *out_solved_val = best_val;
    }
    return has_best;
}

// --- Engine B: Multi-Byte Domain AC-3 Propagator & Iterative DPLL-BV Search ---

static void collect_ast_vars_rec(const ClaripyPool *pool, uint16_t id,
                                 PredVarInfo *info, uint32_t depth) {
    if (id == 0U || id > pool->count || depth > 40U) return;
    const ClaripyNode &n = pool->nodes[id];
    if (!n.is_sym) return;

    if (n.op == BV_SYM) {
        if (n.ext_hi == kSymKindBuf && n.ext_lo < 64U) {
            const uint64_t bit = 1ULL << n.ext_lo;
            if ((info->var_mask_lo & bit) == 0ULL) {
                info->var_mask_lo |= bit;
                if (info->var_count < 16U) {
                    info->vars[info->var_count++] = n.ext_lo;
                }
            }
        } else if (n.ext_hi == kSymKindArg0) {
            for (uint8_t b = 0U; b < 8U; ++b) {
                const uint8_t bit = (uint8_t)(1U << b);
                if ((info->var_mask_hi & bit) == 0U) {
                    info->var_mask_hi |= bit;
                    if (info->var_count < 16U) {
                        info->vars[info->var_count++] = (uint8_t)(64U + b);
                    }
                }
            }
        }
        return;
    }

    if (n.op == BV_EXTRACT && pool->nodes[n.lhs].op == BV_SYM &&
        pool->nodes[n.lhs].ext_hi == kSymKindArg0) {
        const uint8_t lo_b = (uint8_t)(n.ext_lo >> 3);
        const uint8_t hi_b = (uint8_t)(n.ext_hi >> 3);
        for (uint8_t b = lo_b; b <= hi_b && b < 8U; ++b) {
            const uint8_t bit = (uint8_t)(1U << b);
            if ((info->var_mask_hi & bit) == 0U) {
                info->var_mask_hi |= bit;
                if (info->var_count < 16U) {
                    info->vars[info->var_count++] = (uint8_t)(64U + b);
                }
            }
        }
        return;
    }

    if (n.lhs) collect_ast_vars_rec(pool, n.lhs, info, depth + 1U);
    if (n.rhs) collect_ast_vars_rec(pool, n.rhs, info, depth + 1U);
    if (n.aux) collect_ast_vars_rec(pool, n.aux, info, depth + 1U);
}

static inline void set_model_var(ConcreteModel *mdl, uint8_t var_idx, uint8_t byte_val) {
    if (var_idx < 64U) {
        mdl->buf[var_idx] = byte_val;
    } else if (var_idx < 72U) {
        const uint32_t sh = (uint32_t)(var_idx - 64U) * 8U;
        mdl->arg0 = (mdl->arg0 & ~(0xFFULL << sh)) | ((uint64_t)byte_val << sh);
    }
}

static void sync_singleton_model(const ByteDomain *doms, ConcreteModel *mdl) {
    kmemset(mdl, 0, sizeof(*mdl));
    for (uint8_t v = 0U; v < kSolverVars; ++v) {
        set_model_var(mdl, v, (uint8_t)dom_first_val(&doms[v]));
    }
}

static bool propagate_domains(const ClaripyPool *pool, SolverWorkspace *sw,
                              ByteDomain *doms) {
    bool changed = true;
    uint32_t pass = 0U;

    while (changed && pass < 64U) {
        changed = false;
        ++pass;
        sync_singleton_model(doms, &sw->scratch_mdl);

        for (uint32_t pi = 0U; pi < sw->pred_count; ++pi) {
            const PredVarInfo &pv = sw->preds[pi];

            // 0-variable concrete predicate
            if (pv.var_count == 0U) {
                if (eval_ast_rec(pool, pv.pred_id, &sw->scratch_mdl, 0U) == 0ULL) {
                    return false;
                }
                continue;
            }

            // Count how many variables in this predicate have domain size > 1
            uint32_t free_cnt = 0U;
            uint8_t  free_v0  = 0U;
            uint8_t  free_v1  = 0U;
            for (uint8_t i = 0U; i < pv.var_count; ++i) {
                const uint8_t v = pv.vars[i];
                const uint32_t dc = dom_count(&doms[v]);
                if (dc == 0U) return false;
                if (dc > 1U) {
                    if (free_cnt == 0U) free_v0 = v;
                    else if (free_cnt == 1U) free_v1 = v;
                    ++free_cnt;
                } else {
                    set_model_var(&sw->scratch_mdl, v, (uint8_t)dom_first_val(&doms[v]));
                }
            }

            if (free_cnt == 0U) {
                // All variables fixed -> check predicate consistency
                if (eval_ast_rec(pool, pv.pred_id, &sw->scratch_mdl, 0U) == 0ULL) {
                    return false;
                }
            } else if (free_cnt == 1U) {
                // Exact 1-variable domain filter across <= 256 values
                ByteDomain &d = doms[free_v0];
                ByteDomain next_d;
                dom_clear_all(&next_d);
                for (uint32_t w = 0U; w < 4U; ++w) {
                    uint64_t mask = d.bits[w];
                    while (mask != 0ULL) {
                        const uint32_t b   = ctz64(mask);
                        const uint32_t val = (w << 6) + b;
                        mask &= (mask - 1ULL);

                        set_model_var(&sw->scratch_mdl, free_v0, (uint8_t)val);
                        if (eval_ast_rec(pool, pv.pred_id, &sw->scratch_mdl, 0U) != 0ULL) {
                            next_d.bits[w] |= (1ULL << b);
                        }
                    }
                }
                if (dom_is_empty(&next_d)) return false;
                if (next_d.bits[0] != d.bits[0] || next_d.bits[1] != d.bits[1] ||
                    next_d.bits[2] != d.bits[2] || next_d.bits[3] != d.bits[3]) {
                    d = next_d;
                    changed = true;
                }
                set_model_var(&sw->scratch_mdl, free_v0, (uint8_t)dom_first_val(&d));
            } else if (free_cnt == 2U) {
                // Generalized Arc-Consistency (AC-3) when product <= 4096
                ByteDomain &d0 = doms[free_v0];
                ByteDomain &d1 = doms[free_v1];
                const uint32_t c0 = dom_count(&d0);
                const uint32_t c1 = dom_count(&d1);
                if (c0 * c1 <= 4096U) {
                    ByteDomain sup0, sup1;
                    dom_clear_all(&sup0);
                    dom_clear_all(&sup1);

                    for (uint32_t w0 = 0U; w0 < 4U; ++w0) {
                        uint64_t m0 = d0.bits[w0];
                        while (m0 != 0ULL) {
                            const uint32_t b0   = ctz64(m0);
                            const uint32_t val0 = (w0 << 6) + b0;
                            m0 &= (m0 - 1ULL);
                            set_model_var(&sw->scratch_mdl, free_v0, (uint8_t)val0);

                            for (uint32_t w1 = 0U; w1 < 4U; ++w1) {
                                uint64_t m1 = d1.bits[w1];
                                while (m1 != 0ULL) {
                                    const uint32_t b1   = ctz64(m1);
                                    const uint32_t val1 = (w1 << 6) + b1;
                                    m1 &= (m1 - 1ULL);
                                    set_model_var(&sw->scratch_mdl, free_v1, (uint8_t)val1);

                                    if (eval_ast_rec(pool, pv.pred_id, &sw->scratch_mdl, 0U) != 0ULL) {
                                        sup0.bits[w0] |= (1ULL << b0);
                                        sup1.bits[w1] |= (1ULL << b1);
                                    }
                                }
                            }
                        }
                    }

                    if (dom_is_empty(&sup0) || dom_is_empty(&sup1)) return false;
                    if (sup0.bits[0] != d0.bits[0] || sup0.bits[1] != d0.bits[1] ||
                        sup0.bits[2] != d0.bits[2] || sup0.bits[3] != d0.bits[3]) {
                        d0 = sup0;
                        changed = true;
                    }
                    if (sup1.bits[0] != d1.bits[0] || sup1.bits[1] != d1.bits[1] ||
                        sup1.bits[2] != d1.bits[2] || sup1.bits[3] != d1.bits[3]) {
                        d1 = sup1;
                        changed = true;
                    }
                }
            }
        }
    }
    return true;
}

static uint32_t pick_preferred_domain_val(const ByteDomain *d) {
    // Check if any printable visible ASCII (0x21..0x7E) exists in domain
    bool has_visible = false;
    uint32_t first_visible = 0U;
    for (uint32_t c = 0x21U; c <= 0x7EU; ++c) {
        if (dom_test(d, c)) {
            has_visible = true;
            first_visible = c;
            break;
        }
    }
    // If NUL (0x00) is valid AND either all 256 values are allowed or no visible
    // ASCII is allowed (e.g. whitespace/NUL terminator domain {0x00..0x20}), pick 0x00!
    if (dom_test(d, 0U) && (!has_visible || dom_count(d) == 256U)) {
        return 0U;
    }
    if (has_visible) return first_visible;
    if (dom_test(d, 0x20U)) return 0x20U;
    if (dom_test(d, 0x00U)) return 0x00U;
    return dom_first_val(d);
}

static bool solve_dpll_bv(const ClaripyPool *pool, SolverWorkspace *sw,
                          const uint16_t *preds, uint32_t pred_count,
                          uint16_t extra_pred, ConcreteModel *out_model) {
    sw->pred_count     = 0U;
    sw->active_mask_lo = 0ULL;
    sw->active_mask_hi = 0U;

    for (uint8_t v = 0U; v < kSolverVars; ++v) {
        dom_set_all(&sw->doms[v]);
    }

    const uint32_t total_in = pred_count + ((extra_pred != 0U) ? 1U : 0U);
    for (uint32_t i = 0U; i < total_in && sw->pred_count < kMaxPathPreds + 2U; ++i) {
        const uint16_t pid = (i < pred_count) ? preds[i] : extra_pred;
        if (pid == 0U) continue;
        const ClaripyNode &pn = pool->nodes[pid];
        if (pn.op == BV_CONST) {
            if (pn.val == 0ULL) return false;
            continue;
        }
        PredVarInfo &info = sw->preds[sw->pred_count++];
        info.pred_id      = pid;
        info.var_count    = 0U;
        info.var_mask_lo  = 0ULL;
        info.var_mask_hi  = 0U;
        collect_ast_vars_rec(pool, pid, &info, 0U);
        sw->active_mask_lo |= info.var_mask_lo;
        sw->active_mask_hi |= info.var_mask_hi;
    }

    if (!propagate_domains(pool, sw, sw->doms)) {
        return false;
    }

    // Iterative MRV Backtracking DPLL-BV Search (zero recursion on CPU stack!)
    int32_t depth = 0;
    uint32_t nodes_explored = 0U;
    constexpr uint32_t kMaxSearchNodes = 512U;

    while (nodes_explored < kMaxSearchNodes) {
        ++nodes_explored;

        // Find active variable with smallest domain size > 1 (MRV heuristic)
        int32_t  best_var = -1;
        uint32_t best_cnt = 999U;
        for (uint8_t v = 0U; v < kSolverVars; ++v) {
            const bool is_active = (v < 64U)
                ? (((sw->active_mask_lo >> v) & 1ULL) != 0ULL)
                : (((sw->active_mask_hi >> (v - 64U)) & 1U) != 0U);
            if (!is_active) continue;
            const uint32_t c = dom_count(&sw->doms[v]);
            if (c > 1U && c < best_cnt) {
                best_cnt = c;
                best_var = (int32_t)v;
            }
        }

        if (best_var < 0) {
            // All active variables are singletons! Build model and verify all predicates
            ConcreteModel cand;
            kmemset(&cand, 0, sizeof(cand));
            for (uint8_t v = 0U; v < kSolverVars; ++v) {
                const uint32_t val = pick_preferred_domain_val(&sw->doms[v]);
                set_model_var(&cand, v, (uint8_t)val);
            }

            bool all_ok = true;
            for (uint32_t pi = 0U; pi < sw->pred_count; ++pi) {
                if (eval_ast_rec(pool, sw->preds[pi].pred_id, &cand, 0U) == 0ULL) {
                    all_ok = false;
                    break;
                }
            }
            if (all_ok) {
                if (out_model) *out_model = cand;
                return true;
            }
        } else if ((uint32_t)depth < kMaxDpllDepth) {
            // Push choice point onto heap trail
            DpllFrame &fr = sw->trail[depth];
            kmemcpy(fr.saved_doms, sw->doms, sizeof(sw->doms));
            fr.branch_var        = (uint8_t)best_var;
            fr.remaining_choices = sw->doms[best_var];

            const uint32_t pick = pick_preferred_domain_val(&fr.remaining_choices);
            fr.remaining_choices.bits[(pick >> 6) & 3U] &= ~(1ULL << (pick & 63U));
            dom_set_singleton(&sw->doms[best_var], pick);
            ++depth;

            if (propagate_domains(pool, sw, sw->doms)) {
                continue;
            }
        }

        // Backtrack
        bool resumed = false;
        while (depth > 0) {
            DpllFrame &fr = sw->trail[depth - 1];
            if (dom_is_empty(&fr.remaining_choices)) {
                --depth;
                continue;
            }
            if (++nodes_explored >= kMaxSearchNodes) {
                return false;
            }
            kmemcpy(sw->doms, fr.saved_doms, sizeof(sw->doms));
            const uint32_t pick = pick_preferred_domain_val(&fr.remaining_choices);
            fr.remaining_choices.bits[(pick >> 6) & 3U] &= ~(1ULL << (pick & 63U));
            dom_set_singleton(&sw->doms[fr.branch_var], pick);

            if (propagate_domains(pool, sw, sw->doms)) {
                resumed = true;
                break;
            }
        }
        if (!resumed) return false;
    }

    return false;
}

// ============================================================================
// Section 3: SimState, CoW Symbolic Memory & SimProcedures
// ============================================================================

enum FlagMode : uint8_t {
    FLAG_NONE = 0,
    FLAG_CMP,        // CMP / SUBS (lhs - rhs)
    FLAG_ADD_ARM,    // ARM64 ADDS / CMN
    FLAG_CF_DIRECT   // x86_64 BT direct carry bit AST
};

enum StepOutcome : uint8_t {
    STEP_CONTINUE = 0,
    STEP_BRANCH_FORK,
    STEP_FOUND,
    STEP_AVOIDED,
    STEP_RET_TOP,
    STEP_DEADENDED
};

struct SimState {
    uint64_t pc;
    uint32_t step_count;
    uint16_t call_depth;
    uint8_t  arch;
    uint8_t  is_pe64;

    // Register file:
    //   x86_64: 0=RAX,1=RCX,2=RDX,3=RBX,4=RSP,5=RBP,6=RSI,7=RDI,8..15=R8..R15
    //   ARM64 : 0..30=X0..X30, 31=SP
    uint16_t regs[32];

    uint8_t  flag_mode;
    uint8_t  flag_bits;
    uint16_t flag_lhs;
    uint16_t flag_rhs;
    uint16_t flag_res;
    uint16_t flag_cf;

    uint16_t mem_count;
    uint64_t mem_addrs[kMaxSimMemCells];
    uint16_t mem_asts[kMaxSimMemCells];

    uint16_t pred_count;
    uint16_t preds[kMaxPathPreds];

    uint16_t ret_ast;
};

struct ForkInfo {
    uint64_t taken_pc;
    uint64_t fall_pc;
    uint16_t cond_ast;
};

struct AngrWorkspace {
    ClaripyPool     pool;
    SolverWorkspace solver;

    uint32_t        active_head;
    uint32_t        active_tail;
    uint32_t        active_count;
    SimState        active[kMaxActivePool];
    SimState        cur_state;
    SimState        fork_child;
    SimState        best_found_state;
    SimState        concrete_state;

    ConcreteModel   best_model;
    char            fmt_scratch[1024];
    char            json_buf[4096];
    char            norm_path[128];
    char            disk_path[128];
};

static inline bool simq_push(AngrWorkspace *ws, const SimState *st) {
    if (ws->active_count >= kMaxActivePool) return false;
    ws->active[ws->active_tail] = *st;
    ws->active_tail = (ws->active_tail + 1U) % kMaxActivePool;
    ++ws->active_count;
    return true;
}

static inline void simq_pop(AngrWorkspace *ws, SimState *out_st) {
    *out_st = ws->active[ws->active_head];
    ws->active_head = (ws->active_head + 1U) % kMaxActivePool;
    --ws->active_count;
}

static AngrWorkspace *g_ws = NULL;
static angr_report_t  g_last_report;

static AngrWorkspace *ensure_workspace(void) {
    if (!g_ws) {
        g_ws = static_cast<AngrWorkspace *>(enterprise_zalloc(sizeof(AngrWorkspace)));
        if (!g_ws) {
            g_ws = static_cast<AngrWorkspace *>(kzalloc(sizeof(AngrWorkspace)));
        }
    }
    return g_ws;
}

// --- Synthetic Virtual Memory & CoW Byte Accessors ---

static bool read_synthetic_env_byte(uint64_t addr, uint8_t *out_b) {
    // argv[] array at kArgvBaseAddr: [0]=kProgNameAddr, [1]=kSymBufAddr, [2]=0
    if (addr >= kArgvBaseAddr && addr < kArgvBaseAddr + 24ULL) {
        const uint64_t slot = (addr - kArgvBaseAddr) >> 3;
        const uint32_t sh   = (uint32_t)((addr - kArgvBaseAddr) & 7ULL) * 8U;
        const uint64_t ptr  = (slot == 0ULL) ? kProgNameAddr :
                              (slot == 1ULL) ? kSymBufAddr   : 0ULL;
        *out_b = (uint8_t)((ptr >> sh) & 0xFFULL);
        return true;
    }
    if (addr >= kProgNameAddr && addr < kProgNameAddr + 16ULL) {
        static const char kProg[] = "./target";
        const size_t off = (size_t)(addr - kProgNameAddr);
        *out_b = (off < sizeof(kProg)) ? (uint8_t)kProg[off] : 0U;
        return true;
    }
    return false;
}

static uint16_t sim_mem_read_byte(ClaripyPool *pool, const SimState *st,
                                  uint64_t addr, const ConcreteModel *concrete_override) {
    // 1) CoW sparse overlay (latest write wins)
    for (int32_t i = (int32_t)st->mem_count - 1; i >= 0; --i) {
        if (st->mem_addrs[i] == addr) {
            return st->mem_asts[i];
        }
    }
    // 2) Symbolic stdin / candidate buffer @ 0x20000000
    if (addr >= kSymBufAddr && addr < kSymBufAddr + kSymBufCap) {
        const uint32_t idx = (uint32_t)(addr - kSymBufAddr);
        if (concrete_override) {
            return mk_bvv(pool, concrete_override->buf[idx], 8U);
        }
        return pool->sym_buf_ids[idx];
    }
    // 3) Synthetic argv / progname environment
    uint8_t env_b = 0U;
    if (read_synthetic_env_byte(addr, &env_b)) {
        return mk_bvv(pool, env_b, 8U);
    }
    // 4) Underlying loaded binary image via re_read_vmem
    uint8_t img_b = 0U;
    if (re_read_vmem(addr, &img_b, 1U)) {
        return mk_bvv(pool, img_b, 8U);
    }
    return mk_bvv(pool, 0ULL, 8U);
}

static void sim_mem_write_byte(SimState *st, uint64_t addr, uint16_t byte_ast) {
    for (uint32_t i = 0U; i < st->mem_count; ++i) {
        if (st->mem_addrs[i] == addr) {
            st->mem_asts[i] = byte_ast;
            return;
        }
    }
    if (st->mem_count < kMaxSimMemCells) {
        st->mem_addrs[st->mem_count] = addr;
        st->mem_asts[st->mem_count]  = byte_ast;
        ++st->mem_count;
    } else {
        // Evict oldest cell FIFO if stack frame exceeds 256 dirty bytes
        for (uint32_t i = 1U; i < kMaxSimMemCells; ++i) {
            st->mem_addrs[i - 1U] = st->mem_addrs[i];
            st->mem_asts[i - 1U]  = st->mem_asts[i];
        }
        st->mem_addrs[kMaxSimMemCells - 1U] = addr;
        st->mem_asts[kMaxSimMemCells - 1U]  = byte_ast;
    }
}

static uint64_t resolve_mem_addr(ClaripyPool *pool, SolverWorkspace *sw,
                                 const SimState *st, uint16_t addr_ast) {
    const ClaripyNode &n = pool->nodes[addr_ast];
    if (n.op == BV_CONST) return n.val;
    // Concretize symbolic pointer under current path constraints
    ConcreteModel mdl;
    if (solve_dpll_bv(pool, sw, st->preds, st->pred_count, 0U, &mdl)) {
        return eval_ast_rec(pool, addr_ast, &mdl, 0U);
    }
    kmemset(&mdl, 0, sizeof(mdl));
    return eval_ast_rec(pool, addr_ast, &mdl, 0U);
}

static uint16_t sim_mem_read(ClaripyPool *pool, SolverWorkspace *sw,
                             const SimState *st, uint16_t addr_ast,
                             uint8_t nbytes, const ConcreteModel *concrete_override) {
    const uint64_t addr = resolve_mem_addr(pool, sw, st, addr_ast);
    uint16_t b_ids[8];
    bool all_const = true;
    uint64_t cval  = 0ULL;

    for (uint8_t i = 0U; i < nbytes; ++i) {
        b_ids[i] = sim_mem_read_byte(pool, st, addr + i, concrete_override);
        const ClaripyNode &bn = pool->nodes[b_ids[i]];
        if (bn.op == BV_CONST) {
            cval |= ((bn.val & 0xFFULL) << (i * 8U));
        } else {
            all_const = false;
        }
    }
    if (all_const) {
        return mk_bvv(pool, cval, (uint8_t)(nbytes * 8U));
    }
    // Little-endian concatenation: high byte .. low byte
    uint16_t acc = b_ids[nbytes - 1U];
    for (int i = (int)nbytes - 2; i >= 0; --i) {
        acc = mk_bin(pool, BV_CONCAT, acc, b_ids[i]);
    }
    return acc;
}

static void sim_mem_write(ClaripyPool *pool, SolverWorkspace *sw,
                          SimState *st, uint16_t addr_ast,
                          uint16_t val_ast, uint8_t nbytes) {
    const uint64_t addr = resolve_mem_addr(pool, sw, st, addr_ast);
    for (uint8_t i = 0U; i < nbytes; ++i) {
        const uint16_t slice = mk_extract(pool, val_ast,
                                          (uint8_t)(i * 8U + 7U),
                                          (uint8_t)(i * 8U));
        sim_mem_write_byte(st, addr + i, slice);
    }
}

// --- Symbol & Target Resolution Helpers ---

static bool lookup_symbol_ci(const char *name, uint64_t *out_vaddr) {
    if (!name || name[0] == '\0') return false;
    if (scale_index_is_ready()) {
        uint32_t probes = 0U;
        if (scale_find_symbol_o1(name, out_vaddr, &probes)) return true;
    }
    if (re_find_symbol(name, out_vaddr)) return true;

    for (int i = 0; i < g_target.symbol_count; ++i) {
        if (kstrcasecmp(g_target.symbols[i].name, name) == 0 &&
            g_target.symbols[i].vaddr != 0ULL) {
            *out_vaddr = g_target.symbols[i].vaddr;
            return true;
        }
    }
    for (int i = 0; i < g_target.function_count; ++i) {
        if (kstrcasecmp(g_target.functions[i].name, name) == 0 &&
            g_target.functions[i].start_addr != 0ULL) {
            *out_vaddr = g_target.functions[i].start_addr;
            return true;
        }
    }
    return false;
}

static bool resolve_sym_or_addr(const char *spec, uint64_t *out_addr) {
    if (!spec || spec[0] == '\0') return false;
    while (kisspace(*spec)) ++spec;
    if (*spec == '\0' || kstrcasecmp(spec, "auto") == 0) return false;

    if (spec[0] == '0' && (spec[1] == 'x' || spec[1] == 'X')) {
        const char *endp = NULL;
        const uint64_t v = kstrtoull(spec, &endp, 16);
        if (endp && endp != spec + 2) {
            *out_addr = v;
            return true;
        }
    }

    if (lookup_symbol_ci(spec, out_addr)) {
        return true;
    }

    // Try bare hex address if every character is hex
    bool all_hex = true;
    for (size_t i = 0U; spec[i] != '\0'; ++i) {
        if (!kisxdigit(spec[i])) { all_hex = false; break; }
    }
    if (all_hex) {
        const char *endp = NULL;
        *out_addr = kstrtoull(spec, &endp, 16);
        return true;
    }
    return false;
}

static void lookup_name_at(uint64_t vaddr, char *out_name, size_t cap) {
    if (!out_name || cap == 0U) return;
    out_name[0] = '\0';

    for (int i = 0; i < g_target.symbol_count; ++i) {
        if (g_target.symbols[i].vaddr == vaddr &&
            g_target.symbols[i].name[0] != '\0' &&
            g_target.symbols[i].name[0] != '$') {
            copy_str_safe(out_name, cap, g_target.symbols[i].name);
            return;
        }
    }
    for (int i = 0; i < g_target.function_count; ++i) {
        if (g_target.functions[i].start_addr == vaddr &&
            g_target.functions[i].name[0] != '\0' &&
            g_target.functions[i].name[0] != '$') {
            copy_str_safe(out_name, cap, g_target.functions[i].name);
            return;
        }
    }

    uint64_t delta = 0ULL;
    if (scale_index_is_ready() && scale_symbol_at_ologn(vaddr, out_name, cap, &delta) &&
        delta == 0ULL && out_name[0] != '$') {
        return;
    }
    if (re_symbol_at(vaddr, out_name, cap, &delta) &&
        delta == 0ULL && out_name[0] != '$') {
        return;
    }
    ksnprintf(out_name, cap, "sub_%llx", (unsigned long long)vaddr);
}

static bool inspect_vmem_banner_verdict(uint64_t str_addr, int *out_verdict) {
    char buf[80];
    kmemset(buf, 0, sizeof(buf));
    for (size_t i = 0U; i < sizeof(buf) - 1U; ++i) {
        uint8_t ch = 0U;
        if (!re_read_vmem(str_addr + i, &ch, 1U) || ch == 0U) break;
        buf[i] = (char)ch;
    }
    if (str_contains_ci(buf, "ACCESS GRANTED") ||
        str_contains_ci(buf, "VAULT UNLOCKED") ||
        str_contains_ci(buf, "PREDICATE SATISFIED") ||
        str_contains_ci(buf, "GATE VERIFIED")) {
        *out_verdict = 1;
        return true;
    }
    if (str_contains_ci(buf, "ACCESS DENIED") ||
        str_contains_ci(buf, "AUTH DENIED") ||
        str_contains_ci(buf, "GATE REJECTED") ||
        str_contains_ci(buf, "Invalid Win64 Token")) {
        *out_verdict = -1;
        return true;
    }
    return false;
}

// Auto-infer find_addr and avoid_addr via symbols, string XREFs, and code scan
static void auto_infer_find_avoid(uint8_t arch, uint64_t entry_addr,
                                  uint64_t *io_find, uint64_t *io_avoid) {
    if (*io_find == 0ULL) {
        static const char *const kWinSyms[] = {
            "grant_access", "unlock_win64_vault", "vault_unlocked", "win"
        };
        for (size_t i = 0U; i < sizeof(kWinSyms) / sizeof(kWinSyms[0]); ++i) {
            if (lookup_symbol_ci(kWinSyms[i], io_find)) break;
        }
    }
    if (*io_avoid == 0ULL) {
        static const char *const kFailSyms[] = {
            "deny_access", "access_denied", "auth_denied"
        };
        for (size_t i = 0U; i < sizeof(kFailSyms) / sizeof(kFailSyms[0]); ++i) {
            if (lookup_symbol_ci(kFailSyms[i], io_avoid)) break;
        }
    }
    if (*io_find != 0ULL && *io_avoid != 0ULL) return;

    // Scan executable code near entry_addr for ADR / MOV imm32 / LEA RIP referencing
    // positive/negative banner strings in vmem!
    const uint64_t scan_start = (g_target.base_vaddr != 0ULL && g_target.base_vaddr <= entry_addr)
                                ? entry_addr : entry_addr;
    if (arch == kArchArm64) {
        for (uint64_t pc = scan_start; pc < scan_start + 0x1000ULL; pc += 4ULL) {
            uint8_t b[4];
            if (!re_read_vmem(pc, b, 4U)) break;
            const uint32_t insn = (uint32_t)b[0] | ((uint32_t)b[1] << 8) |
                                  ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
            // ADR Xd, label
            if ((insn & 0x9F000000U) == 0x10000000U) {
                const uint32_t immlo = (insn >> 29) & 3U;
                const uint32_t immhi = (insn >> 5) & 0x7FFFFU;
                const int64_t  simm  = bv_sext(((uint64_t)immhi << 2) | immlo, 21U);
                const uint64_t taddr = (uint64_t)((int64_t)pc + simm);
                int verdict = 0;
                if (inspect_vmem_banner_verdict(taddr, &verdict)) {
                    if (verdict > 0 && *io_find == 0ULL)  *io_find  = pc;
                    if (verdict < 0 && *io_avoid == 0ULL) *io_avoid = pc;
                }
            }
        }
    } else {
        for (uint64_t pc = scan_start; pc < scan_start + 0x1000ULL; ++pc) {
            uint8_t b[7];
            if (!re_read_vmem(pc, b, 7U)) break;
            // MOV r32, imm32 (0xB8..0xBF)
            if (b[0] >= 0xB8U && b[0] <= 0xBFU) {
                const uint64_t imm = (uint32_t)b[1] | ((uint32_t)b[2] << 8) |
                                     ((uint32_t)b[3] << 16) | ((uint32_t)b[4] << 24);
                int verdict = 0;
                if (inspect_vmem_banner_verdict(imm, &verdict)) {
                    if (verdict > 0 && *io_find == 0ULL)  *io_find  = pc;
                    if (verdict < 0 && *io_avoid == 0ULL) *io_avoid = pc;
                }
            }
            // REX + LEA reg, disp32(%rip): 48/4C 8D modrm(00_xxx_101) disp32
            if ((b[0] == 0x48U || b[0] == 0x4CU) && b[1] == 0x8DU && (b[2] & 0xC7U) == 0x05U) {
                const int32_t disp = (int32_t)((uint32_t)b[3] | ((uint32_t)b[4] << 8) |
                                               ((uint32_t)b[5] << 16) | ((uint32_t)b[6] << 24));
                const uint64_t taddr = (uint64_t)((int64_t)(pc + 7ULL) + (int64_t)disp);
                int verdict = 0;
                if (inspect_vmem_banner_verdict(taddr, &verdict)) {
                    if (verdict > 0 && *io_find == 0ULL)  *io_find  = pc;
                    if (verdict < 0 && *io_avoid == 0ULL) *io_avoid = pc;
                }
            }
        }
    }
}

// ============================================================================
// Section 4: x86_64 & ARM64 Symbolic Instruction Lifters
// ============================================================================

// --- x86_64 Register Read/Write & Flag Condition Builder ---

static uint16_t x86_get_reg(ClaripyPool *pool, const SimState *st,
                            uint8_t reg, uint8_t bits, bool has_rex) {
    if (bits == 64U) return st->regs[reg & 15U];
    if (bits == 32U) return mk_extract(pool, st->regs[reg & 15U], 31U, 0U);
    if (bits == 16U) return mk_extract(pool, st->regs[reg & 15U], 15U, 0U);
    // 8-bit register
    if (!has_rex && reg >= 4U && reg <= 7U) {
        // AH, CH, DH, BH
        return mk_extract(pool, st->regs[reg - 4U], 15U, 8U);
    }
    return mk_extract(pool, st->regs[reg & 15U], 7U, 0U);
}

static void x86_set_reg(ClaripyPool *pool, SimState *st,
                        uint8_t reg, uint8_t bits, bool has_rex, uint16_t val) {
    reg &= 15U;
    if (bits == 64U) {
        st->regs[reg] = val;
        return;
    }
    if (bits == 32U) {
        // 32-bit writes zero-extend to 64-bit on x86_64!
        st->regs[reg] = mk_unary(pool, BV_ZEXT, mk_extract(pool, val, 31U, 0U), 64U);
        return;
    }
    if (bits == 16U) {
        const uint16_t hi = mk_extract(pool, st->regs[reg], 63U, 16U);
        st->regs[reg]     = mk_bin(pool, BV_CONCAT, hi, mk_extract(pool, val, 15U, 0U));
        return;
    }
    // 8-bit write
    const uint16_t v8 = mk_extract(pool, val, 7U, 0U);
    if (!has_rex && reg >= 4U && reg <= 7U) {
        const uint8_t base = (uint8_t)(reg - 4U);
        const uint16_t hi  = mk_extract(pool, st->regs[base], 63U, 16U);
        const uint16_t lo  = mk_extract(pool, st->regs[base], 7U, 0U);
        st->regs[base]     = mk_bin(pool, BV_CONCAT, hi, mk_bin(pool, BV_CONCAT, v8, lo));
        return;
    }
    const uint16_t hi = mk_extract(pool, st->regs[reg], 63U, 8U);
    st->regs[reg]     = mk_bin(pool, BV_CONCAT, hi, v8);
}

static void set_cmp_flags(SimState *st, uint16_t lhs, uint16_t rhs, uint16_t res, uint8_t bits) {
    st->flag_mode = FLAG_CMP;
    st->flag_bits = bits;
    st->flag_lhs  = lhs;
    st->flag_rhs  = rhs;
    st->flag_res  = res;
}

static void set_logic_flags(ClaripyPool *pool, SimState *st, uint16_t res, uint8_t bits) {
    // CMP(res, 0) produces identical ZF, SF, CF=0, OF=0 to TEST/AND/OR/XOR!
    st->flag_mode = FLAG_CMP;
    st->flag_bits = bits;
    st->flag_lhs  = res;
    st->flag_rhs  = mk_bvv(pool, 0ULL, bits);
    st->flag_res  = res;
}

static uint16_t eval_x86_cc(ClaripyPool *pool, const SimState *st, uint8_t cc) {
    cc &= 0xFU;
    if (st->flag_mode == FLAG_CF_DIRECT && (cc == 0x2U || cc == 0x3U)) {
        return (cc == 0x2U) ? st->flag_cf : mk_unary(pool, BV_NOT, st->flag_cf, 1U);
    }
    if (st->flag_lhs == 0U || st->flag_rhs == 0U) {
        return mk_bvv(pool, 0ULL, 1U);
    }
    const uint16_t l   = st->flag_lhs;
    const uint16_t r   = st->flag_rhs;
    const uint16_t res = st->flag_res ? st->flag_res : mk_bin(pool, BV_SUB, l, r);
    const uint16_t z   = mk_bvv(pool, 0ULL, st->flag_bits);

    switch (cc) {
        case 0x2U: return mk_pred(pool, BV_ULT, l, r);   // B / C / NAE
        case 0x3U: return mk_pred(pool, BV_UGE, l, r);   // AE / NB / NC
        case 0x4U: return mk_pred(pool, BV_EQ,  l, r);   // E / Z
        case 0x5U: return mk_pred(pool, BV_NE,  l, r);   // NE / NZ
        case 0x6U: return mk_pred(pool, BV_ULE, l, r);   // BE / NA
        case 0x7U: return mk_pred(pool, BV_UGT, l, r);   // A / NBE
        case 0x8U: return mk_pred(pool, BV_SLT, res, z); // S
        case 0x9U: return mk_pred(pool, BV_SLE, z, res); // NS
        case 0xCU: return mk_pred(pool, BV_SLT, l, r);   // L / NGE
        case 0xDU: return mk_pred(pool, BV_SLE, r, l);   // GE / NL
        case 0xEU: return mk_pred(pool, BV_SLE, l, r);   // LE / NG
        case 0xFU: return mk_pred(pool, BV_SLT, r, l);   // G / NLE
        default:   return mk_bvv(pool, 0ULL, 1U);
    }
}

// Handle SimProcedures & imported thunks on CALL target
static bool handle_call_simproc(ClaripyPool *pool, SolverWorkspace *sw,
                                SimState *st, uint64_t target_pc,
                                const ConcreteModel *concrete_override,
                                StepOutcome *out_special) {
    // Check PE64 IAT imports first
    if (st->is_pe64) {
        for (int i = 0; i < g_target.import_count; ++i) {
            if (g_target.imports[i].thunk_vaddr == target_pc ||
                g_target.imports[i].iat_vaddr == target_pc) {
                const char *fn = g_target.imports[i].func_name;
                if (kstrcasecmp(fn, "IsDebuggerPresent") == 0) {
                    st->regs[0] = mk_bvv(pool, 0ULL, 64U);
                    return true;
                }
                if (kstrcasecmp(fn, "GetCommandLineA") == 0) {
                    st->regs[0] = mk_bvv(pool, kSymBufAddr, 64U);
                    return true;
                }
                if (kstrcasecmp(fn, "OutputDebugStringA") == 0) {
                    st->regs[0] = mk_bvv(pool, 0ULL, 64U);
                    return true;
                }
                if (kstrcasecmp(fn, "MessageBoxA") == 0) {
                    const uint64_t txt_ptr = resolve_mem_addr(pool, sw, st, st->regs[2]); // RDX
                    int verdict = 0;
                    if (inspect_vmem_banner_verdict(txt_ptr, &verdict)) {
                        *out_special = (verdict > 0) ? STEP_FOUND : STEP_AVOIDED;
                    }
                    st->regs[0] = mk_bvv(pool, 1ULL, 64U);
                    return true;
                }
                if (kstrcasecmp(fn, "ExitProcess") == 0) {
                    const uint16_t code32 = mk_extract(pool, st->regs[1], 31U, 0U);
                    const ClaripyNode &cn = pool->nodes[code32];
                    *out_special = (cn.op == BV_CONST && cn.val == 0ULL) ? STEP_FOUND : STEP_AVOIDED;
                    return true;
                }
            }
        }
    }

    char sym[56];
    lookup_name_at(target_pc, sym, sizeof(sym));
    if (sym[0] == '\0') return false;

    // Resolve <func>@plt directly to <func> in .so shared objects!
    if (str_ends_with(sym, "@plt")) {
        char base_sym[56];
        copy_str_safe(base_sym, sizeof(base_sym), sym);
        const size_t sl = kstrlen(base_sym);
        base_sym[sl - 4U] = '\0';
        uint64_t real_fn = 0ULL;
        if (lookup_symbol_ci(base_sym, &real_fn) && real_fn != target_pc) {
            st->pc = real_fn;
            if (st->arch == kArchX86_64) {
                // Push return address was NOT done yet by caller helper; caller handles normal call if false,
                // so here we let caller push return address and jump to real_fn!
            }
        }
    }

    if (kstrcmp(sym, "acquire_candidate_key") == 0) {
        // const char *acquire_candidate_key(int argc [rdi], char **argv [rsi], char *buf [rdx])
        const uint16_t buf_ptr = st->regs[2]; // RDX
        const uint64_t dst     = resolve_mem_addr(pool, sw, st, buf_ptr);
        for (uint32_t i = 0U; i < 32U; ++i) {
            const uint16_t b = concrete_override
                               ? mk_bvv(pool, concrete_override->buf[i], 8U)
                               : pool->sym_buf_ids[i];
            sim_mem_write_byte(st, dst + i, b);
        }
        sim_mem_write_byte(st, dst + 32U, mk_bvv(pool, 0ULL, 8U));
        st->regs[0] = buf_ptr;
        return true;
    }

    if (kstrcmp(sym, "extract_cmdline_token") == 0) {
        st->regs[0] = mk_bvv(pool, kSymBufAddr, 64U);
        return true;
    }

    if (kstrcmp(sym, "print_vault_banner") == 0) {
        st->regs[0] = mk_bvv(pool, 0ULL, 64U);
        return true;
    }

    if (kstrcmp(sym, "print_str") == 0 && st->arch == kArchArm64) {
        const uint64_t saddr = resolve_mem_addr(pool, sw, st, st->regs[0]);
        int verdict = 0;
        if (inspect_vmem_banner_verdict(saddr, &verdict)) {
            *out_special = (verdict > 0) ? STEP_FOUND : STEP_AVOIDED;
        }
        st->regs[0] = mk_bvv(pool, 0ULL, 64U);
        return true;
    }

    if (kstrcmp(sym, "sys_write") == 0) {
        const uint64_t saddr = resolve_mem_addr(pool, sw, st, st->regs[6]); // RSI
        int verdict = 0;
        if (inspect_vmem_banner_verdict(saddr, &verdict)) {
            *out_special = (verdict > 0) ? STEP_FOUND : STEP_AVOIDED;
        }
        st->regs[0] = st->regs[2]; // RDX length
        return true;
    }

    if (kstrcmp(sym, "sys_read") == 0) {
        // long sys_read(int fd [rdi], void *buf [rsi], unsigned long len [rdx])
        const uint64_t dst = resolve_mem_addr(pool, sw, st, st->regs[6]);
        const uint64_t len = resolve_mem_addr(pool, sw, st, st->regs[2]);
        const uint32_t cap = (len < 32ULL) ? (uint32_t)len : 32U;
        for (uint32_t i = 0U; i < cap; ++i) {
            const uint16_t b = concrete_override
                               ? mk_bvv(pool, concrete_override->buf[i], 8U)
                               : pool->sym_buf_ids[i];
            sim_mem_write_byte(st, dst + i, b);
        }
        st->regs[0] = mk_bvv(pool, cap, 64U);
        return true;
    }

    if (kstrcmp(sym, "sys_exit") == 0 || kstrcmp(sym, "arm64_exit") == 0) {
        const uint8_t arg_reg = (st->arch == kArchArm64) ? 0U : 7U; // X0 or RDI
        const uint16_t code32 = mk_extract(pool, st->regs[arg_reg], 31U, 0U);
        const ClaripyNode &cn = pool->nodes[code32];
        *out_special = (cn.op == BV_CONST && cn.val == 0ULL) ? STEP_FOUND : STEP_AVOIDED;
        return true;
    }

    return false;
}

// --- x86_64 ModR/M + SIB Effective Address Decoder ---

struct X86ModRm {
    uint8_t  mod;
    uint8_t  reg;
    uint8_t  rm;
    bool     is_reg;
    uint8_t  len;
    bool     uses_rip;
    int32_t  rip_disp;
    uint16_t addr_ast;
};

static bool decode_x86_modrm(ClaripyPool *pool, const SimState *st,
                             const uint8_t *b, uint8_t max_len,
                             uint8_t rex_r, uint8_t rex_x, uint8_t rex_b,
                             X86ModRm *out) {
    if (max_len < 1U) return false;
    const uint8_t mrm = b[0];
    out->mod      = (uint8_t)((mrm >> 6) & 3U);
    out->reg      = (uint8_t)(((mrm >> 3) & 7U) | (rex_r << 3));
    out->rm       = (uint8_t)((mrm & 7U) | (rex_b << 3));
    out->uses_rip = false;
    out->rip_disp = 0;

    if (out->mod == 3U) {
        out->is_reg   = true;
        out->len      = 1U;
        out->addr_ast = 0U;
        return true;
    }

    out->is_reg = false;
    uint8_t pos = 1U;
    uint16_t addr = 0U;

    if ((mrm & 7U) == 4U) {
        // SIB byte follows
        if (pos >= max_len) return false;
        const uint8_t sib   = b[pos++];
        const uint8_t scale = (uint8_t)((sib >> 6) & 3U);
        const uint8_t idx   = (uint8_t)(((sib >> 3) & 7U) | (rex_x << 3));
        const uint8_t base  = (uint8_t)((sib & 7U) | (rex_b << 3));

        if (out->mod == 0U && (sib & 7U) == 5U) {
            if (pos + 4U > max_len) return false;
            const int32_t d32 = (int32_t)((uint32_t)b[pos] | ((uint32_t)b[pos + 1U] << 8) |
                                          ((uint32_t)b[pos + 2U] << 16) | ((uint32_t)b[pos + 3U] << 24));
            pos += 4U;
            addr = mk_bvv(pool, (uint64_t)(int64_t)d32, 64U);
        } else {
            addr = st->regs[base];
        }

        if (idx != 4U) {
            uint16_t idx_val = st->regs[idx];
            if (scale > 0U) {
                idx_val = mk_bin(pool, BV_SHL, idx_val, mk_bvv(pool, scale, 64U));
            }
            addr = mk_bin(pool, BV_ADD, addr, idx_val);
        }
    } else if (out->mod == 0U && (mrm & 7U) == 5U) {
        // RIP-relative disp32 (resolved once total instruction length is known!)
        if (pos + 4U > max_len) return false;
        out->uses_rip = true;
        out->rip_disp = (int32_t)((uint32_t)b[pos] | ((uint32_t)b[pos + 1U] << 8) |
                                  ((uint32_t)b[pos + 2U] << 16) | ((uint32_t)b[pos + 3U] << 24));
        pos += 4U;
        out->len      = pos;
        out->addr_ast = 0U;
        return true;
    } else {
        addr = st->regs[out->rm];
    }

    if (out->mod == 1U) {
        if (pos + 1U > max_len) return false;
        const int64_t d8 = (int64_t)(int8_t)b[pos++];
        if (d8 != 0) {
            addr = mk_bin(pool, BV_ADD, addr, mk_bvv(pool, (uint64_t)d8, 64U));
        }
    } else if (out->mod == 2U) {
        if (pos + 4U > max_len) return false;
        const int32_t d32 = (int32_t)((uint32_t)b[pos] | ((uint32_t)b[pos + 1U] << 8) |
                                      ((uint32_t)b[pos + 2U] << 16) | ((uint32_t)b[pos + 3U] << 24));
        pos += 4U;
        if (d32 != 0) {
            addr = mk_bin(pool, BV_ADD, addr, mk_bvv(pool, (uint64_t)(int64_t)d32, 64U));
        }
    }

    out->len      = pos;
    out->addr_ast = addr;
    return true;
}

static inline uint16_t finalize_modrm_addr(ClaripyPool *pool, const X86ModRm *m, uint64_t next_rip) {
    if (m->uses_rip) {
        return mk_bvv(pool, (uint64_t)((int64_t)next_rip + (int64_t)m->rip_disp), 64U);
    }
    return m->addr_ast;
}

static uint16_t read_rm_val(ClaripyPool *pool, SolverWorkspace *sw, const SimState *st,
                            const X86ModRm *m, uint8_t bits, bool has_rex,
                            uint64_t next_rip, const ConcreteModel *concrete_override) {
    if (m->is_reg) {
        return x86_get_reg(pool, st, m->rm, bits, has_rex);
    }
    const uint16_t addr = finalize_modrm_addr(pool, m, next_rip);
    return sim_mem_read(pool, sw, st, addr, (uint8_t)(bits >> 3), concrete_override);
}

static void write_rm_val(ClaripyPool *pool, SolverWorkspace *sw, SimState *st,
                         const X86ModRm *m, uint8_t bits, bool has_rex,
                         uint64_t next_rip, uint16_t val) {
    if (m->is_reg) {
        x86_set_reg(pool, st, m->rm, bits, has_rex, val);
        return;
    }
    const uint16_t addr = finalize_modrm_addr(pool, m, next_rip);
    sim_mem_write(pool, sw, st, addr, val, (uint8_t)(bits >> 3));
}

static uint16_t apply_x86_alu(ClaripyPool *pool, SimState *st, uint8_t alu_idx,
                              uint16_t lhs, uint16_t rhs, uint8_t bits, bool *out_write) {
    *out_write = true;
    uint16_t res = lhs;
    switch (alu_idx & 7U) {
        case 0U: // ADD
            res = mk_bin(pool, BV_ADD, lhs, rhs);
            set_logic_flags(pool, st, res, bits);
            break;
        case 1U: // OR
            res = mk_bin(pool, BV_OR, lhs, rhs);
            set_logic_flags(pool, st, res, bits);
            break;
        case 2U: // ADC (approx ADD when CF clear)
            res = mk_bin(pool, BV_ADD, lhs, rhs);
            set_logic_flags(pool, st, res, bits);
            break;
        case 3U: // SBB
        case 5U: // SUB
            res = mk_bin(pool, BV_SUB, lhs, rhs);
            set_cmp_flags(st, lhs, rhs, res, bits);
            break;
        case 4U: // AND
            res = mk_bin(pool, BV_AND, lhs, rhs);
            set_logic_flags(pool, st, res, bits);
            break;
        case 6U: // XOR
            res = mk_bin(pool, BV_XOR, lhs, rhs);
            set_logic_flags(pool, st, res, bits);
            break;
        case 7U: // CMP
            res = mk_bin(pool, BV_SUB, lhs, rhs);
            set_cmp_flags(st, lhs, rhs, res, bits);
            *out_write = false;
            break;
    }
    return res;
}

static inline int32_t read_le_s32(const uint8_t *p) {
    return (int32_t)((uint32_t)p[0] | ((uint32_t)p[1] << 8) |
                     ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24));
}

static inline uint64_t read_le_u64(const uint8_t *p) {
    uint64_t v = 0ULL;
    for (uint32_t i = 0U; i < 8U; ++i) {
        v |= ((uint64_t)p[i] << (i * 8U));
    }
    return v;
}

// --- Single-Step x86_64 Symbolic Instruction Lifter ---

__attribute__((noinline))
static StepOutcome step_x86_64(ClaripyPool *pool, SolverWorkspace *sw,
                               SimState *st, ForkInfo *out_fork,
                               const ConcreteModel *concrete_override) {
    uint8_t ibuf[15];
    kmemset(ibuf, 0, sizeof(ibuf));
    if (!re_read_vmem(st->pc, ibuf, sizeof(ibuf))) {
        return STEP_DEADENDED;
    }

    // Handle ENDBR64 (F3 0F 1E FA)
    if (ibuf[0] == 0xF3U && ibuf[1] == 0x0FU && ibuf[2] == 0x1EU && ibuf[3] == 0xFAU) {
        st->pc += 4ULL;
        return STEP_CONTINUE;
    }

    uint8_t pos     = 0U;
    bool    has_66  = false;
    bool    has_rex = false;
    uint8_t rex_w   = 0U, rex_r = 0U, rex_x = 0U, rex_b = 0U;

    while (pos < 8U) {
        const uint8_t p = ibuf[pos];
        if (p == 0x66U) { has_66 = true; ++pos; continue; }
        if (p == 0xF2U || p == 0xF3U || p == 0x67U ||
            p == 0x2EU || p == 0x3EU || p == 0x26U ||
            p == 0x64U || p == 0x65U || p == 0x36U) {
            ++pos;
            continue;
        }
        if (p >= 0x40U && p <= 0x4FU) {
            has_rex = true;
            rex_w   = (uint8_t)((p >> 3) & 1U);
            rex_r   = (uint8_t)((p >> 2) & 1U);
            rex_x   = (uint8_t)((p >> 1) & 1U);
            rex_b   = (uint8_t)(p & 1U);
            ++pos;
            break;
        }
        break;
    }
    if (pos >= 14U) return STEP_DEADENDED;

    const uint8_t op      = ibuf[pos++];
    const uint8_t op_bits = rex_w ? 64U : (has_66 ? 16U : 32U);

    // Standard ALU opcodes: 0x00..0x3D (groups of 8)
    if ((op & 0xC0U) == 0x00U && (op & 7U) <= 5U) {
        const uint8_t alu = (uint8_t)((op >> 3) & 7U);
        const uint8_t sub = (uint8_t)(op & 7U);
        if (sub <= 3U) {
            const uint8_t bits = ((sub & 1U) == 0U) ? 8U : op_bits;
            X86ModRm m;
            if (!decode_x86_modrm(pool, st, ibuf + pos, (uint8_t)(15U - pos), rex_r, rex_x, rex_b, &m))
                return STEP_DEADENDED;
            const uint64_t next_rip = st->pc + pos + m.len;
            const uint16_t rm_v  = read_rm_val(pool, sw, st, &m, bits, has_rex, next_rip, concrete_override);
            const uint16_t reg_v = x86_get_reg(pool, st, m.reg, bits, has_rex);
            bool wr = false;
            if (sub <= 1U) {
                const uint16_t res = apply_x86_alu(pool, st, alu, rm_v, reg_v, bits, &wr);
                if (wr) write_rm_val(pool, sw, st, &m, bits, has_rex, next_rip, res);
            } else {
                const uint16_t res = apply_x86_alu(pool, st, alu, reg_v, rm_v, bits, &wr);
                if (wr) x86_set_reg(pool, st, m.reg, bits, has_rex, res);
            }
            st->pc = next_rip;
            return STEP_CONTINUE;
        }
        if (sub == 4U) {
            // AL, imm8
            const uint16_t lhs = x86_get_reg(pool, st, 0U, 8U, has_rex);
            const uint16_t rhs = mk_bvv(pool, ibuf[pos], 8U);
            bool wr = false;
            const uint16_t res = apply_x86_alu(pool, st, alu, lhs, rhs, 8U, &wr);
            if (wr) x86_set_reg(pool, st, 0U, 8U, has_rex, res);
            st->pc += pos + 1ULL;
            return STEP_CONTINUE;
        }
        if (sub == 5U) {
            // AX/EAX/RAX, imm16/32
            const uint8_t imm_len = has_66 && !rex_w ? 2U : 4U;
            if (pos + imm_len > 15U) return STEP_DEADENDED;
            uint64_t imm = (imm_len == 2U)
                ? ((uint64_t)ibuf[pos] | ((uint64_t)ibuf[pos + 1U] << 8))
                : (uint64_t)(int64_t)read_le_s32(ibuf + pos);
            const uint16_t lhs = x86_get_reg(pool, st, 0U, op_bits, has_rex);
            const uint16_t rhs = mk_bvv(pool, imm, op_bits);
            bool wr = false;
            const uint16_t res = apply_x86_alu(pool, st, alu, lhs, rhs, op_bits, &wr);
            if (wr) x86_set_reg(pool, st, 0U, op_bits, has_rex, res);
            st->pc += pos + imm_len;
            return STEP_CONTINUE;
        }
    }

    // PUSH r64 (0x50..0x57)
    if (op >= 0x50U && op <= 0x57U) {
        const uint8_t reg = (uint8_t)((op - 0x50U) | (rex_b << 3));
        const uint16_t v  = st->regs[reg];
        st->regs[4]       = mk_bin(pool, BV_SUB, st->regs[4], mk_bvv(pool, 8ULL, 64U));
        sim_mem_write(pool, sw, st, st->regs[4], v, 8U);
        st->pc += pos;
        return STEP_CONTINUE;
    }

    // POP r64 (0x58..0x5F)
    if (op >= 0x58U && op <= 0x5FU) {
        const uint8_t reg = (uint8_t)((op - 0x58U) | (rex_b << 3));
        const uint16_t v  = sim_mem_read(pool, sw, st, st->regs[4], 8U, concrete_override);
        st->regs[4]       = mk_bin(pool, BV_ADD, st->regs[4], mk_bvv(pool, 8ULL, 64U));
        st->regs[reg]     = v;
        st->pc += pos;
        return STEP_CONTINUE;
    }

    // MOVSXD r64, r/m32 (0x63)
    if (op == 0x63U) {
        X86ModRm m;
        if (!decode_x86_modrm(pool, st, ibuf + pos, (uint8_t)(15U - pos), rex_r, rex_x, rex_b, &m))
            return STEP_DEADENDED;
        const uint64_t next_rip = st->pc + pos + m.len;
        const uint16_t v32 = read_rm_val(pool, sw, st, &m, 32U, has_rex, next_rip, concrete_override);
        x86_set_reg(pool, st, m.reg, op_bits, has_rex, mk_unary(pool, BV_SEXT, v32, op_bits));
        st->pc = next_rip;
        return STEP_CONTINUE;
    }

    // PUSH imm32 (0x68) / PUSH imm8 (0x6A)
    if (op == 0x68U || op == 0x6AU) {
        const uint8_t il = (op == 0x6AU) ? 1U : 4U;
        const int64_t iv = (op == 0x6AU) ? (int64_t)(int8_t)ibuf[pos] : (int64_t)read_le_s32(ibuf + pos);
        st->regs[4] = mk_bin(pool, BV_SUB, st->regs[4], mk_bvv(pool, 8ULL, 64U));
        sim_mem_write(pool, sw, st, st->regs[4], mk_bvv(pool, (uint64_t)iv, 64U), 8U);
        st->pc += pos + il;
        return STEP_CONTINUE;
    }

    // IMUL r, r/m, imm32 (0x69) / imm8 (0x6B)
    if (op == 0x69U || op == 0x6BU) {
        X86ModRm m;
        if (!decode_x86_modrm(pool, st, ibuf + pos, (uint8_t)(15U - pos), rex_r, rex_x, rex_b, &m))
            return STEP_DEADENDED;
        const uint8_t il = (op == 0x6BU) ? 1U : (has_66 && !rex_w ? 2U : 4U);
        const uint64_t next_rip = st->pc + pos + m.len + il;
        const int64_t iv = (il == 1U) ? (int64_t)(int8_t)ibuf[pos + m.len] :
                           (il == 2U) ? (int64_t)(int16_t)((uint16_t)ibuf[pos + m.len] | ((uint16_t)ibuf[pos + m.len + 1U] << 8)) :
                                        (int64_t)read_le_s32(ibuf + pos + m.len);
        const uint16_t src = read_rm_val(pool, sw, st, &m, op_bits, has_rex, next_rip, concrete_override);
        const uint16_t res = mk_bin(pool, BV_MUL, src, mk_bvv(pool, (uint64_t)iv, op_bits));
        x86_set_reg(pool, st, m.reg, op_bits, has_rex, res);
        st->pc = next_rip;
        return STEP_CONTINUE;
    }

    // Jcc rel8 (0x70..0x7F)
    if (op >= 0x70U && op <= 0x7FU) {
        const int64_t  rel  = (int64_t)(int8_t)ibuf[pos];
        const uint64_t fall = st->pc + pos + 1ULL;
        const uint64_t tkn  = (uint64_t)((int64_t)fall + rel);
        out_fork->cond_ast  = eval_x86_cc(pool, st, (uint8_t)(op & 0xFU));
        out_fork->taken_pc  = tkn;
        out_fork->fall_pc   = fall;
        return STEP_BRANCH_FORK;
    }

    // Group 1 ALU r/m, imm (0x80, 0x81, 0x83)
    if (op == 0x80U || op == 0x81U || op == 0x83U) {
        const uint8_t bits = (op == 0x80U) ? 8U : op_bits;
        X86ModRm m;
        if (!decode_x86_modrm(pool, st, ibuf + pos, (uint8_t)(15U - pos), rex_r, rex_x, rex_b, &m))
            return STEP_DEADENDED;
        const uint8_t il = (op == 0x81U) ? (has_66 && !rex_w ? 2U : 4U) : 1U;
        if (pos + m.len + il > 15U) return STEP_DEADENDED;
        const uint64_t next_rip = st->pc + pos + m.len + il;
        uint64_t imm = 0ULL;
        if (il == 1U) {
            imm = (op == 0x83U) ? (uint64_t)(int64_t)(int8_t)ibuf[pos + m.len]
                                : (uint64_t)ibuf[pos + m.len];
        } else if (il == 2U) {
            imm = (uint64_t)ibuf[pos + m.len] | ((uint64_t)ibuf[pos + m.len + 1U] << 8);
        } else {
            imm = (uint64_t)(int64_t)read_le_s32(ibuf + pos + m.len);
        }
        const uint16_t lhs = read_rm_val(pool, sw, st, &m, bits, has_rex, next_rip, concrete_override);
        const uint16_t rhs = mk_bvv(pool, imm, bits);
        bool wr = false;
        const uint16_t res = apply_x86_alu(pool, st, (uint8_t)(m.reg & 7U), lhs, rhs, bits, &wr);
        if (wr) write_rm_val(pool, sw, st, &m, bits, has_rex, next_rip, res);
        st->pc = next_rip;
        return STEP_CONTINUE;
    }

    // TEST r/m, r (0x84, 0x85)
    if (op == 0x84U || op == 0x85U) {
        const uint8_t bits = (op == 0x84U) ? 8U : op_bits;
        X86ModRm m;
        if (!decode_x86_modrm(pool, st, ibuf + pos, (uint8_t)(15U - pos), rex_r, rex_x, rex_b, &m))
            return STEP_DEADENDED;
        const uint64_t next_rip = st->pc + pos + m.len;
        const uint16_t a = read_rm_val(pool, sw, st, &m, bits, has_rex, next_rip, concrete_override);
        const uint16_t b = x86_get_reg(pool, st, m.reg, bits, has_rex);
        set_logic_flags(pool, st, mk_bin(pool, BV_AND, a, b), bits);
        st->pc = next_rip;
        return STEP_CONTINUE;
    }

    // XCHG r/m, r (0x86, 0x87)
    if (op == 0x86U || op == 0x87U) {
        const uint8_t bits = (op == 0x86U) ? 8U : op_bits;
        X86ModRm m;
        if (!decode_x86_modrm(pool, st, ibuf + pos, (uint8_t)(15U - pos), rex_r, rex_x, rex_b, &m))
            return STEP_DEADENDED;
        const uint64_t next_rip = st->pc + pos + m.len;
        const uint16_t a = read_rm_val(pool, sw, st, &m, bits, has_rex, next_rip, concrete_override);
        const uint16_t b = x86_get_reg(pool, st, m.reg, bits, has_rex);
        write_rm_val(pool, sw, st, &m, bits, has_rex, next_rip, b);
        x86_set_reg(pool, st, m.reg, bits, has_rex, a);
        st->pc = next_rip;
        return STEP_CONTINUE;
    }

    // MOV r/m, r & MOV r, r/m (0x88..0x8B)
    if (op >= 0x88U && op <= 0x8BU) {
        const uint8_t bits = ((op & 1U) == 0U) ? 8U : op_bits;
        X86ModRm m;
        if (!decode_x86_modrm(pool, st, ibuf + pos, (uint8_t)(15U - pos), rex_r, rex_x, rex_b, &m))
            return STEP_DEADENDED;
        const uint64_t next_rip = st->pc + pos + m.len;
        if (op <= 0x89U) {
            const uint16_t v = x86_get_reg(pool, st, m.reg, bits, has_rex);
            write_rm_val(pool, sw, st, &m, bits, has_rex, next_rip, v);
        } else {
            const uint16_t v = read_rm_val(pool, sw, st, &m, bits, has_rex, next_rip, concrete_override);
            x86_set_reg(pool, st, m.reg, bits, has_rex, v);
        }
        st->pc = next_rip;
        return STEP_CONTINUE;
    }

    // LEA r, m (0x8D)
    if (op == 0x8DU) {
        X86ModRm m;
        if (!decode_x86_modrm(pool, st, ibuf + pos, (uint8_t)(15U - pos), rex_r, rex_x, rex_b, &m) || m.is_reg)
            return STEP_DEADENDED;
        const uint64_t next_rip = st->pc + pos + m.len;
        uint16_t addr = finalize_modrm_addr(pool, &m, next_rip);
        if (op_bits < 64U) addr = mk_extract(pool, addr, op_bits - 1U, 0U);
        x86_set_reg(pool, st, m.reg, op_bits, has_rex, addr);
        st->pc = next_rip;
        return STEP_CONTINUE;
    }

    // NOP / XCHG RAX, r (0x90..0x97)
    if (op >= 0x90U && op <= 0x97U) {
        const uint8_t reg = (uint8_t)((op - 0x90U) | (rex_b << 3));
        if (reg != 0U) {
            const uint16_t a = x86_get_reg(pool, st, 0U, op_bits, has_rex);
            const uint16_t b = x86_get_reg(pool, st, reg, op_bits, has_rex);
            x86_set_reg(pool, st, 0U, op_bits, has_rex, b);
            x86_set_reg(pool, st, reg, op_bits, has_rex, a);
        }
        st->pc += pos;
        return STEP_CONTINUE;
    }

    // CBW / CWDE / CDQE (0x98) & CDQ / CQO (0x99)
    if (op == 0x98U) {
        const uint8_t src_b = rex_w ? 32U : (has_66 ? 8U : 16U);
        const uint16_t v    = x86_get_reg(pool, st, 0U, src_b, true);
        x86_set_reg(pool, st, 0U, op_bits, has_rex, mk_unary(pool, BV_SEXT, v, op_bits));
        st->pc += pos;
        return STEP_CONTINUE;
    }
    if (op == 0x99U) {
        const uint16_t a  = x86_get_reg(pool, st, 0U, op_bits, has_rex);
        const uint16_t sh = mk_bin(pool, BV_ASHR, a, mk_bvv(pool, op_bits - 1U, op_bits));
        x86_set_reg(pool, st, 2U, op_bits, has_rex, sh);
        st->pc += pos;
        return STEP_CONTINUE;
    }

    // TEST AL/AX/EAX/RAX, imm (0xA8, 0xA9)
    if (op == 0xA8U || op == 0xA9U) {
        const uint8_t bits = (op == 0xA8U) ? 8U : op_bits;
        const uint8_t il   = (op == 0xA8U) ? 1U : (has_66 && !rex_w ? 2U : 4U);
        const uint64_t imm = (il == 1U) ? (uint64_t)ibuf[pos] :
                             (il == 2U) ? ((uint64_t)ibuf[pos] | ((uint64_t)ibuf[pos + 1U] << 8)) :
                                          (uint64_t)(int64_t)read_le_s32(ibuf + pos);
        const uint16_t a = x86_get_reg(pool, st, 0U, bits, has_rex);
        set_logic_flags(pool, st, mk_bin(pool, BV_AND, a, mk_bvv(pool, imm, bits)), bits);
        st->pc += pos + il;
        return STEP_CONTINUE;
    }

    // MOV r8, imm8 (0xB0..0xB7)
    if (op >= 0xB0U && op <= 0xB7U) {
        const uint8_t reg = (uint8_t)((op - 0xB0U) | (rex_b << 3));
        x86_set_reg(pool, st, reg, 8U, has_rex, mk_bvv(pool, ibuf[pos], 8U));
        st->pc += pos + 1ULL;
        return STEP_CONTINUE;
    }

    // MOV r16/32/64, imm16/32/64 (0xB8..0xBF)
    if (op >= 0xB8U && op <= 0xBFU) {
        const uint8_t reg = (uint8_t)((op - 0xB8U) | (rex_b << 3));
        const uint8_t il  = rex_w ? 8U : (has_66 ? 2U : 4U);
        if (pos + il > 15U) return STEP_DEADENDED;
        uint64_t imm = 0ULL;
        if (il == 8U) imm = read_le_u64(ibuf + pos);
        else if (il == 4U) imm = (uint32_t)read_le_s32(ibuf + pos);
        else imm = (uint64_t)ibuf[pos] | ((uint64_t)ibuf[pos + 1U] << 8);
        x86_set_reg(pool, st, reg, op_bits, has_rex, mk_bvv(pool, imm, op_bits));
        st->pc += pos + il;
        return STEP_CONTINUE;
    }

    // Group 2 Shifts/Rotates (0xC0, 0xC1, 0xD0..0xD3)
    if (op == 0xC0U || op == 0xC1U || (op >= 0xD0U && op <= 0xD3U)) {
        const uint8_t bits = ((op & 1U) == 0U) ? 8U : op_bits;
        X86ModRm m;
        if (!decode_x86_modrm(pool, st, ibuf + pos, (uint8_t)(15U - pos), rex_r, rex_x, rex_b, &m))
            return STEP_DEADENDED;
        const bool has_imm = (op == 0xC0U || op == 0xC1U);
        const uint64_t next_rip = st->pc + pos + m.len + (has_imm ? 1U : 0U);
        const uint16_t val = read_rm_val(pool, sw, st, &m, bits, has_rex, next_rip, concrete_override);
        const uint8_t sh_mask = (bits == 64U) ? 63U : 31U;
        uint16_t amt = 0U;
        if (has_imm) {
            amt = mk_bvv(pool, (uint64_t)(ibuf[pos + m.len] & sh_mask), bits);
        } else if (op == 0xD0U || op == 0xD1U) {
            amt = mk_bvv(pool, 1ULL, bits);
        } else {
            const uint16_t cl = x86_get_reg(pool, st, 1U, 8U, true);
            amt = mk_unary(pool, BV_ZEXT, mk_bin(pool, BV_AND, cl, mk_bvv(pool, sh_mask, 8U)), bits);
        }
        uint8_t sop = BV_SHL;
        switch (m.reg & 7U) {
            case 0U: sop = BV_ROL;  break;
            case 1U: sop = BV_ROR;  break;
            case 4U:
            case 6U: sop = BV_SHL;  break;
            case 5U: sop = BV_LSHR; break;
            case 7U: sop = BV_ASHR; break;
            default: sop = BV_SHL;  break;
        }
        const uint16_t res = mk_bin(pool, sop, val, amt);
        write_rm_val(pool, sw, st, &m, bits, has_rex, next_rip, res);
        st->pc = next_rip;
        return STEP_CONTINUE;
    }

    // RET / RET imm16 (0xC3, 0xC2)
    if (op == 0xC3U || op == 0xC2U) {
        const uint16_t extra = (op == 0xC2U)
            ? (uint16_t)((uint16_t)ibuf[pos] | ((uint16_t)ibuf[pos + 1U] << 8))
            : 0U;
        const uint16_t ret_addr_ast = sim_mem_read(pool, sw, st, st->regs[4], 8U, concrete_override);
        st->regs[4] = mk_bin(pool, BV_ADD, st->regs[4], mk_bvv(pool, 8ULL + extra, 64U));
        const uint64_t ret_pc = resolve_mem_addr(pool, sw, st, ret_addr_ast);
        if (st->call_depth == 0U || ret_pc == kMagicRetAddr || ret_pc == 0ULL) {
            st->ret_ast = st->regs[0];
            return STEP_RET_TOP;
        }
        --st->call_depth;
        st->pc = ret_pc;
        return STEP_CONTINUE;
    }

    // MOV r/m, imm (0xC6, 0xC7)
    if (op == 0xC6U || op == 0xC7U) {
        const uint8_t bits = (op == 0xC6U) ? 8U : op_bits;
        X86ModRm m;
        if (!decode_x86_modrm(pool, st, ibuf + pos, (uint8_t)(15U - pos), rex_r, rex_x, rex_b, &m))
            return STEP_DEADENDED;
        const uint8_t il = (op == 0xC6U) ? 1U : (has_66 && !rex_w ? 2U : 4U);
        const uint64_t next_rip = st->pc + pos + m.len + il;
        const uint64_t imm = (il == 1U) ? (uint64_t)ibuf[pos + m.len] :
                             (il == 2U) ? ((uint64_t)ibuf[pos + m.len] | ((uint64_t)ibuf[pos + m.len + 1U] << 8)) :
                                          (uint64_t)(int64_t)read_le_s32(ibuf + pos + m.len);
        write_rm_val(pool, sw, st, &m, bits, has_rex, next_rip, mk_bvv(pool, imm, bits));
        st->pc = next_rip;
        return STEP_CONTINUE;
    }

    // LEAVE (0xC9)
    if (op == 0xC9U) {
        st->regs[4] = st->regs[5];
        st->regs[5] = sim_mem_read(pool, sw, st, st->regs[4], 8U, concrete_override);
        st->regs[4] = mk_bin(pool, BV_ADD, st->regs[4], mk_bvv(pool, 8ULL, 64U));
        st->pc += pos;
        return STEP_CONTINUE;
    }

    // INT imm8 (0xCD) -> Linux / NEXUS INT 0x80 Syscall
    if (op == 0xCDU) {
        const uint8_t vec = ibuf[pos];
        st->pc += pos + 1ULL;
        if (vec == 0x80U) {
            const uint64_t nr = resolve_mem_addr(pool, sw, st, st->regs[0]);
            if (nr == 0ULL) {
                // sys_read(fd, buf, len)
                const uint64_t dst = resolve_mem_addr(pool, sw, st, st->regs[6]);
                const uint64_t len = resolve_mem_addr(pool, sw, st, st->regs[2]);
                const uint32_t cap = (len < 32ULL) ? (uint32_t)len : 32U;
                for (uint32_t i = 0U; i < cap; ++i) {
                    const uint16_t b = concrete_override
                                       ? mk_bvv(pool, concrete_override->buf[i], 8U)
                                       : pool->sym_buf_ids[i];
                    sim_mem_write_byte(st, dst + i, b);
                }
                st->regs[0] = mk_bvv(pool, cap, 64U);
                return STEP_CONTINUE;
            }
            if (nr == 1ULL) {
                const uint64_t saddr = resolve_mem_addr(pool, sw, st, st->regs[6]);
                int verdict = 0;
                if (inspect_vmem_banner_verdict(saddr, &verdict)) {
                    return (verdict > 0) ? STEP_FOUND : STEP_AVOIDED;
                }
                st->regs[0] = st->regs[2];
                return STEP_CONTINUE;
            }
            if (nr == 60ULL || nr == 231ULL) {
                const uint16_t c32 = mk_extract(pool, st->regs[7], 31U, 0U);
                const ClaripyNode &cn = pool->nodes[c32];
                return (cn.op == BV_CONST && cn.val == 0ULL) ? STEP_FOUND : STEP_AVOIDED;
            }
        }
        return STEP_DEADENDED;
    }

    // CALL rel32 (0xE8)
    if (op == 0xE8U) {
        const int32_t  rel      = read_le_s32(ibuf + pos);
        const uint64_t next_rip = st->pc + pos + 4ULL;
        uint64_t       tpc      = (uint64_t)((int64_t)next_rip + (int64_t)rel);

        // Check if tpc is <sym>@plt and redirect to <sym> if resolved locally
        char sym[56];
        lookup_name_at(tpc, sym, sizeof(sym));
        if (str_ends_with(sym, "@plt")) {
            sym[kstrlen(sym) - 4U] = '\0';
            uint64_t real_fn = 0ULL;
            if (lookup_symbol_ci(sym, &real_fn)) {
                tpc = real_fn;
            }
        }

        StepOutcome sp = STEP_CONTINUE;
        if (handle_call_simproc(pool, sw, st, tpc, concrete_override, &sp)) {
            if (sp != STEP_CONTINUE) return sp;
            st->pc = next_rip;
            return STEP_CONTINUE;
        }

        st->regs[4] = mk_bin(pool, BV_SUB, st->regs[4], mk_bvv(pool, 8ULL, 64U));
        sim_mem_write(pool, sw, st, st->regs[4], mk_bvv(pool, next_rip, 64U), 8U);
        ++st->call_depth;
        st->pc = tpc;
        return STEP_CONTINUE;
    }

    // JMP rel32 (0xE9) & JMP rel8 (0xEB)
    if (op == 0xE9U || op == 0xEBU) {
        const uint8_t il = (op == 0xEBU) ? 1U : 4U;
        const int64_t rl = (op == 0xEBU) ? (int64_t)(int8_t)ibuf[pos] : (int64_t)read_le_s32(ibuf + pos);
        const uint64_t next_rip = st->pc + pos + il;
        const uint64_t tpc      = (uint64_t)((int64_t)next_rip + rl);
        if (tpc == st->pc) return STEP_DEADENDED; // Self-spin loop (e.g. 1: jmp 1b)
        st->pc = tpc;
        return STEP_CONTINUE;
    }

    // Group 3 Unary / TEST / MUL / IMUL (0xF6, 0xF7)
    if (op == 0xF6U || op == 0xF7U) {
        const uint8_t bits = (op == 0xF6U) ? 8U : op_bits;
        X86ModRm m;
        if (!decode_x86_modrm(pool, st, ibuf + pos, (uint8_t)(15U - pos), rex_r, rex_x, rex_b, &m))
            return STEP_DEADENDED;
        const uint8_t sub = (uint8_t)(m.reg & 7U);
        const uint8_t il  = (sub <= 1U) ? ((op == 0xF6U) ? 1U : (has_66 && !rex_w ? 2U : 4U)) : 0U;
        const uint64_t next_rip = st->pc + pos + m.len + il;
        const uint16_t v = read_rm_val(pool, sw, st, &m, bits, has_rex, next_rip, concrete_override);

        if (sub <= 1U) {
            const uint64_t imm = (il == 1U) ? (uint64_t)ibuf[pos + m.len] :
                                 (il == 2U) ? ((uint64_t)ibuf[pos + m.len] | ((uint64_t)ibuf[pos + m.len + 1U] << 8)) :
                                              (uint64_t)(int64_t)read_le_s32(ibuf + pos + m.len);
            set_logic_flags(pool, st, mk_bin(pool, BV_AND, v, mk_bvv(pool, imm, bits)), bits);
        } else if (sub == 2U) {
            write_rm_val(pool, sw, st, &m, bits, has_rex, next_rip, mk_unary(pool, BV_NOT, v, bits));
        } else if (sub == 3U) {
            const uint16_t res = mk_unary(pool, BV_NEG, v, bits);
            set_cmp_flags(st, mk_bvv(pool, 0ULL, bits), v, res, bits);
            write_rm_val(pool, sw, st, &m, bits, has_rex, next_rip, res);
        } else if (sub == 4U || sub == 5U) {
            const uint16_t a   = x86_get_reg(pool, st, 0U, bits, has_rex);
            const uint16_t low = mk_bin(pool, BV_MUL, a, v);
            x86_set_reg(pool, st, 0U, bits, has_rex, low);
            if (bits >= 16U) {
                x86_set_reg(pool, st, 2U, bits, has_rex, mk_bvv(pool, 0ULL, bits));
            }
        }
        st->pc = next_rip;
        return STEP_CONTINUE;
    }

    // Group 4 / 5: INC, DEC, CALL r/m64, JMP r/m64, PUSH r/m64 (0xFE, 0xFF)
    if (op == 0xFEU || op == 0xFFU) {
        const uint8_t bits = (op == 0xFEU) ? 8U : op_bits;
        X86ModRm m;
        if (!decode_x86_modrm(pool, st, ibuf + pos, (uint8_t)(15U - pos), rex_r, rex_x, rex_b, &m))
            return STEP_DEADENDED;
        const uint64_t next_rip = st->pc + pos + m.len;
        const uint8_t sub = (uint8_t)(m.reg & 7U);

        if (sub == 0U || sub == 1U) {
            const uint16_t v   = read_rm_val(pool, sw, st, &m, bits, has_rex, next_rip, concrete_override);
            const uint16_t one = mk_bvv(pool, 1ULL, bits);
            const uint16_t res = mk_bin(pool, (sub == 0U) ? BV_ADD : BV_SUB, v, one);
            if (sub == 1U) set_cmp_flags(st, v, one, res, bits);
            else set_logic_flags(pool, st, res, bits);
            write_rm_val(pool, sw, st, &m, bits, has_rex, next_rip, res);
            st->pc = next_rip;
            return STEP_CONTINUE;
        }
        if (op == 0xFFU && (sub == 2U || sub == 4U)) {
            // CALL r/m64 or JMP r/m64 (check indirect IAT / GOT address first!)
            uint64_t iat_slot = 0ULL;
            if (!m.is_reg) {
                const uint16_t ptr_ast = finalize_modrm_addr(pool, &m, next_rip);
                iat_slot = resolve_mem_addr(pool, sw, st, ptr_ast);
            }
            const uint16_t dst_ast = read_rm_val(pool, sw, st, &m, 64U, true, next_rip, concrete_override);
            uint64_t tpc = resolve_mem_addr(pool, sw, st, dst_ast);
            if (iat_slot != 0ULL) {
                StepOutcome sp = STEP_CONTINUE;
                if (handle_call_simproc(pool, sw, st, iat_slot, concrete_override, &sp)) {
                    if (sp != STEP_CONTINUE) return sp;
                    if (sub == 2U) {
                        st->pc = next_rip;
                    } else {
                        // Tail/PLT jump handled by SimProc: pop return addr
                        const uint16_t ra = sim_mem_read(pool, sw, st, st->regs[4], 8U, concrete_override);
                        st->regs[4] = mk_bin(pool, BV_ADD, st->regs[4], mk_bvv(pool, 8ULL, 64U));
                        st->pc = resolve_mem_addr(pool, sw, st, ra);
                        if (st->call_depth > 0U) --st->call_depth;
                    }
                    return STEP_CONTINUE;
                }
            }
            StepOutcome sp = STEP_CONTINUE;
            if (handle_call_simproc(pool, sw, st, tpc, concrete_override, &sp)) {
                if (sp != STEP_CONTINUE) return sp;
                st->pc = next_rip;
                return STEP_CONTINUE;
            }
            if (tpc == 0ULL) return STEP_DEADENDED;
            if (sub == 2U) {
                st->regs[4] = mk_bin(pool, BV_SUB, st->regs[4], mk_bvv(pool, 8ULL, 64U));
                sim_mem_write(pool, sw, st, st->regs[4], mk_bvv(pool, next_rip, 64U), 8U);
                ++st->call_depth;
            }
            st->pc = tpc;
            return STEP_CONTINUE;
        }
        if (op == 0xFFU && sub == 6U) {
            const uint16_t v = read_rm_val(pool, sw, st, &m, 64U, true, next_rip, concrete_override);
            st->regs[4] = mk_bin(pool, BV_SUB, st->regs[4], mk_bvv(pool, 8ULL, 64U));
            sim_mem_write(pool, sw, st, st->regs[4], v, 8U);
            st->pc = next_rip;
            return STEP_CONTINUE;
        }
    }

    // Two-Byte Escape Opcodes (0x0F xx)
    if (op == 0x0FU) {
        if (pos >= 15U) return STEP_DEADENDED;
        const uint8_t op2 = ibuf[pos++];

        // Multi-byte NOP / ENDBR (0x1E, 0x1F)
        if (op2 == 0x1EU || op2 == 0x1FU) {
            X86ModRm m;
            if (!decode_x86_modrm(pool, st, ibuf + pos, (uint8_t)(15U - pos), rex_r, rex_x, rex_b, &m))
                return STEP_DEADENDED;
            st->pc += pos + m.len;
            return STEP_CONTINUE;
        }

        // SYSCALL (0x05)
        if (op2 == 0x05U) {
            st->pc += pos;
            const uint64_t nr = resolve_mem_addr(pool, sw, st, st->regs[0]);
            if (nr == 60ULL || nr == 231ULL) {
                const uint16_t c32 = mk_extract(pool, st->regs[7], 31U, 0U);
                const ClaripyNode &cn = pool->nodes[c32];
                return (cn.op == BV_CONST && cn.val == 0ULL) ? STEP_FOUND : STEP_AVOIDED;
            }
            return STEP_CONTINUE;
        }

        // CMOVcc r, r/m (0x40..0x4F)
        if (op2 >= 0x40U && op2 <= 0x4FU) {
            X86ModRm m;
            if (!decode_x86_modrm(pool, st, ibuf + pos, (uint8_t)(15U - pos), rex_r, rex_x, rex_b, &m))
                return STEP_DEADENDED;
            const uint64_t next_rip = st->pc + pos + m.len;
            const uint16_t cond = eval_x86_cc(pool, st, (uint8_t)(op2 & 0xFU));
            const uint16_t src  = read_rm_val(pool, sw, st, &m, op_bits, has_rex, next_rip, concrete_override);
            const uint16_t dst  = x86_get_reg(pool, st, m.reg, op_bits, has_rex);
            x86_set_reg(pool, st, m.reg, op_bits, has_rex, mk_ite(pool, cond, src, dst));
            st->pc = next_rip;
            return STEP_CONTINUE;
        }

        // Jcc rel32 (0x80..0x8F)
        if (op2 >= 0x80U && op2 <= 0x8FU) {
            const int32_t  rel  = read_le_s32(ibuf + pos);
            const uint64_t fall = st->pc + pos + 4ULL;
            const uint64_t tkn  = (uint64_t)((int64_t)fall + (int64_t)rel);
            out_fork->cond_ast  = eval_x86_cc(pool, st, (uint8_t)(op2 & 0xFU));
            out_fork->taken_pc  = tkn;
            out_fork->fall_pc   = fall;
            return STEP_BRANCH_FORK;
        }

        // SETcc r/m8 (0x90..0x9F)
        if (op2 >= 0x90U && op2 <= 0x9FU) {
            X86ModRm m;
            if (!decode_x86_modrm(pool, st, ibuf + pos, (uint8_t)(15U - pos), rex_r, rex_x, rex_b, &m))
                return STEP_DEADENDED;
            const uint64_t next_rip = st->pc + pos + m.len;
            const uint16_t cond = eval_x86_cc(pool, st, (uint8_t)(op2 & 0xFU));
            write_rm_val(pool, sw, st, &m, 8U, has_rex, next_rip, mk_unary(pool, BV_ZEXT, cond, 8U));
            st->pc = next_rip;
            return STEP_CONTINUE;
        }

        // BT r/m, r (0xA3) & BT r/m, imm8 (0xBA)
        if (op2 == 0xA3U || op2 == 0xBAU) {
            X86ModRm m;
            if (!decode_x86_modrm(pool, st, ibuf + pos, (uint8_t)(15U - pos), rex_r, rex_x, rex_b, &m))
                return STEP_DEADENDED;
            const bool is_imm = (op2 == 0xBAU);
            const uint64_t next_rip = st->pc + pos + m.len + (is_imm ? 1U : 0U);
            const uint16_t base = read_rm_val(pool, sw, st, &m, op_bits, has_rex, next_rip, concrete_override);
            uint16_t bidx = is_imm
                ? mk_bvv(pool, (uint64_t)(ibuf[pos + m.len] & (op_bits - 1U)), op_bits)
                : mk_bin(pool, BV_AND, x86_get_reg(pool, st, m.reg, op_bits, has_rex),
                         mk_bvv(pool, op_bits - 1U, op_bits));
            const uint16_t shifted = mk_bin(pool, BV_LSHR, base, bidx);
            const uint16_t bit1    = mk_bin(pool, BV_AND, shifted, mk_bvv(pool, 1ULL, op_bits));
            st->flag_mode = FLAG_CF_DIRECT;
            st->flag_cf   = mk_pred(pool, BV_NE, bit1, mk_bvv(pool, 0ULL, op_bits));
            st->pc = next_rip;
            return STEP_CONTINUE;
        }

        // IMUL r, r/m (0xAF)
        if (op2 == 0xAFU) {
            X86ModRm m;
            if (!decode_x86_modrm(pool, st, ibuf + pos, (uint8_t)(15U - pos), rex_r, rex_x, rex_b, &m))
                return STEP_DEADENDED;
            const uint64_t next_rip = st->pc + pos + m.len;
            const uint16_t lhs = x86_get_reg(pool, st, m.reg, op_bits, has_rex);
            const uint16_t rhs = read_rm_val(pool, sw, st, &m, op_bits, has_rex, next_rip, concrete_override);
            x86_set_reg(pool, st, m.reg, op_bits, has_rex, mk_bin(pool, BV_MUL, lhs, rhs));
            st->pc = next_rip;
            return STEP_CONTINUE;
        }

        // MOVZX / MOVSX (0xB6, 0xB7, 0xBE, 0xBF)
        if (op2 == 0xB6U || op2 == 0xB7U || op2 == 0xBEU || op2 == 0xBFU) {
            const uint8_t src_b = ((op2 & 1U) == 0U) ? 8U : 16U;
            const bool    is_sx = (op2 >= 0xBEU);
            X86ModRm m;
            if (!decode_x86_modrm(pool, st, ibuf + pos, (uint8_t)(15U - pos), rex_r, rex_x, rex_b, &m))
                return STEP_DEADENDED;
            const uint64_t next_rip = st->pc + pos + m.len;
            const uint16_t src = read_rm_val(pool, sw, st, &m, src_b,
                                             has_rex || (src_b == 16U), next_rip, concrete_override);
            const uint16_t ext = mk_unary(pool, is_sx ? BV_SEXT : BV_ZEXT, src, op_bits);
            x86_set_reg(pool, st, m.reg, op_bits, has_rex, ext);
            st->pc = next_rip;
            return STEP_CONTINUE;
        }

        // BSWAP r32/r64 (0xC8..0xCF)
        if (op2 >= 0xC8U && op2 <= 0xCFU) {
            const uint8_t reg  = (uint8_t)((op2 - 0xC8U) | (rex_b << 3));
            const uint8_t nbyt = (op_bits == 64U) ? 8U : 4U;
            const uint16_t src = x86_get_reg(pool, st, reg, (uint8_t)(nbyt * 8U), true);
            uint16_t acc       = mk_extract(pool, src, 7U, 0U);
            for (uint8_t i = 1U; i < nbyt; ++i) {
                acc = mk_bin(pool, BV_CONCAT, acc,
                             mk_extract(pool, src, (uint8_t)(i * 8U + 7U), (uint8_t)(i * 8U)));
            }
            x86_set_reg(pool, st, reg, (uint8_t)(nbyt * 8U), true, acc);
            st->pc += pos;
            return STEP_CONTINUE;
        }
    }

    return STEP_DEADENDED;
}

// --- ARM64 (AArch64) Helpers & Single-Step Symbolic Lifter ---

static bool arm64_decode_bitmask(uint32_t sf, uint32_t n_bit,
                                 uint32_t imms, uint32_t immr, uint64_t *out_imm) {
    if (sf == 0U && n_bit != 0U) return false;
    const uint32_t combined = (n_bit << 6) | (~imms & 0x3FU);
    int len = -1;
    for (int b = 6; b >= 1; --b) {
        if ((combined & (1U << b)) != 0U) { len = b; break; }
    }
    if (len < 1) return false;

    const uint32_t esize  = 1U << (unsigned)len;
    const uint32_t levels = esize - 1U;
    const uint32_t s      = imms & levels;
    if (s == levels) return false;
    const uint32_t r = immr & levels;

    const uint64_t welem = (s + 1U >= 64U) ? ~0ULL : ((1ULL << (s + 1U)) - 1ULL);
    const uint32_t rot   = r % esize;
    uint64_t elem        = welem;
    if (rot != 0U) {
        const uint64_t emask = (esize >= 64U) ? ~0ULL : ((1ULL << esize) - 1ULL);
        elem = ((welem >> rot) | (welem << (esize - rot))) & emask;
    }

    uint64_t wmask = 0ULL;
    const uint32_t width = sf ? 64U : 32U;
    for (uint32_t off = 0U; off < width; off += esize) {
        wmask |= (elem << off);
    }
    *out_imm = sf ? wmask : (wmask & 0xFFFFFFFFULL);
    return true;
}

static uint16_t arm_get_zr(ClaripyPool *pool, const SimState *st, uint32_t r, uint8_t bits) {
    r &= 31U;
    if (r == 31U) return mk_bvv(pool, 0ULL, bits);
    if (bits == 64U) return st->regs[r];
    return mk_extract(pool, st->regs[r], bits - 1U, 0U);
}

static uint16_t arm_get_sp(ClaripyPool *pool, const SimState *st, uint32_t r, uint8_t bits) {
    r &= 31U;
    if (bits == 64U) return st->regs[r]; // r==31 is SP!
    return mk_extract(pool, st->regs[r], bits - 1U, 0U);
}

static void arm_set_zr(ClaripyPool *pool, SimState *st, uint32_t r, uint8_t bits, uint16_t val) {
    r &= 31U;
    if (r == 31U) return; // Writes to XZR/WZR are discarded
    if (bits == 64U) {
        st->regs[r] = val;
    } else {
        st->regs[r] = mk_unary(pool, BV_ZEXT, mk_extract(pool, val, 31U, 0U), 64U);
    }
}

static void arm_set_sp(ClaripyPool *pool, SimState *st, uint32_t r, uint8_t bits, uint16_t val) {
    r &= 31U;
    if (bits == 64U) {
        st->regs[r] = val;
    } else {
        st->regs[r] = mk_unary(pool, BV_ZEXT, mk_extract(pool, val, 31U, 0U), 64U);
    }
}

static uint16_t arm_apply_shift(ClaripyPool *pool, uint16_t v, uint32_t shift_type,
                                uint32_t amt, uint8_t bits) {
    if (amt == 0U) return v;
    const uint16_t a = mk_bvv(pool, amt, bits);
    switch (shift_type & 3U) {
        case 0U: return mk_bin(pool, BV_SHL,  v, a);
        case 1U: return mk_bin(pool, BV_LSHR, v, a);
        case 2U: return mk_bin(pool, BV_ASHR, v, a);
        case 3U: return mk_bin(pool, BV_ROR,  v, a);
        default: return v;
    }
}

static uint16_t arm_apply_extend(ClaripyPool *pool, uint16_t v64, uint32_t option,
                                 uint32_t shift, uint8_t dst_bits) {
    uint8_t  ebits = 64U;
    bool     is_sx = (option >= 4U);
    switch (option & 3U) {
        case 0U: ebits = 8U;  break;
        case 1U: ebits = 16U; break;
        case 2U: ebits = 32U; break;
        case 3U: ebits = 64U; break;
    }
    uint16_t s = (ebits < 64U) ? mk_extract(pool, v64, ebits - 1U, 0U) : v64;
    if (ebits < dst_bits) {
        s = mk_unary(pool, is_sx ? BV_SEXT : BV_ZEXT, s, dst_bits);
    } else if (ebits > dst_bits) {
        s = mk_extract(pool, s, dst_bits - 1U, 0U);
    }
    if (shift > 0U) {
        s = mk_bin(pool, BV_SHL, s, mk_bvv(pool, shift, dst_bits));
    }
    return s;
}

static uint16_t eval_arm64_cond(ClaripyPool *pool, const SimState *st, uint32_t cond) {
    cond &= 0xFU;
    if (cond == 0xEU || cond == 0xFU) return mk_bvv(pool, 1ULL, 1U);
    if (st->flag_lhs == 0U || st->flag_rhs == 0U) return mk_bvv(pool, 0ULL, 1U);

    const uint16_t l   = st->flag_lhs;
    const uint16_t r   = st->flag_rhs;
    const uint16_t res = st->flag_res ? st->flag_res : mk_bin(pool, BV_SUB, l, r);
    const uint16_t z   = mk_bvv(pool, 0ULL, st->flag_bits);

    switch (cond) {
        case 0x0U: return mk_pred(pool, BV_EQ,  l, r);   // EQ
        case 0x1U: return mk_pred(pool, BV_NE,  l, r);   // NE
        case 0x2U: return mk_pred(pool, BV_UGE, l, r);   // CS / HS (Carry Set = unsigned >=)
        case 0x3U: return mk_pred(pool, BV_ULT, l, r);   // CC / LO (Carry Clear = unsigned <)
        case 0x4U: return mk_pred(pool, BV_SLT, res, z); // MI
        case 0x5U: return mk_pred(pool, BV_SLE, z, res); // PL
        case 0x8U: return mk_pred(pool, BV_UGT, l, r);   // HI
        case 0x9U: return mk_pred(pool, BV_ULE, l, r);   // LS
        case 0xAU: return mk_pred(pool, BV_SLE, r, l);   // GE
        case 0xBU: return mk_pred(pool, BV_SLT, l, r);   // LT
        case 0xCU: return mk_pred(pool, BV_SLT, r, l);   // GT
        case 0xDU: return mk_pred(pool, BV_SLE, l, r);   // LE
        default:   return mk_bvv(pool, 0ULL, 1U);
    }
}

__attribute__((noinline))
static StepOutcome step_arm64(ClaripyPool *pool, SolverWorkspace *sw,
                              SimState *st, ForkInfo *out_fork,
                              const ConcreteModel *concrete_override) {
    uint8_t b[4];
    if (!re_read_vmem(st->pc, b, 4U)) return STEP_DEADENDED;
    const uint32_t insn = (uint32_t)b[0] | ((uint32_t)b[1] << 8) |
                          ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);

    // NOP / HINT
    if (insn == 0xD503201FU || (insn & 0xFFFFF01FU) == 0xD503201FU) {
        st->pc += 4ULL;
        return STEP_CONTINUE;
    }

    // ADR / ADRP
    if ((insn & 0x1F000000U) == 0x10000000U) {
        const uint32_t is_adrp = (insn >> 31) & 1U;
        const uint32_t rd      = insn & 31U;
        const uint32_t immlo   = (insn >> 29) & 3U;
        const uint32_t immhi   = (insn >> 5) & 0x7FFFFU;
        const int64_t  simm    = bv_sext(((uint64_t)immhi << 2) | immlo, 21U);
        const uint64_t val     = is_adrp
            ? (uint64_t)((int64_t)(st->pc & ~0xFFFULL) + (simm << 12))
            : (uint64_t)((int64_t)st->pc + simm);
        arm_set_zr(pool, st, rd, 64U, mk_bvv(pool, val, 64U));
        st->pc += 4ULL;
        return STEP_CONTINUE;
    }

    // ADD / ADDS / SUB / SUBS (immediate)
    if ((insn & 0x1F000000U) == 0x11000000U) {
        const uint8_t  bits   = ((insn >> 31) & 1U) ? 64U : 32U;
        const uint32_t is_sub = (insn >> 30) & 1U;
        const uint32_t set_f  = (insn >> 29) & 1U;
        const uint32_t sh     = (insn >> 22) & 3U;
        uint64_t       imm12  = (insn >> 10) & 0xFFFU;
        if (sh == 1U) imm12 <<= 12;
        const uint32_t rn     = (insn >> 5) & 31U;
        const uint32_t rd     = insn & 31U;

        const uint16_t lhs = arm_get_sp(pool, st, rn, bits);
        const uint16_t rhs = mk_bvv(pool, imm12, bits);
        const uint16_t res = mk_bin(pool, is_sub ? BV_SUB : BV_ADD, lhs, rhs);
        if (set_f) {
            if (is_sub) set_cmp_flags(st, lhs, rhs, res, bits);
            else        set_logic_flags(pool, st, res, bits);
            arm_set_zr(pool, st, rd, bits, res);
        } else {
            arm_set_sp(pool, st, rd, bits, res);
        }
        st->pc += 4ULL;
        return STEP_CONTINUE;
    }

    // Logical (immediate): AND / ORR / EOR / ANDS
    if ((insn & 0x1F800000U) == 0x12000000U) {
        const uint32_t sf    = (insn >> 31) & 1U;
        const uint8_t  bits  = sf ? 64U : 32U;
        const uint32_t opc   = (insn >> 29) & 3U;
        const uint32_t n_bit = (insn >> 22) & 1U;
        const uint32_t immr  = (insn >> 16) & 0x3FU;
        const uint32_t imms  = (insn >> 10) & 0x3FU;
        const uint32_t rn    = (insn >> 5) & 31U;
        const uint32_t rd    = insn & 31U;

        uint64_t wmask = 0ULL;
        if (!arm64_decode_bitmask(sf, n_bit, imms, immr, &wmask)) return STEP_DEADENDED;
        const uint16_t lhs = arm_get_zr(pool, st, rn, bits);
        const uint16_t rhs = mk_bvv(pool, wmask, bits);
        const uint8_t  bop = (opc == 1U) ? BV_OR : ((opc == 2U) ? BV_XOR : BV_AND);
        const uint16_t res = mk_bin(pool, bop, lhs, rhs);
        if (opc == 3U) {
            set_logic_flags(pool, st, res, bits);
            arm_set_zr(pool, st, rd, bits, res);
        } else {
            arm_set_sp(pool, st, rd, bits, res);
        }
        st->pc += 4ULL;
        return STEP_CONTINUE;
    }

    // Move Wide (immediate): MOVN (0), MOVZ (2), MOVK (3)
    if ((insn & 0x1F800000U) == 0x12800000U) {
        const uint8_t  bits  = ((insn >> 31) & 1U) ? 64U : 32U;
        const uint32_t opc   = (insn >> 29) & 3U;
        const uint32_t hw    = (insn >> 21) & 3U;
        const uint64_t imm16 = (insn >> 5) & 0xFFFFU;
        const uint32_t rd    = insn & 31U;
        const uint32_t sh    = hw * 16U;

        if (opc == 2U) { // MOVZ
            arm_set_zr(pool, st, rd, bits, mk_bvv(pool, imm16 << sh, bits));
        } else if (opc == 0U) { // MOVN
            arm_set_zr(pool, st, rd, bits, mk_bvv(pool, (~(imm16 << sh)) & bv_mask(bits), bits));
        } else if (opc == 3U) { // MOVK
            const uint16_t old = arm_get_zr(pool, st, rd, bits);
            const uint64_t clr = (~(0xFFFFULL << sh)) & bv_mask(bits);
            const uint16_t msk = mk_bin(pool, BV_AND, old, mk_bvv(pool, clr, bits));
            const uint16_t res = mk_bin(pool, BV_OR, msk, mk_bvv(pool, imm16 << sh, bits));
            arm_set_zr(pool, st, rd, bits, res);
        }
        st->pc += 4ULL;
        return STEP_CONTINUE;
    }

    // Bitfield: SBFM (0), BFM (1), UBFM (2) -> LSL, LSR, ASR, UXTB, UXTH, SXTB, SXTH, SXTW
    if ((insn & 0x1F800000U) == 0x13000000U) {
        const uint8_t  bits = ((insn >> 31) & 1U) ? 64U : 32U;
        const uint32_t opc  = (insn >> 29) & 3U;
        const uint32_t immr = (insn >> 16) & 0x3FU;
        const uint32_t imms = (insn >> 10) & 0x3FU;
        const uint32_t rn   = (insn >> 5) & 31U;
        const uint32_t rd   = insn & 31U;

        const uint16_t src = arm_get_zr(pool, st, rn, bits);
        uint16_t res = src;
        if (opc == 2U || opc == 0U) {
            const uint8_t ext_op = (opc == 0U) ? BV_SEXT : BV_ZEXT;
            if (imms >= immr) {
                const uint16_t sl = mk_extract(pool, src, (uint8_t)imms, (uint8_t)immr);
                res = mk_unary(pool, ext_op, sl, bits);
            } else {
                const uint32_t lsh = (bits - immr) % bits;
                const uint16_t sl  = mk_extract(pool, src, (uint8_t)imms, 0U);
                res = mk_bin(pool, BV_SHL, mk_unary(pool, ext_op, sl, bits), mk_bvv(pool, lsh, bits));
            }
        }
        arm_set_zr(pool, st, rd, bits, res);
        st->pc += 4ULL;
        return STEP_CONTINUE;
    }

    // Extract / ROR (immediate): EXTR Rd, Rn, Rm, #imms
    if ((insn & 0x1F800000U) == 0x13800000U) {
        const uint8_t  bits = ((insn >> 31) & 1U) ? 64U : 32U;
        const uint32_t rm   = (insn >> 16) & 31U;
        const uint32_t imms = (insn >> 10) & 0x3FU;
        const uint32_t rn   = (insn >> 5) & 31U;
        const uint32_t rd   = insn & 31U;

        const uint16_t vn = arm_get_zr(pool, st, rn, bits);
        uint16_t res = vn;
        if (rn == rm) {
            res = mk_bin(pool, BV_ROR, vn, mk_bvv(pool, imms, bits));
        } else if (imms == 0U) {
            res = arm_get_zr(pool, st, rm, bits);
        } else {
            const uint16_t vm = arm_get_zr(pool, st, rm, bits);
            const uint16_t hi = mk_bin(pool, BV_SHL, vn, mk_bvv(pool, bits - imms, bits));
            const uint16_t lo = mk_bin(pool, BV_LSHR, vm, mk_bvv(pool, imms, bits));
            res = mk_bin(pool, BV_OR, hi, lo);
        }
        arm_set_zr(pool, st, rd, bits, res);
        st->pc += 4ULL;
        return STEP_CONTINUE;
    }

    // Unconditional B / BL (immediate)
    if ((insn & 0x7C000000U) == 0x14000000U) {
        const bool     is_bl  = ((insn >> 31) & 1U) != 0U;
        const int64_t  simm26 = bv_sext(insn & 0x03FFFFFFU, 26U) << 2;
        uint64_t       tpc    = (uint64_t)((int64_t)st->pc + simm26);
        const uint64_t ret_pc = st->pc + 4ULL;

        if (!is_bl) {
            if (tpc == st->pc) return STEP_DEADENDED;
            st->pc = tpc;
            return STEP_CONTINUE;
        }

        char sym[56];
        lookup_name_at(tpc, sym, sizeof(sym));
        if (str_ends_with(sym, "@plt")) {
            sym[kstrlen(sym) - 4U] = '\0';
            uint64_t real_fn = 0ULL;
            if (lookup_symbol_ci(sym, &real_fn)) tpc = real_fn;
        }

        StepOutcome sp = STEP_CONTINUE;
        if (handle_call_simproc(pool, sw, st, tpc, concrete_override, &sp)) {
            if (sp != STEP_CONTINUE) return sp;
            st->pc = ret_pc;
            return STEP_CONTINUE;
        }

        st->regs[30] = mk_bvv(pool, ret_pc, 64U);
        ++st->call_depth;
        st->pc = tpc;
        return STEP_CONTINUE;
    }

    // Compare & Branch: CBZ / CBNZ
    if ((insn & 0x7E000000U) == 0x34000000U) {
        const uint8_t  bits   = ((insn >> 31) & 1U) ? 64U : 32U;
        const bool     is_nz  = ((insn >> 24) & 1U) != 0U;
        const int64_t  simm19 = bv_sext((insn >> 5) & 0x7FFFFU, 19U) << 2;
        const uint32_t rt     = insn & 31U;
        const uint16_t v      = arm_get_zr(pool, st, rt, bits);
        out_fork->cond_ast = mk_pred(pool, is_nz ? BV_NE : BV_EQ, v, mk_bvv(pool, 0ULL, bits));
        out_fork->taken_pc = (uint64_t)((int64_t)st->pc + simm19);
        out_fork->fall_pc  = st->pc + 4ULL;
        return STEP_BRANCH_FORK;
    }

    // Test & Branch: TBZ / TBNZ
    if ((insn & 0x7E000000U) == 0x36000000U) {
        const uint32_t bpos   = (((insn >> 31) & 1U) << 5) | ((insn >> 19) & 31U);
        const bool     is_nz  = ((insn >> 24) & 1U) != 0U;
        const int64_t  simm14 = bv_sext((insn >> 5) & 0x3FFFU, 14U) << 2;
        const uint32_t rt     = insn & 31U;
        const uint16_t v      = arm_get_zr(pool, st, rt, 64U);
        const uint16_t bit    = mk_extract(pool, v, (uint8_t)bpos, (uint8_t)bpos);
        out_fork->cond_ast = mk_pred(pool, is_nz ? BV_NE : BV_EQ, bit, mk_bvv(pool, 0ULL, 1U));
        out_fork->taken_pc = (uint64_t)((int64_t)st->pc + simm14);
        out_fork->fall_pc  = st->pc + 4ULL;
        return STEP_BRANCH_FORK;
    }

    // Conditional Branch: B.cond
    if ((insn & 0xFF000010U) == 0x54000000U) {
        const uint32_t cond   = insn & 0xFU;
        const int64_t  simm19 = bv_sext((insn >> 5) & 0x7FFFFU, 19U) << 2;
        out_fork->cond_ast = eval_arm64_cond(pool, st, cond);
        out_fork->taken_pc = (uint64_t)((int64_t)st->pc + simm19);
        out_fork->fall_pc  = st->pc + 4ULL;
        return STEP_BRANCH_FORK;
    }

    // Supervisor Call: SVC #imm
    if ((insn & 0xFFE0001FU) == 0xD4000001U) {
        st->pc += 4ULL;
        const uint64_t nr = resolve_mem_addr(pool, sw, st, st->regs[8]); // X8
        if (nr == 63ULL) { // __NR_read
            const uint64_t dst = resolve_mem_addr(pool, sw, st, st->regs[1]);
            const uint64_t len = resolve_mem_addr(pool, sw, st, st->regs[2]);
            const uint32_t cap = (len < 32ULL) ? (uint32_t)len : 32U;
            for (uint32_t i = 0U; i < cap; ++i) {
                const uint16_t bv = concrete_override
                                    ? mk_bvv(pool, concrete_override->buf[i], 8U)
                                    : pool->sym_buf_ids[i];
                sim_mem_write_byte(st, dst + i, bv);
            }
            st->regs[0] = mk_bvv(pool, cap, 64U);
            return STEP_CONTINUE;
        }
        if (nr == 64ULL) { // __NR_write
            const uint64_t saddr = resolve_mem_addr(pool, sw, st, st->regs[1]);
            int verdict = 0;
            if (inspect_vmem_banner_verdict(saddr, &verdict)) {
                return (verdict > 0) ? STEP_FOUND : STEP_AVOIDED;
            }
            st->regs[0] = st->regs[2];
            return STEP_CONTINUE;
        }
        if (nr == 93ULL || nr == 94ULL) { // __NR_exit
            const uint16_t c32 = mk_extract(pool, st->regs[0], 31U, 0U);
            const ClaripyNode &cn = pool->nodes[c32];
            return (cn.op == BV_CONST && cn.val == 0ULL) ? STEP_FOUND : STEP_AVOIDED;
        }
        return STEP_DEADENDED;
    }

    // Unconditional Branch (register): BR (0), BLR (1), RET (2)
    if ((insn & 0xFE1FFC1FU) == 0xD61F0000U) {
        const uint32_t opc = (insn >> 21) & 3U;
        const uint32_t rn  = (insn >> 5) & 31U;
        const uint64_t tpc = resolve_mem_addr(pool, sw, st, arm_get_zr(pool, st, rn, 64U));

        if (opc == 2U) { // RET
            if (st->call_depth == 0U || tpc == kMagicRetAddr || tpc == 0ULL) {
                st->ret_ast = st->regs[0];
                return STEP_RET_TOP;
            }
            --st->call_depth;
            st->pc = tpc;
            return STEP_CONTINUE;
        }
        if (opc == 1U) { // BLR
            if (tpc == 0ULL) return STEP_DEADENDED;
            st->regs[30] = mk_bvv(pool, st->pc + 4ULL, 64U);
            ++st->call_depth;
            st->pc = tpc;
            return STEP_CONTINUE;
        }
        if (opc == 0U) { // BR
            if (tpc == 0ULL) return STEP_DEADENDED;
            st->pc = tpc;
            return STEP_CONTINUE;
        }
    }

    // Logical (shifted register): AND / BIC / ORR / ORN / EOR / EON / ANDS / BICS
    if ((insn & 0x1F000000U) == 0x0A000000U) {
        const uint8_t  bits = ((insn >> 31) & 1U) ? 64U : 32U;
        const uint32_t opc  = (insn >> 29) & 3U;
        const uint32_t sh   = (insn >> 22) & 3U;
        const uint32_t inv  = (insn >> 21) & 1U;
        const uint32_t rm   = (insn >> 16) & 31U;
        const uint32_t imm6 = (insn >> 10) & 0x3FU;
        const uint32_t rn   = (insn >> 5) & 31U;
        const uint32_t rd   = insn & 31U;

        const uint16_t lhs  = arm_get_zr(pool, st, rn, bits);
        uint16_t       rhs  = arm_apply_shift(pool, arm_get_zr(pool, st, rm, bits), sh, imm6, bits);
        if (inv) rhs = mk_unary(pool, BV_NOT, rhs, bits);
        const uint8_t  bop  = (opc == 1U) ? BV_OR : ((opc == 2U) ? BV_XOR : BV_AND);
        const uint16_t res  = mk_bin(pool, bop, lhs, rhs);
        if (opc == 3U) set_logic_flags(pool, st, res, bits);
        arm_set_zr(pool, st, rd, bits, res);
        st->pc += 4ULL;
        return STEP_CONTINUE;
    }

    // Add/Sub (shifted register) & Add/Sub (extended register)
    if ((insn & 0x1F000000U) == 0x0B000000U) {
        const uint8_t  bits   = ((insn >> 31) & 1U) ? 64U : 32U;
        const uint32_t is_sub = (insn >> 30) & 1U;
        const uint32_t set_f  = (insn >> 29) & 1U;
        const uint32_t is_ext = (insn >> 21) & 1U;
        const uint32_t rm     = (insn >> 16) & 31U;
        const uint32_t rn     = (insn >> 5) & 31U;
        const uint32_t rd     = insn & 31U;

        uint16_t lhs = 0U, rhs = 0U;
        if (!is_ext) {
            const uint32_t sh   = (insn >> 22) & 3U;
            const uint32_t imm6 = (insn >> 10) & 0x3FU;
            lhs = arm_get_zr(pool, st, rn, bits);
            rhs = arm_apply_shift(pool, arm_get_zr(pool, st, rm, bits), sh, imm6, bits);
        } else {
            const uint32_t opt  = (insn >> 13) & 7U;
            const uint32_t imm3 = (insn >> 10) & 7U;
            lhs = arm_get_sp(pool, st, rn, bits);
            rhs = arm_apply_extend(pool, arm_get_zr(pool, st, rm, 64U), opt, imm3, bits);
        }

        const uint16_t res = mk_bin(pool, is_sub ? BV_SUB : BV_ADD, lhs, rhs);
        if (set_f) {
            if (is_sub) set_cmp_flags(st, lhs, rhs, res, bits);
            else        set_logic_flags(pool, st, res, bits);
            arm_set_zr(pool, st, rd, bits, res);
        } else {
            if (is_ext) arm_set_sp(pool, st, rd, bits, res);
            else        arm_set_zr(pool, st, rd, bits, res);
        }
        st->pc += 4ULL;
        return STEP_CONTINUE;
    }

    // Conditional Select: CSEL / CSINC / CSINV / CSNEG
    if ((insn & 0x1FE00000U) == 0x1A800000U) {
        const uint8_t  bits = ((insn >> 31) & 1U) ? 64U : 32U;
        const uint32_t op   = (insn >> 30) & 1U;
        const uint32_t rm   = (insn >> 16) & 31U;
        const uint32_t cond = (insn >> 12) & 0xFU;
        const uint32_t o2   = (insn >> 10) & 1U;
        const uint32_t rn   = (insn >> 5) & 31U;
        const uint32_t rd   = insn & 31U;

        const uint16_t t_val = arm_get_zr(pool, st, rn, bits);
        uint16_t       f_val = arm_get_zr(pool, st, rm, bits);
        if (op) f_val = mk_unary(pool, BV_NOT, f_val, bits);
        if (o2) f_val = mk_bin(pool, BV_ADD, f_val, mk_bvv(pool, 1ULL, bits));
        const uint16_t c_ast = eval_arm64_cond(pool, st, cond);
        arm_set_zr(pool, st, rd, bits, mk_ite(pool, c_ast, t_val, f_val));
        st->pc += 4ULL;
        return STEP_CONTINUE;
    }

    // Data-Processing (2 source): LSLV (8), LSRV (9), ASRV (10), RORV (11)
    if ((insn & 0x5FE00000U) == 0x1AC00000U) {
        const uint8_t  bits = ((insn >> 31) & 1U) ? 64U : 32U;
        const uint32_t rm   = (insn >> 16) & 31U;
        const uint32_t opc  = (insn >> 10) & 0x3FU;
        const uint32_t rn   = (insn >> 5) & 31U;
        const uint32_t rd   = insn & 31U;

        const uint16_t vn  = arm_get_zr(pool, st, rn, bits);
        const uint16_t vm  = mk_bin(pool, BV_AND, arm_get_zr(pool, st, rm, bits),
                                    mk_bvv(pool, bits - 1U, bits));
        uint8_t sop = BV_SHL;
        if (opc == 9U)       sop = BV_LSHR;
        else if (opc == 10U) sop = BV_ASHR;
        else if (opc == 11U) sop = BV_ROR;
        arm_set_zr(pool, st, rd, bits, mk_bin(pool, sop, vn, vm));
        st->pc += 4ULL;
        return STEP_CONTINUE;
    }

    // Data-Processing (3 source): MADD / MSUB / MUL / SMADDL / UMADDL
    if ((insn & 0x1F000000U) == 0x1B000000U) {
        const uint8_t  bits   = ((insn >> 31) & 1U) ? 64U : 32U;
        const uint32_t op31   = (insn >> 21) & 7U;
        const uint32_t rm     = (insn >> 16) & 31U;
        const uint32_t o0     = (insn >> 15) & 1U;
        const uint32_t ra     = (insn >> 10) & 31U;
        const uint32_t rn     = (insn >> 5) & 31U;
        const uint32_t rd     = insn & 31U;

        uint16_t vn = 0U, vm = 0U;
        if (op31 == 1U || op31 == 5U) {
            // SMADDL / UMADDL (32x32 -> 64)
            const uint8_t ext = (op31 == 1U) ? BV_SEXT : BV_ZEXT;
            vn = mk_unary(pool, ext, arm_get_zr(pool, st, rn, 32U), 64U);
            vm = mk_unary(pool, ext, arm_get_zr(pool, st, rm, 32U), 64U);
        } else {
            vn = arm_get_zr(pool, st, rn, bits);
            vm = arm_get_zr(pool, st, rm, bits);
        }
        const uint16_t prod = mk_bin(pool, BV_MUL, vn, vm);
        const uint16_t va   = arm_get_zr(pool, st, ra, bits);
        const uint16_t res  = mk_bin(pool, o0 ? BV_SUB : BV_ADD, va, prod);
        arm_set_zr(pool, st, rd, bits, res);
        st->pc += 4ULL;
        return STEP_CONTINUE;
    }

    // Load Literal (PC-relative): LDR Wt/Xt, label
    if ((insn & 0x3F000000U) == 0x18000000U) {
        const uint32_t opc    = (insn >> 30) & 3U;
        const int64_t  simm19 = bv_sext((insn >> 5) & 0x7FFFFU, 19U) << 2;
        const uint32_t rt     = insn & 31U;
        const uint64_t addr   = (uint64_t)((int64_t)st->pc + simm19);
        const uint8_t  nbytes = (opc == 1U) ? 8U : 4U;
        uint16_t val = sim_mem_read(pool, sw, st, mk_bvv(pool, addr, 64U), nbytes, concrete_override);
        if (opc == 2U) { // LDRSW
            val = mk_unary(pool, BV_SEXT, val, 64U);
            arm_set_zr(pool, st, rt, 64U, val);
        } else {
            arm_set_zr(pool, st, rt, (uint8_t)(nbytes * 8U), val);
        }
        st->pc += 4ULL;
        return STEP_CONTINUE;
    }

    // Load / Store Pair: STP / LDP
    if ((insn & 0x3A000000U) == 0x28000000U) {
        const uint32_t opc     = (insn >> 30) & 3U;
        const uint32_t mode    = (insn >> 23) & 3U; // 1=post, 2=signed-off, 3=pre
        const bool     is_load = ((insn >> 22) & 1U) != 0U;
        const int64_t  simm7   = bv_sext((insn >> 15) & 0x7FU, 7U);
        const uint32_t rt2     = (insn >> 10) & 31U;
        const uint32_t rn      = (insn >> 5) & 31U;
        const uint32_t rt      = insn & 31U;

        const uint8_t  nbytes = (opc >= 2U) ? 8U : 4U;
        const int64_t  off    = simm7 * (int64_t)nbytes;
        const uint16_t base   = arm_get_sp(pool, st, rn, 64U);
        const uint16_t adj    = mk_bin(pool, BV_ADD, base, mk_bvv(pool, (uint64_t)off, 64U));
        const uint16_t ea     = (mode == 1U) ? base : adj;
        const uint16_t ea2    = mk_bin(pool, BV_ADD, ea, mk_bvv(pool, nbytes, 64U));

        if (is_load) {
            uint16_t v1 = sim_mem_read(pool, sw, st, ea,  nbytes, concrete_override);
            uint16_t v2 = sim_mem_read(pool, sw, st, ea2, nbytes, concrete_override);
            if (opc == 1U) {
                arm_set_zr(pool, st, rt,  64U, mk_unary(pool, BV_SEXT, v1, 64U));
                arm_set_zr(pool, st, rt2, 64U, mk_unary(pool, BV_SEXT, v2, 64U));
            } else {
                arm_set_zr(pool, st, rt,  (uint8_t)(nbytes * 8U), v1);
                arm_set_zr(pool, st, rt2, (uint8_t)(nbytes * 8U), v2);
            }
        } else {
            sim_mem_write(pool, sw, st, ea,  arm_get_zr(pool, st, rt,  (uint8_t)(nbytes * 8U)), nbytes);
            sim_mem_write(pool, sw, st, ea2, arm_get_zr(pool, st, rt2, (uint8_t)(nbytes * 8U)), nbytes);
        }
        if (mode == 1U || mode == 3U) {
            arm_set_sp(pool, st, rn, 64U, adj);
        }
        st->pc += 4ULL;
        return STEP_CONTINUE;
    }

    // Load / Store Single Register (unsigned imm12, unscaled/pre/post simm9, register offset)
    if ((insn & 0x3A000000U) == 0x38000000U) {
        const uint32_t size   = (insn >> 30) & 3U; // 0=1B, 1=2B, 2=4B, 3=8B
        const uint8_t  nbytes = (uint8_t)(1U << size);
        const uint32_t opc    = (insn >> 22) & 3U;
        const bool     uimm   = ((insn >> 24) & 1U) != 0U;
        const uint32_t rn     = (insn >> 5) & 31U;
        const uint32_t rt     = insn & 31U;

        const uint16_t base = arm_get_sp(pool, st, rn, 64U);
        uint16_t ea         = base;
        bool     wb         = false;
        uint16_t wb_val     = base;

        if (uimm) {
            const uint64_t off = ((uint64_t)((insn >> 10) & 0xFFFU)) << size;
            if (off != 0ULL) ea = mk_bin(pool, BV_ADD, base, mk_bvv(pool, off, 64U));
        } else if (((insn >> 21) & 1U) != 0U && ((insn >> 10) & 3U) == 2U) {
            // Register offset: [Xn, Rm, extend #amount]
            const uint32_t rm     = (insn >> 16) & 31U;
            const uint32_t option = (insn >> 13) & 7U;
            const uint32_t s_bit  = (insn >> 12) & 1U;
            const uint32_t shift  = s_bit ? size : 0U;
            const uint16_t off    = arm_apply_extend(pool, arm_get_zr(pool, st, rm, 64U), option, shift, 64U);
            ea = mk_bin(pool, BV_ADD, base, off);
        } else {
            // Unscaled / Post-index / Pre-index simm9
            const uint32_t idx_mode = (insn >> 10) & 3U;
            const int64_t  simm9    = bv_sext((insn >> 12) & 0x1FFU, 9U);
            const uint16_t adj      = mk_bin(pool, BV_ADD, base, mk_bvv(pool, (uint64_t)simm9, 64U));
            if (idx_mode == 0U) {
                ea = adj;
            } else if (idx_mode == 1U) { // post-index
                ea = base; wb = true; wb_val = adj;
            } else if (idx_mode == 3U) { // pre-index
                ea = adj;  wb = true; wb_val = adj;
            }
        }

        if (opc == 0U) {
            // Store (STRB, STRH, STR W/X)
            const uint8_t rbits = (size == 3U) ? 64U : 32U;
            const uint16_t v    = arm_get_zr(pool, st, rt, rbits);
            sim_mem_write(pool, sw, st, ea, v, nbytes);
        } else if (opc == 1U) {
            // Zero-extending Load (LDRB, LDRH, LDR W/X)
            const uint16_t raw = sim_mem_read(pool, sw, st, ea, nbytes, concrete_override);
            if (size == 3U) {
                arm_set_zr(pool, st, rt, 64U, raw);
            } else {
                arm_set_zr(pool, st, rt, 32U, mk_unary(pool, BV_ZEXT, raw, 32U));
            }
        } else {
            // Sign-extending Load (LDRSB, LDRSH, LDRSW; opc==2 -> 64-bit dest, opc==3 -> 32-bit dest)
            const uint16_t raw   = sim_mem_read(pool, sw, st, ea, nbytes, concrete_override);
            const uint8_t  dbits = (opc == 2U) ? 64U : 32U;
            arm_set_zr(pool, st, rt, dbits, mk_unary(pool, BV_SEXT, raw, dbits));
        }
        if (wb) arm_set_sp(pool, st, rn, 64U, wb_val);
        st->pc += 4ULL;
        return STEP_CONTINUE;
    }

    return STEP_DEADENDED;
}

// ============================================================================
// Section 5: Auto Pointer-Dereference Detector, SimulationManager & Verifier
// ============================================================================

// Dry-scan up to 24 instructions from func_addr with arg0 = sym_arg0_id to check
// whether the function dereferences arg0 as a memory pointer (e.g. const char *s)!
static bool detect_arg0_pointer_deref(AngrWorkspace *ws, uint8_t arch,
                                      bool is_pe64, uint64_t func_addr) {
    if (arch == kArchArm64) {
        // Track bitmask of registers holding x0 or x0 + const
        uint32_t ptr_taint = (1U << 0); // x0
        for (uint32_t i = 0U; i < 40U; ++i) {
            uint8_t b[4];
            if (!re_read_vmem(func_addr + (uint64_t)i * 4ULL, b, 4U)) break;
            const uint32_t insn = (uint32_t)b[0] | ((uint32_t)b[1] << 8) |
                                  ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
            if ((insn & 0xFFFFFC1FU) == 0xD65F0000U) break; // RET
            // MOV Xd, Xn (ORR Xd, XZR, Xn)
            if ((insn & 0x7FE0FFE0U) == 0x2A0003E0U) {
                const uint32_t rd = insn & 31U;
                const uint32_t rm = (insn >> 16) & 31U;
                if (rd < 31U) {
                    if (ptr_taint & (1U << rm)) ptr_taint |= (1U << rd);
                    else                        ptr_taint &= ~(1U << rd);
                }
            }
            // Load/Store with base Rn
            if ((insn & 0x3A000000U) == 0x38000000U || (insn & 0x3A000000U) == 0x28000000U) {
                const uint32_t rn = (insn >> 5) & 31U;
                if (rn < 31U && (ptr_taint & (1U << rn)) != 0U) {
                    return true;
                }
            }
        }
        (void)ws;
        return false;
    }

    // x86_64: execute a micro symbolic probe checking if any memory operand uses sym_arg0_id
    // Static linear disassembly probe over first 48 instructions tracking RDI (SysV) / RCX (PE64)
    const uint8_t arg_reg = is_pe64 ? 1U : 7U;
    uint32_t ptr_taint = (1U << arg_reg);
    uint64_t pc = func_addr;
    for (uint32_t step = 0U; step < 40U; ++step) {
        uint8_t ib[15];
        kmemset(ib, 0, sizeof(ib));
        if (!re_read_vmem(pc, ib, sizeof(ib))) break;
        if (ib[0] == 0xF3U && ib[1] == 0x0FU && ib[2] == 0x1EU && ib[3] == 0xFAU) {
            pc += 4ULL;
            continue;
        }
        uint8_t pos = 0U, rex_r = 0U, rex_x = 0U, rex_b = 0U, rex_w = 0U;
        while (pos < 6U) {
            const uint8_t p = ib[pos];
            if (p == 0x66U || p == 0xF2U || p == 0xF3U) { ++pos; continue; }
            if (p >= 0x40U && p <= 0x4FU) {
                rex_w = (p >> 3) & 1U;
                rex_r = (p >> 2) & 1U;
                rex_x = (p >> 1) & 1U;
                rex_b = p & 1U;
                ++pos;
                break;
            }
            break;
        }
        const uint8_t op = ib[pos++];
        if (op == 0xC3U || op == 0xC2U) break; // RET

        // Quick length/ModRM check using dummy SimState with sym_arg0_id in tainted regs
        pool_reset(&ws->pool);
        kmemset(&ws->concrete_state, 0, sizeof(ws->concrete_state));
        for (uint8_t r = 0U; r < 16U; ++r) {
            ws->concrete_state.regs[r] = ((ptr_taint >> r) & 1U)
                ? ws->pool.sym_arg0_id
                : mk_bvv(&ws->pool, 0ULL, 64U);
        }

        // Check common memory-accessing opcodes
        bool has_modrm = false;
        bool is_lea    = (op == 0x8DU);
        if ((op <= 0x3BU && (op & 7U) <= 3U) ||
            op == 0x63U || op == 0x80U || op == 0x81U || op == 0x83U ||
            op == 0x84U || op == 0x85U || (op >= 0x88U && op <= 0x8BU) ||
            op == 0x8DU || op == 0xC6U || op == 0xC7U || op == 0xF6U || op == 0xF7U ||
            op == 0xFEU || op == 0xFFU) {
            has_modrm = true;
        }
        uint8_t op2 = 0U;
        if (op == 0x0FU) {
            op2 = ib[pos++];
            if (op2 == 0xB6U || op2 == 0xB7U || op2 == 0xBEU || op2 == 0xBFU ||
                (op2 >= 0x40U && op2 <= 0x4FU) || op2 == 0xAFU || op2 == 0x1FU) {
                has_modrm = true;
            }
        }

        if (has_modrm) {
            X86ModRm m;
            if (decode_x86_modrm(&ws->pool, &ws->concrete_state, ib + pos,
                                 (uint8_t)(15U - pos), rex_r, rex_x, rex_b, &m)) {
                if (!m.is_reg && !m.uses_rip && !is_lea && op2 != 0x1FU) {
                    if (ws->pool.nodes[m.addr_ast].is_sym != 0U) {
                        return true;
                    }
                }
                // Propagate register-to-register 64-bit MOV (0x89 / 0x8B with rex_w)
                if (m.is_reg && rex_w && op == 0x89U) {
                    if (ptr_taint & (1U << m.reg)) ptr_taint |= (1U << m.rm);
                    else                           ptr_taint &= ~(1U << m.rm);
                } else if (m.is_reg && rex_w && op == 0x8BU) {
                    if (ptr_taint & (1U << m.rm))  ptr_taint |= (1U << m.reg);
                    else                           ptr_taint &= ~(1U << m.reg);
                } else if (rex_w && (op >= 0xB8U && op <= 0xBFU)) {
                    const uint8_t r = (uint8_t)((op - 0xB8U) | (rex_b << 3));
                    ptr_taint &= ~(1U << r);
                }
            }
        }

        // Advance PC using nexus disassembler if available, else step_x86_64 length
        nexus_insn_t dinsn;
        const int dlen = re_disasm_buffer(ib, sizeof(ib), pc, &dinsn);
        if (dlen > 0) {
            pc += (uint64_t)dlen;
        } else {
            break;
        }
    }
    return false;
}

static void init_sim_state(ClaripyPool *pool, SolverWorkspace *sw, SimState *st,
                           uint8_t arch, bool is_pe64, uint64_t entry_addr,
                           const char *entry_name, bool sym_arg0_64) {
    kmemset(st, 0, sizeof(*st));
    st->pc      = entry_addr;
    st->arch    = arch;
    st->is_pe64 = is_pe64 ? 1U : 0U;

    const uint16_t zero64 = mk_bvv(pool, 0ULL, 64U);
    for (uint32_t r = 0U; r < 32U; ++r) {
        st->regs[r] = zero64;
    }

    const bool is_raw_start =
        (entry_name && kstrcmp(entry_name, "_start") == 0) ||
        (!is_pe64 && g_target.entry_vaddr != 0ULL && entry_addr == g_target.entry_vaddr &&
         (!entry_name || kstrcmp(entry_name, "main") != 0));
    const bool is_main_fn = (entry_name && kstrcmp(entry_name, "main") == 0);

    if (arch == kArchArm64) {
        st->regs[31] = mk_bvv(pool, kSimStackTop, 64U);      // SP
        st->regs[30] = mk_bvv(pool, kMagicRetAddr, 64U);     // X30 (LR)
        if (is_raw_start) {
            // Linux AArch64 _start stack ABI: [sp]=argc(2), [sp+8]=argv[0], [sp+16]=argv[1](0x20000000)
            sim_mem_write(pool, sw, st, mk_bvv(pool, kSimStackTop,        64U), mk_bvv(pool, 2ULL,          64U), 8U);
            sim_mem_write(pool, sw, st, mk_bvv(pool, kSimStackTop + 8ULL, 64U), mk_bvv(pool, kProgNameAddr, 64U), 8U);
            sim_mem_write(pool, sw, st, mk_bvv(pool, kSimStackTop + 16ULL,64U), mk_bvv(pool, kSymBufAddr,   64U), 8U);
            sim_mem_write(pool, sw, st, mk_bvv(pool, kSimStackTop + 24ULL,64U), zero64, 8U);
        } else if (is_main_fn) {
            st->regs[0] = mk_bvv(pool, 2ULL, 64U);           // argc = 2
            st->regs[1] = mk_bvv(pool, kArgvBaseAddr, 64U);  // argv
        } else {
            st->regs[0] = sym_arg0_64 ? pool->sym_arg0_id : mk_bvv(pool, kSymBufAddr, 64U);
            st->regs[1] = mk_bvv(pool, kSymBufAddr, 64U);
        }
    } else {
        st->regs[4] = mk_bvv(pool, kSimStackTop, 64U);       // RSP
        if (is_raw_start) {
            // Linux x86_64 _start stack ABI: [rsp]=argc(2), [rsp+8]=argv[0], [rsp+16]=argv[1]
            sim_mem_write(pool, sw, st, mk_bvv(pool, kSimStackTop,        64U), mk_bvv(pool, 2ULL,          64U), 8U);
            sim_mem_write(pool, sw, st, mk_bvv(pool, kSimStackTop + 8ULL, 64U), mk_bvv(pool, kProgNameAddr, 64U), 8U);
            sim_mem_write(pool, sw, st, mk_bvv(pool, kSimStackTop + 16ULL,64U), mk_bvv(pool, kSymBufAddr,   64U), 8U);
            sim_mem_write(pool, sw, st, mk_bvv(pool, kSimStackTop + 24ULL,64U), zero64, 8U);
        } else {
            // Push magic top-level return sentinel onto [RSP]
            sim_mem_write(pool, sw, st, mk_bvv(pool, kSimStackTop, 64U), mk_bvv(pool, kMagicRetAddr, 64U), 8U);
            if (is_main_fn) {
                st->regs[7] = mk_bvv(pool, 2ULL, 64U);          // RDI = argc(2)
                st->regs[6] = mk_bvv(pool, kArgvBaseAddr, 64U); // RSI = argv
            } else if (is_pe64) {
                st->regs[1] = sym_arg0_64 ? pool->sym_arg0_id : mk_bvv(pool, kSymBufAddr, 64U); // RCX
                st->regs[2] = mk_bvv(pool, kSymBufAddr, 64U);                                   // RDX
            } else {
                st->regs[7] = sym_arg0_64 ? pool->sym_arg0_id : mk_bvv(pool, kSymBufAddr, 64U); // RDI
                st->regs[6] = mk_bvv(pool, kSymBufAddr, 64U);                                   // RSI
            }
        }
    }
}

static bool push_path_pred(const ClaripyPool *pool, SimState *st, uint16_t pred_id) {
    if (pred_id == 0U || pred_id > pool->count) return false;
    if (pool->nodes[pred_id].op == BV_CONST) {
        return pool->nodes[pred_id].val != 0ULL;
    }
    for (uint16_t i = 0U; i < st->pred_count; ++i) {
        if (st->preds[i] == pred_id) return true;
    }
    if (st->pred_count >= kMaxPathPreds) return false;
    st->preds[st->pred_count++] = pred_id;
    return true;
}

// Concrete witness verifier: re-executes the target instructions from entry_addr
// with concrete_override (zero symbolic AST variables!) to confirm goal reachability!
__attribute__((noinline))
static bool verify_witness_concretely(AngrWorkspace *ws, uint8_t arch, bool is_pe64,
                                      uint64_t entry_addr, const char *entry_name,
                                      bool is_solve_fn, bool sym_arg0_64,
                                      bool has_target_ret, uint64_t target_ret,
                                      uint64_t find_addr, uint64_t avoid_addr,
                                      const ConcreteModel *mdl,
                                      uint64_t *out_concrete_ret) {
    ClaripyPool *pool   = &ws->pool;
    SolverWorkspace *sw = &ws->solver;
    SimState *cst       = &ws->concrete_state;

    init_sim_state(pool, sw, cst, arch, is_pe64, entry_addr, entry_name, false);
    if (sym_arg0_64) {
        const uint8_t areg = (arch == kArchArm64) ? 0U : (is_pe64 ? 1U : 7U);
        cst->regs[areg] = mk_bvv(pool, mdl->arg0, 64U);
    }

    ForkInfo fk;
    for (uint32_t step = 0U; step < kMaxExploreStep; ++step) {
        if (!is_solve_fn) {
            if (find_addr != 0ULL && cst->pc == find_addr) {
                *out_concrete_ret = 1ULL;
                return true;
            }
            if (avoid_addr != 0ULL && cst->pc == avoid_addr) {
                *out_concrete_ret = 0ULL;
                return false;
            }
        }

        const StepOutcome out = (arch == kArchArm64)
            ? step_arm64(pool, sw, cst, &fk, mdl)
            : step_x86_64(pool, sw, cst, &fk, mdl);
        ++cst->step_count;

        if (out == STEP_CONTINUE) continue;
        if (out == STEP_BRANCH_FORK) {
            const uint64_t cv = eval_ast_rec(pool, fk.cond_ast, mdl, 0U);
            cst->pc = (cv != 0ULL) ? fk.taken_pc : fk.fall_pc;
            continue;
        }
        if (out == STEP_FOUND) {
            *out_concrete_ret = 1ULL;
            return !is_solve_fn || (!has_target_ret) || (target_ret != 0ULL);
        }
        if (out == STEP_AVOIDED) {
            *out_concrete_ret = 0ULL;
            return false;
        }
        if (out == STEP_RET_TOP) {
            const uint64_t rv = eval_ast_rec(pool, cst->ret_ast, mdl, 0U);
            *out_concrete_ret = rv;
            if (is_solve_fn) {
                return has_target_ret ? (rv == target_ret) : (rv != 0ULL);
            }
            const bool is_prog_entry = (entry_name &&
                (kstrcmp(entry_name, "_start") == 0 || kstrcmp(entry_name, "main") == 0));
            return is_prog_entry ? (rv == 0ULL) : (rv != 0ULL);
        }
        break;
    }
    return false;
}

static void populate_report_model(angr_report_t *rep, const ConcreteModel *mdl, bool sym_arg0_64) {
    if (sym_arg0_64) {
        rep->solved_arg0    = mdl->arg0;
        rep->solved_buf_len = 8U;
        for (uint32_t i = 0U; i < 8U; ++i) {
            rep->solved_buf[i] = (uint8_t)((mdl->arg0 >> (i * 8U)) & 0xFFULL);
        }
        bool all_print = true;
        for (uint32_t i = 0U; i < 8U; ++i) {
            if (!kisprint((char)rep->solved_buf[i])) { all_print = false; break; }
        }
        if (all_print) {
            for (uint32_t i = 0U; i < 8U; ++i) rep->solved_ascii[i] = (char)rep->solved_buf[i];
            rep->solved_ascii[8] = '\0';
        } else {
            ksnprintf(rep->solved_ascii, sizeof(rep->solved_ascii),
                      "0x%llx", (unsigned long long)mdl->arg0);
        }
        return;
    }

    kmemcpy(rep->solved_buf, mdl->buf, sizeof(rep->solved_buf));
    uint32_t slen = 0U;
    while (slen < kSymBufCap && rep->solved_buf[slen] != 0U) {
        ++slen;
    }
    rep->solved_buf_len = slen;
    rep->solved_arg0    = kSymBufAddr;

    for (uint32_t i = 0U; i < slen && i < 64U; ++i) {
        const char ch = (char)rep->solved_buf[i];
        rep->solved_ascii[i] = kisprint(ch) ? ch : '.';
    }
    rep->solved_ascii[slen < 64U ? slen : 64U] = '\0';
}

static void format_path_summary(const ClaripyPool *pool, const SimState *st,
                                uint8_t arch, bool is_pe64,
                                char *out_buf, size_t cap) {
    if (!out_buf || cap == 0U) return;
    if (st->pred_count == 0U) {
        copy_str_safe(out_buf, cap, "<Bool True>");
        return;
    }
    if (st->pred_count == 1U) {
        format_claripy_ast(pool, st->preds[0], arch, is_pe64, out_buf, cap);
        return;
    }
    char p0[72];
    char pn[72];
    format_claripy_ast(pool, st->preds[0], arch, is_pe64, p0, sizeof(p0));
    format_claripy_ast(pool, st->preds[st->pred_count - 1U], arch, is_pe64, pn, sizeof(pn));
    if (st->pred_count == 2U) {
        ksnprintf(out_buf, cap, "%s && %s", p0, pn);
    } else {
        ksnprintf(out_buf, cap, "%s && ... (+%u) && %s",
                  p0, (unsigned)(st->pred_count - 2U), pn);
    }
}

// Unified Core Engine for both `angr_explore` and `angr_solve_function`
__attribute__((noinline))
static bool run_angr_sim_manager(bool is_solve_fn,
                                 const char *start_sym_or_addr,
                                 const char *find_sym_or_addr,
                                 const char *avoid_sym_or_addr,
                                 bool has_target_ret,
                                 uint64_t target_ret,
                                 angr_report_t *out_report) {
    if (!g_target.loaded) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[angr] No target binary loaded. Run `open <path>` first.\n");
        return false;
    }

    const uint16_t em = g_target.is_pe64 ? NEXUS_EM_X86_64 : g_target.elf_machine;
    if (em != NEXUS_EM_X86_64 && em != NEXUS_EM_AARCH64) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[angr] Unsupported architecture (e_machine=%u); supports x86_64 & ARM64.\n",
                      (unsigned)em);
        return false;
    }
    const uint8_t arch    = (em == NEXUS_EM_AARCH64) ? kArchArm64 : kArchX86_64;
    const bool    is_pe64 = g_target.is_pe64;

    AngrWorkspace *ws = ensure_workspace();
    if (!ws) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[angr] Out of Enterprise Arena memory allocating Claripy/SimManager pool.\n");
        return false;
    }

    // Resolve starting function / entry address
    uint64_t entry_addr = 0ULL;
    if (start_sym_or_addr && start_sym_or_addr[0] != '\0') {
        if (!resolve_sym_or_addr(start_sym_or_addr, &entry_addr)) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[angr] Unable to resolve entry symbol or address '%s'.\n",
                          start_sym_or_addr);
            return false;
        }
    } else {
        if (g_target.entry_vaddr != 0ULL) {
            entry_addr = g_target.entry_vaddr;
        } else if (!lookup_symbol_ci("main", &entry_addr) &&
                   !lookup_symbol_ci("_start", &entry_addr) &&
                   g_target.function_count > 0) {
            entry_addr = g_target.functions[0].start_addr;
        }
    }
    if (entry_addr == 0ULL) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[angr] Target has no valid entry point; specify a symbol or address.\n");
        return false;
    }

    angr_report_t &rep = g_last_report;
    kmemset(&rep, 0, sizeof(rep));
    rep.has_run        = true;
    rep.arch_machine   = em;
    rep.entry_addr     = entry_addr;
    rep.target_ret_goal = has_target_ret ? target_ret : 1ULL;
    copy_str_safe(rep.mode, sizeof(rep.mode),
                  is_solve_fn ? "Claripy.solve_fn" : "SimManager.explore");
    copy_str_safe(rep.target_name, sizeof(rep.target_name), g_target.filepath);
    lookup_name_at(entry_addr, rep.entry_name, sizeof(rep.entry_name));

    uint64_t find_addr  = 0ULL;
    uint64_t avoid_addr = 0ULL;
    if (!is_solve_fn) {
        if (find_sym_or_addr && find_sym_or_addr[0] != '\0') {
            (void)resolve_sym_or_addr(find_sym_or_addr, &find_addr);
        }
        if (avoid_sym_or_addr && avoid_sym_or_addr[0] != '\0') {
            (void)resolve_sym_or_addr(avoid_sym_or_addr, &avoid_addr);
        }
        const bool is_prog_entry =
            (kstrcmp(rep.entry_name, "_start") == 0 ||
             kstrcmp(rep.entry_name, "main") == 0 ||
             kstrcmp(rep.entry_name, "WinMainCRTStartup") == 0 ||
             entry_addr == g_target.entry_vaddr);
        if (is_prog_entry && (find_addr == 0ULL || avoid_addr == 0ULL)) {
            auto_infer_find_avoid(arch, entry_addr, &find_addr, &avoid_addr);
        }
    }
    rep.find_addr  = find_addr;
    rep.avoid_addr = avoid_addr;

    // Decide whether arg0 is a 64-bit value BVS("arg0", 64) or pointer 0x20000000 -> BVS("stdin")
    bool sym_arg0_64 = false;
    if (is_solve_fn) {
        const bool derefs_ptr = detect_arg0_pointer_deref(ws, arch, is_pe64, entry_addr);
        sym_arg0_64 = !derefs_ptr;
    }

    // Initialize Claripy Pool & seed initial SimState into FIFO active stash
    pool_reset(&ws->pool);
    ws->active_head  = 0U;
    ws->active_tail  = 1U;
    ws->active_count = 1U;
    init_sim_state(&ws->pool, &ws->solver, &ws->active[0],
                   arch, is_pe64, entry_addr, rep.entry_name, sym_arg0_64);

    bool     have_solution = false;
    uint16_t best_ret_ast  = 0U;
    ForkInfo fk;

    uint32_t total_steps = 0U;
    while (ws->active_count > 0U && total_steps < 4096U) {
        // Breadth-first SimulationManager step (`simgr.step()`): pop oldest active state
        simq_pop(ws, &ws->cur_state);
        SimState *st = &ws->cur_state;

        // Immediate PC goal check before lifting instruction
        if (!is_solve_fn) {
            if (find_addr != 0ULL && st->pc == find_addr) {
                ConcreteModel mdl;
                if (solve_dpll_bv(&ws->pool, &ws->solver, st->preds, st->pred_count, 0U, &mdl)) {
                    ++rep.stash_found;
                    if (!have_solution) {
                        have_solution        = true;
                        ws->best_model       = mdl;
                        ws->best_found_state = *st;
                    }
                    break;
                } else {
                    ++rep.stash_pruned;
                    continue;
                }
            }
            if (avoid_addr != 0ULL && st->pc == avoid_addr) {
                ++rep.stash_avoided;
                continue;
            }
        }

        if (st->step_count >= 1024U) {
            ++rep.stash_deadended;
            continue;
        }

        const StepOutcome out = (arch == kArchArm64)
            ? step_arm64(&ws->pool, &ws->solver, st, &fk, NULL)
            : step_x86_64(&ws->pool, &ws->solver, st, &fk, NULL);
        ++st->step_count;
        ++total_steps;
        ++rep.insns_lifted;

        if (out == STEP_CONTINUE) {
            if (!simq_push(ws, st)) {
                ++rep.stash_deadended;
            }
            continue;
        }

        if (out == STEP_FOUND) {
            ConcreteModel mdl;
            if (solve_dpll_bv(&ws->pool, &ws->solver, st->preds, st->pred_count, 0U, &mdl)) {
                ++rep.stash_found;
                if (!have_solution) {
                    have_solution        = true;
                    ws->best_model       = mdl;
                    ws->best_found_state = *st;
                }
                break;
            } else {
                ++rep.stash_pruned;
            }
            continue;
        }

        if (out == STEP_AVOIDED) {
            ++rep.stash_avoided;
            continue;
        }

        if (out == STEP_DEADENDED) {
            ++rep.stash_deadended;
            continue;
        }

        if (out == STEP_RET_TOP) {
            const uint16_t ret_id = st->ret_ast;
            best_ret_ast          = ret_id;

            if (is_solve_fn) {
                // 1) Engine A: Analytic BV64 Bijection / Xorshift / Newton-Raphson Inverter
                if (sym_arg0_64) {
                    const uint64_t goal = has_target_ret ? target_ret : 1ULL;
                    uint64_t solved_v = 0ULL;
                    if (invert_bv64_ast(&ws->pool, &ws->solver, ret_id, goal,
                                        st->preds, st->pred_count, &solved_v)) {
                        ++rep.stash_found;
                        have_solution        = true;
                        kmemset(&ws->best_model, 0, sizeof(ws->best_model));
                        ws->best_model.arg0  = solved_v;
                        ws->best_found_state = *st;
                        break;
                    }
                }

                // 2) Engine B: Coupled Multi-Byte Domain Propagation & DPLL-BV Search
                const uint16_t goal_pred = has_target_ret
                    ? mk_pred(&ws->pool, BV_EQ, ret_id, mk_bvv(&ws->pool, target_ret, 64U))
                    : mk_pred(&ws->pool, BV_NE, ret_id, mk_bvv(&ws->pool, 0ULL, 64U));
                const ClaripyNode &gn = ws->pool.nodes[goal_pred];
                if (gn.op == BV_CONST && gn.val == 0ULL) {
                    ++rep.stash_avoided;
                    continue;
                }

                ConcreteModel mdl;
                if (solve_dpll_bv(&ws->pool, &ws->solver, st->preds, st->pred_count, goal_pred, &mdl)) {
                    ++rep.stash_found;
                    have_solution        = true;
                    ws->best_model       = mdl;
                    ws->best_found_state = *st;
                    (void)push_path_pred(&ws->pool, &ws->best_found_state, goal_pred);
                    break;
                } else {
                    ++rep.stash_pruned;
                    continue;
                }
            } else {
                // Explore mode reaching top-level RET (e.g. `angr explore verify_license` or `main`)
                const bool is_prog_entry =
                    (kstrcmp(rep.entry_name, "_start") == 0 ||
                     kstrcmp(rep.entry_name, "main") == 0);
                const uint16_t win_pred = is_prog_entry
                    ? mk_pred(&ws->pool, BV_EQ, mk_extract(&ws->pool, ret_id, 31U, 0U), mk_bvv(&ws->pool, 0ULL, 32U))
                    : mk_pred(&ws->pool, BV_NE, mk_extract(&ws->pool, ret_id, 31U, 0U), mk_bvv(&ws->pool, 0ULL, 32U));
                const ClaripyNode &wn = ws->pool.nodes[win_pred];
                if (wn.op == BV_CONST && wn.val == 0ULL) {
                    ++rep.stash_avoided;
                    continue;
                }
                ConcreteModel mdl;
                if (solve_dpll_bv(&ws->pool, &ws->solver, st->preds, st->pred_count, win_pred, &mdl)) {
                    ++rep.stash_found;
                    if (!have_solution) {
                        have_solution        = true;
                        ws->best_model       = mdl;
                        ws->best_found_state = *st;
                        (void)push_path_pred(&ws->pool, &ws->best_found_state, win_pred);
                    }
                    break;
                } else {
                    ++rep.stash_pruned;
                    continue;
                }
            }
        }

        if (out == STEP_BRANCH_FORK) {
            const uint16_t cond    = fk.cond_ast;
            const ClaripyNode &cn  = ws->pool.nodes[cond];

            // Concrete branch condition -> zero state explosion!
            if (cn.op == BV_CONST) {
                st->pc = (cn.val != 0ULL) ? fk.taken_pc : fk.fall_pc;
                if (!simq_push(ws, st)) {
                    ++rep.stash_deadended;
                }
                continue;
            }

            // Symbolic branch condition -> coupled SMT feasibility check on both edges!
            const uint16_t neg_cond = mk_unary(&ws->pool, BV_NOT, cond, 1U);
            const bool taken_sat = solve_dpll_bv(&ws->pool, &ws->solver, st->preds, st->pred_count, cond, NULL);
            const bool fall_sat  = solve_dpll_bv(&ws->pool, &ws->solver, st->preds, st->pred_count, neg_cond, NULL);

            if (!taken_sat) ++rep.stash_pruned;
            if (!fall_sat)  ++rep.stash_pruned;

            if (taken_sat) {
                ws->fork_child    = *st;
                ws->fork_child.pc = fk.taken_pc;
                if (push_path_pred(&ws->pool, &ws->fork_child, cond)) {
                    if (!simq_push(ws, &ws->fork_child)) ++rep.stash_deadended;
                }
            }
            if (fall_sat) {
                ws->fork_child    = *st;
                ws->fork_child.pc = fk.fall_pc;
                if (push_path_pred(&ws->pool, &ws->fork_child, neg_cond)) {
                    if (!simq_push(ws, &ws->fork_child)) ++rep.stash_deadended;
                }
            }
        }
    }

    rep.stash_active = ws->active_count;
    rep.ast_nodes    = ws->pool.count;

    if (have_solution) {
        rep.sat               = true;
        rep.constraints_count = (is_solve_fn && sym_arg0_64)
            ? (uint32_t)(ws->best_found_state.pred_count + 1U)
            : (uint32_t)ws->best_found_state.pred_count;

        populate_report_model(&rep, &ws->best_model, sym_arg0_64);

        if (is_solve_fn && sym_arg0_64 && best_ret_ast != 0U) {
            format_claripy_ast(&ws->pool, best_ret_ast, arch, is_pe64,
                               rep.ast_summary, sizeof(rep.ast_summary));
        } else {
            format_path_summary(&ws->pool, &ws->best_found_state, arch, is_pe64,
                                rep.ast_summary, sizeof(rep.ast_summary));
        }

        // Concrete Witness Re-Execution Verification (may reset scratch state safely!)
        uint64_t concrete_rv = 0ULL;
        rep.verified = verify_witness_concretely(
            ws, arch, is_pe64, entry_addr, rep.entry_name,
            is_solve_fn, sym_arg0_64, has_target_ret, target_ret,
            find_addr, avoid_addr, &ws->best_model, &concrete_rv);
        rep.verified_ret_val = concrete_rv;
    } else {
        rep.sat      = false;
        rep.verified = false;
        if (best_ret_ast != 0U) {
            format_claripy_ast(&ws->pool, best_ret_ast, arch, is_pe64,
                               rep.ast_summary, sizeof(rep.ast_summary));
        } else {
            copy_str_safe(rep.ast_summary, sizeof(rep.ast_summary), "<UNSAT / No Goal State Reached>");
        }
    }

    angr_print_status();
    if (out_report) {
        *out_report = rep;
    }
    return rep.sat;
}

// --- JSON Serialization Helpers ---

static void json_append(char *dst, size_t cap, size_t *pos, const char *s) {
    if (!s) return;
    while (*s != '\0' && *pos + 1U < cap) {
        dst[(*pos)++] = *s++;
    }
    dst[*pos] = '\0';
}

static void json_append_escaped(char *dst, size_t cap, size_t *pos, const char *s) {
    json_append(dst, cap, pos, "\"");
    if (s) {
        while (*s != '\0' && *pos + 8U < cap) {
            const unsigned char c = (unsigned char)*s++;
            if (c == '"' || c == '\\') {
                dst[(*pos)++] = '\\';
                dst[(*pos)++] = (char)c;
            } else if (c == '\n') {
                json_append(dst, cap, pos, "\\n");
            } else if (c == '\r') {
                json_append(dst, cap, pos, "\\r");
            } else if (c == '\t') {
                json_append(dst, cap, pos, "\\t");
            } else if (c >= 0x20U && c <= 0x7EU) {
                dst[(*pos)++] = (char)c;
            } else {
                char esc[8];
                ksnprintf(esc, sizeof(esc), "\\u%04x", (unsigned)c);
                json_append(dst, cap, pos, esc);
            }
        }
    }
    json_append(dst, cap, pos, "\"");
}

static void normalize_save_path(const char *in_path, char *out_norm, size_t cap) {
    if (!out_norm || cap == 0U) return;
    if (!in_path) {
        copy_str_safe(out_norm, cap, "disk/angr_model.json");
        return;
    }
    while (kisspace(*in_path)) ++in_path;
    while (in_path[0] == '/' || (in_path[0] == '.' && in_path[1] == '/')) {
        in_path += (in_path[0] == '/') ? 1 : 2;
    }
    if (*in_path == '\0' || kstrcmp(in_path, "disk") == 0 || kstrcmp(in_path, "disk/") == 0) {
        copy_str_safe(out_norm, cap, "disk/angr_model.json");
        return;
    }
    copy_str_safe(out_norm, cap, in_path);
}

} // namespace

// ============================================================================
// Section 6: Public Extern-C API
// ============================================================================

EXTERN_C_BEGIN

void angr_engine_init(void) {
    kmemset(&g_last_report, 0, sizeof(g_last_report));
    (void)ensure_workspace();
}

void angr_engine_reset(void) {
    kmemset(&g_last_report, 0, sizeof(g_last_report));
    if (g_ws) {
        pool_reset(&g_ws->pool);
        g_ws->active_count = 0U;
    }
}

bool angr_explore(const char *start_sym_or_addr,
                  const char *find_sym_or_addr,
                  const char *avoid_sym_or_addr,
                  angr_report_t *out_report) {
    return run_angr_sim_manager(false,
                                start_sym_or_addr,
                                find_sym_or_addr,
                                avoid_sym_or_addr,
                                false,
                                0ULL,
                                out_report);
}

bool angr_solve_function(const char *func_sym_or_addr,
                         bool has_target_ret,
                         uint64_t target_ret,
                         angr_report_t *out_report) {
    return run_angr_sim_manager(true,
                                func_sym_or_addr,
                                NULL,
                                NULL,
                                has_target_ret,
                                target_ret,
                                out_report);
}

void angr_print_status(void) {
    const angr_report_t &r = g_last_report;
    kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                  "=== [angr] Multi-Arch Symbolic Execution & Claripy BitVector SMT Engine ===\n");
    if (!r.has_run) {
        kprintf("  Status: Idle (run `angr explore [start] [find] [avoid]` or `angr solve <func> [goal]`)\n");
        return;
    }

    const char *arch_str = (r.arch_machine == NEXUS_EM_AARCH64) ? "ARM64/AArch64" : "x86_64";
    kprintf_color(COLOR_NEON_MAGENTA, kAnsiMagenta,
                  "  <Project '%s' arch=%s entry=0x%llx (%s)>\n",
                  r.target_name[0] ? r.target_name : "(in-memory)",
                  arch_str,
                  (unsigned long long)r.entry_addr,
                  r.entry_name[0] ? r.entry_name : "entry");

    kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                  "  <SimulationManager with %u found, %u avoided, %u deadended, %u active (%u pruned)>\n",
                  (unsigned)r.stash_found,
                  (unsigned)r.stash_avoided,
                  (unsigned)r.stash_deadended,
                  (unsigned)r.stash_active,
                  (unsigned)r.stash_pruned);

    if (kstrcmp(r.mode, "Claripy.solve_fn") == 0) {
        kprintf("  Mode / Goal      : %s | RET == 0x%llx\n",
                r.mode, (unsigned long long)r.target_ret_goal);
    } else {
        kprintf("  Mode / Goal      : %s | find=0x%llx avoid=0x%llx\n",
                r.mode,
                (unsigned long long)r.find_addr,
                (unsigned long long)r.avoid_addr);
    }

    kprintf("  Lifted Telemetry : %u insns | %u Claripy DAG nodes | %u path predicates\n",
            (unsigned)r.insns_lifted,
            (unsigned)r.ast_nodes,
            (unsigned)r.constraints_count);
    kprintf("  Claripy AST      : %s\n", r.ast_summary);

    if (r.sat) {
        kprintf_color(r.verified ? COLOR_NEON_GREEN : COLOR_NEON_AMBER,
                      r.verified ? kAnsiGreen : kAnsiAmber,
                      "  SMT Status       : SAT %s\n",
                      r.verified ? "[VERIFIED]" : "[UNVERIFIED]");
        if (r.solved_arg0 != kSymBufAddr) {
            kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                          "  Solved Witness   : arg0 = 0x%016llx | verified f(arg0) = 0x%llx\n",
                          (unsigned long long)r.solved_arg0,
                          (unsigned long long)r.verified_ret_val);
        } else {
            kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                          "  posix.dumps(0)   : \"%s\" (%u bytes)\n",
                          r.solved_ascii,
                          (unsigned)r.solved_buf_len);
        }
    } else {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "  SMT Status       : UNSAT\n");
    }
}

bool angr_save_model(const char *out_path) {
    if (!g_last_report.has_run) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[angr] No symbolic execution report available to save.\n");
        return false;
    }

    AngrWorkspace *ws = ensure_workspace();
    if (!ws) return false;

    const angr_report_t &r = g_last_report;
    normalize_save_path(out_path, ws->norm_path, sizeof(ws->norm_path));

    const char *arch_str = (r.arch_machine == NEXUS_EM_AARCH64) ? "ARM64" : "x86_64";
    size_t pos = 0U;
    ws->json_buf[0] = '\0';

    json_append(ws->json_buf, sizeof(ws->json_buf), &pos, "{\n  \"target\": ");
    json_append_escaped(ws->json_buf, sizeof(ws->json_buf), &pos, r.target_name);
    json_append(ws->json_buf, sizeof(ws->json_buf), &pos, ",\n  \"arch\": ");
    json_append_escaped(ws->json_buf, sizeof(ws->json_buf), &pos, arch_str);
    json_append(ws->json_buf, sizeof(ws->json_buf), &pos, ",\n  \"mode\": ");
    json_append_escaped(ws->json_buf, sizeof(ws->json_buf), &pos, r.mode);
    json_append(ws->json_buf, sizeof(ws->json_buf), &pos, ",\n  \"entry_name\": ");
    json_append_escaped(ws->json_buf, sizeof(ws->json_buf), &pos, r.entry_name);

    ksnprintf(ws->fmt_scratch, sizeof(ws->fmt_scratch),
              ",\n  \"entry_addr\": \"0x%llx\",\n  \"find_addr\": \"0x%llx\",\n  \"avoid_addr\": \"0x%llx\",\n"
              "  \"stashes\": {\n    \"active\": %u,\n    \"found\": %u,\n    \"avoided\": %u,\n"
              "    \"deadended\": %u,\n    \"pruned\": %u\n  },\n"
              "  \"insns_lifted\": %u,\n  \"ast_nodes\": %u,\n  \"constraints_count\": %u,\n"
              "  \"sat\": %s,\n  \"verified\": %s,\n"
              "  \"target_ret_goal_hex\": \"0x%llx\",\n  \"solved_arg0_hex\": \"0x%llx\",\n"
              "  \"verified_ret_hex\": \"0x%llx\",\n  \"solved_buf_len\": %u,\n  \"solved_ascii\": ",
              (unsigned long long)r.entry_addr,
              (unsigned long long)r.find_addr,
              (unsigned long long)r.avoid_addr,
              (unsigned)r.stash_active,
              (unsigned)r.stash_found,
              (unsigned)r.stash_avoided,
              (unsigned)r.stash_deadended,
              (unsigned)r.stash_pruned,
              (unsigned)r.insns_lifted,
              (unsigned)r.ast_nodes,
              (unsigned)r.constraints_count,
              r.sat ? "true" : "false",
              r.verified ? "true" : "false",
              (unsigned long long)r.target_ret_goal,
              (unsigned long long)r.solved_arg0,
              (unsigned long long)r.verified_ret_val,
              (unsigned)r.solved_buf_len);
    json_append(ws->json_buf, sizeof(ws->json_buf), &pos, ws->fmt_scratch);
    json_append_escaped(ws->json_buf, sizeof(ws->json_buf), &pos, r.solved_ascii);

    json_append(ws->json_buf, sizeof(ws->json_buf), &pos, ",\n  \"ast_summary\": ");
    json_append_escaped(ws->json_buf, sizeof(ws->json_buf), &pos, r.ast_summary);
    json_append(ws->json_buf, sizeof(ws->json_buf), &pos, "\n}\n");

    const bool tar_ok = tarfs_write_file(ws->norm_path, ws->json_buf, pos);
    bool nxfs_ok = false;
    if (kstrncmp(ws->norm_path, "disk/", 5) == 0 && ws->norm_path[5] != '\0') {
        if (ata_disk_is_present()) {
            nxfs_ok = nxfs_write_file(ws->norm_path + 5, ws->json_buf, pos);
        }
    }

    if (!tar_ok && !nxfs_ok) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[angr] Failed writing Claripy model JSON to '%s'.\n",
                      ws->norm_path);
        return false;
    }

    kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                  "[angr] Exported Claripy SMT model JSON -> '%s' (%llu bytes%s)\n",
                  ws->norm_path,
                  (unsigned long long)pos,
                  nxfs_ok ? ", persisted to ATA NXFS" : " in TarFS");
    return true;
}

const angr_report_t *angr_get_last_report(void) {
    return &g_last_report;
}

EXTERN_C_END
