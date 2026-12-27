#include "scale_index.h"
#include "re_core.h"
#include "memory.h"
#include "smp.h"
#include "klibc.h"
#include "cross_arch.h"

// ============================================================================
// NEXUS-RE OS v8.0 ENTERPRISE // High-Capacity Scale Index & 4-Core SMP Indexer
// Freestanding Ring-0 Implementation (-mno-sse, zero FPU/MMX, stack < 512 B)
// ============================================================================

namespace {

constexpr uint32_t kElfEtRel        = 1U;
constexpr uint32_t kElfPtLoad       = 1U;
constexpr uint32_t kElfPfX          = 0x1U;
constexpr uint32_t kElfPfR          = 0x4U;
constexpr uint32_t kElfShtNobits    = 8U;
constexpr uint64_t kElfShfAlloc     = 0x2ULL;
constexpr uint64_t kElfShfExecinstr = 0x4ULL;
constexpr uint8_t  kElfSttObject    = 1U;
constexpr uint8_t  kElfSttFunc      = 2U;

constexpr uint64_t kFnv1aOffset64   = 14695981039346656037ULL;
constexpr uint64_t kFnv1aPrime64    = 1099511628211ULL;
constexpr uint32_t kHashMask        = SCALE_HASH_SLOTS - 1U;

constexpr uint32_t kSmpIndexChunks     = 64U;
constexpr uint32_t kPerCoreMaxXrefs    = 16384U;
constexpr uint32_t kPerCoreMaxStrings  = 4096U;
constexpr size_t   kMinStringChars     = 5U;
constexpr uint32_t kMaxScanRegions     = 48U;
constexpr uint32_t kBenchQueries       = 4096U;
constexpr uint32_t kSyntheticBenchSyms = 2048U;

// ANSI terminal colors for dual-head serial + HUD console output
constexpr const char *kAnsiCyan    = "\033[96m";
constexpr const char *kAnsiGreen   = "\033[92m";
constexpr const char *kAnsiAmber   = "\033[93m";
constexpr const char *kAnsiMagenta = "\033[95m";

struct decomp_cache_slot_t {
    bool             valid;
    uint64_t         func_addr;
    uint64_t         lru_tick;
    char             sig[128];
    int              line_count;
    re_decomp_line_t lines[DECOMP_MAX_LINES];
};

struct scan_region_t {
    uint64_t       vaddr;
    const uint8_t *data;
    size_t         size;
    uint64_t       cum_start;
    uint64_t       cum_end;
    uint32_t       flags;
};

struct vaddr_span_t {
    uint64_t start;
    uint64_t end;
};

// Cache-line aligned (64 B) per-CPU worker state to prevent L1 false sharing across SMP cores
struct ALIGNED(64) per_cpu_local_t {
    re_xref_t         *xrefs;
    scale_str_entry_t *strs;
    uint32_t           xref_count;
    uint32_t           str_count;
    uint64_t           bytes_scanned;
    uint8_t            pad[32];
};

static_assert(sizeof(per_cpu_local_t) == 64, "per_cpu_local_t must fill one 64-byte cache line");

struct smp_index_ctx_t {
    uint64_t        total_bytes;
    uint64_t        target_min_vaddr;
    uint64_t        target_max_vaddr;
    uint16_t        elf_machine;
    bool            is_pe64;
    bool            has_exec_sections;
    uint32_t        region_count;
    uint32_t        exec_span_count;
    scan_region_t   regions[kMaxScanRegions];
    vaddr_span_t    exec_spans[RE_MAX_SECTIONS];
    per_cpu_local_t cpu_local[SMP_MAX_CPUS];
};

// Persistent Enterprise Arena index pointers & telemetry (.bss zero-initialized)
scale_sym_entry_t   *g_syms                 = nullptr;
int32_t             *g_sym_hash_slots       = nullptr;
scale_func_entry_t  *g_funcs                = nullptr;
re_xref_t           *g_xrefs                = nullptr;
scale_str_entry_t   *g_strs                 = nullptr;
decomp_cache_slot_t *g_decomp_cache         = nullptr;
size_t               g_arena_bytes_reserved = 0;
uint64_t             g_lru_clock            = 0;
bool                 g_ready                = false;
const uint8_t       *g_indexed_raw_ptr      = nullptr;
size_t               g_indexed_raw_size     = 0;
scale_index_stats_t  g_stats;

// ============================================================================
// Pure-Integer String, Hash & RDTSC Helpers
// ============================================================================

inline uint64_t read_rdtsc_u64(void) {
    uint32_t lo = 0;
    uint32_t hi = 0;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

inline void copy_str_safe(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) {
        return;
    }
    size_t i = 0;
    if (src) {
        while (i + 1 < cap && src[i] != '\0') {
            dst[i] = src[i];
            ++i;
        }
    }
    dst[i] = '\0';
}

inline uint64_t fnv1a_str64(const char *s) {
    uint64_t h = kFnv1aOffset64;
    if (s) {
        while (*s != '\0') {
            h ^= (uint64_t)(uint8_t)(*s++);
            h *= kFnv1aPrime64;
        }
    }
    return h;
}

inline bool is_printable_ascii(uint8_t b) {
    return (b >= 0x20U && b <= 0x7EU);
}

inline bool is_sub_placeholder_name(const char *name) {
    return (!name || name[0] == '\0' || kstrncmp(name, "sub_", 4) == 0);
}

inline uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

inline int32_t read_le_i32(const uint8_t *p) {
    return (int32_t)read_le32(p);
}

// ============================================================================
// Iterative O(N log N) In-Place Heapsort (Zero Recursion, < 128 B Stack Frame)
// ============================================================================

template <typename T, bool (*LessFn)(const T &, const T &)>
void iterative_heapsort(T *arr, uint32_t n) {
    if (!arr || n < 2U) {
        return;
    }

    // 1. Bottom-up Floyd max-heap construction
    uint32_t i = n >> 1;
    while (i > 0U) {
        --i;
        uint32_t root = i;
        for (;;) {
            uint32_t left = (root << 1) + 1U;
            if (left >= n) {
                break;
            }
            uint32_t best  = root;
            uint32_t right = left + 1U;
            if (LessFn(arr[best], arr[left])) {
                best = left;
            }
            if (right < n && LessFn(arr[best], arr[right])) {
                best = right;
            }
            if (best == root) {
                break;
            }
            T tmp     = arr[root];
            arr[root] = arr[best];
            arr[best] = tmp;
            root      = best;
        }
    }

    // 2. Repeatedly extract max-heap root to sorted suffix
    for (uint32_t end = n - 1U; end > 0U; --end) {
        T tmp    = arr[0];
        arr[0]   = arr[end];
        arr[end] = tmp;

        uint32_t root = 0U;
        for (;;) {
            uint32_t left = (root << 1) + 1U;
            if (left >= end) {
                break;
            }
            uint32_t best  = root;
            uint32_t right = left + 1U;
            if (LessFn(arr[best], arr[left])) {
                best = left;
            }
            if (right < end && LessFn(arr[best], arr[right])) {
                best = right;
            }
            if (best == root) {
                break;
            }
            T s       = arr[root];
            arr[root] = arr[best];
            arr[best] = s;
            root      = best;
        }
    }
}

int sym_type_priority(uint8_t type) {
    if (type == kElfSttFunc) {
        return 0;
    }
    if (type == kElfSttObject) {
        return 1;
    }
    return 2;
}

bool sym_less_by_vaddr(const scale_sym_entry_t &a, const scale_sym_entry_t &b) {
    if (a.vaddr != b.vaddr) {
        return a.vaddr < b.vaddr;
    }
    const int pa = sym_type_priority(a.type);
    const int pb = sym_type_priority(b.type);
    if (pa != pb) {
        return pa < pb;
    }
    const bool a_sub = is_sub_placeholder_name(a.name);
    const bool b_sub = is_sub_placeholder_name(b.name);
    if (a_sub != b_sub) {
        return !a_sub; // Real symbol names sort ahead of synthetic sub_<hex>
    }
    const int cmp = kstrcmp(a.name, b.name);
    if (cmp != 0) {
        return cmp < 0;
    }
    if (a.size != b.size) {
        return a.size > b.size;
    }
    return a.source < b.source;
}

bool func_less_by_start(const scale_func_entry_t &a, const scale_func_entry_t &b) {
    if (a.start_addr != b.start_addr) {
        return a.start_addr < b.start_addr;
    }
    const bool a_sub = is_sub_placeholder_name(a.name);
    const bool b_sub = is_sub_placeholder_name(b.name);
    if (a_sub != b_sub) {
        return !a_sub;
    }
    if (a.end_addr != b.end_addr) {
        return a.end_addr > b.end_addr;
    }
    return kstrcmp(a.name, b.name) < 0;
}

bool xref_less_by_target(const re_xref_t &a, const re_xref_t &b) {
    if (a.to_addr != b.to_addr) {
        return a.to_addr < b.to_addr;
    }
    if (a.from_addr != b.from_addr) {
        return a.from_addr < b.from_addr;
    }
    return (uint32_t)a.type < (uint32_t)b.type;
}

bool str_less_by_vaddr(const scale_str_entry_t &a, const scale_str_entry_t &b) {
    if (a.vaddr != b.vaddr) {
        return a.vaddr < b.vaddr;
    }
    if (a.is_utf16le != b.is_utf16le) {
        return a.is_utf16le > b.is_utf16le;
    }
    return a.len > b.len;
}

void rebuild_symbol_hash_table(void) {
    if (!g_sym_hash_slots) {
        return;
    }
    kmemset(g_sym_hash_slots, 0xFF, (size_t)SCALE_HASH_SLOTS * sizeof(int32_t));

    for (uint32_t i = 0; i < g_stats.sym_count; ++i) {
        const char *name = g_syms[i].name;
        if (name[0] == '\0') {
            continue;
        }
        uint32_t slot = (uint32_t)(fnv1a_str64(name) & (uint64_t)kHashMask);
        for (uint32_t probe = 0; probe < SCALE_HASH_SLOTS; ++probe) {
            const int32_t cur = g_sym_hash_slots[slot];
            if (cur < 0) {
                g_sym_hash_slots[slot] = (int32_t)i;
                break;
            }
            const scale_sym_entry_t &existing = g_syms[(uint32_t)cur];
            if (kstrcmp(existing.name, name) == 0) {
                // Prefer STT_FUNC or non-zero size if duplicate symbol name exists at another vaddr
                const bool upgrade =
                    (existing.type != kElfSttFunc && g_syms[i].type == kElfSttFunc) ||
                    (existing.size == 0ULL && g_syms[i].size > 0ULL &&
                     existing.type == g_syms[i].type);
                if (upgrade) {
                    g_sym_hash_slots[slot] = (int32_t)i;
                }
                break;
            }
            slot = (slot + 1U) & kHashMask;
        }
    }
}

// ============================================================================
// 4-Core Lock-Free SMP Chunk Worker (x86_64 & ARM64 XREFs + ASCII/UTF-16LE)
// ============================================================================

inline bool ctx_in_target_vaddr(const smp_index_ctx_t *ctx, uint64_t addr) {
    return (addr >= ctx->target_min_vaddr && addr < ctx->target_max_vaddr);
}

inline bool ctx_is_exec_vaddr(const smp_index_ctx_t *ctx, const scan_region_t *reg, uint64_t vaddr) {
    if (!ctx->has_exec_sections) {
        return (reg->flags & kElfPfX) != 0U;
    }
    for (uint32_t i = 0; i < ctx->exec_span_count; ++i) {
        if (vaddr >= ctx->exec_spans[i].start && vaddr < ctx->exec_spans[i].end) {
            return true;
        }
    }
    return false;
}

inline void local_push_xref(per_cpu_local_t *loc, uint64_t from_addr, uint64_t to_addr, re_xref_type_t type) {
    if (loc->xref_count >= kPerCoreMaxXrefs) {
        return;
    }
    if (loc->xref_count > 0U) {
        const re_xref_t &prev = loc->xrefs[loc->xref_count - 1U];
        if (prev.from_addr == from_addr && prev.to_addr == to_addr && prev.type == type) {
            return;
        }
    }
    re_xref_t *xr = &loc->xrefs[loc->xref_count++];
    xr->from_addr = from_addr;
    xr->to_addr   = to_addr;
    xr->type      = type;
}

inline void local_push_string(per_cpu_local_t *loc, uint64_t vaddr, const char *preview,
                              size_t full_len, bool is_utf16le) {
    if (loc->str_count >= kPerCoreMaxStrings) {
        return;
    }
    scale_str_entry_t *st = &loc->strs[loc->str_count++];
    st->vaddr      = vaddr;
    copy_str_safe(st->value, sizeof(st->value), preview);
    st->len        = (full_len > 0xFFFFU) ? (uint16_t)0xFFFFU : (uint16_t)full_len;
    st->is_utf16le = is_utf16le ? 1U : 0U;
    st->pad        = 0U;
}

void scan_x86_64_xrefs_subrange(const smp_index_ctx_t *ctx,
                                const scan_region_t   *reg,
                                size_t                 sub_start,
                                size_t                 sub_end,
                                per_cpu_local_t       *loc) {
    const uint8_t *buf    = reg->data;
    const size_t   reg_sz = reg->size;
    size_t         pos    = sub_start;

    while (pos < sub_end) {
        const uint64_t pc = reg->vaddr + (uint64_t)pos;
        if (ctx->has_exec_sections && !ctx_is_exec_vaddr(ctx, reg, pc)) {
            ++pos;
            continue;
        }

        const uint8_t b0 = buf[pos];

        // 1) RIP-relative LEA (`48/4C 8D /r disp32`) & RIP-relative MOV (`48/4C 8B/89 /r disp32`)
        if ((b0 == 0x48U || b0 == 0x4CU) && pos + 7U <= reg_sz) {
            const uint8_t b1 = buf[pos + 1U];
            const uint8_t b2 = buf[pos + 2U];
            if ((b1 == 0x8DU || b1 == 0x8BU || b1 == 0x89U) && (b2 & 0xC7U) == 0x05U) {
                const int32_t  disp32 = read_le_i32(buf + pos + 3U);
                const uint64_t target = (pc + 7ULL) + (uint64_t)(int64_t)disp32;
                if (ctx_in_target_vaddr(ctx, target)) {
                    local_push_xref(loc, pc, target, XREF_DATA);
                    pos += 7U;
                    continue;
                }
            }
        }

        // 2) Direct near CALL (`E8 rel32`) and JMP (`E9 rel32`)
        if ((b0 == 0xE8U || b0 == 0xE9U) && pos + 5U <= reg_sz) {
            const int32_t  rel32  = read_le_i32(buf + pos + 1U);
            const uint64_t target = (pc + 5ULL) + (uint64_t)(int64_t)rel32;
            if (ctx_in_target_vaddr(ctx, target)) {
                local_push_xref(loc, pc, target, (b0 == 0xE8U) ? XREF_CALL : XREF_BRANCH);
                pos += 5U;
                continue;
            }
        }

        // 3) Near conditional Jcc (`0F 80..8F rel32`)
        if (b0 == 0x0FU && pos + 6U <= reg_sz) {
            const uint8_t b1 = buf[pos + 1U];
            if ((b1 & 0xF0U) == 0x80U) {
                const int32_t  rel32  = read_le_i32(buf + pos + 2U);
                const uint64_t target = (pc + 6ULL) + (uint64_t)(int64_t)rel32;
                if (ctx_in_target_vaddr(ctx, target)) {
                    local_push_xref(loc, pc, target, XREF_BRANCH);
                    pos += 6U;
                    continue;
                }
            }
        }

        // 4) RIP-relative indirect CALL `[rip + disp32]` (`FF 15 disp32`, GOT/IAT calls)
        if (b0 == 0xFFU && pos + 6U <= reg_sz && buf[pos + 1U] == 0x15U) {
            const int32_t  disp32 = read_le_i32(buf + pos + 2U);
            const uint64_t target = (pc + 6ULL) + (uint64_t)(int64_t)disp32;
            if (ctx_in_target_vaddr(ctx, target)) {
                local_push_xref(loc, pc, target, XREF_CALL);
                pos += 6U;
                continue;
            }
        }

        ++pos;
    }
}

void scan_arm64_xrefs_subrange(const smp_index_ctx_t *ctx,
                               const scan_region_t   *reg,
                               size_t                 sub_start,
                               size_t                 sub_end,
                               per_cpu_local_t       *loc) {
    const uint8_t *buf    = reg->data;
    const size_t   reg_sz = reg->size;
    size_t         pos    = (sub_start + 3U) & ~size_t(3U);

    while (pos < sub_end && pos + 4U <= reg_sz) {
        const uint64_t pc = reg->vaddr + (uint64_t)pos;
        if (ctx->has_exec_sections && !ctx_is_exec_vaddr(ctx, reg, pc)) {
            pos += 4U;
            continue;
        }

        const uint32_t w   = read_le32(buf + pos);
        const uint32_t top = w & 0xFC000000U;

        // 1) BL imm26 (0x94000000) & B imm26 (0x14000000)
        if (top == 0x94000000U || top == 0x14000000U) {
            const uint32_t imm26  = w & 0x03FFFFFFU;
            const int64_t  simm   = ((int64_t)(int32_t)(imm26 << 6)) >> 4;
            const uint64_t target = pc + (uint64_t)simm;
            if (ctx_in_target_vaddr(ctx, target)) {
                local_push_xref(loc, pc, target, (top == 0x94000000U) ? XREF_CALL : XREF_BRANCH);
            }
        }
        // 2) Conditional B.cond (0x54000000) & CBZ/CBNZ (0x34000000 / 0x35000000)
        else if ((w & 0xFF000010U) == 0x54000000U || (w & 0x7E000000U) == 0x34000000U) {
            const uint32_t imm19  = (w >> 5) & 0x7FFFFU;
            const int64_t  simm   = ((int64_t)(int32_t)(imm19 << 13)) >> 11;
            const uint64_t target = pc + (uint64_t)simm;
            if (ctx_in_target_vaddr(ctx, target)) {
                local_push_xref(loc, pc, target, XREF_BRANCH);
            }
        }
        // 3) ADRP Xd, page + paired ADD Xd, Xd, #imm12 (or 64-bit LDR Xt, [Xd, #pimm])
        else if ((w & 0x9F000000U) == 0x90000000U) {
            const uint32_t rd = w & 0x1FU;
            if (rd != 31U && pos + 8U <= reg_sz) {
                const uint32_t imm21     = (((w >> 5) & 0x7FFFFU) << 2) | ((w >> 29) & 0x3U);
                const int64_t  page_off  = (((int64_t)(int32_t)(imm21 << 11)) >> 11) << 12;
                const uint64_t page_base = (pc & ~0xFFFULL) + (uint64_t)page_off;

                // Check immediately adjacent instruction (and 1-insn scheduled lookahead)
                for (size_t la = 4U; la <= 8U && pos + la + 4U <= reg_sz; la += 4U) {
                    const uint32_t w2 = read_le32(buf + pos + la);
                    // 64-bit ADD (immediate, sh=0): 0x91000000
                    if ((w2 & 0xFFC00000U) == 0x91000000U && ((w2 >> 5) & 0x1FU) == rd) {
                        const uint32_t imm12  = (w2 >> 10) & 0xFFFU;
                        const uint64_t target = page_base + (uint64_t)imm12;
                        if (ctx_in_target_vaddr(ctx, target)) {
                            local_push_xref(loc, pc, target, XREF_DATA);
                        }
                        break;
                    }
                    // 64-bit unsigned-offset LDR Xt, [Xn, #imm12*8]: 0xF9400000
                    if ((w2 & 0xFFC00000U) == 0xF9400000U && ((w2 >> 5) & 0x1FU) == rd) {
                        const uint32_t imm12  = (w2 >> 10) & 0xFFFU;
                        const uint64_t target = page_base + ((uint64_t)imm12 << 3);
                        if (ctx_in_target_vaddr(ctx, target)) {
                            local_push_xref(loc, pc, target, XREF_DATA);
                        }
                        break;
                    }
                    // Stop lookahead if rd was clobbered
                    if ((w2 & 0x1FU) == rd) {
                        break;
                    }
                }
            }
        }
        // 4) ADR Xd, label (PC-relative byte offset)
        else if ((w & 0x9F000000U) == 0x10000000U) {
            const uint32_t rd = w & 0x1FU;
            if (rd != 31U) {
                const uint32_t imm21  = (((w >> 5) & 0x7FFFFU) << 2) | ((w >> 29) & 0x3U);
                const int64_t  simm   = ((int64_t)(int32_t)(imm21 << 11)) >> 11;
                const uint64_t target = pc + (uint64_t)simm;
                if (ctx_in_target_vaddr(ctx, target)) {
                    local_push_xref(loc, pc, target, XREF_DATA);
                }
            }
        }

        pos += 4U;
    }
}

void scan_strings_subrange(const smp_index_ctx_t *ctx,
                           const scan_region_t   *reg,
                           size_t                 sub_start,
                           size_t                 sub_end,
                           per_cpu_local_t       *loc) {
    const uint8_t *buf    = reg->data;
    const size_t   reg_sz = reg->size;
    char           preview[68];

    // Pass A: Printable ASCII strings (len >= 5) starting inside [sub_start, sub_end)
    size_t pos = sub_start;
    if (pos > 0U && is_printable_ascii(buf[pos - 1U])) {
        // Owned by preceding chunk: skip remainder of already-started run
        while (pos < sub_end && is_printable_ascii(buf[pos])) {
            ++pos;
        }
    }

    while (pos < sub_end && loc->str_count < kPerCoreMaxStrings) {
        if (!is_printable_ascii(buf[pos])) {
            ++pos;
            continue;
        }

        const size_t run_start = pos;
        size_t       run_len   = 0U;
        while (pos < reg_sz && is_printable_ascii(buf[pos])) {
            if (run_len + 1U < sizeof(preview)) {
                preview[run_len] = (char)buf[pos];
            }
            ++run_len;
            ++pos;
        }
        preview[(run_len + 1U < sizeof(preview)) ? run_len : (sizeof(preview) - 1U)] = '\0';

        if (run_len >= kMinStringChars) {
            const uint64_t str_vaddr = reg->vaddr + (uint64_t)run_start;
            const bool     in_exec   = ctx_is_exec_vaddr(ctx, reg, str_vaddr);
            bool           keep      = !in_exec;
            if (in_exec) {
                // Inside executable code, require C null terminator (or \r/\n + \0) to filter opcode noise
                if (pos < reg_sz && buf[pos] == 0x00U) {
                    keep = true;
                } else if (pos + 1U < reg_sz &&
                           (buf[pos] == '\n' || buf[pos] == '\r') &&
                           buf[pos + 1U] == 0x00U) {
                    keep = true;
                } else if (pos + 2U < reg_sz &&
                           buf[pos] == '\r' && buf[pos + 1U] == '\n' &&
                           buf[pos + 2U] == 0x00U) {
                    keep = true;
                }
            }
            if (keep) {
                local_push_string(loc, str_vaddr, preview, run_len, false);
            }
        }
    }

    // Pass B: UTF-16LE wide strings (len >= 5 consecutive (printable_ascii, 0x00) + (0x00, 0x00))
    pos = sub_start;
    while (pos < sub_end && pos + (kMinStringChars * 2U + 2U) <= reg_sz &&
           loc->str_count < kPerCoreMaxStrings) {
        if (!is_printable_ascii(buf[pos]) || buf[pos + 1U] != 0x00U) {
            ++pos;
            continue;
        }
        // Prevent attaching trailing char + '\0' of a preceding narrow ASCII string
        if (pos > 0U && is_printable_ascii(buf[pos - 1U])) {
            ++pos;
            continue;
        }
        // Check if this UTF-16LE run actually began before sub_start (owned by previous chunk)
        if (pos >= 2U && pos - 2U < sub_start &&
            is_printable_ascii(buf[pos - 2U]) && buf[pos - 1U] == 0x00U &&
            (pos - 2U == 0U || !is_printable_ascii(buf[pos - 3U]))) {
            while (pos + 1U < reg_sz && is_printable_ascii(buf[pos]) && buf[pos + 1U] == 0x00U) {
                pos += 2U;
            }
            continue;
        }

        size_t u16_len = 0U;
        size_t cur     = pos;
        while (cur + 1U < reg_sz && is_printable_ascii(buf[cur]) && buf[cur + 1U] == 0x00U) {
            if (u16_len + 1U < sizeof(preview)) {
                preview[u16_len] = (char)buf[cur];
            }
            ++u16_len;
            cur += 2U;
        }
        preview[(u16_len + 1U < sizeof(preview)) ? u16_len : (sizeof(preview) - 1U)] = '\0';

        if (u16_len >= kMinStringChars &&
            cur + 1U < reg_sz &&
            buf[cur] == 0x00U && buf[cur + 1U] == 0x00U) {
            local_push_string(loc, reg->vaddr + (uint64_t)pos, preview, u16_len, true);
            pos = cur + 2U;
        } else {
            pos = (cur > pos) ? cur : (pos + 1U);
        }
    }
}

void smp_scale_chunk_worker(uint32_t chunk_idx,
                            uint32_t total_chunks,
                            uint32_t logical_cpu_id,
                            void    *raw_ctx) {
    smp_index_ctx_t *ctx = (smp_index_ctx_t *)raw_ctx;
    if (!ctx || total_chunks == 0U || ctx->total_bytes == 0ULL) {
        return;
    }

    const uint32_t   cpu = (logical_cpu_id < SMP_MAX_CPUS) ? logical_cpu_id : 0U;
    per_cpu_local_t *loc = &ctx->cpu_local[cpu];

    const uint64_t g_start = ((uint64_t)chunk_idx * ctx->total_bytes) / (uint64_t)total_chunks;
    const uint64_t g_end   = ((uint64_t)(chunk_idx + 1U) * ctx->total_bytes) / (uint64_t)total_chunks;
    if (g_end <= g_start) {
        return;
    }

    const bool is_x86_64 = ctx->is_pe64 || (ctx->elf_machine == NEXUS_EM_X86_64);
    const bool is_arm64  = !ctx->is_pe64 && (ctx->elf_machine == NEXUS_EM_AARCH64);

    for (uint32_t r = 0; r < ctx->region_count; ++r) {
        const scan_region_t *reg = &ctx->regions[r];
        if (reg->cum_end <= g_start || reg->cum_start >= g_end) {
            continue;
        }

        const uint64_t clip_start = (g_start > reg->cum_start) ? g_start : reg->cum_start;
        const uint64_t clip_end   = (g_end < reg->cum_end) ? g_end : reg->cum_end;
        const size_t   sub_start  = (size_t)(clip_start - reg->cum_start);
        const size_t   sub_end    = (size_t)(clip_end - reg->cum_start);
        if (sub_end <= sub_start) {
            continue;
        }

        loc->bytes_scanned += (uint64_t)(sub_end - sub_start);

        if ((reg->flags & kElfPfX) != 0U) {
            if (is_x86_64) {
                scan_x86_64_xrefs_subrange(ctx, reg, sub_start, sub_end, loc);
            } else if (is_arm64) {
                scan_arm64_xrefs_subrange(ctx, reg, sub_start, sub_end, loc);
            }
        }

        if ((reg->flags & kElfPfR) != 0U) {
            scan_strings_subrange(ctx, reg, sub_start, sub_end, loc);
        }
    }
}

// Non-inlined O(N) linear symbol scan baseline for honest RDTSC comparison under -O2
__attribute__((noinline)) bool baseline_linear_find_symbol(const char *name, uint64_t *out_vaddr) {
    if (!g_ready || !name) {
        return false;
    }
    const uint32_t n = g_stats.sym_count;
    for (uint32_t i = 0; i < n; ++i) {
        if (kstrcmp(g_syms[i].name, name) == 0) {
            if (out_vaddr) {
                *out_vaddr = g_syms[i].vaddr;
            }
            return true;
        }
    }
    return false;
}

} // namespace

// ============================================================================
// Public C ABI Implementation
// ============================================================================

EXTERN_C_BEGIN

void scale_index_init(void) {
    if (g_ready) {
        return;
    }

    const size_t syms_bytes  = (size_t)SCALE_MAX_SYMBOLS * sizeof(scale_sym_entry_t);
    const size_t hash_bytes  = (size_t)SCALE_HASH_SLOTS * sizeof(int32_t);
    const size_t funcs_bytes = (size_t)SCALE_MAX_FUNCTIONS * sizeof(scale_func_entry_t);
    const size_t xrefs_bytes = (size_t)SCALE_MAX_XREFS * sizeof(re_xref_t);
    const size_t strs_bytes  = (size_t)SCALE_MAX_STRINGS * sizeof(scale_str_entry_t);
    const size_t cache_bytes = (size_t)SCALE_DECOMP_CACHE_SLOTS * sizeof(decomp_cache_slot_t);

    g_syms           = (scale_sym_entry_t *)enterprise_zalloc(syms_bytes);
    g_sym_hash_slots = (int32_t *)enterprise_zalloc(hash_bytes);
    g_funcs          = (scale_func_entry_t *)enterprise_zalloc(funcs_bytes);
    g_xrefs          = (re_xref_t *)enterprise_zalloc(xrefs_bytes);
    g_strs           = (scale_str_entry_t *)enterprise_zalloc(strs_bytes);
    g_decomp_cache   = (decomp_cache_slot_t *)enterprise_zalloc(cache_bytes);

    if (!g_syms || !g_sym_hash_slots || !g_funcs || !g_xrefs || !g_strs || !g_decomp_cache) {
        if (g_syms)           { enterprise_free(g_syms);           g_syms           = nullptr; }
        if (g_sym_hash_slots) { enterprise_free(g_sym_hash_slots); g_sym_hash_slots = nullptr; }
        if (g_funcs)          { enterprise_free(g_funcs);          g_funcs          = nullptr; }
        if (g_xrefs)          { enterprise_free(g_xrefs);          g_xrefs          = nullptr; }
        if (g_strs)           { enterprise_free(g_strs);           g_strs           = nullptr; }
        if (g_decomp_cache)   { enterprise_free(g_decomp_cache);   g_decomp_cache   = nullptr; }
        g_arena_bytes_reserved = 0;
        g_ready                = false;
        return;
    }

    g_arena_bytes_reserved =
        syms_bytes + hash_bytes + funcs_bytes + xrefs_bytes + strs_bytes + cache_bytes;

    kmemset(&g_stats, 0, sizeof(g_stats));
    g_stats.arena_bytes_allocated = g_arena_bytes_reserved;
    kmemset(g_sym_hash_slots, 0xFF, hash_bytes);

    g_lru_clock        = 0;
    g_indexed_raw_ptr  = g_target.loaded ? g_target.raw_data : nullptr;
    g_indexed_raw_size = g_target.loaded ? g_target.raw_size : 0U;
    g_ready            = true;
}

void scale_index_reset(void) {
    if (!g_ready) {
        scale_index_init();
        if (!g_ready) {
            return;
        }
    }

    kmemset(&g_stats, 0, sizeof(g_stats));
    g_stats.arena_bytes_allocated = g_arena_bytes_reserved;
    kmemset(g_sym_hash_slots, 0xFF, (size_t)SCALE_HASH_SLOTS * sizeof(int32_t));
    scale_decomp_cache_invalidate();

    g_indexed_raw_ptr  = g_target.loaded ? g_target.raw_data : nullptr;
    g_indexed_raw_size = g_target.loaded ? g_target.raw_size : 0U;
}

bool scale_index_is_ready(void) {
    return g_ready;
}

bool scale_add_symbol(const char *name, uint64_t vaddr, uint64_t size,
                      uint8_t type, uint8_t bind, uint8_t source) {
    if (!name || name[0] == '\0') {
        return false;
    }
    if (!g_ready) {
        scale_index_init();
        if (!g_ready) {
            return false;
        }
    }
    if (g_stats.sym_count == 0U && g_stats.func_count == 0U && g_target.loaded) {
        g_indexed_raw_ptr  = g_target.raw_data;
        g_indexed_raw_size = g_target.raw_size;
    }

    char key[sizeof(g_syms[0].name)];
    copy_str_safe(key, sizeof(key), name);

    uint32_t slot = (uint32_t)(fnv1a_str64(key) & (uint64_t)kHashMask);
    for (uint32_t probe = 0; probe < SCALE_HASH_SLOTS; ++probe) {
        const int32_t idx = g_sym_hash_slots[slot];
        if (idx < 0) {
            if (g_stats.sym_count >= SCALE_MAX_SYMBOLS) {
                return false;
            }
            const uint32_t     new_idx = g_stats.sym_count++;
            scale_sym_entry_t *e       = &g_syms[new_idx];
            kmemcpy(e->name, key, sizeof(e->name));
            e->vaddr  = vaddr;
            e->size   = size;
            e->type   = type;
            e->bind   = bind;
            e->source = source;
            e->pad    = 0U;
            g_sym_hash_slots[slot] = (int32_t)new_idx;
            return true;
        }

        scale_sym_entry_t *existing = &g_syms[(uint32_t)idx];
        if (kstrcmp(existing->name, key) == 0) {
            if (existing->size == 0ULL && size > 0ULL) {
                existing->size = size;
            }
            if (existing->vaddr == 0ULL && vaddr != 0ULL) {
                existing->vaddr = vaddr;
            }
            if (existing->type != kElfSttFunc && type == kElfSttFunc) {
                existing->type = type;
            }
            if (existing->bind == 0U && bind != 0U) {
                existing->bind = bind;
            }
            if (source < existing->source) {
                if (vaddr != 0ULL) {
                    existing->vaddr = vaddr;
                }
                if (size > 0ULL) {
                    existing->size = size;
                }
                if (type != 0U) {
                    existing->type = type;
                }
                existing->source = source;
            }
            return true;
        }

        slot = (slot + 1U) & kHashMask;
    }

    return false;
}

bool scale_add_function(const char *name, uint64_t start_addr, uint64_t end_addr,
                        uint32_t insn_count, uint32_t block_count) {
    if (end_addr <= start_addr) {
        return false;
    }
    if (!g_ready) {
        scale_index_init();
        if (!g_ready) {
            return false;
        }
    }
    if (g_stats.sym_count == 0U && g_stats.func_count == 0U && g_target.loaded) {
        g_indexed_raw_ptr  = g_target.raw_data;
        g_indexed_raw_size = g_target.raw_size;
    }
    if (g_stats.func_count >= SCALE_MAX_FUNCTIONS) {
        return false;
    }

    scale_func_entry_t *fn = &g_funcs[g_stats.func_count++];
    if (name && name[0] != '\0') {
        copy_str_safe(fn->name, sizeof(fn->name), name);
    } else {
        ksnprintf(fn->name, sizeof(fn->name), "sub_%llx", (unsigned long long)start_addr);
    }
    fn->start_addr  = start_addr;
    fn->end_addr    = end_addr;
    fn->insn_count  = insn_count;
    fn->block_count = block_count;
    return true;
}

bool scale_add_xref(uint64_t from_addr, uint64_t to_addr, re_xref_type_t type) {
    if (!g_ready) {
        scale_index_init();
        if (!g_ready) {
            return false;
        }
    }
    if (g_stats.xref_count > 0U) {
        const re_xref_t &prev = g_xrefs[g_stats.xref_count - 1U];
        if (prev.from_addr == from_addr && prev.to_addr == to_addr && prev.type == type) {
            return true;
        }
    }
    if (g_stats.xref_count >= SCALE_MAX_XREFS) {
        return false;
    }

    re_xref_t *xr = &g_xrefs[g_stats.xref_count++];
    xr->from_addr = from_addr;
    xr->to_addr   = to_addr;
    xr->type      = type;
    return true;
}

bool scale_add_string(uint64_t vaddr, const char *preview, uint16_t len, bool is_utf16le) {
    if (!preview) {
        return false;
    }
    if (!g_ready) {
        scale_index_init();
        if (!g_ready) {
            return false;
        }
    }
    if (g_stats.str_count >= SCALE_MAX_STRINGS) {
        return false;
    }

    scale_str_entry_t *st = &g_strs[g_stats.str_count++];
    st->vaddr      = vaddr;
    copy_str_safe(st->value, sizeof(st->value), preview);
    st->len        = len;
    st->is_utf16le = is_utf16le ? 1U : 0U;
    st->pad        = 0U;
    if (is_utf16le) {
        g_stats.utf16_str_count++;
    }
    return true;
}

void scale_finalize_sort(void) {
    if (!g_ready) {
        return;
    }

    // 1. Sort symbols ascending by vaddr (STT_FUNC == 2 & named priority), deduplicate (vaddr, name)
    if (g_stats.sym_count > 1U) {
        iterative_heapsort<scale_sym_entry_t, sym_less_by_vaddr>(g_syms, g_stats.sym_count);
        uint32_t out = 1U;
        for (uint32_t i = 1U; i < g_stats.sym_count; ++i) {
            scale_sym_entry_t       &kept = g_syms[out - 1U];
            const scale_sym_entry_t &cur  = g_syms[i];
            if (cur.vaddr == kept.vaddr && kstrcmp(cur.name, kept.name) == 0) {
                if (kept.size == 0ULL && cur.size > 0ULL) {
                    kept.size = cur.size;
                }
                if (kept.type != kElfSttFunc && cur.type == kElfSttFunc) {
                    kept.type = cur.type;
                }
                continue;
            }
            if (out != i) {
                g_syms[out] = cur;
            }
            ++out;
        }
        g_stats.sym_count = out;
    }
    rebuild_symbol_hash_table();

    // 2. Sort functions ascending by start_addr, deduplicating identical start_addr
    if (g_stats.func_count > 1U) {
        iterative_heapsort<scale_func_entry_t, func_less_by_start>(g_funcs, g_stats.func_count);
        uint32_t out = 1U;
        for (uint32_t i = 1U; i < g_stats.func_count; ++i) {
            scale_func_entry_t       &kept = g_funcs[out - 1U];
            const scale_func_entry_t &cur  = g_funcs[i];
            if (cur.start_addr == kept.start_addr) {
                if (cur.end_addr > kept.end_addr) {
                    kept.end_addr = cur.end_addr;
                }
                if (cur.insn_count > kept.insn_count) {
                    kept.insn_count = cur.insn_count;
                }
                if (cur.block_count > kept.block_count) {
                    kept.block_count = cur.block_count;
                }
                if (is_sub_placeholder_name(kept.name) && !is_sub_placeholder_name(cur.name)) {
                    copy_str_safe(kept.name, sizeof(kept.name), cur.name);
                }
                continue;
            }
            if (out != i) {
                g_funcs[out] = cur;
            }
            ++out;
        }
        g_stats.func_count = out;
    }

    // Upgrade synthetic sub_<addr> function names if an exact named symbol exists at start_addr
    if (g_stats.sym_count > 0U && g_stats.func_count > 0U) {
        for (uint32_t f = 0; f < g_stats.func_count; ++f) {
            if (!is_sub_placeholder_name(g_funcs[f].name)) {
                continue;
            }
            const uint64_t target_v = g_funcs[f].start_addr;
            uint32_t       lo       = 0U;
            uint32_t       hi       = g_stats.sym_count;
            while (lo < hi) {
                const uint32_t mid = lo + ((hi - lo) >> 1);
                if (g_syms[mid].vaddr < target_v) {
                    lo = mid + 1U;
                } else {
                    hi = mid;
                }
            }
            if (lo < g_stats.sym_count &&
                g_syms[lo].vaddr == target_v &&
                !is_sub_placeholder_name(g_syms[lo].name)) {
                copy_str_safe(g_funcs[f].name, sizeof(g_funcs[f].name), g_syms[lo].name);
            }
        }
    }

    // 3. Sort XREFs ascending by to_addr (tie-break from_addr, type) and deduplicate
    if (g_stats.xref_count > 1U) {
        iterative_heapsort<re_xref_t, xref_less_by_target>(g_xrefs, g_stats.xref_count);
        uint32_t out = 1U;
        for (uint32_t i = 1U; i < g_stats.xref_count; ++i) {
            const re_xref_t &kept = g_xrefs[out - 1U];
            const re_xref_t &cur  = g_xrefs[i];
            if (cur.to_addr == kept.to_addr &&
                cur.from_addr == kept.from_addr &&
                cur.type == kept.type) {
                continue;
            }
            if (out != i) {
                g_xrefs[out] = cur;
            }
            ++out;
        }
        g_stats.xref_count = out;
    }

    // 4. Sort extracted strings deterministically by vaddr and recount UTF-16LE entries
    if (g_stats.str_count > 1U) {
        iterative_heapsort<scale_str_entry_t, str_less_by_vaddr>(g_strs, g_stats.str_count);
        uint32_t out = 1U;
        for (uint32_t i = 1U; i < g_stats.str_count; ++i) {
            const scale_str_entry_t &kept = g_strs[out - 1U];
            const scale_str_entry_t &cur  = g_strs[i];
            if (cur.vaddr == kept.vaddr && cur.is_utf16le == kept.is_utf16le) {
                continue;
            }
            if (out != i) {
                g_strs[out] = cur;
            }
            ++out;
        }
        g_stats.str_count = out;
    }

    uint32_t u16_total = 0U;
    for (uint32_t i = 0; i < g_stats.str_count; ++i) {
        if (g_strs[i].is_utf16le != 0U) {
            ++u16_total;
        }
    }
    g_stats.utf16_str_count = u16_total;
}

bool scale_find_symbol_o1(const char *name, uint64_t *out_vaddr, uint32_t *out_probes) {
    if (!g_ready || !name || name[0] == '\0') {
        if (out_probes) {
            *out_probes = 0U;
        }
        return false;
    }
    if (g_stats.sym_count == 0U) {
        if (out_probes) {
            *out_probes = 1U;
        }
        return false;
    }

    char key[sizeof(g_syms[0].name)];
    copy_str_safe(key, sizeof(key), name);

    uint32_t slot   = (uint32_t)(fnv1a_str64(key) & (uint64_t)kHashMask);
    uint32_t probes = 0U;

    for (uint32_t i = 0; i < SCALE_HASH_SLOTS; ++i) {
        ++probes;
        const int32_t idx = g_sym_hash_slots[slot];
        if (idx < 0) {
            if (out_probes) {
                *out_probes = probes;
            }
            return false;
        }
        if ((uint32_t)idx < g_stats.sym_count &&
            kstrcmp(g_syms[(uint32_t)idx].name, key) == 0) {
            if (out_vaddr) {
                *out_vaddr = g_syms[(uint32_t)idx].vaddr;
            }
            if (out_probes) {
                *out_probes = probes;
            }
            return true;
        }
        slot = (slot + 1U) & kHashMask;
    }

    if (out_probes) {
        *out_probes = probes;
    }
    return false;
}

bool scale_function_at_ologn(uint64_t vaddr, scale_func_entry_t *out_fn) {
    if (!g_ready || g_stats.func_count == 0U) {
        return false;
    }

    // Upper-bound binary search: first index with start_addr > vaddr
    uint32_t lo = 0U;
    uint32_t hi = g_stats.func_count;
    while (lo < hi) {
        const uint32_t mid = lo + ((hi - lo) >> 1);
        if (g_funcs[mid].start_addr <= vaddr) {
            lo = mid + 1U;
        } else {
            hi = mid;
        }
    }

    if (lo == 0U) {
        return false;
    }

    const scale_func_entry_t *cand = &g_funcs[lo - 1U];
    if (vaddr >= cand->start_addr && vaddr < cand->end_addr) {
        if (out_fn) {
            *out_fn = *cand;
        }
        return true;
    }
    return false;
}

bool scale_symbol_at_ologn(uint64_t vaddr, char *out_name, size_t max_len, uint64_t *out_delta) {
    if (!g_ready) {
        return false;
    }

    // 1. Lower-bound binary search in g_syms by vaddr
    uint32_t lo = 0U;
    uint32_t hi = g_stats.sym_count;
    while (lo < hi) {
        const uint32_t mid = lo + ((hi - lo) >> 1);
        if (g_syms[mid].vaddr < vaddr) {
            lo = mid + 1U;
        } else {
            hi = mid;
        }
    }

    if (lo < g_stats.sym_count && g_syms[lo].vaddr == vaddr) {
        if (out_name && max_len > 0U) {
            copy_str_safe(out_name, max_len, g_syms[lo].name);
        }
        if (out_delta) {
            *out_delta = 0ULL;
        }
        return true;
    }

    // 2. If exact-match only (out_delta == nullptr), binary search g_funcs for start_addr == vaddr
    if (out_delta == nullptr) {
        uint32_t flo = 0U;
        uint32_t fhi = g_stats.func_count;
        while (flo < fhi) {
            const uint32_t fmid = flo + ((fhi - flo) >> 1);
            if (g_funcs[fmid].start_addr < vaddr) {
                flo = fmid + 1U;
            } else {
                fhi = fmid;
            }
        }
        if (flo < g_stats.func_count && g_funcs[flo].start_addr == vaddr) {
            if (out_name && max_len > 0U) {
                copy_str_safe(out_name, max_len, g_funcs[flo].name);
            }
            return true;
        }
        return false;
    }

    // 3. Symbol + delta resolution: check nearest preceding symbol and enclosing function interval
    const scale_sym_entry_t *best_sym = nullptr;
    if (lo > 0U) {
        uint32_t prev_idx = lo - 1U;
        const uint64_t pv = g_syms[prev_idx].vaddr;
        while (prev_idx > 0U && g_syms[prev_idx - 1U].vaddr == pv) {
            --prev_idx;
        }
        const scale_sym_entry_t *cand = &g_syms[prev_idx];
        const uint64_t           d    = vaddr - cand->vaddr;
        const bool in_bounds          = (cand->size > 0ULL) ? (d < cand->size) : (d < 0x1000ULL);
        bool       same_sec           = true;
        if (g_target.loaded && g_target.section_count > 0) {
            const re_section_t *tsec = re_section_for_vaddr(vaddr);
            if (tsec != nullptr && re_section_for_vaddr(cand->vaddr) != tsec) {
                same_sec = false;
            }
        }
        if (in_bounds && same_sec) {
            best_sym = cand;
        }
    }

    scale_func_entry_t fn;
    const bool has_fn = scale_function_at_ologn(vaddr, &fn);

    if (best_sym && has_fn) {
        if (fn.start_addr > best_sym->vaddr) {
            if (out_name && max_len > 0U) {
                copy_str_safe(out_name, max_len, fn.name);
            }
            *out_delta = vaddr - fn.start_addr;
            return true;
        }
        if (out_name && max_len > 0U) {
            copy_str_safe(out_name, max_len, best_sym->name);
        }
        *out_delta = vaddr - best_sym->vaddr;
        return true;
    }

    if (best_sym) {
        if (out_name && max_len > 0U) {
            copy_str_safe(out_name, max_len, best_sym->name);
        }
        *out_delta = vaddr - best_sym->vaddr;
        return true;
    }

    if (has_fn) {
        if (out_name && max_len > 0U) {
            copy_str_safe(out_name, max_len, fn.name);
        }
        *out_delta = vaddr - fn.start_addr;
        return true;
    }

    return false;
}

int scale_get_xrefs_to_ologn(uint64_t target_addr, re_xref_t *out_xrefs, int max_out) {
    if (!g_ready || g_stats.xref_count == 0U) {
        return 0;
    }
    if (out_xrefs && max_out <= 0) {
        return 0;
    }

    uint32_t lo = 0U;
    uint32_t hi = g_stats.xref_count;
    while (lo < hi) {
        const uint32_t mid = lo + ((hi - lo) >> 1);
        if (g_xrefs[mid].to_addr < target_addr) {
            lo = mid + 1U;
        } else {
            hi = mid;
        }
    }

    int count = 0;
    for (uint32_t i = lo; i < g_stats.xref_count && g_xrefs[i].to_addr == target_addr; ++i) {
        if (out_xrefs) {
            if (count >= max_out) {
                break;
            }
            out_xrefs[count] = g_xrefs[i];
        } else if (max_out > 0 && count >= max_out) {
            break;
        }
        ++count;
    }
    return count;
}

uint32_t scale_symbol_count(void) {
    return g_ready ? g_stats.sym_count : 0U;
}

uint32_t scale_function_count(void) {
    return g_ready ? g_stats.func_count : 0U;
}

uint32_t scale_xref_count(void) {
    return g_ready ? g_stats.xref_count : 0U;
}

uint32_t scale_string_count(void) {
    return g_ready ? g_stats.str_count : 0U;
}

const scale_sym_entry_t *scale_get_symbol(uint32_t idx) {
    if (!g_ready || idx >= g_stats.sym_count) {
        return nullptr;
    }
    return &g_syms[idx];
}

const scale_func_entry_t *scale_get_function(uint32_t idx) {
    if (!g_ready || idx >= g_stats.func_count) {
        return nullptr;
    }
    return &g_funcs[idx];
}

const scale_str_entry_t *scale_get_string(uint32_t idx) {
    if (!g_ready || idx >= g_stats.str_count) {
        return nullptr;
    }
    return &g_strs[idx];
}

void scale_get_stats(scale_index_stats_t *out_stats) {
    if (out_stats) {
        *out_stats = g_stats;
    }
}

// ============================================================================
// 4-Core SMP Parallel .text / .rodata Chunk Indexer
// ============================================================================

bool scale_build_smp_index(scale_index_stats_t *out_stats) {
    if (!g_ready) {
        scale_index_init();
        if (!g_ready) {
            return false;
        }
    }
    if (!g_target.loaded) {
        if (out_stats) {
            *out_stats = g_stats;
        }
        return false;
    }

    // If a different binary was loaded without explicit scale_index_reset(), reset cleanly;
    // otherwise preserve already-recovered symbols/functions (e.g. from .eh_frame / .pdata)
    if (g_target.raw_data != g_indexed_raw_ptr || g_target.raw_size != g_indexed_raw_size) {
        scale_index_reset();
    } else {
        g_stats.xref_count      = 0U;
        g_stats.str_count       = 0U;
        g_stats.utf16_str_count = 0U;
    }
    g_indexed_raw_ptr  = g_target.raw_data;
    g_indexed_raw_size = g_target.raw_size;

    // 1. Ingest all already-discovered g_target symbols, functions, xrefs, and strings
    for (int i = 0; i < g_target.symbol_count; ++i) {
        const re_symbol_t *s = &g_target.symbols[i];
        scale_add_symbol(s->name, s->vaddr, s->size, s->type, s->bind, 0U);
    }
    for (int i = 0; i < g_target.function_count; ++i) {
        const re_function_t *f = &g_target.functions[i];
        scale_add_function(f->name, f->start_addr, f->end_addr, f->insn_count, f->block_count);
        if (f->name[0] != '\0') {
            const uint64_t fsz = (f->end_addr > f->start_addr) ? (f->end_addr - f->start_addr) : 0ULL;
            scale_add_symbol(f->name, f->start_addr, fsz, kElfSttFunc, 1U, 3U);
        }
    }
    // Ensure all pre-populated functions in g_funcs are also discoverable by name in g_syms
    const uint32_t pre_funcs = g_stats.func_count;
    for (uint32_t i = 0; i < pre_funcs; ++i) {
        const scale_func_entry_t *fn = &g_funcs[i];
        if (fn->name[0] != '\0') {
            const uint64_t fsz = (fn->end_addr > fn->start_addr) ? (fn->end_addr - fn->start_addr) : 0ULL;
            scale_add_symbol(fn->name, fn->start_addr, fsz, kElfSttFunc, 1U, 1U);
        }
    }
    for (int i = 0; i < g_target.xref_count; ++i) {
        const re_xref_t *xr = &g_target.xrefs[i];
        scale_add_xref(xr->from_addr, xr->to_addr, xr->type);
    }
    for (int i = 0; i < g_target.string_count; ++i) {
        const re_string_t *st = &g_target.strings[i];
        scale_add_string(st->vaddr, st->value, st->len, false);
    }

    // 2. Allocate SMP worker context + lock-free per-CPU XREF & String buffers in Enterprise Arena
    const size_t ctx_bytes       = sizeof(smp_index_ctx_t);
    const size_t all_xrefs_bytes = (size_t)SMP_MAX_CPUS * (size_t)kPerCoreMaxXrefs * sizeof(re_xref_t);
    const size_t all_strs_bytes  = (size_t)SMP_MAX_CPUS * (size_t)kPerCoreMaxStrings * sizeof(scale_str_entry_t);

    smp_index_ctx_t   *ctx      = (smp_index_ctx_t *)enterprise_zalloc(ctx_bytes);
    re_xref_t         *cpu_xr   = (re_xref_t *)enterprise_zalloc(all_xrefs_bytes);
    scale_str_entry_t *cpu_strs = (scale_str_entry_t *)enterprise_zalloc(all_strs_bytes);

    if (!ctx || !cpu_xr || !cpu_strs) {
        if (cpu_strs) { enterprise_free(cpu_strs); }
        if (cpu_xr)   { enterprise_free(cpu_xr); }
        if (ctx)      { enterprise_free(ctx); }
        scale_finalize_sort();
        if (out_stats) {
            *out_stats = g_stats;
        }
        return false;
    }

    for (uint32_t c = 0; c < SMP_MAX_CPUS; ++c) {
        ctx->cpu_local[c].xrefs         = cpu_xr + (size_t)c * (size_t)kPerCoreMaxXrefs;
        ctx->cpu_local[c].strs          = cpu_strs + (size_t)c * (size_t)kPerCoreMaxStrings;
        ctx->cpu_local[c].xref_count    = 0U;
        ctx->cpu_local[c].str_count     = 0U;
        ctx->cpu_local[c].bytes_scanned = 0ULL;
    }

    ctx->elf_machine = g_target.elf_machine;
    ctx->is_pe64     = g_target.is_pe64;

    // Record allocated executable section spans when section table is intact
    for (int i = 0; i < g_target.section_count && ctx->exec_span_count < RE_MAX_SECTIONS; ++i) {
        const re_section_t *sec = &g_target.sections[i];
        if ((sec->sh_flags & kElfShfAlloc) != 0ULL &&
            (sec->sh_flags & kElfShfExecinstr) != 0ULL &&
            sec->size > 0ULL) {
            ctx->exec_spans[ctx->exec_span_count].start = sec->vaddr;
            ctx->exec_spans[ctx->exec_span_count].end   = sec->vaddr + sec->size;
            ctx->exec_span_count++;
        }
    }
    ctx->has_exec_sections = (ctx->exec_span_count > 0U);

    // 3. Collect loaded PT_LOAD segments (or SHF_ALLOC sections for ET_REL)
    uint64_t cum_bytes = 0ULL;
    uint64_t min_reg_v = ~0ULL;
    uint64_t max_reg_v = 0ULL;

    if (g_target.elf_type != kElfEtRel && g_target.segment_count > 0) {
        for (int i = 0; i < g_target.segment_count && ctx->region_count < kMaxScanRegions; ++i) {
            const re_segment_t *seg = &g_target.segments[i];
            if (seg->p_type != kElfPtLoad) {
                continue;
            }
            const uint64_t desired = (seg->filesz > 0ULL) ? seg->filesz : seg->memsz;
            if (desired == 0ULL) {
                continue;
            }

            const uint8_t *ptr   = nullptr;
            uint64_t       avail = 0ULL;

            if (seg->vaddr >= NEXUS_SANDBOX_BASE &&
                seg->vaddr < (NEXUS_SANDBOX_BASE + NEXUS_SANDBOX_SIZE)) {
                const uint64_t max_live = (NEXUS_SANDBOX_BASE + NEXUS_SANDBOX_SIZE) - seg->vaddr;
                avail = (desired <= max_live) ? desired : max_live;
                ptr   = (const uint8_t *)(uintptr_t)seg->vaddr;
            } else if (g_target.raw_data != nullptr && seg->file_offset < (uint64_t)g_target.raw_size) {
                const uint64_t max_raw = (uint64_t)g_target.raw_size - seg->file_offset;
                avail = (seg->filesz <= max_raw) ? seg->filesz : max_raw;
                ptr   = g_target.raw_data + seg->file_offset;
            }

            if (!ptr || avail == 0ULL) {
                continue;
            }

            scan_region_t *reg = &ctx->regions[ctx->region_count++];
            reg->vaddr         = seg->vaddr;
            reg->data          = ptr;
            reg->size          = (size_t)avail;
            reg->cum_start     = cum_bytes;
            reg->cum_end       = cum_bytes + avail;
            reg->flags         = seg->p_flags | kElfPfR;
            cum_bytes         += avail;

            if (seg->vaddr < min_reg_v) {
                min_reg_v = seg->vaddr;
            }
            if (seg->vaddr + seg->memsz > max_reg_v) {
                max_reg_v = seg->vaddr + seg->memsz;
            }
        }
    }

    if (ctx->region_count == 0U) {
        for (int i = 0; i < g_target.section_count && ctx->region_count < kMaxScanRegions; ++i) {
            const re_section_t *sec = &g_target.sections[i];
            if ((sec->sh_flags & kElfShfAlloc) == 0ULL ||
                sec->sh_type == kElfShtNobits ||
                sec->size == 0ULL) {
                continue;
            }
            if (!g_target.raw_data || sec->file_offset >= (uint64_t)g_target.raw_size) {
                continue;
            }
            const uint64_t max_raw = (uint64_t)g_target.raw_size - sec->file_offset;
            const uint64_t avail   = (sec->size <= max_raw) ? sec->size : max_raw;
            if (avail == 0ULL) {
                continue;
            }

            scan_region_t *reg = &ctx->regions[ctx->region_count++];
            reg->vaddr         = sec->vaddr;
            reg->data          = g_target.raw_data + sec->file_offset;
            reg->size          = (size_t)avail;
            reg->cum_start     = cum_bytes;
            reg->cum_end       = cum_bytes + avail;
            reg->flags         = kElfPfR | (((sec->sh_flags & kElfShfExecinstr) != 0ULL) ? kElfPfX : 0U);
            cum_bytes         += avail;

            if (sec->vaddr < min_reg_v) {
                min_reg_v = sec->vaddr;
            }
            if (sec->vaddr + avail > max_reg_v) {
                max_reg_v = sec->vaddr + avail;
            }
        }
    }

    if (ctx->region_count == 0U && g_target.raw_data && g_target.raw_size > 0U) {
        scan_region_t *reg = &ctx->regions[ctx->region_count++];
        reg->vaddr         = g_target.base_vaddr;
        reg->data          = g_target.raw_data;
        reg->size          = g_target.raw_size;
        reg->cum_start     = 0ULL;
        reg->cum_end       = (uint64_t)g_target.raw_size;
        reg->flags         = kElfPfR | kElfPfX;
        cum_bytes          = (uint64_t)g_target.raw_size;
        min_reg_v          = g_target.base_vaddr;
        max_reg_v          = g_target.base_vaddr + (uint64_t)g_target.raw_size;
    }

    ctx->total_bytes = cum_bytes;
    if (g_target.end_vaddr > g_target.base_vaddr) {
        ctx->target_min_vaddr = g_target.base_vaddr;
        ctx->target_max_vaddr = g_target.end_vaddr;
    } else {
        ctx->target_min_vaddr = (min_reg_v != ~0ULL) ? min_reg_v : 0ULL;
        ctx->target_max_vaddr = max_reg_v;
    }

    // 4. Dispatch 64 balanced chunks across BSP + all online Application Processors
    uint64_t wall_cycles = 0ULL;
    uint64_t agg_cycles  = 0ULL;
    const bool smp_ok = smp_run_custom_parallel(smp_scale_chunk_worker,
                                                ctx,
                                                kSmpIndexChunks,
                                                &wall_cycles,
                                                &agg_cycles);

    // 5. Merge per-core local XREFs and Strings into global Enterprise Arena tables
    if (smp_ok) {
        for (uint32_t c = 0; c < SMP_MAX_CPUS; ++c) {
            const per_cpu_local_t &loc = ctx->cpu_local[c];
            for (uint32_t x = 0; x < loc.xref_count; ++x) {
                const re_xref_t &xr = loc.xrefs[x];
                scale_add_xref(xr.from_addr, xr.to_addr, xr.type);
            }
            for (uint32_t s = 0; s < loc.str_count; ++s) {
                const scale_str_entry_t &st = loc.strs[s];
                scale_add_string(st.vaddr, st.value, st.len, st.is_utf16le != 0U);
            }
        }
    }

    // Free temporary per-CPU scratch allocations immediately
    enterprise_free(cpu_strs);
    enterprise_free(cpu_xr);
    enterprise_free(ctx);

    // 6. Finalize sorted O(log N) interval/xref arrays and rebuild O(1) FNV-1a symbol hash
    scale_finalize_sort();

    // Back-fill g_target.xrefs and g_target.strings up to legacy caps if space remains
    for (uint32_t x = 0; x < g_stats.xref_count && g_target.xref_count < RE_MAX_XREFS; ++x) {
        const re_xref_t &xr  = g_xrefs[x];
        bool             dup = false;
        for (int k = 0; k < g_target.xref_count; ++k) {
            if (g_target.xrefs[k].from_addr == xr.from_addr &&
                g_target.xrefs[k].to_addr == xr.to_addr &&
                g_target.xrefs[k].type == xr.type) {
                dup = true;
                break;
            }
        }
        if (!dup) {
            g_target.xrefs[g_target.xref_count++] = xr;
        }
    }

    for (uint32_t s = 0; s < g_stats.str_count && g_target.string_count < RE_MAX_STRINGS; ++s) {
        const scale_str_entry_t &st  = g_strs[s];
        bool                     dup = false;
        for (int k = 0; k < g_target.string_count; ++k) {
            if (g_target.strings[k].vaddr == st.vaddr) {
                dup = true;
                break;
            }
        }
        if (!dup) {
            re_string_t *dst = &g_target.strings[g_target.string_count++];
            dst->vaddr       = st.vaddr;
            copy_str_safe(dst->value, sizeof(dst->value), st.value);
            dst->len         = st.len;
        }
    }

    g_stats.smp_cores_used        = smp_online_count();
    g_stats.smp_chunks_processed  = smp_ok ? kSmpIndexChunks : 0U;
    g_stats.smp_wall_cycles       = wall_cycles;
    g_stats.smp_agg_core_cycles   = agg_cycles;
    g_stats.arena_bytes_allocated = g_arena_bytes_reserved;

    if (out_stats) {
        *out_stats = g_stats;
    }
    return smp_ok;
}

// ============================================================================
// 16-Slot LRU Pseudo-C Decompiler Cache
// ============================================================================

bool scale_decomp_cache_lookup(uint64_t func_addr, re_decomp_line_t *out_lines, int max_lines,
                               int *out_line_count, char *out_sig, size_t sig_sz) {
    if (!g_ready || !g_decomp_cache || func_addr == 0ULL) {
        return false;
    }

    for (uint32_t i = 0; i < SCALE_DECOMP_CACHE_SLOTS; ++i) {
        decomp_cache_slot_t *slot = &g_decomp_cache[i];
        if (slot->valid && slot->func_addr == func_addr) {
            g_stats.cache_hits++;
            slot->lru_tick = ++g_lru_clock;

            int avail = slot->line_count;
            if (avail < 0) {
                avail = 0;
            } else if (avail > DECOMP_MAX_LINES) {
                avail = DECOMP_MAX_LINES;
            }

            if (out_lines && max_lines > 0) {
                const int copy_n = (avail < max_lines) ? avail : max_lines;
                if (copy_n > 0) {
                    kmemcpy(out_lines, slot->lines, (size_t)copy_n * sizeof(re_decomp_line_t));
                }
                if (out_line_count) {
                    *out_line_count = copy_n;
                }
            } else if (out_line_count) {
                *out_line_count = avail;
            }

            if (out_sig && sig_sz > 0U) {
                copy_str_safe(out_sig, sig_sz, slot->sig);
            }
            return true;
        }
    }

    g_stats.cache_misses++;
    return false;
}

void scale_decomp_cache_store(uint64_t func_addr, const re_decomp_line_t *lines, int line_count,
                              const char *sig) {
    if (!g_ready) {
        scale_index_init();
    }
    if (!g_ready || !g_decomp_cache || func_addr == 0ULL || !lines || line_count <= 0) {
        return;
    }

    decomp_cache_slot_t *chosen = nullptr;

    // 1. Check for existing slot matching func_addr
    for (uint32_t i = 0; i < SCALE_DECOMP_CACHE_SLOTS; ++i) {
        if (g_decomp_cache[i].valid && g_decomp_cache[i].func_addr == func_addr) {
            chosen = &g_decomp_cache[i];
            break;
        }
    }

    // 2. Otherwise pick an empty slot or evict least-recently-used slot
    if (!chosen) {
        uint64_t min_tick = ~0ULL;
        for (uint32_t i = 0; i < SCALE_DECOMP_CACHE_SLOTS; ++i) {
            if (!g_decomp_cache[i].valid) {
                chosen = &g_decomp_cache[i];
                break;
            }
            if (g_decomp_cache[i].lru_tick < min_tick) {
                min_tick = g_decomp_cache[i].lru_tick;
                chosen   = &g_decomp_cache[i];
            }
        }
    }

    if (!chosen) {
        return;
    }

    const int clamped  = (line_count > DECOMP_MAX_LINES) ? DECOMP_MAX_LINES : line_count;
    chosen->valid      = true;
    chosen->func_addr  = func_addr;
    chosen->lru_tick   = ++g_lru_clock;
    chosen->line_count = clamped;
    copy_str_safe(chosen->sig, sizeof(chosen->sig), sig ? sig : "");
    kmemcpy(chosen->lines, lines, (size_t)clamped * sizeof(re_decomp_line_t));
}

void scale_decomp_cache_invalidate(void) {
    if (!g_ready || !g_decomp_cache) {
        return;
    }
    for (uint32_t i = 0; i < SCALE_DECOMP_CACHE_SLOTS; ++i) {
        g_decomp_cache[i].valid      = false;
        g_decomp_cache[i].func_addr  = 0ULL;
        g_decomp_cache[i].lru_tick   = 0ULL;
        g_decomp_cache[i].line_count = 0;
        g_decomp_cache[i].sig[0]     = '\0';
    }
}

// ============================================================================
// Shell Diagnostics, RDTSC Microbenchmark & Function Table Pagination
// ============================================================================

void scale_print_status(void) {
    if (!g_ready) {
        scale_index_init();
    }

    uint32_t cache_occupied = 0U;
    if (g_ready && g_decomp_cache) {
        for (uint32_t i = 0; i < SCALE_DECOMP_CACHE_SLOTS; ++i) {
            if (g_decomp_cache[i].valid) {
                ++cache_occupied;
            }
        }
    }

    const uint32_t ascii_strs = (g_stats.str_count >= g_stats.utf16_str_count)
                                    ? (g_stats.str_count - g_stats.utf16_str_count)
                                    : 0U;
    const uint32_t cores      = (g_stats.smp_cores_used > 0U)
                                    ? g_stats.smp_cores_used
                                    : smp_online_count();
    const size_t   ent_used   = memory_enterprise_used();
    const size_t   ent_total  = memory_enterprise_total();

    kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                  "[SCALE-INDEX] NEXUS-RE v8.0 Enterprise High-Capacity Index & 4-Core SMP Engine\n");
    kprintf("  Symbols   (O(1) FNV-1a Hash) : %u / %u  (%u hash slots)\n",
            g_stats.sym_count, (uint32_t)SCALE_MAX_SYMBOLS, (uint32_t)SCALE_HASH_SLOTS);
    kprintf("  Functions (O(log N) Interval): %u / %u\n",
            g_stats.func_count, (uint32_t)SCALE_MAX_FUNCTIONS);
    kprintf("  XREFs     (O(log N) Target)  : %u / %u\n",
            g_stats.xref_count, (uint32_t)SCALE_MAX_XREFS);
    kprintf("  Strings   (ASCII + UTF-16LE) : %u / %u  (ASCII=%u, UTF-16LE=%u)\n",
            g_stats.str_count, (uint32_t)SCALE_MAX_STRINGS, ascii_strs, g_stats.utf16_str_count);
    kprintf("  SMP Indexer Telemetry        : %u cores, %u chunks, wall=%llu cyc, agg=%llu cyc\n",
            cores, g_stats.smp_chunks_processed,
            (unsigned long long)g_stats.smp_wall_cycles,
            (unsigned long long)g_stats.smp_agg_core_cycles);
    kprintf("  Enterprise Arena Memory      : %llu KiB / %llu KiB (%llu MiB total, index=%llu KiB)\n",
            (unsigned long long)(ent_used / 1024ULL),
            (unsigned long long)(ent_total / 1024ULL),
            (unsigned long long)(ent_total / (1024ULL * 1024ULL)),
            (unsigned long long)(g_stats.arena_bytes_allocated / 1024ULL));
    kprintf("  LRU Pseudo-C Decomp Cache    : %u / %u slots active  (hits=%u, misses=%u)\n",
            cache_occupied, (uint32_t)SCALE_DECOMP_CACHE_SLOTS,
            g_stats.cache_hits, g_stats.cache_misses);
}

void scale_run_benchmark(void) {
    if (!g_ready) {
        scale_index_init();
        if (!g_ready) {
            kprintf("[SCALE-BENCH] Enterprise Arena initialization failed.\n");
            return;
        }
    }

    if (g_target.loaded &&
        (g_stats.sym_count == 0U || g_target.raw_data != g_indexed_raw_ptr)) {
        scale_build_smp_index(nullptr);
    }

    bool seeded_temp_corpus = false;
    if (g_stats.sym_count == 0U || g_stats.func_count == 0U) {
        seeded_temp_corpus = true;
        scale_index_reset();
        char syn_name[32];
        for (uint32_t i = 0; i < kSyntheticBenchSyms; ++i) {
            const uint64_t fstart = 0x04001000ULL + (uint64_t)i * 0x40ULL;
            const uint64_t fend   = fstart + 0x38ULL;
            ksnprintf(syn_name, sizeof(syn_name), "ent_bench_fn_%04u", i);
            scale_add_symbol(syn_name, fstart, 0x38ULL, kElfSttFunc, 1U, 3U);
            scale_add_function(syn_name, fstart, fend, 14U, 3U);
        }
        scale_finalize_sort();
    }

    const uint32_t sym_n  = g_stats.sym_count;
    const uint32_t func_n = g_stats.func_count;

    volatile uint64_t sink = 0ULL;
    uint64_t          total_probes = 0ULL;

    // 1. O(1) FNV-1a Open-Addressing Hash Benchmark (4,096 queries)
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    const uint64_t h_t0 = read_rdtsc_u64();
    for (uint32_t q = 0; q < kBenchQueries; ++q) {
        const uint32_t idx    = (q * 7919U + 17U) % sym_n;
        uint64_t       vaddr  = 0ULL;
        uint32_t       probes = 0U;
        if (scale_find_symbol_o1(g_syms[idx].name, &vaddr, &probes)) {
            sink ^= vaddr;
        }
        total_probes += (uint64_t)probes;
    }
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    uint64_t hash_cycles = read_rdtsc_u64() - h_t0;
    if (hash_cycles == 0ULL) {
        hash_cycles = 1ULL;
    }

    // 2. O(log N) Interval Binary Search Benchmark (4,096 queries)
    scale_func_entry_t fn_out;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    const uint64_t b_t0 = read_rdtsc_u64();
    for (uint32_t q = 0; q < kBenchQueries; ++q) {
        const uint32_t idx   = (q * 7919U + 31U) % func_n;
        const uint64_t span  = g_funcs[idx].end_addr - g_funcs[idx].start_addr;
        const uint64_t delta = (span > 4ULL) ? (span >> 1) : 0ULL;
        if (scale_function_at_ologn(g_funcs[idx].start_addr + delta, &fn_out)) {
            sink ^= fn_out.start_addr;
        }
    }
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    uint64_t bsearch_cycles = read_rdtsc_u64() - b_t0;
    if (bsearch_cycles == 0ULL) {
        bsearch_cycles = 1ULL;
    }

    // 3. Baseline O(N) Linear Symbol Scan Benchmark (4,096 queries)
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    const uint64_t l_t0 = read_rdtsc_u64();
    for (uint32_t q = 0; q < kBenchQueries; ++q) {
        const uint32_t idx   = (q * 7919U + 17U) % sym_n;
        uint64_t       vaddr = 0ULL;
        if (baseline_linear_find_symbol(g_syms[idx].name, &vaddr)) {
            sink ^= vaddr;
        }
    }
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    uint64_t linear_cycles = read_rdtsc_u64() - l_t0;
    if (linear_cycles == 0ULL) {
        linear_cycles = 1ULL;
    }

    const uint64_t hash_avg    = hash_cycles / (uint64_t)kBenchQueries;
    const uint64_t bsearch_avg = bsearch_cycles / (uint64_t)kBenchQueries;
    const uint64_t linear_avg  = linear_cycles / (uint64_t)kBenchQueries;

    const uint32_t probes_x100 =
        (uint32_t)((total_probes * 100ULL + ((uint64_t)kBenchQueries >> 1)) / (uint64_t)kBenchQueries);

    const uint64_t hash_speedup_int    = linear_cycles / hash_cycles;
    const uint64_t hash_speedup_x10    = (linear_cycles * 10ULL) / hash_cycles;
    const uint64_t bsearch_speedup_int = linear_cycles / bsearch_cycles;
    const uint64_t bsearch_speedup_x10 = (linear_cycles * 10ULL) / bsearch_cycles;

    kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                  "[SCALE-BENCH] %u-Query RDTSC Lookup Benchmark (N_sym=%u, N_func=%u%s)\n",
                  kBenchQueries, sym_n, func_n,
                  seeded_temp_corpus ? ", synthetic corpus" : "");
    kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                  "  [1] O(1) FNV-1a Open-Addr Hash : %10llu cyc total | %5llu cyc/query | avg probes=%u.%02u\n",
                  (unsigned long long)hash_cycles,
                  (unsigned long long)hash_avg,
                  probes_x100 / 100U,
                  probes_x100 % 100U);
    kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                  "  [2] O(log N) Interval B-Search : %10llu cyc total | %5llu cyc/query\n",
                  (unsigned long long)bsearch_cycles,
                  (unsigned long long)bsearch_avg);
    kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                  "  [3] O(N) Baseline Linear Scan  : %10llu cyc total | %5llu cyc/query\n",
                  (unsigned long long)linear_cycles,
                  (unsigned long long)linear_avg);
    kprintf_color(COLOR_NEON_MAGENTA, kAnsiMagenta,
                  "  => Speedup vs O(N) Linear      : O(1) Hash = %llux (%llu.%llux speedup) | O(log N) = %llux (%llu.%llux speedup) [sink=0x%llx]\n",
                  (unsigned long long)hash_speedup_int,
                  (unsigned long long)(hash_speedup_x10 / 10ULL),
                  (unsigned long long)(hash_speedup_x10 % 10ULL),
                  (unsigned long long)bsearch_speedup_int,
                  (unsigned long long)(bsearch_speedup_x10 / 10ULL),
                  (unsigned long long)(bsearch_speedup_x10 % 10ULL),
                  (unsigned long long)(sink & 0xFFFFULL));

    if (seeded_temp_corpus) {
        scale_index_reset();
    }
}

void scale_list_functions_page(int page, int page_size) {
    if (page < 0) {
        page = 0;
    }
    if (page_size <= 0) {
        page_size = 20;
    }

    if (!g_ready || g_stats.func_count == 0U) {
        kprintf("[SCALE-INDEX] Function table is empty (0 functions indexed).\n");
        return;
    }

    const uint32_t total       = g_stats.func_count;
    const uint32_t ps          = (uint32_t)page_size;
    const uint32_t total_pages = (total + ps - 1U) / ps;
    const uint32_t start_idx   = (uint32_t)page * ps;

    if (start_idx >= total) {
        kprintf("[SCALE-INDEX] Page %d out of range (total=%u functions, valid pages=0..%u).\n",
                page, total, (total_pages > 0U) ? (total_pages - 1U) : 0U);
        return;
    }

    uint32_t end_idx = start_idx + ps;
    if (end_idx > total) {
        end_idx = total;
    }

    kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                  "[SCALE-INDEX] Functions Page %d / %u  (showing %u..%u of %u):\n",
                  page, (total_pages > 0U) ? (total_pages - 1U) : 0U,
                  start_idx, end_idx - 1U, total);

    for (uint32_t idx = start_idx; idx < end_idx; ++idx) {
        const scale_func_entry_t *fn = &g_funcs[idx];
        const uint64_t            sz = (fn->end_addr > fn->start_addr)
                                           ? (fn->end_addr - fn->start_addr)
                                           : 0ULL;
        kprintf("  [%4u] 0x%08llx..0x%08llx (%5llu) %s\n",
                idx,
                (unsigned long long)fn->start_addr,
                (unsigned long long)fn->end_addr,
                (unsigned long long)sz,
                fn->name);
    }
}

EXTERN_C_END
