#include "exec_trace.h"
#include "ata_disk.h"
#include "cross_arch.h"
#include "klibc.h"
#include "memory.h"
#include "re_core.h"
#include "sandbox.h"
#include "scale_index.h"
#include "tarfs.h"

// ============================================================================
// NEXUS-RE OS v8.0 ENTERPRISE // Unified Multi-Arch Execution & Dataflow Tracer
// ============================================================================
// Freestanding Ring-0 implementation:
//   - Zero FPU/SSE/MMX, zero exceptions/RTTI, zero stdlib headers
//   - All trace buffers, virtual stack/arg RAM, BB tables & scratch formatters
//     lazily allocated in the 128 MiB Enterprise Arena (< 512B stack frames)
// ============================================================================

namespace {

constexpr uint64_t kRetSentinel     = 0xDEAD0000DEAD0000ULL;
constexpr uint64_t kVStackAllocBase = 0x7FFFC000ULL; // 16 KiB [0x7FFFC000 .. 0x80000000)
constexpr uint64_t kVStackSize      = 0x00004000ULL; // 16 KiB
constexpr uint64_t kVStackInitSp    = 0x7FFFF000ULL; // 12 KiB downward + 4 KiB upward
constexpr uint64_t kVStackLimit     = kVStackAllocBase + kVStackSize;

constexpr uint64_t kVArgBase        = 0x20000000ULL; // 4 KiB virtual argument / scratch buffer
constexpr uint64_t kVArgSize        = 0x00001000ULL;
constexpr uint64_t kVArgLimit       = kVArgBase + kVArgSize;
constexpr uint64_t kVArgProgStr     = 0x20000700ULL;
constexpr uint64_t kVArgArgvBase    = 0x20000800ULL;

constexpr uint16_t kElfEtExec       = 2U;
constexpr uint16_t kElfEtDyn        = 3U;

constexpr uint32_t kMaxBbSlots      = 1024U;
constexpr uint32_t kMaxDirtyBytes   = 2048U;
constexpr uint32_t kDefaultMaxSteps = 512U;
constexpr uint32_t kHardMaxSteps    = 65536U;

const char *const kAnsiCyan    = "\x1b[96m";
const char *const kAnsiGreen   = "\x1b[92m";
const char *const kAnsiAmber   = "\x1b[93m";
const char *const kAnsiMagenta = "\x1b[95m";
const char *const kAnsiRed     = "\x1b[91m";
const char *const kAnsiPrimary = "\x1b[37m";
const char *const kAnsiDim     = "\x1b[90m";

const char *const kX64RegNames[16] = {
    "RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI",
    "R8",  "R9",  "R10", "R11", "R12", "R13", "R14", "R15"
};

const uint8_t kX64DisplayOrder[16] = {
    0, 3, 1, 2, 6, 7, 5, 4, 8, 9, 10, 11, 12, 13, 14, 15
};

struct TraceRecMeta {
    uint8_t raw_bytes[15];
    uint8_t raw_len;
    bool    is_branch;
    bool    branch_taken;
};

struct TraceBbSlot {
    uint64_t addr;
    uint32_t hits;
    char     sym_off[40];
};

struct DirtyByteSlot {
    uint64_t addr;
    uint8_t  val;
};

struct X64MicroCpu {
    uint64_t r[16];
    uint64_t rip;
    bool     cf;
    bool     zf;
    bool     sf;
    bool     of;
    bool     pf;
};

struct A64MicroCpu {
    uint64_t x[31];
    uint64_t sp;
    uint64_t pc;
    bool     n;
    bool     z;
    bool     c;
    bool     v;
};

struct X64DecodedOp {
    bool     has_rex;
    uint8_t  rex_w;
    uint8_t  rex_r;
    uint8_t  rex_x;
    uint8_t  rex_b;
    bool     pfx_66;
    bool     pfx_67;
    bool     pfx_f2;
    bool     pfx_f3;

    bool     is_reg;
    uint8_t  mod;
    uint8_t  reg;
    uint8_t  subop;
    uint8_t  rm;
    bool     is_rip_rel;
    int32_t  rip_disp32;
    uint64_t ea;
};

// Heap-backed execution workspace (zero stack pressure!)
struct TraceWorkspace {
    uint8_t          vstack[kVStackSize];
    uint8_t          varg[kVArgSize];

    uint32_t         dirty_count;
    DirtyByteSlot    dirty[kMaxDirtyBytes];

    uint32_t         bb_count;
    TraceBbSlot      bbs[kMaxBbSlots];
    TraceBbSlot     *top_bbs[8];

    X64MicroCpu      x64_cur;
    X64MicroCpu      x64_prev;
    X64DecodedOp     x64_dec;

    A64MicroCpu      a64_cur;
    A64MicroCpu      a64_prev;

    cpu_context_t    sb_prev;
    cpu_context_t    sb_cur;
    uint64_t         sb_prev_gpr[16];
    uint64_t         sb_cur_gpr[16];

    nexus_insn_t     insn;
    exec_trace_rec_t draft;
    TraceRecMeta     draft_meta;
    uint8_t          ibuf[16];

    uint8_t          cur_mem_op;
    uint8_t          cur_mem_width;
    uint64_t         cur_mem_addr;
    uint64_t         cur_mem_val;

    // Formatting scratch buffers (keeps all print/save stack frames tiny)
    char             sym_tmp[64];
    char             hex_bytes_str[28];
    char             ascii_preview[16];
    char             pc_hex_str[24];
    char             mem_addr_str[24];
    char             mem_val_str[24];
    char             norm_path[112];
    char             disk_path[120];
    char             line_buf[384];
};

// Minimal .bss globals
exec_trace_rec_t  *g_trace_recs   = nullptr;
TraceRecMeta      *g_trace_meta   = nullptr;
TraceWorkspace    *g_ws           = nullptr;
exec_trace_stats_t g_stats;
uint32_t           g_ring_start   = 0U;
uint32_t           g_active_flags = TRACE_FLG_ALL;
bool               g_at_bb_leader = true;

// ============================================================================
// Arena Lifecycle & Low-Level String/Number Helpers
// ============================================================================

bool ensure_trace_arena() {
    if (!g_trace_recs) {
        g_trace_recs = static_cast<exec_trace_rec_t *>(
            enterprise_zalloc(sizeof(exec_trace_rec_t) * TRACE_MAX_RECORDS));
        if (!g_trace_recs) return false;
    }
    if (!g_trace_meta) {
        g_trace_meta = static_cast<TraceRecMeta *>(
            enterprise_zalloc(sizeof(TraceRecMeta) * TRACE_MAX_RECORDS));
        if (!g_trace_meta) return false;
    }
    if (!g_ws) {
        g_ws = static_cast<TraceWorkspace *>(enterprise_zalloc(sizeof(TraceWorkspace)));
        if (!g_ws) return false;
    }
    return true;
}

void copy_str_safe(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0;
    while (i + 1 < cap && src[i] != '\0') {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

bool str_icontains(const char *hay, const char *needle) {
    if (!hay || !needle) return false;
    if (needle[0] == '\0') return true;
    const size_t nlen = kstrlen(needle);
    for (size_t i = 0; hay[i] != '\0'; ++i) {
        size_t j = 0;
        while (j < nlen && hay[i + j] != '\0' &&
               ktolower(hay[i + j]) == ktolower(needle[j])) {
            ++j;
        }
        if (j == nlen) return true;
    }
    return false;
}

bool parse_numeric_arg(const char *s, uint64_t *out_val) {
    if (!s) return false;
    while (*s != '\0' && kisspace(*s)) ++s;
    if (*s == '\0') return false;

    bool neg = false;
    if (*s == '+' || *s == '-') {
        neg = (*s == '-');
        ++s;
    }
    if (*s == '\0') return false;

    const char *endp = nullptr;
    uint64_t val = 0ULL;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        if (!kisxdigit(s[2])) return false;
        val = kstrtoull(s + 2, &endp, 16);
    } else {
        if (!kisdigit(s[0])) return false;
        val = kstrtoull(s, &endp, 10);
    }
    if (!endp) return false;
    while (*endp != '\0' && kisspace(*endp)) ++endp;
    if (*endp != '\0') return false;

    *out_val = neg ? (0ULL - val) : val;
    return true;
}

bool parity8(uint8_t v) {
    v ^= (uint8_t)(v >> 4U);
    v ^= (uint8_t)(v >> 2U);
    v ^= (uint8_t)(v >> 1U);
    return (v & 1U) == 0U;
}

int64_t sign_ext64(uint64_t val, unsigned bits) {
    if (bits == 0U || bits >= 64U) return (int64_t)val;
    const uint64_t mask = (1ULL << bits) - 1ULL;
    val &= mask;
    if (val & (1ULL << (bits - 1U))) {
        val |= ~mask;
    }
    return (int64_t)val;
}

void format_sym_plus_off(uint64_t pc, char *out, size_t cap) {
    if (!out || cap == 0) return;
    uint64_t delta = 0ULL;
    if (re_symbol_at(pc, g_ws->sym_tmp, sizeof(g_ws->sym_tmp), &delta)) {
        ksnprintf(out, cap, "%s+0x%llx", g_ws->sym_tmp, (unsigned long long)delta);
        return;
    }
    if (scale_index_is_ready() &&
        scale_symbol_at_ologn(pc, g_ws->sym_tmp, sizeof(g_ws->sym_tmp), &delta)) {
        ksnprintf(out, cap, "%s+0x%llx", g_ws->sym_tmp, (unsigned long long)delta);
        return;
    }
    const re_section_t *sec = re_section_for_vaddr(pc);
    if (sec && sec->name[0] != '\0' && pc >= sec->vaddr) {
        ksnprintf(out, cap, "%s+0x%llx", sec->name, (unsigned long long)(pc - sec->vaddr));
        return;
    }
    ksnprintf(out, cap, "0x%llx", (unsigned long long)pc);
}

bool resolve_entry_target(const char *func_or_entry,
                          uint64_t *out_pc,
                          char *out_label,
                          size_t label_cap,
                          bool *out_is_default_start) {
    *out_is_default_start = false;
    const char *q = func_or_entry;
    if (q) {
        while (*q != '\0' && kisspace(*q)) ++q;
    }

    const bool empty_or_entry =
        (!q || q[0] == '\0' || kstrcasecmp(q, "entry") == 0 || kstrcasecmp(q, "_start") == 0);

    if (!empty_or_entry) {
        uint64_t sym_va = 0ULL;
        if (re_find_symbol(q, &sym_va) && sym_va != 0ULL) {
            *out_pc = sym_va;
            copy_str_safe(out_label, label_cap, q);
            return true;
        }
        if (scale_index_is_ready() && scale_find_symbol_o1(q, &sym_va, nullptr) && sym_va != 0ULL) {
            *out_pc = sym_va;
            copy_str_safe(out_label, label_cap, q);
            return true;
        }
        for (int i = 0; i < g_target.function_count; ++i) {
            if (kstrcmp(g_target.functions[i].name, q) == 0) {
                *out_pc = g_target.functions[i].start_addr;
                copy_str_safe(out_label, label_cap, q);
                return true;
            }
        }
        uint64_t raw_va = 0ULL;
        if (parse_numeric_arg(q, &raw_va) && raw_va != 0ULL) {
            if (raw_va < g_target.base_vaddr && g_target.load_bias != 0ULL) {
                raw_va += g_target.load_bias;
            }
            *out_pc = raw_va;
            format_sym_plus_off(raw_va, out_label, label_cap);
            return true;
        }
        return false;
    }

    if (q && kstrcasecmp(q, "_start") == 0) {
        uint64_t st_va = 0ULL;
        if (re_find_symbol("_start", &st_va) && st_va != 0ULL) {
            *out_pc = st_va;
            copy_str_safe(out_label, label_cap, "_start");
            *out_is_default_start = true;
            return true;
        }
    }

    // Check if g_target.entry_vaddr points to real code (not ELF header @ load_bias when e_entry == 0)
    uint8_t hdr_probe[4] = {0, 0, 0, 0};
    bool entry_is_elf_hdr = false;
    if (g_target.entry_vaddr == g_target.load_bias &&
        re_read_vmem(g_target.entry_vaddr, hdr_probe, 4)) {
        if (hdr_probe[0] == 0x7FU && hdr_probe[1] == 'E' &&
            hdr_probe[2] == 'L'   && hdr_probe[3] == 'F') {
            entry_is_elf_hdr = true;
        }
    }

    if (g_target.entry_vaddr != 0ULL && !entry_is_elf_hdr) {
        *out_pc = g_target.entry_vaddr;
        uint64_t delta = 0ULL;
        if (re_symbol_at(g_target.entry_vaddr, g_ws->sym_tmp, sizeof(g_ws->sym_tmp), &delta) &&
            delta == 0ULL) {
            copy_str_safe(out_label, label_cap, g_ws->sym_tmp);
        } else {
            copy_str_safe(out_label, label_cap, "_start");
        }
        *out_is_default_start = true;
        return true;
    }

    // ET_DYN shared object without e_entry: select first exported function symbol or analyzed function
    for (int i = 0; i < g_target.symbol_count; ++i) {
        if (g_target.symbols[i].type == 2U && g_target.symbols[i].vaddr != 0ULL) {
            *out_pc = g_target.symbols[i].vaddr;
            copy_str_safe(out_label, label_cap, g_target.symbols[i].name);
            return true;
        }
    }
    if (g_target.function_count > 0) {
        *out_pc = g_target.functions[0].start_addr;
        copy_str_safe(out_label, label_cap, g_target.functions[0].name);
        return true;
    }
    for (int i = 0; i < g_target.section_count; ++i) {
        if ((g_target.sections[i].sh_flags & 0x4ULL) && g_target.sections[i].size > 0ULL) {
            *out_pc = g_target.sections[i].vaddr;
            copy_str_safe(out_label, label_cap, g_target.sections[i].name);
            return true;
        }
    }
    return false;
}

// ============================================================================
// Virtual Memory Subsystem for Micro-Emulators (x86_64 & ARM64)
// ============================================================================

bool vmem_read8(uint64_t addr, uint8_t *out) {
    if (addr >= kVStackAllocBase && addr < kVStackLimit) {
        *out = g_ws->vstack[addr - kVStackAllocBase];
        return true;
    }
    if (addr >= kVArgBase && addr < kVArgLimit) {
        *out = g_ws->varg[addr - kVArgBase];
        return true;
    }
    for (uint32_t i = g_ws->dirty_count; i > 0U; --i) {
        if (g_ws->dirty[i - 1U].addr == addr) {
            *out = g_ws->dirty[i - 1U].val;
            return true;
        }
    }
    if (re_read_vmem(addr, out, 1)) {
        return true;
    }
    if (addr >= NEXUS_SANDBOX_BASE && addr < NEXUS_SANDBOX_BASE + NEXUS_SANDBOX_SIZE) {
        *out = *(const volatile uint8_t *)(uintptr_t)addr;
        return true;
    }
    return false;
}

bool vmem_write8(uint64_t addr, uint8_t val) {
    if (addr >= kVStackAllocBase && addr < kVStackLimit) {
        g_ws->vstack[addr - kVStackAllocBase] = val;
        return true;
    }
    if (addr >= kVArgBase && addr < kVArgLimit) {
        g_ws->varg[addr - kVArgBase] = val;
        return true;
    }
    if ((addr >= g_target.base_vaddr && addr < g_target.end_vaddr + 0x10000ULL) ||
        (addr >= NEXUS_SANDBOX_BASE && addr < NEXUS_SANDBOX_BASE + NEXUS_SANDBOX_SIZE)) {
        for (uint32_t i = 0; i < g_ws->dirty_count; ++i) {
            if (g_ws->dirty[i].addr == addr) {
                g_ws->dirty[i].val = val;
                return true;
            }
        }
        if (g_ws->dirty_count < kMaxDirtyBytes) {
            g_ws->dirty[g_ws->dirty_count].addr = addr;
            g_ws->dirty[g_ws->dirty_count].val  = val;
            g_ws->dirty_count++;
            return true;
        }
    }
    return false;
}

bool vmem_read_n(uint64_t addr, unsigned width, uint64_t *out_val) {
    uint64_t acc = 0ULL;
    for (unsigned i = 0; i < width; ++i) {
        uint8_t b = 0;
        if (!vmem_read8(addr + i, &b)) return false;
        acc |= ((uint64_t)b << (i * 8U));
    }
    *out_val = acc;
    return true;
}

bool vmem_write_n(uint64_t addr, unsigned width, uint64_t val) {
    for (unsigned i = 0; i < width; ++i) {
        if (!vmem_write8(addr + i, (uint8_t)((val >> (i * 8U)) & 0xFFULL))) {
            return false;
        }
    }
    return true;
}

size_t vmem_fetch_insn(uint64_t pc, uint8_t *out_buf, size_t max_len) {
    size_t got = 0;
    for (size_t i = 0; i < max_len; ++i) {
        if (!vmem_read8(pc + i, &out_buf[i])) break;
        ++got;
    }
    return got;
}

void note_mem_read(uint64_t addr, uint8_t width, uint64_t val) {
    g_ws->cur_mem_op    = TRACE_MEM_READ;
    g_ws->cur_mem_width = width;
    g_ws->cur_mem_addr  = addr;
    g_ws->cur_mem_val   = val;
}

void note_mem_write(uint64_t addr, uint8_t width, uint64_t val) {
    g_ws->cur_mem_op    = TRACE_MEM_WRITE;
    g_ws->cur_mem_width = width;
    g_ws->cur_mem_addr  = addr;
    g_ws->cur_mem_val   = val;
}

bool traced_vread(uint64_t addr, uint8_t width, uint64_t *out_val) {
    if (!vmem_read_n(addr, width, out_val)) return false;
    note_mem_read(addr, width, *out_val);
    return true;
}

bool traced_vwrite(uint64_t addr, uint8_t width, uint64_t val) {
    const uint64_t mask = (width >= 8U) ? ~0ULL : ((1ULL << (width * 8U)) - 1ULL);
    const uint64_t mval = val & mask;
    if (!vmem_write_n(addr, width, mval)) return false;
    note_mem_write(addr, width, mval);
    return true;
}

bool is_mapped_code_addr(uint64_t va) {
    if (va == 0ULL || va == kRetSentinel) return false;
    const re_section_t *sec = re_section_for_vaddr(va);
    if (sec) {
        if (kstrcmp(sec->name, ".plt") == 0) {
            // Check ifva is the .plt[0] dynamic resolver stub (which jumps to GOT[2] == 0)
            if (va == sec->vaddr) return false;
        }
        return (sec->sh_flags & 0x4ULL) != 0ULL;
    }
    for (int i = 0; i < g_target.segment_count; ++i) {
        const re_segment_t &seg = g_target.segments[i];
        if ((seg.p_flags & 0x1U) && va >= seg.vaddr && va < seg.vaddr + seg.memsz) {
            return true;
        }
    }
    return false;
}

// ============================================================================
// Ring Buffer Record Emitter & Basic-Block Hit Tracker
// ============================================================================

void record_bb_visit(uint64_t pc, const char *sym_off) {
    for (uint32_t i = 0; i < g_ws->bb_count; ++i) {
        if (g_ws->bbs[i].addr == pc) {
            g_ws->bbs[i].hits++;
            return;
        }
    }
    g_stats.unique_bbs++;
    if (g_ws->bb_count < kMaxBbSlots) {
        TraceBbSlot &slot = g_ws->bbs[g_ws->bb_count++];
        slot.addr = pc;
        slot.hits = 1U;
        copy_str_safe(slot.sym_off, sizeof(slot.sym_off), sym_off);
    }
}

void push_trace_record(const exec_trace_rec_t &rec, const TraceRecMeta &meta) {
    if (g_ws->cur_mem_op == TRACE_MEM_READ) {
        g_stats.mem_reads++;
    } else if (g_ws->cur_mem_op == TRACE_MEM_WRITE) {
        g_stats.mem_writes++;
    }
    if (meta.branch_taken) {
        g_stats.branches_taken++;
    }

    // Respect recording flags filter if caller asked for subset (default TRACE_FLG_ALL records all)
    bool keep = false;
    if (g_active_flags & TRACE_FLG_CODE) keep = true;
    if ((g_active_flags & TRACE_FLG_MEM) && rec.mem_op != TRACE_MEM_NONE) keep = true;
    if ((g_active_flags & TRACE_FLG_BRANCH) && meta.is_branch) keep = true;
    if (!keep) return;

    uint32_t write_slot = 0U;
    if (g_stats.steps_recorded < TRACE_MAX_RECORDS) {
        write_slot = (g_ring_start + g_stats.steps_recorded) % TRACE_MAX_RECORDS;
        g_stats.steps_recorded++;
    } else {
        write_slot   = g_ring_start;
        g_ring_start = (g_ring_start + 1U) % TRACE_MAX_RECORDS;
    }

    g_trace_recs[write_slot] = rec;
    g_trace_meta[write_slot] = meta;
}

void format_x64_reg_delta(const uint64_t prev_r[16],
                          const uint64_t cur_r[16],
                          bool flags_changed,
                          bool zf, bool cf, bool sf,
                          char *out, size_t cap) {
    out[0] = '\0';
    size_t len = 0;
    for (unsigned k = 0; k < 16U; ++k) {
        const uint8_t idx = kX64DisplayOrder[k];
        if (prev_r[idx] != cur_r[idx]) {
            const int n = ksnprintf(out + len, cap - len,
                                    "%s%s: 0x%llx -> 0x%llx",
                                    (len > 0) ? ", " : "",
                                    kX64RegNames[idx],
                                    (unsigned long long)prev_r[idx],
                                    (unsigned long long)cur_r[idx]);
            if (n > 0) {
                len += (size_t)n;
                if (len + 4 >= cap) break;
            }
        }
    }
    if (len == 0 && flags_changed) {
        ksnprintf(out, cap, "RFLAGS: ZF=%u CF=%u SF=%u",
                  zf ? 1U : 0U, cf ? 1U : 0U, sf ? 1U : 0U);
    }
}

void format_a64_reg_delta(const A64MicroCpu &prev,
                          const A64MicroCpu &cur,
                          char *out, size_t cap) {
    out[0] = '\0';
    size_t len = 0;
    for (unsigned r = 0; r < 31U; ++r) {
        if (prev.x[r] != cur.x[r]) {
            const int n = ksnprintf(out + len, cap - len,
                                    "%sX%u: 0x%llx -> 0x%llx",
                                    (len > 0) ? ", " : "",
                                    r,
                                    (unsigned long long)prev.x[r],
                                    (unsigned long long)cur.x[r]);
            if (n > 0) {
                len += (size_t)n;
                if (len + 4 >= cap) break;
            }
        }
    }
    if (prev.sp != cur.sp && len + 8 < cap) {
        const int n = ksnprintf(out + len, cap - len,
                                "%sSP: 0x%llx -> 0x%llx",
                                (len > 0) ? ", " : "",
                                (unsigned long long)prev.sp,
                                (unsigned long long)cur.sp);
        if (n > 0) len += (size_t)n;
    }
    if (len == 0 && (prev.n != cur.n || prev.z != cur.z || prev.c != cur.c || prev.v != cur.v)) {
        ksnprintf(out, cap, "NZCV: N=%u Z=%u C=%u V=%u",
                  cur.n ? 1U : 0U, cur.z ? 1U : 0U, cur.c ? 1U : 0U, cur.v ? 1U : 0U);
    }
}

// ============================================================================
// Mode (a) & Shared x86_64 Decoder / Micro-Emulator Helpers
// ============================================================================

uint64_t x64_read_reg(const uint64_t r[16], uint8_t idx, uint8_t width, bool has_rex) {
    idx &= 15U;
    if (width == 8U) return r[idx];
    if (width == 4U) return (uint64_t)(uint32_t)r[idx];
    if (width == 2U) return r[idx] & 0xFFFFULL;
    if (has_rex || idx < 4U) {
        return r[idx] & 0xFFULL;
    }
    return (r[idx - 4U] >> 8U) & 0xFFULL;
}

void x64_write_reg(uint64_t r[16], uint8_t idx, uint8_t width, bool has_rex, uint64_t val) {
    idx &= 15U;
    if (width == 8U) {
        r[idx] = val;
    } else if (width == 4U) {
        r[idx] = (uint64_t)(uint32_t)val; // 32-bit write zero-extends upper 32 bits
    } else if (width == 2U) {
        r[idx] = (r[idx] & ~0xFFFFULL) | (val & 0xFFFFULL);
    } else {
        if (has_rex || idx < 4U) {
            r[idx] = (r[idx] & ~0xFFULL) | (val & 0xFFULL);
        } else {
            r[idx - 4U] = (r[idx - 4U] & ~0xFF00ULL) | ((val & 0xFFULL) << 8U);
        }
    }
}

bool x64_eval_cc(const X64MicroCpu &cpu, uint8_t cc) {
    switch (cc & 0xFU) {
        case 0x0U: return cpu.of;
        case 0x1U: return !cpu.of;
        case 0x2U: return cpu.cf;
        case 0x3U: return !cpu.cf;
        case 0x4U: return cpu.zf;
        case 0x5U: return !cpu.zf;
        case 0x6U: return cpu.cf || cpu.zf;
        case 0x7U: return !cpu.cf && !cpu.zf;
        case 0x8U: return cpu.sf;
        case 0x9U: return !cpu.sf;
        case 0xAU: return cpu.pf;
        case 0xBU: return !cpu.pf;
        case 0xCU: return cpu.sf != cpu.of;
        case 0xDU: return cpu.sf == cpu.of;
        case 0xEU: return cpu.zf || (cpu.sf != cpu.of);
        default:   return !cpu.zf && (cpu.sf == cpu.of);
    }
}

uint64_t x64_alu_op(X64MicroCpu &cpu, uint8_t op, uint8_t width, uint64_t a, uint64_t b) {
    const unsigned bits     = (unsigned)width * 8U;
    const uint64_t mask     = (bits >= 64U) ? ~0ULL : ((1ULL << bits) - 1ULL);
    const uint64_t sign_bit = 1ULL << (bits - 1U);
    const uint64_t ma       = a & mask;
    const uint64_t mb       = b & mask;
    const uint64_t cin      = cpu.cf ? 1ULL : 0ULL;
    uint64_t res = 0ULL;

    switch (op & 7U) {
        case 0U: // ADD
            res    = (ma + mb) & mask;
            cpu.cf = (res < ma);
            cpu.of = (((~(ma ^ mb)) & (ma ^ res)) & sign_bit) != 0ULL;
            break;
        case 1U: // OR
            res    = (ma | mb) & mask;
            cpu.cf = false;
            cpu.of = false;
            break;
        case 2U: { // ADC
            const unsigned __int128 full = (unsigned __int128)ma + (unsigned __int128)mb + cin;
            res    = (uint64_t)full & mask;
            cpu.cf = (full >> bits) != 0U;
            cpu.of = (((~(ma ^ mb)) & (ma ^ res)) & sign_bit) != 0ULL;
            break;
        }
        case 3U: { // SBB
            const unsigned __int128 subtrahend = (unsigned __int128)mb + cin;
            res    = (ma - (uint64_t)subtrahend) & mask;
            cpu.cf = (unsigned __int128)ma < subtrahend;
            cpu.of = (((ma ^ mb) & (ma ^ res)) & sign_bit) != 0ULL;
            break;
        }
        case 4U: // AND
            res    = (ma & mb) & mask;
            cpu.cf = false;
            cpu.of = false;
            break;
        case 5U: // SUB
        case 7U: // CMP
            res    = (ma - mb) & mask;
            cpu.cf = (ma < mb);
            cpu.of = (((ma ^ mb) & (ma ^ res)) & sign_bit) != 0ULL;
            break;
        case 6U: // XOR
        default:
            res    = (ma ^ mb) & mask;
            cpu.cf = false;
            cpu.of = false;
            break;
    }

    cpu.zf = (res == 0ULL);
    cpu.sf = (res & sign_bit) != 0ULL;
    cpu.pf = parity8((uint8_t)res);
    return res;
}

uint64_t x64_shift_op(X64MicroCpu &cpu, uint8_t subop, uint8_t width, uint64_t val, uint8_t count) {
    const unsigned bits     = (unsigned)width * 8U;
    const uint64_t mask     = (bits >= 64U) ? ~0ULL : ((1ULL << bits) - 1ULL);
    const uint64_t sign_bit = 1ULL << (bits - 1U);
    const uint8_t  cnt_mask = (width == 8U) ? 63U : 31U;
    const uint8_t  amt      = count & cnt_mask;
    uint64_t v = val & mask;
    if (amt == 0U) return v;

    uint64_t res = v;
    switch (subop & 7U) {
        case 0U: { // ROL
            const unsigned r = amt % bits;
            if (r != 0U) {
                res = ((v << r) | (v >> (bits - r))) & mask;
                cpu.cf = (res & 1ULL) != 0ULL;
                if (amt == 1U) cpu.of = (((res & sign_bit) != 0ULL) ^ cpu.cf);
            }
            return res;
        }
        case 1U: { // ROR
            const unsigned r = amt % bits;
            if (r != 0U) {
                res = ((v >> r) | (v << (bits - r))) & mask;
                cpu.cf = (res & sign_bit) != 0ULL;
                if (amt == 1U) {
                    const bool b_msb  = (res & sign_bit) != 0ULL;
                    const bool b_next = (res & (sign_bit >> 1U)) != 0ULL;
                    cpu.of = (b_msb != b_next);
                }
            }
            return res;
        }
        case 4U:
        case 6U: // SHL / SAL
            cpu.cf = ((v >> (bits - amt)) & 1ULL) != 0ULL;
            res    = (v << amt) & mask;
            if (amt == 1U) cpu.of = (((res & sign_bit) != 0ULL) ^ cpu.cf);
            break;
        case 5U: // SHR
            cpu.cf = ((v >> (amt - 1U)) & 1ULL) != 0ULL;
            res    = (v >> amt) & mask;
            if (amt == 1U) cpu.of = (v & sign_bit) != 0ULL;
            break;
        case 7U: { // SAR
            cpu.cf = ((v >> (amt - 1U)) & 1ULL) != 0ULL;
            const int64_t sv = sign_ext64(v, bits);
            res = (uint64_t)(sv >> amt) & mask;
            if (amt == 1U) cpu.of = false;
            break;
        }
        default:
            return v;
    }

    cpu.zf = (res == 0ULL);
    cpu.sf = (res & sign_bit) != 0ULL;
    cpu.pf = parity8((uint8_t)res);
    return res;
}

bool x64_parse_prefixes(const uint8_t *b, size_t avail, size_t *out_pos, X64DecodedOp *dec) {
    kmemset(dec, 0, sizeof(*dec));
    size_t p = 0;
    while (p < avail) {
        const uint8_t c = b[p];
        if (c == 0x66U)      { dec->pfx_66 = true; ++p; }
        else if (c == 0x67U) { dec->pfx_67 = true; ++p; }
        else if (c == 0xF2U) { dec->pfx_f2 = true; ++p; }
        else if (c == 0xF3U) { dec->pfx_f3 = true; ++p; }
        else if (c == 0xF0U || c == 0x26U || c == 0x2EU ||
                 c == 0x36U || c == 0x3EU || c == 0x64U || c == 0x65U) {
            ++p;
        } else if ((c & 0xF0U) == 0x40U) {
            dec->has_rex = true;
            dec->rex_w   = (c >> 3U) & 1U;
            dec->rex_r   = (c >> 2U) & 1U;
            dec->rex_x   = (c >> 1U) & 1U;
            dec->rex_b   = c & 1U;
            ++p;
        } else {
            break;
        }
    }
    *out_pos = p;
    return p < avail;
}

bool x64_decode_modrm(const uint8_t *b, size_t avail, size_t *io_pos,
                      const uint64_t r[16], uint64_t next_rip_hint,
                      X64DecodedOp *dec) {
    size_t p = *io_pos;
    if (p >= avail) return false;

    const uint8_t modrm  = b[p++];
    const uint8_t mod    = (modrm >> 6U) & 3U;
    const uint8_t rm_low = modrm & 7U;

    dec->mod        = mod;
    dec->subop      = (modrm >> 3U) & 7U;
    dec->reg        = (uint8_t)(dec->subop | (dec->rex_r << 3U));
    dec->rm         = (uint8_t)(rm_low | (dec->rex_b << 3U));
    dec->is_reg     = (mod == 3U);
    dec->is_rip_rel = false;
    dec->rip_disp32 = 0;
    dec->ea         = 0ULL;

    if (mod == 3U) {
        *io_pos = p;
        return true;
    }

    if (rm_low == 4U) {
        if (p >= avail) return false;
        const uint8_t sib      = b[p++];
        const uint8_t scale_sh = (sib >> 6U) & 3U;
        const uint8_t idx_low  = (sib >> 3U) & 7U;
        const uint8_t base_low = sib & 7U;
        const uint8_t idx_reg  = (uint8_t)(idx_low | (dec->rex_x << 3U));
        const uint8_t base_reg = (uint8_t)(base_low | (dec->rex_b << 3U));

        uint64_t idx_val = 0ULL;
        if (idx_reg != 4U) {
            idx_val = r[idx_reg] << scale_sh;
        }

        uint64_t base_val = 0ULL;
        int64_t  disp     = 0LL;
        if (mod == 0U && base_low == 5U) {
            if (p + 4U > avail) return false;
            const int32_t d32 = (int32_t)((uint32_t)b[p] | ((uint32_t)b[p + 1] << 8U) |
                                          ((uint32_t)b[p + 2] << 16U) | ((uint32_t)b[p + 3] << 24U));
            p += 4U;
            disp = (int64_t)d32;
        } else {
            base_val = r[base_reg];
            if (mod == 1U) {
                if (p >= avail) return false;
                disp = (int64_t)(int8_t)b[p++];
            } else if (mod == 2U) {
                if (p + 4U > avail) return false;
                const int32_t d32 = (int32_t)((uint32_t)b[p] | ((uint32_t)b[p + 1] << 8U) |
                                              ((uint32_t)b[p + 2] << 16U) | ((uint32_t)b[p + 3] << 24U));
                p += 4U;
                disp = (int64_t)d32;
            }
        }
        dec->ea = base_val + idx_val + (uint64_t)disp;
    } else if (mod == 0U && rm_low == 5U) {
        if (p + 4U > avail) return false;
        const int32_t d32 = (int32_t)((uint32_t)b[p] | ((uint32_t)b[p + 1] << 8U) |
                                      ((uint32_t)b[p + 2] << 16U) | ((uint32_t)b[p + 3] << 24U));
        p += 4U;
        dec->is_rip_rel = true;
        dec->rip_disp32 = d32;
        dec->ea         = (uint64_t)((int64_t)next_rip_hint + (int64_t)d32);
    } else {
        const uint64_t base_val = r[dec->rm];
        int64_t disp = 0LL;
        if (mod == 1U) {
            if (p >= avail) return false;
            disp = (int64_t)(int8_t)b[p++];
        } else if (mod == 2U) {
            if (p + 4U > avail) return false;
            const int32_t d32 = (int32_t)((uint32_t)b[p] | ((uint32_t)b[p + 1] << 8U) |
                                          ((uint32_t)b[p + 2] << 16U) | ((uint32_t)b[p + 3] << 24U));
            p += 4U;
            disp = (int64_t)d32;
        }
        dec->ea = base_val + (uint64_t)disp;
    }

    if (dec->pfx_67) {
        dec->ea &= 0xFFFFFFFFULL;
    }
    *io_pos = p;
    return true;
}

uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8U) |
           ((uint32_t)p[2] << 16U) | ((uint32_t)p[3] << 24U);
}

uint64_t read_le64(const uint8_t *p) {
    return (uint64_t)read_le32(p) | ((uint64_t)read_le32(p + 4) << 32U);
}

uint8_t x64_op_width(const X64DecodedOp &dec) {
    if (dec.rex_w) return 8U;
    if (dec.pfx_66) return 2U;
    return 4U;
}

// Execute 1 x86_64 instruction in g_ws->x64_cur. Returns false when execution should halt.
bool x64_step_one(bool *out_clean_stop) {
    *out_clean_stop = false;
    X64MicroCpu &cpu = g_ws->x64_cur;
    const uint64_t pc = cpu.rip;

    if (pc == kRetSentinel || pc == 0ULL) {
        *out_clean_stop = true;
        return false;
    }

    const size_t avail = vmem_fetch_insn(pc, g_ws->ibuf, 15U);
    if (avail == 0U) return false;

    const int dis_len = re_disasm_buffer(g_ws->ibuf, avail, pc, &g_ws->insn);
    const uint64_t dis_next_rip = pc + (uint64_t)((dis_len > 0) ? dis_len : 1);

    // ENDBR64: F3 0F 1E FA
    if (avail >= 4U && g_ws->ibuf[0] == 0xF3U && g_ws->ibuf[1] == 0x0FU &&
        g_ws->ibuf[2] == 0x1EU && g_ws->ibuf[3] == 0xFAU) {
        cpu.rip = pc + 4ULL;
        return true;
    }

    X64DecodedOp &dec = g_ws->x64_dec;
    size_t p = 0U;
    if (!x64_parse_prefixes(g_ws->ibuf, avail, &p, &dec) || p >= avail) {
        return false;
    }

    const uint8_t op = g_ws->ibuf[p++];
    const uint8_t w  = x64_op_width(dec);

    // Single-byte NOP (0x90) or XCHG EAX/RAX, r
    if (op == 0x90U && dec.rex_b == 0U) {
        cpu.rip = pc + p;
        return true;
    }
    if (op >= 0x90U && op <= 0x97U) {
        const uint8_t reg = (uint8_t)((op - 0x90U) | (dec.rex_b << 3U));
        const uint64_t a  = x64_read_reg(cpu.r, 0U, w, dec.has_rex);
        const uint64_t b  = x64_read_reg(cpu.r, reg, w, dec.has_rex);
        x64_write_reg(cpu.r, 0U, w, dec.has_rex, b);
        x64_write_reg(cpu.r, reg, w, dec.has_rex, a);
        cpu.rip = pc + p;
        return true;
    }

    // PUSH r64 (50..57) / POP r64 (58..5F)
    if (op >= 0x50U && op <= 0x57U) {
        const uint8_t reg = (uint8_t)((op - 0x50U) | (dec.rex_b << 3U));
        const uint64_t val = cpu.r[reg];
        cpu.r[4] -= 8ULL;
        if (!traced_vwrite(cpu.r[4], 8U, val)) return false;
        cpu.rip = pc + p;
        return true;
    }
    if (op >= 0x58U && op <= 0x5FU) {
        const uint8_t reg = (uint8_t)((op - 0x58U) | (dec.rex_b << 3U));
        uint64_t val = 0ULL;
        if (!traced_vread(cpu.r[4], 8U, &val)) return false;
        cpu.r[4] += 8ULL;
        cpu.r[reg] = val;
        cpu.rip = pc + p;
        return true;
    }

    // PUSH imm8 (6A) / PUSH imm32 (68)
    if (op == 0x6AU || op == 0x68U) {
        int64_t imm = 0;
        if (op == 0x6AU) {
            if (p >= avail) return false;
            imm = (int64_t)(int8_t)g_ws->ibuf[p++];
        } else {
            if (p + 4U > avail) return false;
            imm = (int64_t)(int32_t)read_le32(&g_ws->ibuf[p]);
            p += 4U;
        }
        cpu.r[4] -= 8ULL;
        if (!traced_vwrite(cpu.r[4], 8U, (uint64_t)imm)) return false;
        cpu.rip = pc + p;
        return true;
    }

    // LEAVE (C9) / RET (C3) / RET imm16 (C2)
    if (op == 0xC9U) {
        cpu.r[4] = cpu.r[5];
        uint64_t saved_rbp = 0ULL;
        if (!traced_vread(cpu.r[4], 8U, &saved_rbp)) return false;
        cpu.r[4] += 8ULL;
        cpu.r[5] = saved_rbp;
        cpu.rip  = pc + p;
        return true;
    }
    if (op == 0xC3U || op == 0xC2U) {
        uint16_t pop_extra = 0U;
        if (op == 0xC2U) {
            if (p + 2U > avail) return false;
            pop_extra = (uint16_t)g_ws->ibuf[p] | ((uint16_t)g_ws->ibuf[p + 1] << 8U);
            p += 2U;
        }
        uint64_t ret_rip = 0ULL;
        if (!traced_vread(cpu.r[4], 8U, &ret_rip)) return false;
        cpu.r[4] += 8ULL + (uint64_t)pop_extra;
        cpu.rip = ret_rip;
        if (ret_rip == kRetSentinel || ret_rip == 0ULL) {
            *out_clean_stop = true;
        }
        return true;
    }

    // MOV r8, imm8 (B0..B7) / MOV r16/32/64, imm16/32/64 (B8..BF)
    if (op >= 0xB0U && op <= 0xB7U) {
        if (p >= avail) return false;
        const uint8_t reg = (uint8_t)((op - 0xB0U) | (dec.rex_b << 3U));
        x64_write_reg(cpu.r, reg, 1U, dec.has_rex, g_ws->ibuf[p++]);
        cpu.rip = pc + p;
        return true;
    }
    if (op >= 0xB8U && op <= 0xBFU) {
        const uint8_t reg = (uint8_t)((op - 0xB8U) | (dec.rex_b << 3U));
        if (dec.rex_w) {
            if (p + 8U > avail) return false;
            cpu.r[reg] = read_le64(&g_ws->ibuf[p]);
            p += 8U;
        } else if (dec.pfx_66) {
            if (p + 2U > avail) return false;
            const uint16_t imm16 = (uint16_t)g_ws->ibuf[p] | ((uint16_t)g_ws->ibuf[p + 1] << 8U);
            x64_write_reg(cpu.r, reg, 2U, dec.has_rex, imm16);
            p += 2U;
        } else {
            if (p + 4U > avail) return false;
            cpu.r[reg] = (uint64_t)read_le32(&g_ws->ibuf[p]);
            p += 4U;
        }
        cpu.rip = pc + p;
        return true;
    }

    // Direct Jumps & Calls: EB rel8, E9 rel32, E8 rel32, 70..7F Jcc rel8
    if (op == 0xEBU) {
        if (p >= avail) return false;
        const int64_t rel = (int64_t)(int8_t)g_ws->ibuf[p++];
        cpu.rip = (uint64_t)((int64_t)(pc + p) + rel);
        return true;
    }
    if (op == 0xE9U) {
        if (p + 4U > avail) return false;
        const int64_t rel = (int64_t)(int32_t)read_le32(&g_ws->ibuf[p]);
        p += 4U;
        cpu.rip = (uint64_t)((int64_t)(pc + p) + rel);
        return true;
    }
    if (op == 0xE8U) {
        if (p + 4U > avail) return false;
        const int64_t rel = (int64_t)(int32_t)read_le32(&g_ws->ibuf[p]);
        p += 4U;
        const uint64_t ret_addr = pc + p;
        const uint64_t target   = (uint64_t)((int64_t)ret_addr + rel);
        if (!is_mapped_code_addr(target)) {
            // Unresolved external call stub: return 0 cleanly without crashing
            cpu.r[0] = 0ULL;
            cpu.rip  = ret_addr;
            return true;
        }
        cpu.r[4] -= 8ULL;
        if (!traced_vwrite(cpu.r[4], 8U, ret_addr)) return false;
        cpu.rip = target;
        return true;
    }
    if (op >= 0x70U && op <= 0x7FU) {
        if (p >= avail) return false;
        const int64_t rel = (int64_t)(int8_t)g_ws->ibuf[p++];
        const uint64_t next_rip = pc + p;
        cpu.rip = x64_eval_cc(cpu, op - 0x70U)
                  ? (uint64_t)((int64_t)next_rip + rel)
                  : next_rip;
        return true;
    }

    // CBW/CWDE/CDQE (98) and CWD/CDQ/CQO (99)
    if (op == 0x98U) {
        if (dec.rex_w)      cpu.r[0] = (uint64_t)(int64_t)(int32_t)cpu.r[0];
        else if (dec.pfx_66) x64_write_reg(cpu.r, 0U, 2U, dec.has_rex, (uint16_t)(int16_t)(int8_t)cpu.r[0]);
        else                cpu.r[0] = (uint64_t)(uint32_t)(int32_t)(int16_t)cpu.r[0];
        cpu.rip = pc + p;
        return true;
    }
    if (op == 0x99U) {
        if (dec.rex_w) {
            cpu.r[2] = ((int64_t)cpu.r[0] < 0) ? ~0ULL : 0ULL;
        } else if (dec.pfx_66) {
            x64_write_reg(cpu.r, 2U, 2U, dec.has_rex, ((int16_t)cpu.r[0] < 0) ? 0xFFFFU : 0U);
        } else {
            cpu.r[2] = ((int32_t)cpu.r[0] < 0) ? 0xFFFFFFFFULL : 0ULL;
        }
        cpu.rip = pc + p;
        return true;
    }

    // INT 0x80 (CD 80)
    if (op == 0xCDU) {
        if (p >= avail) return false;
        const uint8_t vec = g_ws->ibuf[p++];
        if (vec == 0x80U) {
            const uint64_t sysno = cpu.r[0];
            if (sysno == 60ULL || sysno == 231ULL) {
                cpu.r[0]        = cpu.r[7];
                cpu.rip         = pc + p;
                *out_clean_stop = true;
                return true;
            }
            if (sysno == 1ULL) {
                cpu.r[0] = cpu.r[2];
            } else if (sysno == 0ULL) {
                const size_t max_n = (cpu.r[2] > 256ULL) ? 256U : (size_t)cpu.r[2];
                size_t copied = 0;
                for (; copied < max_n; ++copied) {
                    const uint8_t ch = g_ws->varg[copied];
                    if (ch == 0U) break;
                    vmem_write8(cpu.r[6] + copied, ch);
                }
                cpu.r[0] = (uint64_t)copied;
            } else {
                cpu.r[0] = 0ULL;
            }
            cpu.rip = pc + p;
            return true;
        }
        return false;
    }

    // Standard ALU opcodes 0x00..0x3D (ADD, OR, ADC, SBB, AND, SUB, XOR, CMP)
    if (op <= 0x3DU && ((op & 7U) <= 5U)) {
        const uint8_t alu_kind = (op >> 3U) & 7U;
        const uint8_t mode     = op & 7U;

        if (mode == 4U) { // op AL, imm8
            if (p >= avail) return false;
            const uint8_t imm8 = g_ws->ibuf[p++];
            const uint64_t lhs = x64_read_reg(cpu.r, 0U, 1U, dec.has_rex);
            const uint64_t res = x64_alu_op(cpu, alu_kind, 1U, lhs, imm8);
            if (alu_kind != 7U) x64_write_reg(cpu.r, 0U, 1U, dec.has_rex, res);
            cpu.rip = pc + p;
            return true;
        }
        if (mode == 5U) { // op AX/EAX/RAX, imm16/32
            int64_t imm = 0;
            if (w == 2U) {
                if (p + 2U > avail) return false;
                imm = (int64_t)(int16_t)((uint16_t)g_ws->ibuf[p] | ((uint16_t)g_ws->ibuf[p + 1] << 8U));
                p += 2U;
            } else {
                if (p + 4U > avail) return false;
                imm = (int64_t)(int32_t)read_le32(&g_ws->ibuf[p]);
                p += 4U;
            }
            const uint64_t lhs = x64_read_reg(cpu.r, 0U, w, dec.has_rex);
            const uint64_t res = x64_alu_op(cpu, alu_kind, w, lhs, (uint64_t)imm);
            if (alu_kind != 7U) x64_write_reg(cpu.r, 0U, w, dec.has_rex, res);
            cpu.rip = pc + p;
            return true;
        }

        const uint8_t cur_w = ((mode & 1U) == 0U) ? 1U : w;
        if (!x64_decode_modrm(g_ws->ibuf, avail, &p, cpu.r, dis_next_rip, &dec)) return false;
        if (dec.is_rip_rel) dec.ea = (uint64_t)((int64_t)(pc + p) + (int64_t)dec.rip_disp32);

        if (mode <= 1U) { // op r/m, r
            const uint64_t rhs = x64_read_reg(cpu.r, dec.reg, cur_w, dec.has_rex);
            uint64_t lhs = 0ULL;
            if (dec.is_reg) {
                lhs = x64_read_reg(cpu.r, dec.rm, cur_w, dec.has_rex);
            } else if (!traced_vread(dec.ea, cur_w, &lhs)) {
                return false;
            }
            const uint64_t res = x64_alu_op(cpu, alu_kind, cur_w, lhs, rhs);
            if (alu_kind != 7U) {
                if (dec.is_reg) x64_write_reg(cpu.r, dec.rm, cur_w, dec.has_rex, res);
                else if (!traced_vwrite(dec.ea, cur_w, res)) return false;
            }
        } else { // op r, r/m
            const uint64_t lhs = x64_read_reg(cpu.r, dec.reg, cur_w, dec.has_rex);
            uint64_t rhs = 0ULL;
            if (dec.is_reg) {
                rhs = x64_read_reg(cpu.r, dec.rm, cur_w, dec.has_rex);
            } else if (!traced_vread(dec.ea, cur_w, &rhs)) {
                return false;
            }
            const uint64_t res = x64_alu_op(cpu, alu_kind, cur_w, lhs, rhs);
            if (alu_kind != 7U) {
                x64_write_reg(cpu.r, dec.reg, cur_w, dec.has_rex, res);
            }
        }
        cpu.rip = pc + p;
        return true;
    }

    // Immediate ALU Group 1: 80 (r/m8, imm8), 81 (r/m, imm16/32), 83 (r/m, sign_ext(imm8))
    if (op == 0x80U || op == 0x81U || op == 0x83U) {
        const uint8_t cur_w = (op == 0x80U) ? 1U : w;
        if (!x64_decode_modrm(g_ws->ibuf, avail, &p, cpu.r, dis_next_rip, &dec)) return false;

        int64_t imm = 0;
        if (op == 0x80U || op == 0x83U) {
            if (p >= avail) return false;
            imm = (op == 0x83U) ? (int64_t)(int8_t)g_ws->ibuf[p++] : (int64_t)g_ws->ibuf[p++];
        } else if (cur_w == 2U) {
            if (p + 2U > avail) return false;
            imm = (int64_t)(int16_t)((uint16_t)g_ws->ibuf[p] | ((uint16_t)g_ws->ibuf[p + 1] << 8U));
            p += 2U;
        } else {
            if (p + 4U > avail) return false;
            imm = (int64_t)(int32_t)read_le32(&g_ws->ibuf[p]);
            p += 4U;
        }
        if (dec.is_rip_rel) dec.ea = (uint64_t)((int64_t)(pc + p) + (int64_t)dec.rip_disp32);

        uint64_t lhs = 0ULL;
        if (dec.is_reg) lhs = x64_read_reg(cpu.r, dec.rm, cur_w, dec.has_rex);
        else if (!traced_vread(dec.ea, cur_w, &lhs)) return false;

        const uint64_t res = x64_alu_op(cpu, dec.subop, cur_w, lhs, (uint64_t)imm);
        if (dec.subop != 7U) {
            if (dec.is_reg) x64_write_reg(cpu.r, dec.rm, cur_w, dec.has_rex, res);
            else if (!traced_vwrite(dec.ea, cur_w, res)) return false;
        }
        cpu.rip = pc + p;
        return true;
    }

    // TEST r/m, r (84, 85) and TEST AL/RAX, imm (A8, A9)
    if (op == 0x84U || op == 0x85U) {
        const uint8_t cur_w = (op == 0x84U) ? 1U : w;
        if (!x64_decode_modrm(g_ws->ibuf, avail, &p, cpu.r, dis_next_rip, &dec)) return false;
        if (dec.is_rip_rel) dec.ea = (uint64_t)((int64_t)(pc + p) + (int64_t)dec.rip_disp32);

        uint64_t lhs = 0ULL;
        if (dec.is_reg) lhs = x64_read_reg(cpu.r, dec.rm, cur_w, dec.has_rex);
        else if (!traced_vread(dec.ea, cur_w, &lhs)) return false;
        const uint64_t rhs = x64_read_reg(cpu.r, dec.reg, cur_w, dec.has_rex);
        (void)x64_alu_op(cpu, 4U, cur_w, lhs, rhs);
        cpu.rip = pc + p;
        return true;
    }
    if (op == 0xA8U || op == 0xA9U) {
        const uint8_t cur_w = (op == 0xA8U) ? 1U : w;
        int64_t imm = 0;
        if (cur_w == 1U) {
            if (p >= avail) return false;
            imm = g_ws->ibuf[p++];
        } else if (cur_w == 2U) {
            if (p + 2U > avail) return false;
            imm = (uint16_t)g_ws->ibuf[p] | ((uint16_t)g_ws->ibuf[p + 1] << 8U);
            p += 2U;
        } else {
            if (p + 4U > avail) return false;
            imm = (int64_t)(int32_t)read_le32(&g_ws->ibuf[p]);
            p += 4U;
        }
        (void)x64_alu_op(cpu, 4U, cur_w, x64_read_reg(cpu.r, 0U, cur_w, dec.has_rex), (uint64_t)imm);
        cpu.rip = pc + p;
        return true;
    }

    // XCHG r/m, r (86, 87)
    if (op == 0x86U || op == 0x87U) {
        const uint8_t cur_w = (op == 0x86U) ? 1U : w;
        if (!x64_decode_modrm(g_ws->ibuf, avail, &p, cpu.r, dis_next_rip, &dec)) return false;
        if (dec.is_rip_rel) dec.ea = (uint64_t)((int64_t)(pc + p) + (int64_t)dec.rip_disp32);
        const uint64_t rval = x64_read_reg(cpu.r, dec.reg, cur_w, dec.has_rex);
        uint64_t mval = 0ULL;
        if (dec.is_reg) {
            mval = x64_read_reg(cpu.r, dec.rm, cur_w, dec.has_rex);
            x64_write_reg(cpu.r, dec.rm, cur_w, dec.has_rex, rval);
        } else {
            if (!traced_vread(dec.ea, cur_w, &mval)) return false;
            if (!traced_vwrite(dec.ea, cur_w, rval)) return false;
        }
        x64_write_reg(cpu.r, dec.reg, cur_w, dec.has_rex, mval);
        cpu.rip = pc + p;
        return true;
    }

    // MOV r/m, r (88, 89) and MOV r, r/m (8A, 8B)
    if (op >= 0x88U && op <= 0x8BU) {
        const uint8_t cur_w = ((op & 1U) == 0U) ? 1U : w;
        if (!x64_decode_modrm(g_ws->ibuf, avail, &p, cpu.r, dis_next_rip, &dec)) return false;
        if (dec.is_rip_rel) dec.ea = (uint64_t)((int64_t)(pc + p) + (int64_t)dec.rip_disp32);

        if (op <= 0x89U) {
            const uint64_t val = x64_read_reg(cpu.r, dec.reg, cur_w, dec.has_rex);
            if (dec.is_reg) x64_write_reg(cpu.r, dec.rm, cur_w, dec.has_rex, val);
            else if (!traced_vwrite(dec.ea, cur_w, val)) return false;
        } else {
            uint64_t val = 0ULL;
            if (dec.is_reg) val = x64_read_reg(cpu.r, dec.rm, cur_w, dec.has_rex);
            else if (!traced_vread(dec.ea, cur_w, &val)) return false;
            x64_write_reg(cpu.r, dec.reg, cur_w, dec.has_rex, val);
        }
        cpu.rip = pc + p;
        return true;
    }

    // LEA r, m (8D) — pure effective address calculation (no memory read/write!)
    if (op == 0x8DU) {
        if (!x64_decode_modrm(g_ws->ibuf, avail, &p, cpu.r, dis_next_rip, &dec) || dec.is_reg) {
            return false;
        }
        if (dec.is_rip_rel) dec.ea = (uint64_t)((int64_t)(pc + p) + (int64_t)dec.rip_disp32);
        x64_write_reg(cpu.r, dec.reg, w, dec.has_rex, dec.ea);
        cpu.rip = pc + p;
        return true;
    }

    // POP r/m64 (8F /0)
    if (op == 0x8FU) {
        if (!x64_decode_modrm(g_ws->ibuf, avail, &p, cpu.r, dis_next_rip, &dec) || dec.subop != 0U) {
            return false;
        }
        if (dec.is_rip_rel) dec.ea = (uint64_t)((int64_t)(pc + p) + (int64_t)dec.rip_disp32);
        uint64_t val = 0ULL;
        if (!traced_vread(cpu.r[4], 8U, &val)) return false;
        cpu.r[4] += 8ULL;
        if (dec.is_reg) cpu.r[dec.rm] = val;
        else if (!traced_vwrite(dec.ea, 8U, val)) return false;
        cpu.rip = pc + p;
        return true;
    }

    // MOV r/m, imm (C6 /0, C7 /0)
    if (op == 0xC6U || op == 0xC7U) {
        const uint8_t cur_w = (op == 0xC6U) ? 1U : w;
        if (!x64_decode_modrm(g_ws->ibuf, avail, &p, cpu.r, dis_next_rip, &dec)) return false;
        int64_t imm = 0;
        if (cur_w == 1U) {
            if (p >= avail) return false;
            imm = g_ws->ibuf[p++];
        } else if (cur_w == 2U) {
            if (p + 2U > avail) return false;
            imm = (uint16_t)g_ws->ibuf[p] | ((uint16_t)g_ws->ibuf[p + 1] << 8U);
            p += 2U;
        } else {
            if (p + 4U > avail) return false;
            imm = (int64_t)(int32_t)read_le32(&g_ws->ibuf[p]);
            p += 4U;
        }
        if (dec.is_rip_rel) dec.ea = (uint64_t)((int64_t)(pc + p) + (int64_t)dec.rip_disp32);
        if (dec.is_reg) x64_write_reg(cpu.r, dec.rm, cur_w, dec.has_rex, (uint64_t)imm);
        else if (!traced_vwrite(dec.ea, cur_w, (uint64_t)imm)) return false;
        cpu.rip = pc + p;
        return true;
    }

    // MOVSXD / MOVSLQ (63 /r)
    if (op == 0x63U) {
        if (!x64_decode_modrm(g_ws->ibuf, avail, &p, cpu.r, dis_next_rip, &dec)) return false;
        if (dec.is_rip_rel) dec.ea = (uint64_t)((int64_t)(pc + p) + (int64_t)dec.rip_disp32);
        uint64_t src32 = 0ULL;
        if (dec.is_reg) src32 = x64_read_reg(cpu.r, dec.rm, 4U, dec.has_rex);
        else if (!traced_vread(dec.ea, 4U, &src32)) return false;
        const uint64_t sext = (uint64_t)(int64_t)(int32_t)src32;
        x64_write_reg(cpu.r, dec.reg, dec.rex_w ? 8U : 4U, dec.has_rex, sext);
        cpu.rip = pc + p;
        return true;
    }

    // 3-operand IMUL r, r/m, imm32 (69) / imm8 (6B)
    if (op == 0x69U || op == 0x6BU) {
        if (!x64_decode_modrm(g_ws->ibuf, avail, &p, cpu.r, dis_next_rip, &dec)) return false;
        int64_t imm = 0;
        if (op == 0x6BU) {
            if (p >= avail) return false;
            imm = (int64_t)(int8_t)g_ws->ibuf[p++];
        } else if (w == 2U) {
            if (p + 2U > avail) return false;
            imm = (int64_t)(int16_t)((uint16_t)g_ws->ibuf[p] | ((uint16_t)g_ws->ibuf[p + 1] << 8U));
            p += 2U;
        } else {
            if (p + 4U > avail) return false;
            imm = (int64_t)(int32_t)read_le32(&g_ws->ibuf[p]);
            p += 4U;
        }
        if (dec.is_rip_rel) dec.ea = (uint64_t)((int64_t)(pc + p) + (int64_t)dec.rip_disp32);
        uint64_t src = 0ULL;
        if (dec.is_reg) src = x64_read_reg(cpu.r, dec.rm, w, dec.has_rex);
        else if (!traced_vread(dec.ea, w, &src)) return false;

        const int64_t s_src = sign_ext64(src, (unsigned)w * 8U);
        const __int128 prod = (__int128)s_src * (__int128)imm;
        const uint64_t res  = (uint64_t)prod;
        x64_write_reg(cpu.r, dec.reg, w, dec.has_rex, res);
        const int64_t trunc = sign_ext64(res, (unsigned)w * 8U);
        cpu.cf = cpu.of = ((__int128)trunc != prod);
        cpu.rip = pc + p;
        return true;
    }

    // Shift/Rotate Group 2: C0, C1 (imm8), D0, D1 (by 1), D2, D3 (by CL)
    if (op == 0xC0U || op == 0xC1U || (op >= 0xD0U && op <= 0xD3U)) {
        const uint8_t cur_w = ((op & 1U) == 0U) ? 1U : w;
        if (!x64_decode_modrm(g_ws->ibuf, avail, &p, cpu.r, dis_next_rip, &dec)) return false;
        uint8_t count = 1U;
        if (op == 0xC0U || op == 0xC1U) {
            if (p >= avail) return false;
            count = g_ws->ibuf[p++];
        } else if (op == 0xD2U || op == 0xD3U) {
            count = (uint8_t)(cpu.r[1] & 0xFFULL);
        }
        if (dec.is_rip_rel) dec.ea = (uint64_t)((int64_t)(pc + p) + (int64_t)dec.rip_disp32);

        uint64_t val = 0ULL;
        if (dec.is_reg) val = x64_read_reg(cpu.r, dec.rm, cur_w, dec.has_rex);
        else if (!traced_vread(dec.ea, cur_w, &val)) return false;

        const uint64_t res = x64_shift_op(cpu, dec.subop, cur_w, val, count);
        if (dec.is_reg) x64_write_reg(cpu.r, dec.rm, cur_w, dec.has_rex, res);
        else if (!traced_vwrite(dec.ea, cur_w, res)) return false;
        cpu.rip = pc + p;
        return true;
    }

    // Unary Group 3: F6 (8-bit) / F7 (16/32/64-bit): TEST, NOT, NEG, MUL, IMUL, DIV, IDIV
    if (op == 0xF6U || op == 0xF7U) {
        const uint8_t cur_w = (op == 0xF6U) ? 1U : w;
        if (!x64_decode_modrm(g_ws->ibuf, avail, &p, cpu.r, dis_next_rip, &dec)) return false;

        int64_t imm = 0;
        if (dec.subop == 0U || dec.subop == 1U) {
            if (cur_w == 1U) {
                if (p >= avail) return false;
                imm = g_ws->ibuf[p++];
            } else if (cur_w == 2U) {
                if (p + 2U > avail) return false;
                imm = (uint16_t)g_ws->ibuf[p] | ((uint16_t)g_ws->ibuf[p + 1] << 8U);
                p += 2U;
            } else {
                if (p + 4U > avail) return false;
                imm = (int64_t)(int32_t)read_le32(&g_ws->ibuf[p]);
                p += 4U;
            }
        }
        if (dec.is_rip_rel) dec.ea = (uint64_t)((int64_t)(pc + p) + (int64_t)dec.rip_disp32);

        uint64_t src = 0ULL;
        if (dec.is_reg) src = x64_read_reg(cpu.r, dec.rm, cur_w, dec.has_rex);
        else if (!traced_vread(dec.ea, cur_w, &src)) return false;

        switch (dec.subop) {
            case 0U:
            case 1U: // TEST r/m, imm
                (void)x64_alu_op(cpu, 4U, cur_w, src, (uint64_t)imm);
                break;
            case 2U: { // NOT
                const uint64_t res = ~src;
                if (dec.is_reg) x64_write_reg(cpu.r, dec.rm, cur_w, dec.has_rex, res);
                else if (!traced_vwrite(dec.ea, cur_w, res)) return false;
                break;
            }
            case 3U: { // NEG (0 - src)
                const uint64_t res = x64_alu_op(cpu, 5U, cur_w, 0ULL, src);
                cpu.cf = (src != 0ULL);
                if (dec.is_reg) x64_write_reg(cpu.r, dec.rm, cur_w, dec.has_rex, res);
                else if (!traced_vwrite(dec.ea, cur_w, res)) return false;
                break;
            }
            case 4U: { // MUL r/m (unsigned widening)
                if (cur_w == 8U) {
                    const unsigned __int128 prod = (unsigned __int128)cpu.r[0] * (unsigned __int128)src;
                    cpu.r[0] = (uint64_t)prod;
                    cpu.r[2] = (uint64_t)(prod >> 64U);
                    cpu.cf = cpu.of = (cpu.r[2] != 0ULL);
                } else if (cur_w == 4U) {
                    const uint64_t prod = (uint64_t)(uint32_t)cpu.r[0] * (uint64_t)(uint32_t)src;
                    cpu.r[0] = (uint64_t)(uint32_t)prod;
                    cpu.r[2] = (uint64_t)(uint32_t)(prod >> 32U);
                    cpu.cf = cpu.of = (cpu.r[2] != 0ULL);
                } else if (cur_w == 2U) {
                    const uint32_t prod = (uint32_t)(cpu.r[0] & 0xFFFFU) * (uint32_t)(src & 0xFFFFU);
                    x64_write_reg(cpu.r, 0U, 2U, dec.has_rex, prod & 0xFFFFU);
                    x64_write_reg(cpu.r, 2U, 2U, dec.has_rex, (prod >> 16U) & 0xFFFFU);
                    cpu.cf = cpu.of = ((prod >> 16U) != 0U);
                } else {
                    const uint16_t prod = (uint16_t)(cpu.r[0] & 0xFFU) * (uint16_t)(src & 0xFFU);
                    x64_write_reg(cpu.r, 0U, 2U, dec.has_rex, prod);
                    cpu.cf = cpu.of = ((prod >> 8U) != 0U);
                }
                break;
            }
            case 5U: { // IMUL r/m (signed widening)
                if (cur_w == 8U) {
                    const __int128 prod = (__int128)(int64_t)cpu.r[0] * (__int128)(int64_t)src;
                    cpu.r[0] = (uint64_t)prod;
                    cpu.r[2] = (uint64_t)((unsigned __int128)prod >> 64U);
                    cpu.cf = cpu.of = (prod != (__int128)(int64_t)cpu.r[0]);
                } else if (cur_w == 4U) {
                    const int64_t prod = (int64_t)(int32_t)cpu.r[0] * (int64_t)(int32_t)src;
                    cpu.r[0] = (uint64_t)(uint32_t)prod;
                    cpu.r[2] = (uint64_t)(uint32_t)((uint64_t)prod >> 32U);
                    cpu.cf = cpu.of = (prod != (int64_t)(int32_t)cpu.r[0]);
                } else if (cur_w == 2U) {
                    const int32_t prod = (int32_t)(int16_t)cpu.r[0] * (int32_t)(int16_t)src;
                    x64_write_reg(cpu.r, 0U, 2U, dec.has_rex, (uint16_t)prod);
                    x64_write_reg(cpu.r, 2U, 2U, dec.has_rex, (uint16_t)((uint32_t)prod >> 16U));
                    cpu.cf = cpu.of = (prod != (int32_t)(int16_t)prod);
                } else {
                    const int16_t prod = (int16_t)(int8_t)cpu.r[0] * (int16_t)(int8_t)src;
                    x64_write_reg(cpu.r, 0U, 2U, dec.has_rex, (uint16_t)prod);
                    cpu.cf = cpu.of = (prod != (int16_t)(int8_t)prod);
                }
                break;
            }
            case 6U: { // DIV (unsigned)
                if (src == 0ULL) return false;
                if (cur_w == 8U) {
                    if (cpu.r[2] >= src) return false; // #DE quotient overflow guard
                    uint64_t q = 0ULL, r = 0ULL;
                    __asm__ volatile("divq %4"
                                     : "=a"(q), "=d"(r)
                                     : "0"(cpu.r[0]), "1"(cpu.r[2]), "r"(src)
                                     : "cc");
                    cpu.r[0] = q;
                    cpu.r[2] = r;
                } else if (cur_w == 4U) {
                    const uint64_t num = ((cpu.r[2] & 0xFFFFFFFFULL) << 32U) | (cpu.r[0] & 0xFFFFFFFFULL);
                    const uint32_t d   = (uint32_t)src;
                    cpu.r[0] = (uint64_t)(uint32_t)(num / d);
                    cpu.r[2] = (uint64_t)(uint32_t)(num % d);
                }
                break;
            }
            case 7U: { // IDIV (signed)
                if (src == 0ULL) return false;
                if (cur_w == 8U) {
                    // Guard against signed #DE overflow when RDX != sign-ext(RAX) and magnitude overflows
                    if (cpu.r[0] == 0x8000000000000000ULL && cpu.r[2] == ~0ULL && src == ~0ULL) {
                        return false;
                    }
                    uint64_t q = 0ULL, r = 0ULL;
                    __asm__ volatile("idivq %4"
                                     : "=a"(q), "=d"(r)
                                     : "0"(cpu.r[0]), "1"(cpu.r[2]), "r"(src)
                                     : "cc");
                    cpu.r[0] = q;
                    cpu.r[2] = r;
                } else if (cur_w == 4U) {
                    const int64_t num = (int64_t)(((cpu.r[2] & 0xFFFFFFFFULL) << 32U) | (cpu.r[0] & 0xFFFFFFFFULL));
                    const int32_t d   = (int32_t)src;
                    cpu.r[0] = (uint64_t)(uint32_t)(int32_t)(num / d);
                    cpu.r[2] = (uint64_t)(uint32_t)(int32_t)(num % d);
                }
                break;
            }
        }
        cpu.rip = pc + p;
        return true;
    }

    // Group 4/5: FE (INC/DEC r/m8) and FF (INC/DEC/CALL/JMP/PUSH)
    if (op == 0xFEU || op == 0xFFU) {
        const uint8_t cur_w = (op == 0xFEU) ? 1U : w;
        if (!x64_decode_modrm(g_ws->ibuf, avail, &p, cpu.r, dis_next_rip, &dec)) return false;
        if (dec.is_rip_rel) dec.ea = (uint64_t)((int64_t)(pc + p) + (int64_t)dec.rip_disp32);

        if (dec.subop == 0U || dec.subop == 1U) { // INC / DEC (preserves CF!)
            uint64_t val = 0ULL;
            if (dec.is_reg) val = x64_read_reg(cpu.r, dec.rm, cur_w, dec.has_rex);
            else if (!traced_vread(dec.ea, cur_w, &val)) return false;
            const bool saved_cf = cpu.cf;
            const uint64_t res = x64_alu_op(cpu, (dec.subop == 0U) ? 0U : 5U, cur_w, val, 1ULL);
            cpu.cf = saved_cf;
            if (dec.is_reg) x64_write_reg(cpu.r, dec.rm, cur_w, dec.has_rex, res);
            else if (!traced_vwrite(dec.ea, cur_w, res)) return false;
            cpu.rip = pc + p;
            return true;
        }
        if (op == 0xFFU && dec.subop == 2U) { // CALL r/m64
            uint64_t target = 0ULL;
            if (dec.is_reg) target = cpu.r[dec.rm];
            else if (!traced_vread(dec.ea, 8U, &target)) return false;
            const uint64_t ret_addr = pc + p;
            if (!is_mapped_code_addr(target)) {
                cpu.r[0] = 0ULL;
                cpu.rip  = ret_addr;
                return true;
            }
            cpu.r[4] -= 8ULL;
            if (!traced_vwrite(cpu.r[4], 8U, ret_addr)) return false;
            cpu.rip = target;
            return true;
        }
        if (op == 0xFFU && dec.subop == 4U) { // JMP r/m64 (including PLT jmp [rip + disp32]!)
            uint64_t target = 0ULL;
            if (dec.is_reg) target = cpu.r[dec.rm];
            else if (!traced_vread(dec.ea, 8U, &target)) return false;

            if (!is_mapped_code_addr(target)) {
                // Unresolved @plt GOT jump -> simulate immediate return 0 to caller!
                uint64_t ret_rip = kRetSentinel;
                if (vmem_read_n(cpu.r[4], 8U, &ret_rip)) {
                    cpu.r[4] += 8ULL;
                }
                cpu.r[0] = 0ULL;
                cpu.rip  = ret_rip;
                if (ret_rip == kRetSentinel || ret_rip == 0ULL) {
                    *out_clean_stop = true;
                }
                return true;
            }
            cpu.rip = target;
            return true;
        }
        if (op == 0xFFU && dec.subop == 6U) { // PUSH r/m64
            uint64_t val = 0ULL;
            if (dec.is_reg) val = cpu.r[dec.rm];
            else if (!traced_vread(dec.ea, 8U, &val)) return false;
            cpu.r[4] -= 8ULL;
            if (!traced_vwrite(cpu.r[4], 8U, val)) return false;
            cpu.rip = pc + p;
            return true;
        }
        return false;
    }

    // Two-byte 0x0F Escape Opcodes
    if (op == 0x0FU) {
        if (p >= avail) return false;
        const uint8_t op2 = g_ws->ibuf[p++];

        // SYSCALL (0F 05)
        if (op2 == 0x05U) {
            const uint64_t sysno = cpu.r[0];
            if (sysno == 60ULL || sysno == 231ULL) {
                cpu.r[0]        = cpu.r[7];
                cpu.rip         = pc + p;
                *out_clean_stop = true;
                return true;
            }
            cpu.r[0] = (sysno == 1ULL) ? cpu.r[2] : 0ULL;
            cpu.rip  = pc + p;
            return true;
        }

        // Multi-byte NOP / ENDBR hint (0F 1F /0, 0F 1E /r)
        if (op2 == 0x1FU || op2 == 0x1EU) {
            if (!x64_decode_modrm(g_ws->ibuf, avail, &p, cpu.r, dis_next_rip, &dec)) return false;
            cpu.rip = pc + p;
            return true;
        }

        // Near Jcc rel32 (0F 80..8F)
        if (op2 >= 0x80U && op2 <= 0x8FU) {
            if (p + 4U > avail) return false;
            const int64_t rel = (int64_t)(int32_t)read_le32(&g_ws->ibuf[p]);
            p += 4U;
            const uint64_t next_rip = pc + p;
            cpu.rip = x64_eval_cc(cpu, op2 - 0x80U)
                      ? (uint64_t)((int64_t)next_rip + rel)
                      : next_rip;
            return true;
        }

        // SETcc r/m8 (0F 90..9F)
        if (op2 >= 0x90U && op2 <= 0x9FU) {
            if (!x64_decode_modrm(g_ws->ibuf, avail, &p, cpu.r, dis_next_rip, &dec)) return false;
            if (dec.is_rip_rel) dec.ea = (uint64_t)((int64_t)(pc + p) + (int64_t)dec.rip_disp32);
            const uint8_t bit = x64_eval_cc(cpu, op2 - 0x90U) ? 1U : 0U;
            if (dec.is_reg) x64_write_reg(cpu.r, dec.rm, 1U, dec.has_rex, bit);
            else if (!traced_vwrite(dec.ea, 1U, bit)) return false;
            cpu.rip = pc + p;
            return true;
        }

        // CMOVcc r, r/m (0F 40..4F)
        if (op2 >= 0x40U && op2 <= 0x4FU) {
            if (!x64_decode_modrm(g_ws->ibuf, avail, &p, cpu.r, dis_next_rip, &dec)) return false;
            if (dec.is_rip_rel) dec.ea = (uint64_t)((int64_t)(pc + p) + (int64_t)dec.rip_disp32);
            uint64_t src = 0ULL;
            if (dec.is_reg) src = x64_read_reg(cpu.r, dec.rm, w, dec.has_rex);
            else if (!traced_vread(dec.ea, w, &src)) return false;

            if (x64_eval_cc(cpu, op2 - 0x40U)) {
                x64_write_reg(cpu.r, dec.reg, w, dec.has_rex, src);
            } else if (w == 4U) {
                // On x86_64, false 32-bit CMOVcc still zero-extends destination upper 32 bits
                cpu.r[dec.reg] = (uint64_t)(uint32_t)cpu.r[dec.reg];
            }
            cpu.rip = pc + p;
            return true;
        }

        // IMUL r, r/m (0F AF)
        if (op2 == 0xAFU) {
            if (!x64_decode_modrm(g_ws->ibuf, avail, &p, cpu.r, dis_next_rip, &dec)) return false;
            if (dec.is_rip_rel) dec.ea = (uint64_t)((int64_t)(pc + p) + (int64_t)dec.rip_disp32);
            uint64_t rhs = 0ULL;
            if (dec.is_reg) rhs = x64_read_reg(cpu.r, dec.rm, w, dec.has_rex);
            else if (!traced_vread(dec.ea, w, &rhs)) return false;

            const uint64_t lhs   = x64_read_reg(cpu.r, dec.reg, w, dec.has_rex);
            const int64_t  s_lhs = sign_ext64(lhs, (unsigned)w * 8U);
            const int64_t  s_rhs = sign_ext64(rhs, (unsigned)w * 8U);
            const __int128 prod  = (__int128)s_lhs * (__int128)s_rhs;
            const uint64_t res   = (uint64_t)prod;
            x64_write_reg(cpu.r, dec.reg, w, dec.has_rex, res);
            const int64_t trunc = sign_ext64(res, (unsigned)w * 8U);
            cpu.cf = cpu.of = ((__int128)trunc != prod);
            cpu.rip = pc + p;
            return true;
        }

        // MOVZX (0F B6 r/m8, 0F B7 r/m16) and MOVSX (0F BE r/m8, 0F BF r/m16)
        if (op2 == 0xB6U || op2 == 0xB7U || op2 == 0xBEU || op2 == 0xBFU) {
            const uint8_t src_w = (op2 == 0xB6U || op2 == 0xBEU) ? 1U : 2U;
            const bool    is_sx = (op2 == 0xBEU || op2 == 0xBFU);
            if (!x64_decode_modrm(g_ws->ibuf, avail, &p, cpu.r, dis_next_rip, &dec)) return false;
            if (dec.is_rip_rel) dec.ea = (uint64_t)((int64_t)(pc + p) + (int64_t)dec.rip_disp32);

            uint64_t src = 0ULL;
            if (dec.is_reg) src = x64_read_reg(cpu.r, dec.rm, src_w, dec.has_rex);
            else if (!traced_vread(dec.ea, src_w, &src)) return false;

            const uint64_t val = is_sx ? (uint64_t)sign_ext64(src, (unsigned)src_w * 8U) : src;
            x64_write_reg(cpu.r, dec.reg, w, dec.has_rex, val);
            cpu.rip = pc + p;
            return true;
        }

        // BT r/m, r (0F A3) and BT/BTS/BTR/BTC r/m, imm8 (0F BA)
        if (op2 == 0xA3U || op2 == 0xBAU) {
            if (!x64_decode_modrm(g_ws->ibuf, avail, &p, cpu.r, dis_next_rip, &dec)) return false;
            uint64_t bit_idx = 0ULL;
            if (op2 == 0xBAU) {
                if (p >= avail) return false;
                bit_idx = g_ws->ibuf[p++];
            } else {
                bit_idx = x64_read_reg(cpu.r, dec.reg, w, dec.has_rex);
            }
            if (dec.is_rip_rel) dec.ea = (uint64_t)((int64_t)(pc + p) + (int64_t)dec.rip_disp32);

            const unsigned bits = (unsigned)w * 8U;
            uint64_t base_v = 0ULL;
            if (dec.is_reg) {
                base_v = x64_read_reg(cpu.r, dec.rm, w, dec.has_rex);
                cpu.cf = ((base_v >> (bit_idx % bits)) & 1ULL) != 0ULL;
            } else {
                const uint64_t byte_off = (op2 == 0xA3U) ? ((bit_idx / 8ULL)) : ((bit_idx / 8ULL) % w);
                uint64_t bval = 0ULL;
                if (!traced_vread(dec.ea + byte_off, 1U, &bval)) return false;
                cpu.cf = ((bval >> (bit_idx & 7ULL)) & 1ULL) != 0ULL;
            }
            cpu.rip = pc + p;
            return true;
        }

        // BSWAP r32/r64 (0F C8..CF)
        if (op2 >= 0xC8U && op2 <= 0xCFU) {
            const uint8_t reg = (uint8_t)((op2 - 0xC8U) | (dec.rex_b << 3U));
            if (dec.rex_w) {
                uint64_t v = cpu.r[reg];
                uint64_t r64 = 0ULL;
                for (int i = 0; i < 8; ++i) { r64 = (r64 << 8U) | (v & 0xFFULL); v >>= 8U; }
                cpu.r[reg] = r64;
            } else {
                const uint32_t v = (uint32_t)cpu.r[reg];
                cpu.r[reg] = (uint64_t)(((v >> 24U) & 0xFFU) | ((v >> 8U) & 0xFF00U) |
                                        ((v << 8U) & 0xFF0000U) | ((v << 24U) & 0xFF000000U));
            }
            cpu.rip = pc + p;
            return true;
        }
    }

    return false;
}

__attribute__((noinline))
bool run_x64_micro_emulator(uint64_t start_pc,
                            const char *entry_label,
                            const char *arg_or_hex,
                            uint32_t max_steps) {
    kmemset(g_ws->vstack, 0, sizeof(g_ws->vstack));
    kmemset(g_ws->varg, 0, sizeof(g_ws->varg));
    g_ws->dirty_count = 0U;

    X64MicroCpu &cpu = g_ws->x64_cur;
    kmemset(&cpu, 0, sizeof(cpu));
    cpu.rip  = start_pc;
    cpu.r[4] = kVStackInitSp; // RSP
    cpu.r[5] = kVStackInitSp; // RBP

    // Place 0xDEAD0000DEAD0000ULL return sentinel at [RSP]
    vmem_write_n(kVStackInitSp, 8U, kRetSentinel);

    // Populate virtual argument buffer @ 0x20000000
    const char *arg_s = arg_or_hex ? arg_or_hex : "";
    const size_t arg_len = kstrlen(arg_s);
    const size_t copy_len = (arg_len < 1024U) ? arg_len : 1024U;
    if (copy_len > 0U) {
        kmemcpy(g_ws->varg, arg_s, copy_len);
    }
    g_ws->varg[copy_len] = '\0';

    uint64_t parsed_num = 0ULL;
    const bool is_num = (arg_s[0] != '\0') && parse_numeric_arg(arg_s, &parsed_num);

    if (kstrcmp(entry_label, "main") == 0) {
        // Set up argc/argv in upper half of 0x20000000 for main(argc, argv)
        const char *prog = g_target.filepath[0] ? g_target.filepath : "target";
        copy_str_safe((char *)(g_ws->varg + (kVArgProgStr - kVArgBase)), 128U, prog);
        vmem_write_n(kVArgArgvBase + 0ULL, 8U, kVArgProgStr);
        if (arg_s[0] != '\0') {
            vmem_write_n(kVArgArgvBase + 8ULL, 8U, kVArgBase);
            vmem_write_n(kVArgArgvBase + 16ULL, 8U, 0ULL);
            cpu.r[7] = 2ULL; // RDI = argc
        } else {
            vmem_write_n(kVArgArgvBase + 8ULL, 8U, 0ULL);
            cpu.r[7] = 1ULL;
        }
        cpu.r[6] = kVArgArgvBase; // RSI = argv
    } else if (g_target.is_pe64) {
        // Microsoft x64 ABI (RCX, RDX, R8, R9)
        if (is_num) {
            cpu.r[1] = parsed_num;
            cpu.r[2] = kVArgBase;
        } else if (arg_s[0] != '\0') {
            cpu.r[1] = kVArgBase;
            cpu.r[2] = (uint64_t)copy_len;
        }
    } else {
        // SysV AMD64 ABI (RDI, RSI, RDX, RCX, R8, R9)
        if (is_num) {
            cpu.r[7] = parsed_num;
            cpu.r[6] = kVArgBase;
            cpu.r[2] = (uint64_t)copy_len;
        } else if (arg_s[0] != '\0') {
            cpu.r[7] = kVArgBase;
            cpu.r[6] = kVArgBase;
            cpu.r[2] = (uint64_t)copy_len;
        } else {
            cpu.r[7] = 0ULL;
            cpu.r[6] = kVArgBase;
        }
    }

    g_at_bb_leader = true;

    for (uint32_t step = 0U; step < max_steps; ++step) {
        const uint64_t pc = cpu.rip;
        if (pc == kRetSentinel || pc == 0ULL) break;

        g_ws->x64_prev      = cpu;
        g_ws->cur_mem_op    = TRACE_MEM_NONE;
        g_ws->cur_mem_width = 0U;
        g_ws->cur_mem_addr  = 0ULL;
        g_ws->cur_mem_val   = 0ULL;

        const size_t avail = vmem_fetch_insn(pc, g_ws->ibuf, 15U);
        if (avail == 0U) break;
        const int insn_len = re_disasm_buffer(g_ws->ibuf, avail, pc, &g_ws->insn);
        const uint8_t raw_len = (insn_len > 0 && insn_len <= 15) ? (uint8_t)insn_len : 1U;

        exec_trace_rec_t &rec = g_ws->draft;
        TraceRecMeta     &m   = g_ws->draft_meta;
        kmemset(&rec, 0, sizeof(rec));
        kmemset(&m, 0, sizeof(m));

        format_sym_plus_off(pc, rec.sym_off, sizeof(rec.sym_off));
        if (g_at_bb_leader) {
            record_bb_visit(pc, rec.sym_off);
            g_at_bb_leader = false;
        }

        if (g_ws->insn.operands[0] != '\0') {
            ksnprintf(rec.disasm, sizeof(rec.disasm), "%s %s", g_ws->insn.mnemonic, g_ws->insn.operands);
        } else {
            copy_str_safe(rec.disasm, sizeof(rec.disasm), g_ws->insn.mnemonic);
        }
        kmemcpy(m.raw_bytes, g_ws->ibuf, raw_len);
        m.raw_len   = raw_len;
        m.is_branch = (g_ws->insn.is_branch || g_ws->insn.is_cond_branch ||
                       g_ws->insn.is_call   || g_ws->insn.is_ret);

        bool clean_stop = false;
        const bool step_ok = x64_step_one(&clean_stop);
        if (!step_ok && !clean_stop) {
            break;
        }

        g_stats.total_steps++;
        g_stats.end_pc = pc;

        const bool flags_changed =
            (g_ws->x64_prev.zf != cpu.zf || g_ws->x64_prev.cf != cpu.cf ||
             g_ws->x64_prev.sf != cpu.sf || g_ws->x64_prev.of != cpu.of);

        format_x64_reg_delta(g_ws->x64_prev.r, cpu.r, flags_changed,
                             cpu.zf, cpu.cf, cpu.sf,
                             rec.reg_delta, sizeof(rec.reg_delta));

        if (m.is_branch) {
            g_at_bb_leader = true;
            if (g_ws->insn.is_cond_branch) {
                m.branch_taken = (cpu.rip != (pc + (uint64_t)raw_len));
            } else {
                m.branch_taken = true;
            }
        }

        rec.step_idx     = g_stats.total_steps;
        rec.arch_machine = NEXUS_EM_X86_64;
        rec.pc           = pc;
        rec.mem_op       = g_ws->cur_mem_op;
        rec.mem_width    = g_ws->cur_mem_width;
        rec.mem_addr     = g_ws->cur_mem_addr;
        rec.mem_val      = g_ws->cur_mem_val;
        rec.ret_or_x0    = cpu.r[0];

        push_trace_record(rec, m);

        if (clean_stop || cpu.rip == kRetSentinel || cpu.rip == 0ULL) {
            break;
        }
    }

    g_stats.final_ret_val = cpu.r[0];
    return (g_stats.total_steps > 0U);
}

// ============================================================================
// Mode (b): x86_64 Whole-Program Hardware Ring-3 Single-Step Tracer
// ============================================================================

void ctx_to_x64_gprs(const cpu_context_t &c, uint64_t out_r[16]) {
    out_r[0]  = c.rax;
    out_r[1]  = c.rcx;
    out_r[2]  = c.rdx;
    out_r[3]  = c.rbx;
    out_r[4]  = c.rsp;
    out_r[5]  = c.rbp;
    out_r[6]  = c.rsi;
    out_r[7]  = c.rdi;
    out_r[8]  = c.r8;
    out_r[9]  = c.r9;
    out_r[10] = c.r10;
    out_r[11] = c.r11;
    out_r[12] = c.r12;
    out_r[13] = c.r13;
    out_r[14] = c.r14;
    out_r[15] = c.r15;
}

bool sandbox_read_mem_n(uint64_t addr, uint8_t width, uint64_t *out_val) {
    uint64_t acc = 0ULL;
    if (re_read_vmem(addr, &acc, width)) {
        *out_val = acc;
        return true;
    }
    if (addr >= NEXUS_SANDBOX_BASE &&
        (addr + width) <= (NEXUS_SANDBOX_BASE + NEXUS_SANDBOX_SIZE)) {
        for (uint8_t i = 0; i < width; ++i) {
            uint8_t b = *(const volatile uint8_t *)(uintptr_t)(addr + i);
            if (b == 0xCCU) {
                const sw_bp_t *bp = sandbox_find_sw_bp(addr + i);
                if (bp && bp->active) b = bp->saved_byte;
            }
            acc |= ((uint64_t)b << (i * 8U));
        }
        *out_val = acc;
        return true;
    }
    return false;
}

void inspect_x64_hw_mem_op(const uint8_t *b, size_t avail, uint64_t pc, uint8_t insn_len,
                           const uint64_t gpr[16],
                           uint8_t *out_op, uint8_t *out_w, uint64_t *out_addr) {
    *out_op   = TRACE_MEM_NONE;
    *out_w    = 0U;
    *out_addr = 0ULL;

    if (avail >= 4U && b[0] == 0xF3U && b[1] == 0x0FU && b[2] == 0x1EU && b[3] == 0xFAU) {
        return;
    }

    X64DecodedOp &dec = g_ws->x64_dec;
    size_t p = 0U;
    if (!x64_parse_prefixes(b, avail, &p, &dec) || p >= avail) return;

    const uint8_t op = b[p++];
    const uint8_t w  = x64_op_width(dec);
    const uint64_t full_next_rip = pc + (uint64_t)insn_len;

    if ((op >= 0x50U && op <= 0x57U) || op == 0x68U || op == 0x6AU || op == 0xE8U) {
        *out_op   = TRACE_MEM_WRITE;
        *out_w    = 8U;
        *out_addr = gpr[4] - 8ULL;
        return;
    }
    if ((op >= 0x58U && op <= 0x5FU) || op == 0xC3U || op == 0xC2U) {
        *out_op   = TRACE_MEM_READ;
        *out_w    = 8U;
        *out_addr = gpr[4];
        return;
    }
    if (op == 0xC9U) { // LEAVE
        *out_op   = TRACE_MEM_READ;
        *out_w    = 8U;
        *out_addr = gpr[5];
        return;
    }
    if (op == 0x8DU) return; // LEA does not dereference memory

    // Single-byte ModR/M instructions
    if ((op <= 0x3BU && ((op & 7U) <= 3U)) ||
        (op >= 0x80U && op <= 0x8BU && op != 0x82U) ||
        op == 0x8FU || op == 0x63U || op == 0x69U || op == 0x6BU ||
        op == 0xC0U || op == 0xC1U || op == 0xC6U || op == 0xC7U ||
        (op >= 0xD0U && op <= 0xD3U) || op == 0xF6U || op == 0xF7U ||
        op == 0xFEU || op == 0xFFU) {
        if (!x64_decode_modrm(b, avail, &p, gpr, full_next_rip, &dec) || dec.is_reg) {
            return;
        }
        const uint8_t mw = ((op == 0x80U || op == 0x84U || op == 0x86U || op == 0x88U ||
                             op == 0x8AU || op == 0xC0U || op == 0xC6U || op == 0xD0U ||
                             op == 0xD2U || op == 0xF6U || op == 0xFEU) ||
                            (op <= 0x3BU && ((op & 1U) == 0U)))
                           ? 1U
                           : ((op == 0x63U) ? 4U : ((op == 0x8FU || (op == 0xFFU && dec.subop >= 2U)) ? 8U : w));
        *out_w    = mw;
        *out_addr = dec.ea;

        if (op == 0x88U || op == 0x89U || op == 0xC6U || op == 0xC7U || op == 0x8FU) {
            *out_op = TRACE_MEM_WRITE;
        } else if (op == 0x8AU || op == 0x8BU || op == 0x84U || op == 0x85U ||
                   op == 0x63U || op == 0x69U || op == 0x6BU ||
                   (op <= 0x3BU && ((op & 2U) != 0U)) ||
                   (op <= 0x3BU && ((op >> 3U) == 7U)) ||
                   ((op == 0x80U || op == 0x81U || op == 0x83U) && dec.subop == 7U) ||
                   ((op == 0xF6U || op == 0xF7U) && (dec.subop <= 1U || dec.subop >= 4U)) ||
                   (op == 0xFFU && (dec.subop == 2U || dec.subop == 4U || dec.subop == 6U))) {
            *out_op = TRACE_MEM_READ;
        } else {
            *out_op = TRACE_MEM_WRITE;
        }
        return;
    }

    // Two-byte 0x0F ModR/M instructions
    if (op == 0x0FU && p < avail) {
        const uint8_t op2 = b[p++];
        if ((op2 >= 0x40U && op2 <= 0x4FU) || (op2 >= 0x90U && op2 <= 0x9FU) ||
            op2 == 0xA3U || op2 == 0xAFU || op2 == 0xBAU ||
            op2 == 0xB6U || op2 == 0xB7U || op2 == 0xBEU || op2 == 0xBFU) {
            if (!x64_decode_modrm(b, avail, &p, gpr, full_next_rip, &dec) || dec.is_reg) {
                return;
            }
            *out_addr = dec.ea;
            if (op2 >= 0x90U && op2 <= 0x9FU) {
                *out_op = TRACE_MEM_WRITE;
                *out_w  = 1U;
            } else {
                *out_op = TRACE_MEM_READ;
                *out_w  = (op2 == 0xB6U || op2 == 0xBEU) ? 1U
                        : ((op2 == 0xB7U || op2 == 0xBFU) ? 2U : w);
            }
        }
    }
}

__attribute__((noinline))
bool run_x64_ring3_singlestep(const char *arg_or_hex, uint32_t max_steps) {
    if (!sandbox_reset_target(arg_or_hex ? arg_or_hex : "")) {
        return false;
    }

    g_stats.start_pc = g_sandbox.regs.rip;
    g_at_bb_leader   = true;

    for (uint32_t step = 0U; step < max_steps; ++step) {
        if (g_sandbox.state == SANDBOX_EXITED || g_sandbox.state == SANDBOX_FAULTED) {
            break;
        }

        g_ws->sb_prev = g_sandbox.regs;
        ctx_to_x64_gprs(g_ws->sb_prev, g_ws->sb_prev_gpr);
        const uint64_t pc = g_ws->sb_prev.rip;

        size_t avail = 0U;
        for (size_t i = 0; i < 15U; ++i) {
            uint64_t b = 0ULL;
            if (!sandbox_read_mem_n(pc + i, 1U, &b)) break;
            g_ws->ibuf[i] = (uint8_t)b;
            ++avail;
        }
        if (avail == 0U) break;

        const int insn_len = re_disasm_buffer(g_ws->ibuf, avail, pc, &g_ws->insn);
        const uint8_t raw_len = (insn_len > 0 && insn_len <= 15) ? (uint8_t)insn_len : 1U;

        uint8_t  mem_op = TRACE_MEM_NONE;
        uint8_t  mem_w  = 0U;
        uint64_t mem_a  = 0ULL;
        uint64_t mem_v  = 0ULL;
        inspect_x64_hw_mem_op(g_ws->ibuf, avail, pc, raw_len, g_ws->sb_prev_gpr,
                              &mem_op, &mem_w, &mem_a);
        if (mem_op == TRACE_MEM_READ && mem_w > 0U) {
            if (!sandbox_read_mem_n(mem_a, mem_w, &mem_v)) {
                mem_op = TRACE_MEM_NONE;
            }
        }

        if (!sandbox_step_single()) {
            break;
        }

        g_ws->sb_cur = g_sandbox.regs;
        ctx_to_x64_gprs(g_ws->sb_cur, g_ws->sb_cur_gpr);

        if (mem_op == TRACE_MEM_WRITE && mem_w > 0U) {
            if (!sandbox_read_mem_n(mem_a, mem_w, &mem_v)) {
                mem_op = TRACE_MEM_NONE;
            }
        }

        g_ws->cur_mem_op    = mem_op;
        g_ws->cur_mem_width = mem_w;
        g_ws->cur_mem_addr  = mem_a;
        g_ws->cur_mem_val   = mem_v;

        exec_trace_rec_t &rec = g_ws->draft;
        TraceRecMeta     &m   = g_ws->draft_meta;
        kmemset(&rec, 0, sizeof(rec));
        kmemset(&m, 0, sizeof(m));

        format_sym_plus_off(pc, rec.sym_off, sizeof(rec.sym_off));
        if (g_at_bb_leader) {
            record_bb_visit(pc, rec.sym_off);
            g_at_bb_leader = false;
        }

        if (g_ws->insn.operands[0] != '\0') {
            ksnprintf(rec.disasm, sizeof(rec.disasm), "%s %s", g_ws->insn.mnemonic, g_ws->insn.operands);
        } else {
            copy_str_safe(rec.disasm, sizeof(rec.disasm), g_ws->insn.mnemonic);
        }

        kmemcpy(m.raw_bytes, g_ws->ibuf, raw_len);
        m.raw_len   = raw_len;
        m.is_branch = (g_ws->insn.is_branch || g_ws->insn.is_cond_branch ||
                       g_ws->insn.is_call   || g_ws->insn.is_ret);

        const uint64_t flag_mask = RFLAGS_CF | RFLAGS_ZF | RFLAGS_SF | RFLAGS_OF;
        const bool flags_changed =
            ((g_ws->sb_prev.rflags & flag_mask) != (g_ws->sb_cur.rflags & flag_mask));
        format_x64_reg_delta(g_ws->sb_prev_gpr, g_ws->sb_cur_gpr, flags_changed,
                             (g_ws->sb_cur.rflags & RFLAGS_ZF) != 0ULL,
                             (g_ws->sb_cur.rflags & RFLAGS_CF) != 0ULL,
                             (g_ws->sb_cur.rflags & RFLAGS_SF) != 0ULL,
                             rec.reg_delta, sizeof(rec.reg_delta));

        if (m.is_branch) {
            g_at_bb_leader = true;
            m.branch_taken = g_ws->insn.is_cond_branch
                             ? (g_ws->sb_cur.rip != (pc + (uint64_t)raw_len))
                             : true;
        }

        g_stats.total_steps++;
        g_stats.end_pc = pc;

        rec.step_idx     = g_stats.total_steps;
        rec.arch_machine = NEXUS_EM_X86_64;
        rec.pc           = pc;
        rec.mem_op       = mem_op;
        rec.mem_width    = mem_w;
        rec.mem_addr     = mem_a;
        rec.mem_val      = mem_v;
        rec.ret_or_x0    = g_ws->sb_cur.rax;

        push_trace_record(rec, m);

        if (g_sandbox.state == SANDBOX_EXITED ||
            g_sandbox.state == SANDBOX_FAULTED ||
            g_sandbox.state == SANDBOX_PAUSED_BP) {
            break;
        }
    }

    g_stats.final_ret_val = (g_sandbox.state == SANDBOX_EXITED)
                            ? (uint64_t)(uint32_t)g_sandbox.exit_code
                            : g_sandbox.regs.rax;
    return (g_stats.total_steps > 0U);
}

// ============================================================================
// Mode (c): ARM64 (AArch64) Function / Program Instruction & Memory Tracer
// ============================================================================

uint64_t a64_rx(const A64MicroCpu &c, uint32_t r) { return (r < 31U) ? c.x[r] : 0ULL; }
uint32_t a64_rw(const A64MicroCpu &c, uint32_t r) { return (uint32_t)a64_rx(c, r); }
uint64_t a64_rx_sp(const A64MicroCpu &c, uint32_t r) { return (r == 31U) ? c.sp : c.x[r]; }
uint32_t a64_rw_sp(const A64MicroCpu &c, uint32_t r) { return (uint32_t)a64_rx_sp(c, r); }

void a64_wx(A64MicroCpu &c, uint32_t r, uint64_t v) { if (r < 31U) c.x[r] = v; }
void a64_ww(A64MicroCpu &c, uint32_t r, uint32_t v) { if (r < 31U) c.x[r] = (uint64_t)v; }
void a64_wx_sp(A64MicroCpu &c, uint32_t r, uint64_t v) { if (r == 31U) c.sp = v; else a64_wx(c, r, v); }
void a64_ww_sp(A64MicroCpu &c, uint32_t r, uint32_t v) { if (r == 31U) c.sp = (uint64_t)v; else a64_ww(c, r, v); }

bool a64_cond(const A64MicroCpu &c, uint32_t cond) {
    switch (cond & 0xFU) {
        case 0x0U: return c.z;
        case 0x1U: return !c.z;
        case 0x2U: return c.c;
        case 0x3U: return !c.c;
        case 0x4U: return c.n;
        case 0x5U: return !c.n;
        case 0x6U: return c.v;
        case 0x7U: return !c.v;
        case 0x8U: return c.c && !c.z;
        case 0x9U: return !c.c || c.z;
        case 0xAU: return c.n == c.v;
        case 0xBU: return c.n != c.v;
        case 0xCU: return !c.z && (c.n == c.v);
        case 0xDU: return c.z || (c.n != c.v);
        default:   return true;
    }
}

uint64_t a64_add_sub(A64MicroCpu &cpu, uint64_t a, uint64_t b, bool is_sub, bool set_f, bool sf) {
    if (sf) {
        const uint64_t res = is_sub ? (a - b) : (a + b);
        if (set_f) {
            cpu.n = ((res >> 63U) & 1ULL) != 0ULL;
            cpu.z = (res == 0ULL);
            cpu.c = is_sub ? (a >= b) : (res < a);
            cpu.v = is_sub ? ((((a ^ b) & (a ^ res)) >> 63U) != 0ULL)
                           : ((((~(a ^ b)) & (a ^ res)) >> 63U) != 0ULL);
        }
        return res;
    }
    const uint32_t a32 = (uint32_t)a;
    const uint32_t b32 = (uint32_t)b;
    const uint32_t res = is_sub ? (a32 - b32) : (a32 + b32);
    if (set_f) {
        cpu.n = ((res >> 31U) & 1U) != 0U;
        cpu.z = (res == 0U);
        cpu.c = is_sub ? (a32 >= b32) : (res < a32);
        cpu.v = is_sub ? ((((a32 ^ b32) & (a32 ^ res)) >> 31U) != 0U)
                       : ((((~(a32 ^ b32)) & (a32 ^ res)) >> 31U) != 0U);
    }
    return (uint64_t)res;
}

uint64_t a64_shift(uint64_t val, uint32_t stype, uint32_t amt, bool sf) {
    if (sf) {
        amt &= 63U;
        if (amt == 0U) return val;
        switch (stype & 3U) {
            case 0U: return val << amt;
            case 1U: return val >> amt;
            case 2U: return (uint64_t)((int64_t)val >> amt);
            default: return (val >> amt) | (val << (64U - amt));
        }
    }
    const uint32_t v32 = (uint32_t)val;
    amt &= 31U;
    if (amt == 0U) return (uint64_t)v32;
    switch (stype & 3U) {
        case 0U: return (uint64_t)(v32 << amt);
        case 1U: return (uint64_t)(v32 >> amt);
        case 2U: return (uint64_t)(uint32_t)((int32_t)v32 >> amt);
        default: return (uint64_t)((v32 >> amt) | (v32 << (32U - amt)));
    }
}

uint64_t a64_ext_reg(uint64_t val, uint32_t option, uint32_t sh) {
    uint64_t ext = 0ULL;
    switch (option & 7U) {
        case 0U: ext = val & 0xFFULL; break;
        case 1U: ext = val & 0xFFFFULL; break;
        case 2U: ext = val & 0xFFFFFFFFULL; break;
        case 3U: ext = val; break;
        case 4U: ext = (uint64_t)(int64_t)(int8_t)(val & 0xFFULL); break;
        case 5U: ext = (uint64_t)(int64_t)(int16_t)(val & 0xFFFFULL); break;
        case 6U: ext = (uint64_t)(int64_t)(int32_t)(val & 0xFFFFFFFFULL); break;
        default: ext = val; break;
    }
    return ext << (sh & 7U);
}

bool a64_decode_bmask(uint32_t N, uint32_t imms, uint32_t immr, bool sf, uint64_t *out_imm) {
    const uint32_t comb = ((N & 1U) << 6U) | ((~imms) & 0x3FU);
    int len = -1;
    for (int b = 6; b >= 0; --b) {
        if ((comb >> b) & 1U) { len = b; break; }
    }
    if (len < 1) return false;
    const uint32_t levels = (1U << len) - 1U;
    const uint32_t S = imms & levels;
    const uint32_t R = immr & levels;
    if (S == levels) return false;
    const uint32_t esize = 1U << len;
    if (!sf && esize > 32U) return false;

    uint64_t welem = (S + 1U == 64U) ? ~0ULL : ((1ULL << (S + 1U)) - 1ULL);
    const uint32_t r = R & (esize - 1U);
    if (r != 0U) {
        const uint64_t emask = (esize == 64U) ? ~0ULL : ((1ULL << esize) - 1ULL);
        welem = ((welem >> r) | (welem << (esize - r))) & emask;
    }
    uint64_t wmask = welem;
    for (uint32_t cur = esize; cur < 64U; cur <<= 1U) {
        wmask |= (wmask << cur);
    }
    if (!sf) wmask &= 0xFFFFFFFFULL;
    *out_imm = wmask;
    return true;
}

bool a64_ldst_single(A64MicroCpu &cpu, uint32_t size, uint32_t opc, uint32_t rt, uint64_t addr) {
    const uint8_t width = (uint8_t)(1U << (size & 3U));
    if (opc == 0U) {
        const uint64_t val = (size == 3U) ? a64_rx(cpu, rt) : (uint64_t)a64_rw(cpu, rt);
        return traced_vwrite(addr, width, val);
    }
    uint64_t val = 0ULL;
    if (opc == 2U && size == 3U) return true; // PRFM
    if (!traced_vread(addr, width, &val)) return false;

    if (opc == 1U) {
        if (size == 3U) a64_wx(cpu, rt, val);
        else            a64_ww(cpu, rt, (uint32_t)val);
        return true;
    }
    if (opc == 2U) {
        a64_wx(cpu, rt, (uint64_t)sign_ext64(val, (unsigned)width * 8U));
        return true;
    }
    if (opc == 3U && size <= 1U) {
        a64_ww(cpu, rt, (uint32_t)sign_ext64(val, (unsigned)width * 8U));
        return true;
    }
    return false;
}

bool a64_step_one(uint32_t insn, bool *out_clean_stop) {
    *out_clean_stop = false;
    A64MicroCpu &cpu = g_ws->a64_cur;
    const uint64_t pc = cpu.pc;
    uint64_t next_pc = pc + 4ULL;

    // 1. ADR / ADRP
    if ((insn & 0x1F000000U) == 0x10000000U) {
        const uint32_t op    = (insn >> 31U) & 1U;
        const uint32_t immlo = (insn >> 29U) & 3U;
        const uint32_t immhi = (insn >> 5U) & 0x7FFFFU;
        const uint32_t rd    = insn & 0x1FU;
        const int64_t  imm21 = sign_ext64(((uint64_t)immhi << 2U) | (uint64_t)immlo, 21U);
        if (op == 0U) a64_wx(cpu, rd, (uint64_t)((int64_t)pc + imm21));
        else          a64_wx(cpu, rd, (uint64_t)((int64_t)(pc & ~0xFFFULL) + (imm21 << 12)));
        cpu.pc = next_pc;
        return true;
    }

    // 2. ADD / ADDS / SUB / SUBS (immediate)
    if ((insn & 0x1F000000U) == 0x11000000U) {
        const bool     sf     = ((insn >> 31U) & 1U) != 0U;
        const bool     is_sub = ((insn >> 30U) & 1U) != 0U;
        const bool     S      = ((insn >> 29U) & 1U) != 0U;
        const uint32_t sh     = (insn >> 22U) & 3U;
        const uint32_t imm12  = (insn >> 10U) & 0xFFFU;
        const uint32_t rn     = (insn >> 5U) & 0x1FU;
        const uint32_t rd     = insn & 0x1FU;
        if (sh > 1U) return false;
        const uint64_t imm = (sh == 1U) ? ((uint64_t)imm12 << 12U) : (uint64_t)imm12;
        const uint64_t op1 = sf ? a64_rx_sp(cpu, rn) : (uint64_t)a64_rw_sp(cpu, rn);
        const uint64_t res = a64_add_sub(cpu, op1, imm, is_sub, S, sf);
        if (S) { if (sf) a64_wx(cpu, rd, res); else a64_ww(cpu, rd, (uint32_t)res); }
        else   { if (sf) a64_wx_sp(cpu, rd, res); else a64_ww_sp(cpu, rd, (uint32_t)res); }
        cpu.pc = next_pc;
        return true;
    }

    // 3. Logical (immediate): AND / ORR / EOR / ANDS
    if ((insn & 0x1F800000U) == 0x12000000U) {
        const bool     sf   = ((insn >> 31U) & 1U) != 0U;
        const uint32_t opc  = (insn >> 29U) & 3U;
        const uint32_t N    = (insn >> 22U) & 1U;
        const uint32_t immr = (insn >> 16U) & 0x3FU;
        const uint32_t imms = (insn >> 10U) & 0x3FU;
        const uint32_t rn   = (insn >> 5U) & 0x1FU;
        const uint32_t rd   = insn & 0x1FU;
        uint64_t imm = 0ULL;
        if (!a64_decode_bmask(N, imms, immr, sf, &imm)) return false;
        const uint64_t lhs = sf ? a64_rx(cpu, rn) : (uint64_t)a64_rw(cpu, rn);
        uint64_t res = (opc == 1U) ? (lhs | imm) : ((opc == 2U) ? (lhs ^ imm) : (lhs & imm));
        if (!sf) res &= 0xFFFFFFFFULL;
        if (opc == 3U) {
            cpu.n = sf ? (((res >> 63U) & 1ULL) != 0ULL) : (((res >> 31U) & 1ULL) != 0ULL);
            cpu.z = (res == 0ULL);
            cpu.c = false;
            cpu.v = false;
            if (sf) a64_wx(cpu, rd, res); else a64_ww(cpu, rd, (uint32_t)res);
        } else {
            if (sf) a64_wx_sp(cpu, rd, res); else a64_ww_sp(cpu, rd, (uint32_t)res);
        }
        cpu.pc = next_pc;
        return true;
    }

    // 4. MOVN / MOVZ / MOVK
    if ((insn & 0x1F800000U) == 0x12800000U) {
        const bool     sf    = ((insn >> 31U) & 1U) != 0U;
        const uint32_t opc   = (insn >> 29U) & 3U;
        const uint32_t hw    = (insn >> 21U) & 3U;
        const uint64_t imm16 = (insn >> 5U) & 0xFFFFU;
        const uint32_t rd    = insn & 0x1FU;
        if (!sf && hw >= 2U) return false;
        const uint32_t sh = hw * 16U;
        uint64_t val = 0ULL;
        if (opc == 0U)      val = ~(imm16 << sh);
        else if (opc == 2U) val = (imm16 << sh);
        else if (opc == 3U) {
            const uint64_t cur = sf ? a64_rx(cpu, rd) : (uint64_t)a64_rw(cpu, rd);
            val = (cur & ~(0xFFFFULL << sh)) | (imm16 << sh);
        } else return false;
        if (sf) a64_wx(cpu, rd, val); else a64_ww(cpu, rd, (uint32_t)val);
        cpu.pc = next_pc;
        return true;
    }

    // 5. Bitfield: SBFM / BFM / UBFM
    if ((insn & 0x1F800000U) == 0x13000000U) {
        const bool     sf    = ((insn >> 31U) & 1U) != 0U;
        const uint32_t opc   = (insn >> 29U) & 3U;
        const uint32_t immr  = (insn >> 16U) & 0x3FU;
        const uint32_t imms  = (insn >> 10U) & 0x3FU;
        const uint32_t rn    = (insn >> 5U) & 0x1FU;
        const uint32_t rd    = insn & 0x1FU;
        const uint32_t width = sf ? 64U : 32U;
        if (opc > 2U || immr >= width || imms >= width) return false;
        const uint64_t src = sf ? a64_rx(cpu, rn) : (uint64_t)a64_rw(cpu, rn);
        const uint64_t dst = sf ? a64_rx(cpu, rd) : (uint64_t)a64_rw(cpu, rd);
        uint64_t res = 0ULL;
        if (imms >= immr) {
            const uint32_t len  = imms - immr + 1U;
            const uint64_t mask = (len == 64U) ? ~0ULL : ((1ULL << len) - 1ULL);
            uint64_t bits = (src >> immr) & mask;
            if (opc == 0U && ((bits >> (len - 1U)) & 1ULL)) bits |= ~mask;
            res = (opc == 1U) ? ((dst & ~mask) | bits) : bits;
        } else {
            const uint32_t lsh      = width - immr;
            const uint32_t len      = imms + 1U;
            const uint64_t low_mask = (1ULL << len) - 1ULL;
            uint64_t bits = (src & low_mask) << lsh;
            if (opc == 0U) {
                const uint32_t top = lsh + len - 1U;
                if ((bits >> top) & 1ULL) bits |= (top >= 63U) ? 0ULL : (~0ULL << (top + 1U));
            }
            res = (opc == 1U) ? ((dst & ~(low_mask << lsh)) | bits) : bits;
        }
        if (sf) a64_wx(cpu, rd, res); else a64_ww(cpu, rd, (uint32_t)res);
        cpu.pc = next_pc;
        return true;
    }

    // 6. EXTR / ROR
    if ((insn & 0x1F800000U) == 0x13800000U) {
        const bool     sf   = ((insn >> 31U) & 1U) != 0U;
        const uint32_t rm   = (insn >> 16U) & 0x1FU;
        const uint32_t imms = (insn >> 10U) & 0x3FU;
        const uint32_t rn   = (insn >> 5U) & 0x1FU;
        const uint32_t rd   = insn & 0x1FU;
        if (sf) {
            const uint64_t hi = a64_rx(cpu, rn), lo = a64_rx(cpu, rm);
            a64_wx(cpu, rd, (imms == 0U) ? lo : ((lo >> imms) | (hi << (64U - imms))));
        } else {
            const uint32_t hi = a64_rw(cpu, rn), lo = a64_rw(cpu, rm), s = imms & 31U;
            a64_ww(cpu, rd, (s == 0U) ? lo : ((lo >> s) | (hi << (32U - s))));
        }
        cpu.pc = next_pc;
        return true;
    }

    // 7. B / BL
    if ((insn & 0x7C000000U) == 0x14000000U) {
        const bool    is_bl  = ((insn >> 31U) & 1U) != 0U;
        const int64_t off    = sign_ext64((uint64_t)(insn & 0x03FFFFFFU), 26U) << 2;
        const uint64_t targ  = (uint64_t)((int64_t)pc + off);
        if (is_bl) {
            if (!is_mapped_code_addr(targ)) {
                a64_wx(cpu, 0U, 0ULL);
                cpu.pc = next_pc;
                return true;
            }
            a64_wx(cpu, 30U, pc + 4ULL);
        }
        cpu.pc = targ;
        return true;
    }

    // 8. CBZ / CBNZ
    if ((insn & 0x7E000000U) == 0x34000000U) {
        const bool     sf    = ((insn >> 31U) & 1U) != 0U;
        const bool     is_nz = ((insn >> 24U) & 1U) != 0U;
        const int64_t  off   = sign_ext64((uint64_t)((insn >> 5U) & 0x7FFFFU), 19U) << 2;
        const uint32_t rt    = insn & 0x1FU;
        const uint64_t val   = sf ? a64_rx(cpu, rt) : (uint64_t)a64_rw(cpu, rt);
        if (is_nz ? (val != 0ULL) : (val == 0ULL)) next_pc = (uint64_t)((int64_t)pc + off);
        cpu.pc = next_pc;
        return true;
    }

    // 9. TBZ / TBNZ
    if ((insn & 0x7E000000U) == 0x36000000U) {
        const uint32_t bit   = (((insn >> 31U) & 1U) << 5U) | ((insn >> 19U) & 0x1FU);
        const bool     is_nz = ((insn >> 24U) & 1U) != 0U;
        const int64_t  off   = sign_ext64((uint64_t)((insn >> 5U) & 0x3FFFU), 14U) << 2;
        const uint32_t rt    = insn & 0x1FU;
        const bool     set   = ((a64_rx(cpu, rt) >> bit) & 1ULL) != 0ULL;
        if (is_nz ? set : !set) next_pc = (uint64_t)((int64_t)pc + off);
        cpu.pc = next_pc;
        return true;
    }

    // 10. B.cond
    if ((insn & 0xFF000010U) == 0x54000000U) {
        const uint32_t cond = insn & 0xFU;
        const int64_t  off  = sign_ext64((uint64_t)((insn >> 5U) & 0x7FFFFU), 19U) << 2;
        if (a64_cond(cpu, cond)) next_pc = (uint64_t)((int64_t)pc + off);
        cpu.pc = next_pc;
        return true;
    }

    // 11. SVC #0 / NOP / Hints / BR / BLR / RET
    if ((insn & 0xFF000000U) == 0xD4000000U) {
        if ((insn & 0xFFE0001FU) == 0xD4000001U) {
            const uint64_t sysno = cpu.x[8];
            if (sysno == 93ULL || sysno == 94ULL) { // __NR_exit
                *out_clean_stop = true;
                cpu.pc = next_pc;
                return true;
            }
            if (sysno == 64ULL) { // __NR_write(fd=x0, buf=x1, count=x2)
                uint64_t sample = 0ULL;
                const uint8_t rd_w = (cpu.x[2] >= 8ULL) ? 8U : ((cpu.x[2] >= 4ULL) ? 4U : 1U);
                if (cpu.x[2] > 0ULL && vmem_read_n(cpu.x[1], rd_w, &sample)) {
                    note_mem_read(cpu.x[1], rd_w, sample);
                }
                a64_wx(cpu, 0U, cpu.x[2]);
            } else {
                a64_wx(cpu, 0U, 0ULL);
            }
            cpu.pc = next_pc;
            return true;
        }
        *out_clean_stop = true;
        return true;
    }
    if ((insn & 0xFFC00000U) == 0xD5000000U) {
        cpu.pc = next_pc;
        return true;
    }
    if ((insn & 0xFE1FFC1FU) == 0xD61F0000U) {
        const uint32_t opc    = (insn >> 21U) & 0xFU;
        const uint32_t rn     = (insn >> 5U) & 0x1FU;
        const uint64_t target = a64_rx(cpu, rn);
        if (opc == 0U) {
            if (!is_mapped_code_addr(target)) {
                if (cpu.x[30] == kRetSentinel || cpu.x[30] == 0ULL) *out_clean_stop = true;
                cpu.pc = cpu.x[30];
                return true;
            }
            cpu.pc = target;
            return true;
        }
        if (opc == 1U) {
            if (!is_mapped_code_addr(target)) {
                a64_wx(cpu, 0U, 0ULL);
                cpu.pc = next_pc;
                return true;
            }
            a64_wx(cpu, 30U, pc + 4ULL);
            cpu.pc = target;
            return true;
        }
        if (opc == 2U) {
            cpu.pc = target;
            if (target == kRetSentinel || target == 0ULL) *out_clean_stop = true;
            return true;
        }
    }

    // 12. Load Literal (PC-relative)
    if ((insn & 0x3B000000U) == 0x18000000U && ((insn & 0x04000000U) == 0U)) {
        const uint32_t opc  = (insn >> 30U) & 3U;
        const int64_t  off  = sign_ext64((uint64_t)((insn >> 5U) & 0x7FFFFU), 19U) << 2;
        const uint32_t rt   = insn & 0x1FU;
        const uint64_t addr = (uint64_t)((int64_t)pc + off);
        uint64_t v = 0ULL;
        if (opc == 0U)      { if (!traced_vread(addr, 4U, &v)) return false; a64_ww(cpu, rt, (uint32_t)v); }
        else if (opc == 1U) { if (!traced_vread(addr, 8U, &v)) return false; a64_wx(cpu, rt, v); }
        else if (opc == 2U) { if (!traced_vread(addr, 4U, &v)) return false; a64_wx(cpu, rt, (uint64_t)(int64_t)(int32_t)v); }
        cpu.pc = next_pc;
        return true;
    }

    // 13. STP / LDP / LDPSW
    if ((insn & 0x3E000000U) == 0x28000000U) {
        const uint32_t opc   = (insn >> 30U) & 3U;
        const uint32_t mode  = (insn >> 23U) & 3U;
        const bool     is_ld = ((insn >> 22U) & 1U) != 0U;
        const int64_t  imm7  = sign_ext64((uint64_t)((insn >> 15U) & 0x7FU), 7U);
        const uint32_t rt2   = (insn >> 10U) & 0x1FU;
        const uint32_t rn    = (insn >> 5U) & 0x1FU;
        const uint32_t rt    = insn & 0x1FU;
        const uint8_t  scale = (opc == 2U) ? 8U : 4U;
        const int64_t  off   = imm7 * (int64_t)scale;
        const uint64_t base  = a64_rx_sp(cpu, rn);
        const uint64_t addr  = (mode == 1U) ? base : (uint64_t)((int64_t)base + off);

        if (!is_ld) {
            const uint64_t v1 = (opc == 2U) ? a64_rx(cpu, rt)  : (uint64_t)a64_rw(cpu, rt);
            const uint64_t v2 = (opc == 2U) ? a64_rx(cpu, rt2) : (uint64_t)a64_rw(cpu, rt2);
            if (!vmem_write_n(addr, scale, v1) || !vmem_write_n(addr + scale, scale, v2)) return false;
            note_mem_write(addr, scale, v1);
        } else {
            uint64_t v1 = 0ULL, v2 = 0ULL;
            if (!vmem_read_n(addr, scale, &v1) || !vmem_read_n(addr + scale, scale, &v2)) return false;
            note_mem_read(addr, scale, v1);
            if (opc == 2U)      { a64_wx(cpu, rt, v1); a64_wx(cpu, rt2, v2); }
            else if (opc == 1U) { a64_wx(cpu, rt, (uint64_t)(int64_t)(int32_t)v1); a64_wx(cpu, rt2, (uint64_t)(int64_t)(int32_t)v2); }
            else                { a64_ww(cpu, rt, (uint32_t)v1); a64_ww(cpu, rt2, (uint32_t)v2); }
        }
        if (mode == 1U || mode == 3U) a64_wx_sp(cpu, rn, (uint64_t)((int64_t)base + off));
        cpu.pc = next_pc;
        return true;
    }

    // 14. Load/Store Register (unsigned immediate)
    if ((insn & 0x3B000000U) == 0x39000000U && ((insn & 0x04000000U) == 0U)) {
        const uint32_t size  = (insn >> 30U) & 3U;
        const uint32_t opc   = (insn >> 22U) & 3U;
        const uint32_t imm12 = (insn >> 10U) & 0xFFFU;
        const uint32_t rn    = (insn >> 5U) & 0x1FU;
        const uint32_t rt    = insn & 0x1FU;
        const uint64_t addr  = a64_rx_sp(cpu, rn) + ((uint64_t)imm12 << size);
        if (!a64_ldst_single(cpu, size, opc, rt, addr)) return false;
        cpu.pc = next_pc;
        return true;
    }

    // 15. Load/Store Register (register offset / unscaled / pre / post)
    if ((insn & 0x3B000000U) == 0x38000000U && ((insn & 0x04000000U) == 0U)) {
        const uint32_t size = (insn >> 30U) & 3U;
        const uint32_t opc  = (insn >> 22U) & 3U;
        const uint32_t rn   = (insn >> 5U) & 0x1FU;
        const uint32_t rt   = insn & 0x1FU;

        if (((insn >> 21U) & 1U) == 1U && ((insn >> 10U) & 3U) == 2U) {
            const uint32_t rm     = (insn >> 16U) & 0x1FU;
            const uint32_t option = (insn >> 13U) & 7U;
            const uint32_t S      = (insn >> 12U) & 1U;
            const uint64_t off    = a64_ext_reg(a64_rx(cpu, rm), option, S ? size : 0U);
            if (!a64_ldst_single(cpu, size, opc, rt, a64_rx_sp(cpu, rn) + off)) return false;
            cpu.pc = next_pc;
            return true;
        }
        if (((insn >> 21U) & 1U) == 0U) {
            const uint32_t mode = (insn >> 10U) & 3U;
            const int64_t  imm9 = sign_ext64((uint64_t)((insn >> 12U) & 0x1FFU), 9U);
            const uint64_t base = a64_rx_sp(cpu, rn);
            const uint64_t addr = (mode == 1U) ? base : (uint64_t)((int64_t)base + imm9);
            if (!a64_ldst_single(cpu, size, opc, rt, addr)) return false;
            if (mode == 1U || mode == 3U) a64_wx_sp(cpu, rn, (uint64_t)((int64_t)base + imm9));
            cpu.pc = next_pc;
            return true;
        }
    }

    // 16. Logical (shifted register): AND / BIC / ORR / ORN / EOR / EON / ANDS / BICS
    if ((insn & 0x1F000000U) == 0x0A000000U) {
        const bool     sf    = ((insn >> 31U) & 1U) != 0U;
        const uint32_t opc   = (insn >> 29U) & 3U;
        const uint32_t shift = (insn >> 22U) & 3U;
        const bool     inv   = ((insn >> 21U) & 1U) != 0U;
        const uint32_t rm    = (insn >> 16U) & 0x1FU;
        const uint32_t imm6  = (insn >> 10U) & 0x3FU;
        const uint32_t rn    = (insn >> 5U) & 0x1FU;
        const uint32_t rd    = insn & 0x1FU;

        const uint64_t lhs = sf ? a64_rx(cpu, rn) : (uint64_t)a64_rw(cpu, rn);
        const uint64_t raw = sf ? a64_rx(cpu, rm) : (uint64_t)a64_rw(cpu, rm);
        uint64_t rhs = a64_shift(raw, shift, imm6, sf);
        if (inv) rhs = ~rhs;
        uint64_t res = (opc == 1U) ? (lhs | rhs) : ((opc == 2U) ? (lhs ^ rhs) : (lhs & rhs));
        if (!sf) res &= 0xFFFFFFFFULL;
        if (opc == 3U) {
            cpu.n = sf ? (((res >> 63U) & 1ULL) != 0ULL) : (((res >> 31U) & 1ULL) != 0ULL);
            cpu.z = (res == 0ULL);
            cpu.c = false;
            cpu.v = false;
        }
        if (sf) a64_wx(cpu, rd, res); else a64_ww(cpu, rd, (uint32_t)res);
        cpu.pc = next_pc;
        return true;
    }

    // 17. Add/Sub (shifted or extended register)
    if ((insn & 0x1F200000U) == 0x0B000000U) {
        const bool     sf     = ((insn >> 31U) & 1U) != 0U;
        const bool     is_sub = ((insn >> 30U) & 1U) != 0U;
        const bool     S      = ((insn >> 29U) & 1U) != 0U;
        const uint32_t shift  = (insn >> 22U) & 3U;
        const uint32_t rm     = (insn >> 16U) & 0x1FU;
        const uint32_t imm6   = (insn >> 10U) & 0x3FU;
        const uint32_t rn     = (insn >> 5U) & 0x1FU;
        const uint32_t rd     = insn & 0x1FU;
        if (shift == 3U) return false;
        const uint64_t lhs = sf ? a64_rx(cpu, rn) : (uint64_t)a64_rw(cpu, rn);
        const uint64_t rhs = a64_shift(sf ? a64_rx(cpu, rm) : (uint64_t)a64_rw(cpu, rm), shift, imm6, sf);
        const uint64_t res = a64_add_sub(cpu, lhs, rhs, is_sub, S, sf);
        if (sf) a64_wx(cpu, rd, res); else a64_ww(cpu, rd, (uint32_t)res);
        cpu.pc = next_pc;
        return true;
    }
    if ((insn & 0x1F200000U) == 0x0B200000U) {
        const bool     sf     = ((insn >> 31U) & 1U) != 0U;
        const bool     is_sub = ((insn >> 30U) & 1U) != 0U;
        const bool     S      = ((insn >> 29U) & 1U) != 0U;
        const uint32_t rm     = (insn >> 16U) & 0x1FU;
        const uint32_t option = (insn >> 13U) & 7U;
        const uint32_t imm3   = (insn >> 10U) & 7U;
        const uint32_t rn     = (insn >> 5U) & 0x1FU;
        const uint32_t rd     = insn & 0x1FU;
        const uint64_t lhs = sf ? a64_rx_sp(cpu, rn) : (uint64_t)a64_rw_sp(cpu, rn);
        const uint64_t rhs = a64_ext_reg(a64_rx(cpu, rm), option, imm3);
        const uint64_t res = a64_add_sub(cpu, lhs, rhs, is_sub, S, sf);
        if (S) { if (sf) a64_wx(cpu, rd, res); else a64_ww(cpu, rd, (uint32_t)res); }
        else   { if (sf) a64_wx_sp(cpu, rd, res); else a64_ww_sp(cpu, rd, (uint32_t)res); }
        cpu.pc = next_pc;
        return true;
    }

    // 18. Conditional Select (CSEL / CSINC / CSINV / CSNEG)
    if ((insn & 0x1FE00000U) == 0x1A800000U) {
        const bool     sf   = ((insn >> 31U) & 1U) != 0U;
        const bool     op   = ((insn >> 30U) & 1U) != 0U;
        const uint32_t rm   = (insn >> 16U) & 0x1FU;
        const uint32_t cond = (insn >> 12U) & 0xFU;
        const bool     o2   = ((insn >> 10U) & 1U) != 0U;
        const uint32_t rn   = (insn >> 5U) & 0x1FU;
        const uint32_t rd   = insn & 0x1FU;
        uint64_t res = 0ULL;
        if (a64_cond(cpu, cond)) {
            res = sf ? a64_rx(cpu, rn) : (uint64_t)a64_rw(cpu, rn);
        } else {
            res = sf ? a64_rx(cpu, rm) : (uint64_t)a64_rw(cpu, rm);
            if (op) res = ~res;
            if (o2) res += 1ULL;
        }
        if (sf) a64_wx(cpu, rd, res); else a64_ww(cpu, rd, (uint32_t)res);
        cpu.pc = next_pc;
        return true;
    }

    // 19. 2-source: UDIV / SDIV / LSLV / LSRV / ASRV / RORV
    if ((insn & 0x1FE00000U) == 0x1AC00000U) {
        const bool     sf  = ((insn >> 31U) & 1U) != 0U;
        const uint32_t rm  = (insn >> 16U) & 0x1FU;
        const uint32_t opc = (insn >> 10U) & 0x3FU;
        const uint32_t rn  = (insn >> 5U) & 0x1FU;
        const uint32_t rd  = insn & 0x1FU;
        const uint64_t a = sf ? a64_rx(cpu, rn) : (uint64_t)a64_rw(cpu, rn);
        const uint64_t b = sf ? a64_rx(cpu, rm) : (uint64_t)a64_rw(cpu, rm);
        uint64_t res = 0ULL;
        if (opc == 0x02U) res = (b == 0ULL) ? 0ULL : (a / b);
        else if (opc == 0x03U) {
            if (b == 0ULL) res = 0ULL;
            else if (sf)   res = (uint64_t)((int64_t)a / (int64_t)b);
            else           res = (uint64_t)(uint32_t)((int32_t)a / (int32_t)b);
        } else if (opc >= 0x08U && opc <= 0x0BU) {
            res = a64_shift(a, opc - 0x08U, (uint32_t)b, sf);
        } else return false;
        if (sf) a64_wx(cpu, rd, res); else a64_ww(cpu, rd, (uint32_t)res);
        cpu.pc = next_pc;
        return true;
    }

    // 20. 3-source: MADD (MUL) / MSUB / SMADDL / UMADDL / SMULH / UMULH
    if ((insn & 0x1F000000U) == 0x1B000000U) {
        const bool     sf   = ((insn >> 31U) & 1U) != 0U;
        const uint32_t op31 = (insn >> 21U) & 7U;
        const uint32_t rm   = (insn >> 16U) & 0x1FU;
        const bool     o0   = ((insn >> 15U) & 1U) != 0U;
        const uint32_t ra   = (insn >> 10U) & 0x1FU;
        const uint32_t rn   = (insn >> 5U) & 0x1FU;
        const uint32_t rd   = insn & 0x1FU;

        if (op31 == 0U) {
            if (sf) {
                const uint64_t prod = a64_rx(cpu, rn) * a64_rx(cpu, rm);
                const uint64_t acc  = a64_rx(cpu, ra);
                a64_wx(cpu, rd, o0 ? (acc - prod) : (acc + prod));
            } else {
                const uint32_t prod = a64_rw(cpu, rn) * a64_rw(cpu, rm);
                const uint32_t acc  = a64_rw(cpu, ra);
                a64_ww(cpu, rd, o0 ? (acc - prod) : (acc + prod));
            }
            cpu.pc = next_pc;
            return true;
        }
        if (op31 == 1U && sf) {
            const int64_t prod = (int64_t)(int32_t)a64_rw(cpu, rn) * (int64_t)(int32_t)a64_rw(cpu, rm);
            const int64_t acc  = (int64_t)a64_rx(cpu, ra);
            a64_wx(cpu, rd, (uint64_t)(o0 ? (acc - prod) : (acc + prod)));
            cpu.pc = next_pc;
            return true;
        }
        if (op31 == 5U && sf) {
            const uint64_t prod = (uint64_t)a64_rw(cpu, rn) * (uint64_t)a64_rw(cpu, rm);
            const uint64_t acc  = a64_rx(cpu, ra);
            a64_wx(cpu, rd, o0 ? (acc - prod) : (acc + prod));
            cpu.pc = next_pc;
            return true;
        }
        if (op31 == 6U && sf && !o0) {
            const unsigned __int128 prod = (unsigned __int128)a64_rx(cpu, rn) * (unsigned __int128)a64_rx(cpu, rm);
            a64_wx(cpu, rd, (uint64_t)(prod >> 64U));
            cpu.pc = next_pc;
            return true;
        }
    }

    return false;
}

__attribute__((noinline))
bool run_arm64_tracer(uint64_t start_pc, const char *arg_or_hex, uint32_t max_steps) {
    kmemset(g_ws->vstack, 0, sizeof(g_ws->vstack));
    kmemset(g_ws->varg, 0, sizeof(g_ws->varg));
    g_ws->dirty_count = 0U;

    A64MicroCpu &cpu = g_ws->a64_cur;
    kmemset(&cpu, 0, sizeof(cpu));
    cpu.pc    = start_pc;
    cpu.sp    = kVStackInitSp;
    cpu.x[29] = kVStackInitSp;
    cpu.x[30] = kRetSentinel; // LR

    const char  *arg_s    = arg_or_hex ? arg_or_hex : "";
    const size_t arg_len  = kstrlen(arg_s);
    const size_t copy_len = (arg_len < 1024U) ? arg_len : 1024U;
    if (copy_len > 0U) {
        kmemcpy(g_ws->varg, arg_s, copy_len);
    }
    g_ws->varg[copy_len] = '\0';

    const char *prog = g_target.filepath[0] ? g_target.filepath : "arm64_target";
    copy_str_safe((char *)(g_ws->varg + (kVArgProgStr - kVArgBase)), 128U, prog);

    // Populate Linux AArch64 _start stack layout [SP]=argc, [SP+8]=argv[0], [SP+16]=argv[1]
    if (arg_s[0] != '\0') {
        vmem_write_n(kVStackInitSp + 0ULL,  8U, 2ULL);
        vmem_write_n(kVStackInitSp + 8ULL,  8U, kVArgProgStr);
        vmem_write_n(kVStackInitSp + 16ULL, 8U, kVArgBase);
        vmem_write_n(kVStackInitSp + 24ULL, 8U, 0ULL);
    } else {
        vmem_write_n(kVStackInitSp + 0ULL,  8U, 1ULL);
        vmem_write_n(kVStackInitSp + 8ULL,  8U, kVArgProgStr);
        vmem_write_n(kVStackInitSp + 16ULL, 8U, 0ULL);
    }

    uint64_t parsed_num = 0ULL;
    if (arg_s[0] != '\0' && parse_numeric_arg(arg_s, &parsed_num)) {
        cpu.x[0] = parsed_num;
        cpu.x[1] = kVArgBase;
    } else if (arg_s[0] != '\0') {
        cpu.x[0] = kVArgBase;
        cpu.x[1] = (uint64_t)copy_len;
    } else {
        cpu.x[0] = 0ULL;
    }

    g_at_bb_leader = true;

    for (uint32_t step = 0U; step < max_steps; ++step) {
        const uint64_t pc = cpu.pc;
        if (pc == kRetSentinel || pc == 0ULL) break;

        g_ws->a64_prev      = cpu;
        g_ws->cur_mem_op    = TRACE_MEM_NONE;
        g_ws->cur_mem_width = 0U;
        g_ws->cur_mem_addr  = 0ULL;
        g_ws->cur_mem_val   = 0ULL;

        if (vmem_fetch_insn(pc, g_ws->ibuf, 4U) < 4U) break;
        const uint32_t word = read_le32(g_ws->ibuf);
        cross_disasm_arm64(g_ws->ibuf, 4U, pc, &g_ws->insn);

        exec_trace_rec_t &rec = g_ws->draft;
        TraceRecMeta     &m   = g_ws->draft_meta;
        kmemset(&rec, 0, sizeof(rec));
        kmemset(&m, 0, sizeof(m));

        format_sym_plus_off(pc, rec.sym_off, sizeof(rec.sym_off));
        if (g_at_bb_leader) {
            record_bb_visit(pc, rec.sym_off);
            g_at_bb_leader = false;
        }

        if (g_ws->insn.operands[0] != '\0') {
            ksnprintf(rec.disasm, sizeof(rec.disasm), "%s %s", g_ws->insn.mnemonic, g_ws->insn.operands);
        } else {
            copy_str_safe(rec.disasm, sizeof(rec.disasm), g_ws->insn.mnemonic);
        }

        kmemcpy(m.raw_bytes, g_ws->ibuf, 4U);
        m.raw_len   = 4U;
        m.is_branch = (g_ws->insn.is_branch || g_ws->insn.is_cond_branch ||
                       g_ws->insn.is_call   || g_ws->insn.is_ret);

        bool clean_stop = false;
        const bool step_ok = a64_step_one(word, &clean_stop);
        if (!step_ok && !clean_stop) {
            break;
        }

        g_stats.total_steps++;
        g_stats.end_pc = pc;

        format_a64_reg_delta(g_ws->a64_prev, cpu, rec.reg_delta, sizeof(rec.reg_delta));

        if (m.is_branch) {
            g_at_bb_leader = true;
            m.branch_taken = g_ws->insn.is_cond_branch ? (cpu.pc != (pc + 4ULL)) : true;
        }

        rec.step_idx     = g_stats.total_steps;
        rec.arch_machine = NEXUS_EM_AARCH64;
        rec.pc           = pc;
        rec.mem_op       = g_ws->cur_mem_op;
        rec.mem_width    = g_ws->cur_mem_width;
        rec.mem_addr     = g_ws->cur_mem_addr;
        rec.mem_val      = g_ws->cur_mem_val;
        rec.ret_or_x0    = cpu.x[0];

        push_trace_record(rec, m);

        if (clean_stop || cpu.pc == kRetSentinel || cpu.pc == 0ULL) {
            break;
        }
    }

    g_stats.final_ret_val = cpu.x[0];
    return (g_stats.total_steps > 0U);
}

// ============================================================================
// Formatting, Filtering & Log Export Helpers
// ============================================================================

void format_raw_opcode_preview(const TraceRecMeta &m, char *out, size_t cap) {
    out[0] = '\0';
    size_t len = 0;
    const uint8_t show = (m.raw_len > 6U) ? 6U : m.raw_len;
    for (uint8_t i = 0; i < show; ++i) {
        const int n = ksnprintf(out + len, cap - len, "%s%02x",
                                (i > 0U) ? " " : "", (unsigned)m.raw_bytes[i]);
        if (n > 0) len += (size_t)n;
    }
    if (m.raw_len > 6U && len + 3U < cap) {
        out[len++] = '.';
        out[len++] = '.';
        out[len]   = '\0';
    }
}

void format_mem_ascii_preview(uint64_t val, uint8_t width, char *out, size_t cap) {
    if (!out || cap < 4U) return;
    const uint8_t w = (width >= 1U && width <= 8U) ? width : 1U;
    size_t p = 0U;
    for (uint8_t i = 0; i < w && p + 1U < cap; ++i) {
        const uint8_t b = (uint8_t)((val >> (i * 8U)) & 0xFFULL);
        out[p++] = (b >= 0x20U && b <= 0x7EU) ? (char)b : '.';
    }
    out[p] = '\0';
}

bool record_matches_filter(const exec_trace_rec_t &rec,
                           const TraceRecMeta &meta,
                           const char *filter_tok) {
    if (!filter_tok) return true;
    while (*filter_tok != '\0' && kisspace(*filter_tok)) ++filter_tok;
    if (*filter_tok == '\0' || kstrcasecmp(filter_tok, "all") == 0 || kstrcmp(filter_tok, "*") == 0) {
        return true;
    }
    if (kstrcasecmp(filter_tok, "mem") == 0 || kstrcasecmp(filter_tok, "memory") == 0) {
        return rec.mem_op != TRACE_MEM_NONE;
    }
    if (kstrcasecmp(filter_tok, "rd") == 0 || kstrcasecmp(filter_tok, "read") == 0) {
        return rec.mem_op == TRACE_MEM_READ;
    }
    if (kstrcasecmp(filter_tok, "wr") == 0 || kstrcasecmp(filter_tok, "write") == 0) {
        return rec.mem_op == TRACE_MEM_WRITE;
    }
    if (kstrcasecmp(filter_tok, "branch") == 0 || kstrcasecmp(filter_tok, "br") == 0) {
        return meta.is_branch;
    }

    if (str_icontains(rec.reg_delta, filter_tok) ||
        str_icontains(rec.disasm, filter_tok)    ||
        str_icontains(rec.sym_off, filter_tok)) {
        return true;
    }

    ksnprintf(g_ws->pc_hex_str, sizeof(g_ws->pc_hex_str), "0x%08llx", (unsigned long long)rec.pc);
    if (str_icontains(g_ws->pc_hex_str, filter_tok)) return true;

    if (rec.mem_op != TRACE_MEM_NONE) {
        ksnprintf(g_ws->mem_addr_str, sizeof(g_ws->mem_addr_str), "0x%08llx", (unsigned long long)rec.mem_addr);
        ksnprintf(g_ws->mem_val_str, sizeof(g_ws->mem_val_str), "0x%llx", (unsigned long long)rec.mem_val);
        if (str_icontains(g_ws->mem_addr_str, filter_tok) ||
            str_icontains(g_ws->mem_val_str, filter_tok)) {
            return true;
        }
    }
    return false;
}

void append_str_buf(char *buf, size_t cap, size_t *io_len, const char *src) {
    if (!buf || !io_len || !src || *io_len + 1U >= cap) return;
    size_t pos = *io_len;
    for (size_t i = 0; src[i] != '\0' && pos + 1U < cap; ++i) {
        buf[pos++] = src[i];
    }
    buf[pos] = '\0';
    *io_len  = pos;
}

void normalize_save_path(const char *in_path, char *out_norm, size_t cap) {
    if (!out_norm || cap == 0) return;
    out_norm[0] = '\0';
    if (!in_path) return;
    const char *p = in_path;
    while (*p == '/' || kisspace(*p)) ++p;
    if (p[0] == '.' && p[1] == '/') {
        p += 2;
        while (*p == '/') ++p;
    }
    copy_str_safe(out_norm, cap, p);
}

} // namespace

// ============================================================================
// Public C API Implementation (include/exec_trace.h)
// ============================================================================

EXTERN_C_BEGIN

void trace_engine_init(void) {
    kmemset(&g_stats, 0, sizeof(g_stats));
    g_ring_start   = 0U;
    g_active_flags = TRACE_FLG_ALL;
    g_at_bb_leader = true;
}

void trace_engine_reset(void) {
    kmemset(&g_stats, 0, sizeof(g_stats));
    g_ring_start   = 0U;
    g_active_flags = TRACE_FLG_ALL;
    g_at_bb_leader = true;
    if (g_ws) {
        g_ws->dirty_count = 0U;
        g_ws->bb_count    = 0U;
    }
}

const exec_trace_stats_t *trace_get_stats(void) {
    return &g_stats;
}

bool trace_run_target(const char *func_or_entry,
                      const char *arg_or_hex,
                      uint32_t max_steps,
                      uint32_t flags,
                      exec_trace_stats_t *out_stats) {
    if (!g_target.loaded) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[TRACE] No target loaded. Run `load <target>` first.\n");
        return false;
    }
    if (!ensure_trace_arena()) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[TRACE] Out of Enterprise Arena memory allocating %u-record ring buffer.\n",
                      (unsigned)TRACE_MAX_RECORDS);
        return false;
    }

    trace_engine_reset();

    const uint32_t eff_steps = (max_steps == 0U)
                               ? kDefaultMaxSteps
                               : ((max_steps > kHardMaxSteps) ? kHardMaxSteps : max_steps);
    g_active_flags = (flags == 0U) ? TRACE_FLG_ALL : flags;

    uint64_t start_pc = 0ULL;
    bool     is_default_start = false;
    if (!resolve_entry_target(func_or_entry, &start_pc,
                              g_stats.entry_label, sizeof(g_stats.entry_label),
                              &is_default_start)) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[TRACE] Symbol or entry '%s' not found in '%s'.\n",
                      func_or_entry ? func_or_entry : "(entry)", g_target.filepath);
        return false;
    }

    copy_str_safe(g_stats.target_name, sizeof(g_stats.target_name), g_target.filepath);
    g_stats.arch_machine = g_target.is_pe64 ? NEXUS_EM_X86_64 : g_target.elf_machine;
    g_stats.start_pc     = start_pc;
    g_stats.end_pc       = start_pc;

    bool ok = false;
    if (g_target.elf_machine == NEXUS_EM_AARCH64) {
        ok = run_arm64_tracer(start_pc, arg_or_hex, eff_steps);
    } else if (g_target.elf_machine == NEXUS_EM_X86_64 || g_target.is_pe64) {
        const bool use_hw_ring3 =
            (!g_target.is_pe64 &&
             g_target.elf_type == kElfEtExec &&
             is_default_start &&
             start_pc == g_target.entry_vaddr);
        if (use_hw_ring3) {
            ok = run_x64_ring3_singlestep(arg_or_hex, eff_steps);
        } else {
            ok = run_x64_micro_emulator(start_pc, g_stats.entry_label, arg_or_hex, eff_steps);
        }
    } else {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[TRACE] Unsupported architecture (e_machine=%u) for execution tracer.\n",
                      (unsigned)g_target.elf_machine);
        return false;
    }

    g_stats.has_run = ok;
    if (out_stats) {
        *out_stats = g_stats;
    }
    return ok;
}

void trace_print_records(uint32_t max_rows, const char *filter_tok) {
    if (!g_stats.has_run || !g_trace_recs || !g_trace_meta || !g_ws) {
        kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                      "[TRACE] No trace records available. Run a trace target first.\n");
        return;
    }

    const uint32_t row_cap = (max_rows == 0U) ? 128U : max_rows;
    const char *arch_str   = (g_stats.arch_machine == NEXUS_EM_AARCH64) ? "ARM64 (AArch64)" : "x86_64";
    const char *ret_reg    = (g_stats.arch_machine == NEXUS_EM_AARCH64) ? "X0" : "RAX";

    kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                  "=== [TRACE] Multi-Arch Cycle & Memory Dataflow Trace (%s :: %s) ===\n",
                  g_stats.target_name, g_stats.entry_label);
    kprintf_color(COLOR_FG_DIM, kAnsiDim,
                  "  Arch: %s | Start: 0x%08llx -> End: 0x%08llx | Filter: %s\n",
                  arch_str,
                  (unsigned long long)g_stats.start_pc,
                  (unsigned long long)g_stats.end_pc,
                  (filter_tok && filter_tok[0] != '\0') ? filter_tok : "ALL");

    uint32_t shown = 0U;
    uint32_t matched_total = 0U;

    for (uint32_t i = 0U; i < g_stats.steps_recorded; ++i) {
        const uint32_t slot = (g_ring_start + i) % TRACE_MAX_RECORDS;
        const exec_trace_rec_t &rec  = g_trace_recs[slot];
        const TraceRecMeta     &meta = g_trace_meta[slot];

        if (!record_matches_filter(rec, meta, filter_tok)) {
            continue;
        }
        matched_total++;
        if (shown >= row_cap) {
            continue;
        }
        shown++;

        format_raw_opcode_preview(meta, g_ws->hex_bytes_str, sizeof(g_ws->hex_bytes_str));

        if (rec.reg_delta[0] != '\0') {
            kprintf_color(COLOR_FG_PRIMARY, kAnsiPrimary,
                          "  [TRACE-CODE] [%04u] 0x%08llx <%s>  %-19s %-30s | \xce\x94 %s\n",
                          (unsigned)rec.step_idx,
                          (unsigned long long)rec.pc,
                          rec.sym_off,
                          g_ws->hex_bytes_str,
                          rec.disasm,
                          rec.reg_delta);
        } else {
            kprintf_color(COLOR_FG_DIM, kAnsiDim,
                          "  [TRACE-CODE] [%04u] 0x%08llx <%s>  %-19s %s\n",
                          (unsigned)rec.step_idx,
                          (unsigned long long)rec.pc,
                          rec.sym_off,
                          g_ws->hex_bytes_str,
                          rec.disasm);
        }

        if (rec.mem_op == TRACE_MEM_READ) {
            format_mem_ascii_preview(rec.mem_val, rec.mem_width,
                                     g_ws->ascii_preview, sizeof(g_ws->ascii_preview));
            kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                          "         \xe2\x94\x94\xe2\x94\x80 [TRACE-MEM] [MEM-RD %uB] @ 0x%08llx => 0x%llx ('%s')\n",
                          (unsigned)rec.mem_width,
                          (unsigned long long)rec.mem_addr,
                          (unsigned long long)rec.mem_val,
                          g_ws->ascii_preview);
        } else if (rec.mem_op == TRACE_MEM_WRITE) {
            format_mem_ascii_preview(rec.mem_val, rec.mem_width,
                                     g_ws->ascii_preview, sizeof(g_ws->ascii_preview));
            kprintf_color(COLOR_NEON_MAGENTA, kAnsiMagenta,
                          "         \xe2\x94\x94\xe2\x94\x80 [TRACE-MEM] [MEM-WR %uB] @ 0x%08llx <= 0x%llx ('%s')\n",
                          (unsigned)rec.mem_width,
                          (unsigned long long)rec.mem_addr,
                          (unsigned long long)rec.mem_val,
                          g_ws->ascii_preview);
        }
    }

    if (matched_total > shown) {
        kprintf_color(COLOR_FG_DIM, kAnsiDim,
                      "  ... (%u additional matching trace steps omitted; %u total matched) ...\n",
                      (unsigned)(matched_total - shown), (unsigned)matched_total);
    }

    kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                  "  Final Return (RAX/X0) = 0x%llx (%s = 0x%016llx, dec = %llu)\n",
                  (unsigned long long)g_stats.final_ret_val,
                  ret_reg,
                  (unsigned long long)g_stats.final_ret_val,
                  (unsigned long long)g_stats.final_ret_val);
    kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                  "  Metrics: Steps=%u (Recorded=%u) | MemRD=%u | MemWR=%u | BranchesTaken=%u | UniqueBBs=%u\n",
                  (unsigned)g_stats.total_steps,
                  (unsigned)g_stats.steps_recorded,
                  (unsigned)g_stats.mem_reads,
                  (unsigned)g_stats.mem_writes,
                  (unsigned)g_stats.branches_taken,
                  (unsigned)g_stats.unique_bbs);
}

void trace_print_summary(void) {
    if (!g_stats.has_run || !g_ws) {
        kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                      "[TRACE] No execution trace recorded yet.\n");
        return;
    }

    const char *arch_str = (g_stats.arch_machine == NEXUS_EM_AARCH64) ? "ARM64 (AArch64)" : "x86_64";
    kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                  "=== [TRACE-SUMMARY] Execution & Dataflow Profile (%s :: %s) ===\n",
                  g_stats.target_name, g_stats.entry_label);
    kprintf_color(COLOR_FG_PRIMARY, kAnsiPrimary,
                  "  Architecture   : %s\n"
                  "  PC Span        : 0x%08llx -> 0x%08llx\n"
                  "  Instructions   : %u executed (%u retained in %u-slot Enterprise ring)\n"
                  "  Memory Ops     : %u reads | %u writes (%u total dataflow events)\n"
                  "  Control Flow   : %u branches taken | %u unique basic blocks\n",
                  arch_str,
                  (unsigned long long)g_stats.start_pc,
                  (unsigned long long)g_stats.end_pc,
                  (unsigned)g_stats.total_steps,
                  (unsigned)g_stats.steps_recorded,
                  (unsigned)TRACE_MAX_RECORDS,
                  (unsigned)g_stats.mem_reads,
                  (unsigned)g_stats.mem_writes,
                  (unsigned)(g_stats.mem_reads + g_stats.mem_writes),
                  (unsigned)g_stats.branches_taken,
                  (unsigned)g_stats.unique_bbs);
    kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                  "  Final Return   : Final Return (RAX/X0) = 0x%llx (0x%016llx)\n",
                  (unsigned long long)g_stats.final_ret_val,
                  (unsigned long long)g_stats.final_ret_val);

    // Select top 8 hot basic blocks without modifying table order
    uint32_t top_n = 0U;
    for (uint32_t i = 0U; i < g_ws->bb_count; ++i) {
        TraceBbSlot *cand = &g_ws->bbs[i];
        uint32_t pos = top_n;
        while (pos > 0U && cand->hits > g_ws->top_bbs[pos - 1U]->hits) {
            if (pos < 8U) g_ws->top_bbs[pos] = g_ws->top_bbs[pos - 1U];
            --pos;
        }
        if (pos < 8U) {
            g_ws->top_bbs[pos] = cand;
            if (top_n < 8U) ++top_n;
        }
    }

    if (top_n > 0U) {
        kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                      "  Top Hot Basic Blocks (%u shown):\n", (unsigned)top_n);
        for (uint32_t i = 0U; i < top_n; ++i) {
            const TraceBbSlot *bb = g_ws->top_bbs[i];
            kprintf_color(COLOR_FG_DIM, kAnsiDim,
                          "    #%u  0x%08llx <%-28s> | hits=%u\n",
                          (unsigned)(i + 1U),
                          (unsigned long long)bb->addr,
                          bb->sym_off,
                          (unsigned)bb->hits);
        }
    }
}

bool trace_save_log(const char *out_path) {
    if (!g_stats.has_run || !g_trace_recs || !g_trace_meta || !g_ws) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[TRACE] Cannot save log: no active trace session.\n");
        return false;
    }
    if (!out_path || out_path[0] == '\0') {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[TRACE] Usage: provide a valid output path (e.g. disk/trace.log).\n");
        return false;
    }

    normalize_save_path(out_path, g_ws->norm_path, sizeof(g_ws->norm_path));
    if (g_ws->norm_path[0] == '\0') return false;

    const size_t est_cap = 2048U + (size_t)g_stats.steps_recorded * 256U;
    const size_t buf_cap = (est_cap > 524288U) ? 524288U : est_cap;
    char *buf = static_cast<char *>(enterprise_alloc(buf_cap));
    if (!buf) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[TRACE] Out of Enterprise Arena memory formatting trace log.\n");
        return false;
    }
    buf[0] = '\0';
    size_t len = 0U;

    const char *arch_str = (g_stats.arch_machine == NEXUS_EM_AARCH64) ? "ARM64 (AArch64)" : "x86_64";
    ksnprintf(g_ws->line_buf, sizeof(g_ws->line_buf),
              "=== [TRACE] Multi-Arch Cycle & Memory Dataflow Trace (%s :: %s) ===\n"
              "# Arch: %s | Start: 0x%08llx | End: 0x%08llx | Steps: %u | MemRD: %u | MemWR: %u | Branches: %u | UniqueBBs: %u\n",
              g_stats.target_name,
              g_stats.entry_label,
              arch_str,
              (unsigned long long)g_stats.start_pc,
              (unsigned long long)g_stats.end_pc,
              (unsigned)g_stats.total_steps,
              (unsigned)g_stats.mem_reads,
              (unsigned)g_stats.mem_writes,
              (unsigned)g_stats.branches_taken,
              (unsigned)g_stats.unique_bbs);
    append_str_buf(buf, buf_cap, &len, g_ws->line_buf);

    for (uint32_t i = 0U; i < g_stats.steps_recorded && len + 384U < buf_cap; ++i) {
        const uint32_t slot = (g_ring_start + i) % TRACE_MAX_RECORDS;
        const exec_trace_rec_t &rec  = g_trace_recs[slot];
        const TraceRecMeta     &meta = g_trace_meta[slot];

        format_raw_opcode_preview(meta, g_ws->hex_bytes_str, sizeof(g_ws->hex_bytes_str));
        if (rec.reg_delta[0] != '\0') {
            ksnprintf(g_ws->line_buf, sizeof(g_ws->line_buf),
                      "[TRACE-CODE] [%04u] 0x%08llx <%s>  %-19s %-30s | \xce\x94 %s\n",
                      (unsigned)rec.step_idx,
                      (unsigned long long)rec.pc,
                      rec.sym_off,
                      g_ws->hex_bytes_str,
                      rec.disasm,
                      rec.reg_delta);
        } else {
            ksnprintf(g_ws->line_buf, sizeof(g_ws->line_buf),
                      "[TRACE-CODE] [%04u] 0x%08llx <%s>  %-19s %s\n",
                      (unsigned)rec.step_idx,
                      (unsigned long long)rec.pc,
                      rec.sym_off,
                      g_ws->hex_bytes_str,
                      rec.disasm);
        }
        append_str_buf(buf, buf_cap, &len, g_ws->line_buf);

        if (rec.mem_op == TRACE_MEM_READ || rec.mem_op == TRACE_MEM_WRITE) {
            format_mem_ascii_preview(rec.mem_val, rec.mem_width,
                                     g_ws->ascii_preview, sizeof(g_ws->ascii_preview));
            ksnprintf(g_ws->line_buf, sizeof(g_ws->line_buf),
                      "       \xe2\x94\x94\xe2\x94\x80 [TRACE-MEM] [%s %uB] @ 0x%08llx %s 0x%llx ('%s')\n",
                      (rec.mem_op == TRACE_MEM_READ) ? "MEM-RD" : "MEM-WR",
                      (unsigned)rec.mem_width,
                      (unsigned long long)rec.mem_addr,
                      (rec.mem_op == TRACE_MEM_READ) ? "=>" : "<=",
                      (unsigned long long)rec.mem_val,
                      g_ws->ascii_preview);
            append_str_buf(buf, buf_cap, &len, g_ws->line_buf);
        }
    }

    ksnprintf(g_ws->line_buf, sizeof(g_ws->line_buf),
              "Final Return (RAX/X0) = 0x%llx (0x%016llx)\n",
              (unsigned long long)g_stats.final_ret_val,
              (unsigned long long)g_stats.final_ret_val);
    append_str_buf(buf, buf_cap, &len, g_ws->line_buf);

    const bool tar_ok = tarfs_write_file(g_ws->norm_path, buf, len);
    bool ata_ok = false;

    if (kstrncmp(g_ws->norm_path, "disk/", 5U) == 0 && g_ws->norm_path[5] != '\0') {
        if (ata_disk_is_present()) {
            ata_ok = nxfs_write_file(g_ws->norm_path + 5U, buf, len);
        }
    } else if (kstrchr(g_ws->norm_path, '/') == nullptr) {
        // Also mirror bare filenames under disk/<name> & ATA NXFS for seamless cold-reboot persistence
        ksnprintf(g_ws->disk_path, sizeof(g_ws->disk_path), "disk/%s", g_ws->norm_path);
        (void)tarfs_write_file(g_ws->disk_path, buf, len);
        if (ata_disk_is_present()) {
            ata_ok = nxfs_write_file(g_ws->norm_path, buf, len);
        }
    }

    const uint32_t crc = kcrc32(buf, len);
    enterprise_free(buf);

    if (!tar_ok && !ata_ok) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[TRACE] Failed writing trace log to '%s'.\n", g_ws->norm_path);
        return false;
    }

    kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                  "[TRACE] Saved %u-step trace log -> %s (%llu bytes, CRC32=0x%08x, ATA=%s)\n",
                  (unsigned)g_stats.steps_recorded,
                  g_ws->norm_path,
                  (unsigned long long)len,
                  (unsigned)crc,
                  ata_ok ? "PERSISTED" : "RAM-TARFS");
    return true;
}

EXTERN_C_END
