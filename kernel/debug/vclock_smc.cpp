#include "vclock_smc.h"
#include "arch_x86_64.h"
#include "ata_disk.h"
#include "klibc.h"
#include "memory.h"
#include "paging_ring3.h"
#include "re_core.h"
#include "sandbox.h"
#include "scale_index.h"
#include "tarfs.h"
#include "ui_shell.h"

// ============================================================================
// NEXUS-RE OS v9.0 HYPERION // Ring-0 Deterministic Virtual Clock (CR4.TSD)
// & Page-Table W^X Ping-Pong Self-Modifying Code (SMC) Multi-Wave Unpacker
// ============================================================================
// Freestanding Ring-0 kernel implementation:
//   - Zero FPU/SSE/MMX, zero exceptions/RTTI, zero 128-bit division
//   - All large scratch buffers & tracking tables reside in static .bss /
//     Enterprise Arena so every stack frame stays well under 384 bytes.
// ============================================================================

namespace {

constexpr uint64_t kCr4TsdBit         = (1ULL << 2);
constexpr uint64_t kDefaultVirtualTsc = 0x0000000100000000ULL;
constexpr uint64_t kDefaultStepCycles = 16ULL;

constexpr uint64_t kPageMask          = ~0xFFFULL;
constexpr uint64_t kPageSize          = 0x1000ULL;

constexpr uint64_t kElfShfWrite       = 0x1ULL;
constexpr uint64_t kElfShfAlloc       = 0x2ULL;
constexpr uint64_t kElfShfExecInstr   = 0x4ULL;

constexpr uint32_t kElfPtLoad         = 1U;
constexpr uint32_t kElfPfX            = 0x1U;
constexpr uint32_t kElfPfW            = 0x2U;

constexpr uint8_t  kElfSttFunc        = 2U;
constexpr uint8_t  kElfStbGlobal      = 1U;

// Win64 synthetic thunk / TEB-PEB & sandbox stack exclusion window for auto-arm
constexpr uint64_t kWinApiSyntheticLo = 0x05F00000ULL;
constexpr uint64_t kStackGuardLo      = (NEXUS_SANDBOX_STACK_TOP - 0x40000ULL);

const char *const kAnsiCyan           = "\x1b[96m";
const char *const kAnsiGreen          = "\x1b[92m";
const char *const kAnsiAmber          = "\x1b[93m";
const char *const kAnsiMagenta        = "\x1b[95m";
const char *const kAnsiRed            = "\x1b[91m";
const char *const kAnsiPrimary        = "\x1b[37m";
const char *const kAnsiDim            = "\x1b[90m";

struct SmcTrackedPage {
    bool     active;
    uint64_t page_base;
    bool     initial_writable;
    bool     initial_executable;
    bool     armed_writable;
    bool     armed_executable;
    bool     same_page_rw_exec;
    bool     dirty_since_last_exec;
    uint32_t write_transitions;
    uint32_t exec_transitions;
    uint64_t last_writer_rip;
    uint32_t last_crc32;
};

vclock_smc_state_t g_state;
SmcTrackedPage     g_tracked_pages[SMC_MAX_TRACKED_PAGES];
uint32_t           g_tracked_count              = 0U;
bool               g_vclock_explicitly_disabled = false;
uint64_t           g_armed_target_entry         = 0ULL;
char               g_armed_target_filepath[96];

// Static .bss scratchpads to guarantee tiny stack frames (< 384 bytes)
nexus_insn_t       g_scratch_insn;
re_symbol_t        g_scratch_sym;
re_function_t      g_scratch_fn;
char               g_cli_arg_buf[128];
char               g_sym_label_buf[56];

inline uint64_t read_cr4_reg() {
    uint64_t val = 0ULL;
    __asm__ volatile("mov %%cr4, %0" : "=r"(val));
    return val;
}

inline void write_cr4_reg(uint64_t val) {
    __asm__ volatile("mov %0, %%cr4" : : "r"(val) : "memory");
}

void copy_str_safe(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0U) {
        return;
    }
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

bool str_contains_ci(const char *hay, const char *needle) {
    if (!hay || !needle || needle[0] == '\0') {
        return false;
    }
    const size_t nlen = kstrlen(needle);
    for (size_t i = 0U; hay[i] != '\0'; ++i) {
        size_t j = 0U;
        while (j < nlen && hay[i + j] != '\0' &&
               ktolower(hay[i + j]) == ktolower(needle[j])) {
            ++j;
        }
        if (j == nlen) {
            return true;
        }
    }
    return false;
}

bool is_smc_priority_section_name(const char *name) {
    if (!name || name[0] == '\0') {
        return false;
    }
    return str_contains_ci(name, "smc")    ||
           str_contains_ci(name, "upx")    ||
           str_contains_ci(name, "rwx")    ||
           str_contains_ci(name, "unpack") ||
           str_contains_ci(name, "wave");
}

bool is_smc_wave_symbol_name(const char *name) {
    return (name != nullptr) && (kstrncmp(name, "smc_wave_", 9) == 0);
}

bool is_same_armed_target() {
    if (!g_target.loaded) {
        return false;
    }
    if (g_armed_target_filepath[0] == '\0') {
        return false;
    }
    return (g_target.entry_vaddr == g_armed_target_entry) &&
           (kstrcmp(g_target.filepath, g_armed_target_filepath) == 0);
}

void clear_captured_waves() {
    for (uint32_t i = 0U; i < SMC_MAX_WAVES; ++i) {
        uint8_t *saved_buf = g_state.waves[i].raw_bytes;
        if (saved_buf != nullptr) {
            kmemset(saved_buf, 0, SMC_WAVE_SNAP_CAP);
        }
        kmemset(&g_state.waves[i], 0, sizeof(smc_wave_record_t));
        g_state.waves[i].raw_bytes = saved_buf;
    }
    g_state.wave_count           = 0U;
    g_state.wx_write_transitions = 0U;
    g_state.wx_exec_transitions  = 0U;
}

SmcTrackedPage *find_tracked_page(uint64_t page_base) {
    for (uint32_t i = 0U; i < g_tracked_count; ++i) {
        if (g_tracked_pages[i].active && g_tracked_pages[i].page_base == page_base) {
            return &g_tracked_pages[i];
        }
    }
    return nullptr;
}

bool page_is_initial_exec_ro(uint64_t page_va) {
    uint64_t active_rip = 0ULL;
    if (g_sandbox.regs.rip != 0ULL &&
        g_sandbox.state != SANDBOX_EXITED &&
        g_sandbox.state != SANDBOX_FAULTED) {
        active_rip = g_sandbox.regs.rip;
    } else if (g_target.loaded) {
        active_rip = g_target.entry_vaddr;
    }

    if (active_rip != 0ULL && (active_rip & kPageMask) == page_va) {
        return true;
    }
    if (g_target.loaded && g_target.entry_vaddr != 0ULL &&
        (g_target.entry_vaddr & kPageMask) == page_va) {
        return true;
    }

    if (!g_target.loaded) {
        return false;
    }

    const uint64_t page_end = page_va + kPageSize;
    bool has_exec_ro_sec    = false;
    bool has_writable_sec   = false;

    for (int i = 0; i < g_target.section_count; ++i) {
        const re_section_t &sec = g_target.sections[i];
        if ((sec.sh_flags & kElfShfAlloc) == 0ULL || sec.size == 0ULL) {
            continue;
        }
        const uint64_t sec_lo = sec.vaddr;
        const uint64_t sec_hi = sec.vaddr + sec.size;
        if (sec_hi <= page_va || sec_lo >= page_end) {
            continue;
        }
        if ((sec.sh_flags & kElfShfWrite) != 0ULL || is_smc_priority_section_name(sec.name)) {
            has_writable_sec = true;
        } else if ((sec.sh_flags & kElfShfExecInstr) != 0ULL) {
            has_exec_ro_sec = true;
        }
    }

    if (has_writable_sec) {
        return false;
    }
    if (has_exec_ro_sec) {
        return true;
    }

    if (g_target.section_count == 0) {
        bool seg_exec = false;
        bool seg_w    = false;
        for (int i = 0; i < g_target.segment_count; ++i) {
            const re_segment_t &seg = g_target.segments[i];
            if (seg.p_type != kElfPtLoad || seg.memsz == 0ULL) {
                continue;
            }
            uint64_t seg_lo = seg.vaddr;
            if (seg_lo < NEXUS_SANDBOX_BASE) {
                seg_lo += g_target.load_bias;
            }
            const uint64_t seg_hi = seg_lo + seg.memsz;
            if (seg_hi <= page_va || seg_lo >= page_end) {
                continue;
            }
            if ((seg.p_flags & kElfPfW) != 0U) {
                seg_w = true;
            }
            if ((seg.p_flags & kElfPfX) != 0U) {
                seg_exec = true;
            }
        }
        if (seg_exec && !seg_w) {
            return true;
        }
    }

    return false;
}

bool add_tracked_range_pages(uint64_t start_vaddr, uint64_t len, bool reset_existing) {
    if (len == 0ULL) {
        return false;
    }

    uint64_t raw_end = start_vaddr + len;
    if (raw_end < start_vaddr) {
        raw_end = NEXUS_SANDBOX_EXT_LIMIT;
    }
    if (raw_end <= NEXUS_SANDBOX_BASE || start_vaddr >= NEXUS_SANDBOX_EXT_LIMIT) {
        return false;
    }

    const uint64_t clamped_lo = (start_vaddr < NEXUS_SANDBOX_BASE) ? NEXUS_SANDBOX_BASE : start_vaddr;
    const uint64_t clamped_hi = (raw_end > NEXUS_SANDBOX_EXT_LIMIT) ? NEXUS_SANDBOX_EXT_LIMIT : raw_end;

    const uint64_t aligned_lo = clamped_lo & kPageMask;
    uint64_t       aligned_hi = (clamped_hi + (kPageSize - 1ULL)) & kPageMask;
    if (aligned_hi > NEXUS_SANDBOX_EXT_LIMIT) {
        aligned_hi = NEXUS_SANDBOX_EXT_LIMIT;
    }
    if (aligned_hi <= aligned_lo) {
        return false;
    }

    if (reset_existing) {
        kmemset(g_tracked_pages, 0, sizeof(g_tracked_pages));
        g_tracked_count = 0U;
        clear_captured_waves();
        g_state.watch_start = 0ULL;
        g_state.watch_end   = 0ULL;
    }

    uint32_t added_any = 0U;
    for (uint64_t page_va = aligned_lo; page_va < aligned_hi; page_va += kPageSize) {
        SmcTrackedPage *slot = find_tracked_page(page_va);
        if (slot == nullptr) {
            if (g_tracked_count >= SMC_MAX_TRACKED_PAGES) {
                break;
            }
            slot = &g_tracked_pages[g_tracked_count++];
        }

        const bool init_exec_ro = page_is_initial_exec_ro(page_va);
        const bool want_w       = !init_exec_ro;
        const bool want_x       = init_exec_ro;

        kmemset(slot, 0, sizeof(SmcTrackedPage));
        slot->active                = true;
        slot->page_base             = page_va;
        slot->initial_writable      = want_w;
        slot->initial_executable    = want_x;
        slot->armed_writable        = want_w;
        slot->armed_executable      = want_x;
        slot->same_page_rw_exec     = false;
        slot->dirty_since_last_exec = false;
        slot->write_transitions     = 0U;
        slot->exec_transitions      = 0U;
        slot->last_writer_rip       = 0ULL;
        slot->last_crc32            = 0U;

        (void)paging_set_sandbox_page_perms(page_va, want_w, want_x);

        if (g_state.watch_start == 0ULL || page_va < g_state.watch_start) {
            g_state.watch_start = page_va;
        }
        if (page_va + kPageSize > g_state.watch_end) {
            g_state.watch_end = page_va + kPageSize;
        }
        ++added_any;
    }

    if (g_tracked_count == 0U || added_any == 0U) {
        return false;
    }

    if (g_target.loaded) {
        g_armed_target_entry = g_target.entry_vaddr;
        copy_str_safe(g_armed_target_filepath, sizeof(g_armed_target_filepath), g_target.filepath);
    } else {
        g_armed_target_entry       = 0ULL;
        g_armed_target_filepath[0] = '\0';
    }

    g_state.smc_enabled = true;
    return true;
}

// Sort g_target.symbols ascending by vaddr; at equal vaddr, newer smc_wave_N comes first
void sort_target_symbols_with_wave_priority() {
    for (int i = 1; i < g_target.symbol_count; ++i) {
        g_scratch_sym = g_target.symbols[i];
        int j         = i - 1;
        while (j >= 0) {
            const re_symbol_t &cur = g_target.symbols[j];
            bool move_left         = false;
            if (g_scratch_sym.vaddr < cur.vaddr) {
                move_left = true;
            } else if (g_scratch_sym.vaddr == cur.vaddr) {
                const bool key_wave = is_smc_wave_symbol_name(g_scratch_sym.name);
                const bool cur_wave = is_smc_wave_symbol_name(cur.name);
                if (key_wave && !cur_wave) {
                    move_left = true;
                } else if (key_wave && cur_wave &&
                           kstrcmp(g_scratch_sym.name, cur.name) > 0) {
                    move_left = true;
                } else if (!key_wave && !cur_wave &&
                           g_scratch_sym.type == kElfSttFunc && cur.type != kElfSttFunc) {
                    move_left = true;
                }
            }
            if (!move_left) {
                break;
            }
            g_target.symbols[j + 1] = g_target.symbols[j];
            --j;
        }
        g_target.symbols[j + 1] = g_scratch_sym;
    }
}

// Sort g_target.functions ascending by start_addr; at equal start_addr, newer smc_wave_N comes first
void sort_target_functions_with_wave_priority(const char *prefer_sym_name) {
    for (int i = 1; i < g_target.function_count; ++i) {
        g_scratch_fn = g_target.functions[i];
        int j        = i - 1;
        while (j >= 0) {
            const re_function_t &cur = g_target.functions[j];
            bool move_left           = false;
            if (g_scratch_fn.start_addr < cur.start_addr) {
                move_left = true;
            } else if (g_scratch_fn.start_addr == cur.start_addr) {
                if (prefer_sym_name && kstrcmp(g_scratch_fn.name, prefer_sym_name) == 0 &&
                    kstrcmp(cur.name, prefer_sym_name) != 0) {
                    move_left = true;
                } else {
                    const bool key_wave = is_smc_wave_symbol_name(g_scratch_fn.name);
                    const bool cur_wave = is_smc_wave_symbol_name(cur.name);
                    if (key_wave && !cur_wave) {
                        move_left = true;
                    } else if (key_wave && cur_wave &&
                               (!prefer_sym_name || kstrcmp(cur.name, prefer_sym_name) != 0) &&
                               kstrcmp(g_scratch_fn.name, cur.name) > 0) {
                        move_left = true;
                    }
                }
            }
            if (!move_left) {
                break;
            }
            g_target.functions[j + 1] = g_target.functions[j];
            --j;
        }
        g_target.functions[j + 1] = g_scratch_fn;
    }
}

// Scan unpacked instructions from entry_rip to find accurate function end & instruction count
void analyze_wave_code_bounds(uint64_t entry_rip,
                              uint64_t page_end,
                              uint64_t *out_func_end,
                              uint32_t *out_insn_cnt,
                              uint32_t *out_bb_cnt) {
    uint64_t pc             = entry_rip;
    uint64_t max_fwd_branch = entry_rip;
    uint32_t insns          = 0U;
    uint32_t bbs            = 1U;
    bool     found_term     = false;

    while (pc < page_end && insns < 96U) {
        const int len = re_disasm_one(pc, &g_scratch_insn);
        if (len <= 0 || (pc + (uint64_t)len) > page_end) {
            break;
        }
        // Stop on zero-fill padding after forward branches have all resolved
        if (insns > 0U && pc >= max_fwd_branch &&
            g_scratch_insn.bytes[0] == 0x00U && g_scratch_insn.bytes[1] == 0x00U) {
            found_term = true;
            break;
        }

        ++insns;
        if (g_scratch_insn.is_branch) {
            ++bbs;
            if (g_scratch_insn.has_target &&
                g_scratch_insn.target_addr > entry_rip &&
                g_scratch_insn.target_addr < page_end &&
                g_scratch_insn.target_addr > max_fwd_branch) {
                max_fwd_branch = g_scratch_insn.target_addr;
            }
        }

        const bool is_uncond_exit_jmp =
            g_scratch_insn.is_branch && !g_scratch_insn.is_cond_branch &&
            (!g_scratch_insn.has_target ||
             g_scratch_insn.target_addr < entry_rip ||
             g_scratch_insn.target_addr >= page_end ||
             g_scratch_insn.target_addr == pc);

        const bool is_term =
            g_scratch_insn.is_ret ||
            is_uncond_exit_jmp ||
            (kstrcmp(g_scratch_insn.mnemonic, "ud2") == 0) ||
            (kstrcmp(g_scratch_insn.mnemonic, "hlt") == 0);

        pc += (uint64_t)len;
        if (is_term && (pc - (uint64_t)len) >= max_fwd_branch) {
            found_term = true;
            break;
        }
    }

    uint64_t end_va = pc;
    if (!found_term || end_va <= entry_rip) {
        end_va = entry_rip + 128ULL;
        if (end_va > page_end) {
            end_va = page_end;
        }
    }
    if (out_func_end) {
        *out_func_end = end_va;
    }
    if (out_insn_cnt) {
        *out_insn_cnt = (insns > 0U) ? insns : 1U;
    }
    if (out_bb_cnt) {
        *out_bb_cnt = bbs;
    }
}

__attribute__((noinline))
void register_wave_in_target_metadata(const smc_wave_record_t &w,
                                      uint64_t func_end,
                                      uint32_t insn_cnt,
                                      uint32_t bb_cnt) {
    if (!g_target.loaded) {
        return;
    }

    const uint64_t entry_va = w.entry_rip;
    const uint64_t page_end = w.page_base + kPageSize;
    const uint64_t sym_size = (func_end > entry_va) ? (func_end - entry_va) : 128ULL;

    if (g_target.base_vaddr == 0ULL || w.page_base < g_target.base_vaddr) {
        g_target.base_vaddr = w.page_base;
    }
    if (page_end > g_target.end_vaddr) {
        g_target.end_vaddr = page_end;
    }

    // Ensure decompiler get_exec_range_for_addr() recognizes the unpacked SMC section as executable
    // while preserving SHF_WRITE so future smc_arm_range() runs still treat it as a writable arena.
    bool sec_found = false;
    for (int i = 0; i < g_target.section_count; ++i) {
        re_section_t &sec = g_target.sections[i];
        if (entry_va >= sec.vaddr && entry_va < (sec.vaddr + sec.size)) {
            sec.sh_flags |= (kElfShfAlloc | kElfShfExecInstr);
            sec.entropy_hundredths = w.entropy_hundredths;
            sec_found = true;
        }
    }
    if (!sec_found && g_target.section_count < RE_MAX_SECTIONS) {
        re_section_t &nsec      = g_target.sections[g_target.section_count++];
        kmemset(&nsec, 0, sizeof(re_section_t));
        copy_str_safe(nsec.name, sizeof(nsec.name), ".smc_wave");
        nsec.sh_type            = 1U; // SHT_PROGBITS
        nsec.sh_flags           = (kElfShfWrite | kElfShfAlloc | kElfShfExecInstr);
        nsec.vaddr              = w.page_base;
        nsec.file_offset        = 0ULL;
        nsec.size               = kPageSize;
        nsec.entropy_hundredths = w.entropy_hundredths;
    }

    // Update or insert g_target.symbols
    bool sym_updated = false;
    for (int i = 0; i < g_target.symbol_count; ++i) {
        if (kstrcmp(g_target.symbols[i].name, w.symbol_name) == 0) {
            g_target.symbols[i].vaddr = entry_va;
            g_target.symbols[i].size  = sym_size;
            g_target.symbols[i].type  = kElfSttFunc;
            g_target.symbols[i].bind  = kElfStbGlobal;
            sym_updated               = true;
            break;
        }
    }
    if (!sym_updated && g_target.symbol_count < RE_MAX_SYMBOLS) {
        re_symbol_t &ns = g_target.symbols[g_target.symbol_count++];
        kmemset(&ns, 0, sizeof(re_symbol_t));
        copy_str_safe(ns.name, sizeof(ns.name), w.symbol_name);
        ns.vaddr = entry_va;
        ns.size  = sym_size;
        ns.type  = kElfSttFunc;
        ns.bind  = kElfStbGlobal;
    }
    sort_target_symbols_with_wave_priority();

    // Update or insert g_target.functions
    bool fn_updated = false;
    for (int i = 0; i < g_target.function_count; ++i) {
        if (kstrcmp(g_target.functions[i].name, w.symbol_name) == 0) {
            g_target.functions[i].start_addr  = entry_va;
            g_target.functions[i].end_addr    = func_end;
            g_target.functions[i].insn_count  = insn_cnt;
            g_target.functions[i].block_count = bb_cnt;
            fn_updated                        = true;
            break;
        }
    }
    if (!fn_updated && g_target.function_count < RE_MAX_FUNCTIONS) {
        re_function_t &nf = g_target.functions[g_target.function_count++];
        kmemset(&nf, 0, sizeof(re_function_t));
        copy_str_safe(nf.name, sizeof(nf.name), w.symbol_name);
        nf.start_addr  = entry_va;
        nf.end_addr    = func_end;
        nf.insn_count  = insn_cnt;
        nf.block_count = bb_cnt;
    }
    sort_target_functions_with_wave_priority(w.symbol_name);

    // Sync Enterprise Scale Index (O(1) hash + O(log N) function lookup), bookmark & decompiler cache
    if (scale_index_is_ready()) {
        (void)scale_add_symbol(w.symbol_name, entry_va, sym_size, kElfSttFunc, kElfStbGlobal, 3U);
        (void)scale_add_function(w.symbol_name, entry_va, func_end, insn_cnt, bb_cnt);
        scale_finalize_sort();
    }
    re_add_bookmark(entry_va, w.symbol_name);
    scale_decomp_cache_invalidate();
}

__attribute__((noinline))
void capture_smc_wave_snapshot(SmcTrackedPage *page, uint64_t fault_addr, uint32_t cur_crc) {
    if (!page || g_state.wave_count >= SMC_MAX_WAVES) {
        return;
    }

    const uint64_t cr2_page = page->page_base;
    if (cr2_page < NEXUS_SANDBOX_BASE || (cr2_page + kPageSize) > NEXUS_SANDBOX_EXT_LIMIT) {
        return;
    }

    const uint32_t wave_idx = g_state.wave_count;
    smc_wave_record_t &w    = g_state.waves[wave_idx];

    if (w.raw_bytes == nullptr) {
        w.raw_bytes = static_cast<uint8_t *>(enterprise_alloc(SMC_WAVE_SNAP_CAP));
        if (w.raw_bytes == nullptr) {
            w.raw_bytes = static_cast<uint8_t *>(kmalloc(SMC_WAVE_SNAP_CAP));
        }
        if (w.raw_bytes == nullptr) {
            return;
        }
    }

    kmemcpy(w.raw_bytes,
            reinterpret_cast<const void *>(static_cast<uintptr_t>(cr2_page)),
            SMC_WAVE_SNAP_CAP);

    const uint32_t page_off = (fault_addr >= cr2_page && fault_addr < (cr2_page + kPageSize))
                                  ? (uint32_t)(fault_addr - cr2_page)
                                  : 0U;
    const uint32_t max_rem  = SMC_WAVE_SNAP_CAP - page_off;

    uint32_t nz_len = max_rem;
    while (nz_len > 16U && w.raw_bytes[page_off + nz_len - 1U] == 0x00U) {
        --nz_len;
    }

    uint64_t func_end = fault_addr + 128ULL;
    uint32_t insn_cnt = 1U;
    uint32_t bb_cnt   = 1U;
    analyze_wave_code_bounds(fault_addr, cr2_page + kPageSize, &func_end, &insn_cnt, &bb_cnt);

    const uint32_t code_span = (func_end > fault_addr) ? (uint32_t)(func_end - fault_addr) : 16U;
    if (nz_len < code_span && code_span <= max_rem) {
        nz_len = code_span;
    }

    const size_t ent_window = (max_rem < 256U) ? (size_t)max_rem : 256U;

    w.valid              = true;
    w.wave_id            = wave_idx + 1U;
    w.page_base          = cr2_page;
    w.entry_rip          = fault_addr;
    w.last_writer_rip    = page->last_writer_rip;
    w.write_faults       = page->write_transitions;
    w.captured_len       = nz_len;
    w.crc32              = cur_crc;
    w.entropy_hundredths = re_calc_entropy_hundredths(w.raw_bytes + page_off, ent_window);

    ksnprintf(w.symbol_name, sizeof(w.symbol_name), "smc_wave_%u", (unsigned)w.wave_id);

    if (re_disasm_one(fault_addr, &g_scratch_insn) > 0) {
        if (g_scratch_insn.operands[0] != '\0') {
            ksnprintf(w.disasm_preview, sizeof(w.disasm_preview), "%s %s",
                      g_scratch_insn.mnemonic, g_scratch_insn.operands);
        } else {
            copy_str_safe(w.disasm_preview, sizeof(w.disasm_preview), g_scratch_insn.mnemonic);
        }
    } else {
        copy_str_safe(w.disasm_preview, sizeof(w.disasm_preview), "db ??");
    }

    g_state.wave_count = wave_idx + 1U;
    register_wave_in_target_metadata(w, func_end, insn_cnt, bb_cnt);

    kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                  "[SMC] Wave #%u captured -> %s @ 0x%08llx (writer=0x%08llx, span=%uB, CRC32=0x%08x, H=%u.%02u) | %s\n",
                  (unsigned)w.wave_id,
                  w.symbol_name,
                  (unsigned long long)w.entry_rip,
                  (unsigned long long)w.last_writer_rip,
                  (unsigned)w.captured_len,
                  (unsigned)w.crc32,
                  (unsigned)(w.entropy_hundredths / 100U),
                  (unsigned)(w.entropy_hundredths % 100U),
                  w.disasm_preview);
}

// Restore initial clean file-backed bytes across tracked SMC pages before re-running
void restore_tracked_pages_clean_image() {
    if (!g_target.loaded || g_target.is_pe64 || g_target.raw_data == nullptr || g_target.raw_size == 0U) {
        return;
    }
    for (uint32_t p = 0U; p < g_tracked_count; ++p) {
        if (!g_tracked_pages[p].active) {
            continue;
        }
        const uint64_t page_lo = g_tracked_pages[p].page_base;
        const uint64_t page_hi = page_lo + kPageSize;
        if (page_lo < NEXUS_SANDBOX_BASE || page_hi > NEXUS_SANDBOX_EXT_LIMIT) {
            continue;
        }

        for (int s = 0; s < g_target.segment_count; ++s) {
            const re_segment_t &seg = g_target.segments[s];
            if (seg.p_type != kElfPtLoad || seg.memsz == 0ULL) {
                continue;
            }
            uint64_t seg_lo = seg.vaddr;
            if (seg_lo < NEXUS_SANDBOX_BASE) {
                seg_lo += g_target.load_bias;
            }
            const uint64_t seg_hi = seg_lo + seg.memsz;
            const uint64_t ov_lo  = (page_lo > seg_lo) ? page_lo : seg_lo;
            const uint64_t ov_hi  = (page_hi < seg_hi) ? page_hi : seg_hi;
            if (ov_hi <= ov_lo) {
                continue;
            }

            for (uint64_t va = ov_lo; va < ov_hi; ++va) {
                if (re_is_byte_patched(va, nullptr)) {
                    continue;
                }
                const uint64_t off = va - seg_lo;
                uint8_t orig_b     = 0U;
                if (off < seg.filesz && (seg.file_offset + off) < g_target.raw_size) {
                    orig_b = g_target.raw_data[seg.file_offset + off];
                }
                *reinterpret_cast<uint8_t *>(static_cast<uintptr_t>(va)) = orig_b;
            }
        }
    }
}

// Restore captured unpacked wave bytes back into live sandbox memory after execution finishes
// (defeats anti-forensic self-wiping packers so `pdc smc_wave_N` & `angr solve smc_wave_N` work!)
void restore_captured_waves_to_live_mem() {
    if (g_state.wave_count == 0U) {
        return;
    }

    for (uint32_t i = 0U; i < g_state.wave_count && i < SMC_MAX_WAVES; ++i) {
        const smc_wave_record_t &w = g_state.waves[i];
        if (!w.valid || w.raw_bytes == nullptr) {
            continue;
        }
        if (w.page_base >= NEXUS_SANDBOX_BASE &&
            (w.page_base + SMC_WAVE_SNAP_CAP) <= NEXUS_SANDBOX_EXT_LIMIT) {
            kmemcpy(reinterpret_cast<void *>(static_cast<uintptr_t>(w.page_base)),
                    w.raw_bytes,
                    SMC_WAVE_SNAP_CAP);
        }
    }

    // If an earlier wave resided at a non-overlapping offset on the same page and was zero-wiped
    // before a later wave executed elsewhere on that page, splice its non-zero span back in too!
    for (uint32_t i = 0U; i + 1U < g_state.wave_count && i < SMC_MAX_WAVES; ++i) {
        const smc_wave_record_t &w = g_state.waves[i];
        if (!w.valid || w.raw_bytes == nullptr || w.entry_rip < w.page_base) {
            continue;
        }
        const uint64_t off  = w.entry_rip - w.page_base;
        if (off >= SMC_WAVE_SNAP_CAP) {
            continue;
        }
        const uint64_t max_rem = SMC_WAVE_SNAP_CAP - off;
        const uint64_t span    = (w.captured_len > 0U && w.captured_len <= max_rem)
                                     ? (uint64_t)w.captured_len
                                     : max_rem;
        const uint64_t w_lo    = w.entry_rip;
        const uint64_t w_hi    = w.entry_rip + span;
        if (w_lo < NEXUS_SANDBOX_BASE || w_hi > NEXUS_SANDBOX_EXT_LIMIT) {
            continue;
        }

        bool overlaps_later = false;
        for (uint32_t j = i + 1U; j < g_state.wave_count && j < SMC_MAX_WAVES; ++j) {
            const smc_wave_record_t &lw = g_state.waves[j];
            if (!lw.valid) {
                continue;
            }
            const uint64_t l_lo = lw.entry_rip;
            const uint64_t l_hi = lw.entry_rip + ((lw.captured_len > 0U) ? lw.captured_len : 128U);
            if (w_lo < l_hi && l_lo < w_hi) {
                overlaps_later = true;
                break;
            }
        }
        if (overlaps_later) {
            continue;
        }

        const uint8_t *live = reinterpret_cast<const uint8_t *>(static_cast<uintptr_t>(w_lo));
        bool all_zero       = true;
        const uint64_t chk  = (span < 32ULL) ? span : 32ULL;
        for (uint64_t k = 0ULL; k < chk; ++k) {
            if (live[k] != 0x00U) {
                all_zero = false;
                break;
            }
        }
        if (all_zero) {
            kmemcpy(reinterpret_cast<void *>(static_cast<uintptr_t>(w_lo)),
                    w.raw_bytes + off,
                    (size_t)span);
        }
    }

    scale_decomp_cache_invalidate();
}

bool parse_u64_token(const char *tok, uint64_t *out_val, bool default_hex) {
    if (!tok || tok[0] == '\0' || !out_val) {
        return false;
    }
    const char *endp = nullptr;
    const int   base = (default_hex && !(tok[0] == '0' && (tok[1] == 'x' || tok[1] == 'X'))) ? 16 : 0;
    const uint64_t v = kstrtoull(tok, &endp, base);
    if (endp == tok || (endp != nullptr && *endp != '\0')) {
        return false;
    }
    *out_val = v;
    return true;
}

bool resolve_va_or_sym_or_sec(const char *tok, uint64_t *out_va, uint64_t *out_default_len) {
    if (!tok || tok[0] == '\0' || !out_va) {
        return false;
    }
    if (out_default_len) {
        *out_default_len = kPageSize;
    }

    if (g_target.loaded) {
        // 1) Check ELF/PE section name (e.g. `.smc_arena`, `.data`, `.text`)
        for (int i = 0; i < g_target.section_count; ++i) {
            const re_section_t &sec = g_target.sections[i];
            if (sec.size > 0ULL && kstrcasecmp(sec.name, tok) == 0) {
                *out_va = sec.vaddr;
                if (out_default_len) {
                    *out_default_len = sec.size;
                }
                return true;
            }
        }
        // 2) Check symbols / functions / bookmarks
        uint64_t sym_va = 0ULL;
        if (re_find_symbol(tok, &sym_va)) {
            *out_va = sym_va;
            for (int i = 0; i < g_target.symbol_count; ++i) {
                if (g_target.symbols[i].vaddr == sym_va && g_target.symbols[i].size > 0ULL) {
                    if (out_default_len) {
                        *out_default_len = g_target.symbols[i].size;
                    }
                    break;
                }
            }
            return true;
        }
    }

    uint64_t parsed = 0ULL;
    if (parse_u64_token(tok, &parsed, false) || parse_u64_token(tok, &parsed, true)) {
        *out_va = parsed;
        return true;
    }
    return false;
}

__attribute__((noinline))
void print_vclock_status_banner() {
    const bool hw_tsd = (read_cr4_reg() & kCr4TsdBit) != 0ULL;
    g_sym_label_buf[0] = '\0';
    uint64_t sym_delta = 0ULL;
    const bool has_sym = (g_state.last_rdtsc_rip != 0ULL) &&
                         re_symbol_at(g_state.last_rdtsc_rip,
                                      g_sym_label_buf,
                                      sizeof(g_sym_label_buf),
                                      &sym_delta);

    kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                  "=== [ VCLOCK // Ring-0 CR4.TSD Deterministic Virtual Clock ] ===\n");
    kprintf_color(g_state.vclock_enabled ? COLOR_NEON_GREEN : COLOR_NEON_AMBER,
                  g_state.vclock_enabled ? kAnsiGreen : kAnsiAmber,
                  "  [VCLOCK] Mode / CR4.TSD : %s (live kernel CR4.TSD=%u)\n",
                  g_state.vclock_enabled ? "ENABLED  [Ring-3 RDTSC/RDTSCP traps via #GP Vec 13]"
                                         : "DISABLED [Native hardware RDTSC passthrough]",
                  hw_tsd ? 1U : 0U);
    kprintf_color(COLOR_FG_PRIMARY, kAnsiPrimary,
                  "  [VCLOCK] Virtual TSC    : 0x%016llx | Step Delta: +%llu cycles/trap | AUX Core: %u\n",
                  (unsigned long long)g_state.virtual_tsc,
                  (unsigned long long)g_state.step_cycles,
                  (unsigned)g_state.aux_core_id);
    if (has_sym) {
        kprintf_color(COLOR_FG_PRIMARY, kAnsiPrimary,
                      "  [VCLOCK] Trapped Probes : %u RDTSC/RDTSCP traps | Last RIP: 0x%016llx <%s+0x%llx>\n",
                      (unsigned)g_state.rdtsc_trap_count,
                      (unsigned long long)g_state.last_rdtsc_rip,
                      g_sym_label_buf,
                      (unsigned long long)sym_delta);
    } else {
        kprintf_color(COLOR_FG_PRIMARY, kAnsiPrimary,
                      "  [VCLOCK] Trapped Probes : %u RDTSC/RDTSCP traps | Last RIP: 0x%016llx\n",
                      (unsigned)g_state.rdtsc_trap_count,
                      (unsigned long long)g_state.last_rdtsc_rip);
    }
}

__attribute__((noinline))
void print_smc_status_and_waves() {
    uint32_t ro_x_pages  = 0U;
    uint32_t rw_nx_pages = 0U;
    for (uint32_t i = 0U; i < g_tracked_count; ++i) {
        if (!g_tracked_pages[i].active) {
            continue;
        }
        if (g_tracked_pages[i].armed_executable && !g_tracked_pages[i].armed_writable) {
            ++ro_x_pages;
        } else if (g_tracked_pages[i].armed_writable && !g_tracked_pages[i].armed_executable) {
            ++rw_nx_pages;
        }
    }

    kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                  "=== [ SMC // Page-Table W^X Ping-Pong Multi-Wave Unpacker ] ===\n");
    kprintf_color(g_state.smc_enabled ? COLOR_NEON_GREEN : COLOR_NEON_AMBER,
                  g_state.smc_enabled ? kAnsiGreen : kAnsiAmber,
                  "  [SMC] Unpacker Status   : %s | Tracked 4K Pages: %u (RO+X=%u, RW+NX=%u)\n",
                  g_state.smc_enabled ? "ARMED (Ring-3 #PF Vec 14 W<->X Ping-Pong Active)"
                                      : "DISARMED (Standard Ring-3 W^X Isolation)",
                  (unsigned)g_tracked_count,
                  (unsigned)ro_x_pages,
                  (unsigned)rw_nx_pages);
    kprintf_color(COLOR_FG_PRIMARY, kAnsiPrimary,
                  "  [SMC] Watch Window      : [0x%016llx .. 0x%016llx) | X->W Faults: %u | W->X Waves: %u (Captured: %u/%u)\n",
                  (unsigned long long)g_state.watch_start,
                  (unsigned long long)g_state.watch_end,
                  (unsigned)g_state.wx_write_transitions,
                  (unsigned)g_state.wx_exec_transitions,
                  (unsigned)g_state.wave_count,
                  (unsigned)SMC_MAX_WAVES);

    if (g_state.wave_count == 0U) {
        kprintf_color(COLOR_FG_DIM, kAnsiDim,
                      "  (no SMC waves captured yet — run `smc run [arg]` or `smc arm` + `continue`)\n");
        return;
    }

    kprintf_color(COLOR_NEON_MAGENTA, kAnsiMagenta,
                  "  %-4s %-12s %-12s %-5s %-6s %-10s %-7s %-12s %s\n",
                  "Wave", "Entry RIP", "Writer RIP", "W-Flt", "Span", "CRC32", "Entropy", "Symbol", "First Instruction");
    for (uint32_t i = 0U; i < g_state.wave_count && i < SMC_MAX_WAVES; ++i) {
        const smc_wave_record_t &w = g_state.waves[i];
        if (!w.valid) {
            continue;
        }
        kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                      "  #%-3u 0x%010llx 0x%010llx %-5u %-5uB 0x%08x %u.%02u    %-12s %s\n",
                      (unsigned)w.wave_id,
                      (unsigned long long)w.entry_rip,
                      (unsigned long long)w.last_writer_rip,
                      (unsigned)w.write_faults,
                      (unsigned)w.captured_len,
                      (unsigned)w.crc32,
                      (unsigned)(w.entropy_hundredths / 100U),
                      (unsigned)(w.entropy_hundredths % 100U),
                      w.symbol_name,
                      w.disasm_preview);
    }
}

} // namespace

EXTERN_C_BEGIN

void vclock_smc_init(void) {
    uint8_t *saved_wave_bufs[SMC_MAX_WAVES];
    for (uint32_t i = 0U; i < SMC_MAX_WAVES; ++i) {
        saved_wave_bufs[i] = g_state.waves[i].raw_bytes;
        if (saved_wave_bufs[i] != nullptr) {
            kmemset(saved_wave_bufs[i], 0, SMC_WAVE_SNAP_CAP);
        }
    }

    kmemset(&g_state, 0, sizeof(g_state));
    for (uint32_t i = 0U; i < SMC_MAX_WAVES; ++i) {
        g_state.waves[i].raw_bytes = saved_wave_bufs[i];
    }

    kmemset(g_tracked_pages, 0, sizeof(g_tracked_pages));
    g_tracked_count              = 0U;
    g_vclock_explicitly_disabled = false;
    g_armed_target_entry         = 0ULL;
    g_armed_target_filepath[0]   = '\0';

    g_state.vclock_enabled       = false;
    g_state.virtual_tsc          = kDefaultVirtualTsc;
    g_state.step_cycles          = kDefaultStepCycles;
    g_state.aux_core_id          = 0U;
    g_state.rdtsc_trap_count     = 0U;
    g_state.last_rdtsc_rip       = 0ULL;

    g_state.smc_enabled          = false;
    g_state.watch_start          = 0ULL;
    g_state.watch_end            = 0ULL;
    g_state.wx_write_transitions = 0U;
    g_state.wx_exec_transitions  = 0U;
    g_state.wave_count           = 0U;

    vclock_sync_hw_cr4_for_kernel_exit();
}

void vclock_set_enabled(bool enable) {
    g_state.vclock_enabled       = enable;
    g_vclock_explicitly_disabled = !enable;
    if (enable && g_sandbox.in_target_context) {
        vclock_sync_hw_cr4_for_target_entry();
    } else if (!enable) {
        vclock_sync_hw_cr4_for_kernel_exit();
    }
}

bool vclock_is_enabled(void) {
    return g_state.vclock_enabled;
}

void vclock_configure(uint64_t base_tsc, uint64_t step_cycles) {
    g_state.virtual_tsc = base_tsc;
    g_state.step_cycles = step_cycles;
}

void vclock_sync_hw_cr4_for_target_entry(void) {
    const uint64_t cr4 = read_cr4_reg();
    if (g_state.vclock_enabled) {
        if ((cr4 & kCr4TsdBit) == 0ULL) {
            write_cr4_reg(cr4 | kCr4TsdBit);
        }
    } else {
        if ((cr4 & kCr4TsdBit) != 0ULL) {
            write_cr4_reg(cr4 & ~kCr4TsdBit);
        }
    }

    // Keep armed SMC page-table permissions synchronized across sandbox_reset_target(),
    // while automatically disarming stale page guards if a different binary was loaded.
    if (g_state.smc_enabled) {
        if (g_target.loaded && g_armed_target_filepath[0] != '\0' && !is_same_armed_target()) {
            g_state.smc_enabled = false;
            g_tracked_count     = 0U;
            return;
        }

        const bool at_fresh_entry =
            g_target.loaded &&
            (g_sandbox.total_steps_executed == 0ULL) &&
            (g_sandbox.regs.rip == g_target.entry_vaddr);

        bool pte_wiped_by_reset = false;
        if (at_fresh_entry) {
            for (uint32_t i = 0U; i < g_tracked_count; ++i) {
                const SmcTrackedPage &p = g_tracked_pages[i];
                if (!p.active) {
                    continue;
                }
                bool cur_w = false;
                bool cur_x = false;
                if (paging_get_sandbox_page_perms(p.page_base, &cur_w, &cur_x)) {
                    if (cur_w != p.armed_writable || cur_x != p.armed_executable) {
                        pte_wiped_by_reset = true;
                        break;
                    }
                }
            }
        }

        if (pte_wiped_by_reset) {
            clear_captured_waves();
            for (uint32_t i = 0U; i < g_tracked_count; ++i) {
                SmcTrackedPage &p = g_tracked_pages[i];
                if (!p.active) {
                    continue;
                }
                p.armed_writable        = p.initial_writable;
                p.armed_executable      = p.initial_executable;
                p.same_page_rw_exec     = false;
                p.dirty_since_last_exec = false;
                p.write_transitions     = 0U;
                p.exec_transitions      = 0U;
                p.last_writer_rip       = 0ULL;
                p.last_crc32            = 0U;
                (void)paging_set_sandbox_page_perms(p.page_base, p.armed_writable, p.armed_executable);
            }
        }
    }
}

void vclock_sync_hw_cr4_for_kernel_exit(void) {
    const uint64_t cr4 = read_cr4_reg();
    if ((cr4 & kCr4TsdBit) != 0ULL) {
        write_cr4_reg(cr4 & ~kCr4TsdBit);
    }
}

bool smc_arm_range(uint64_t start_vaddr, uint64_t len) {
    return add_tracked_range_pages(start_vaddr, len, /*reset_existing=*/true);
}

bool smc_arm_auto_target(void) {
    if (!g_target.loaded) {
        return false;
    }

    // Priority 1: Dedicated packer / SMC / RWX named sections (.smc*, .upx*, .rwx*, etc.)
    bool reset_done = false;
    for (int i = 0; i < g_target.section_count; ++i) {
        const re_section_t &sec = g_target.sections[i];
        if ((sec.sh_flags & kElfShfAlloc) == 0ULL || sec.size == 0ULL) {
            continue;
        }
        if (sec.vaddr < NEXUS_SANDBOX_BASE || sec.vaddr >= kWinApiSyntheticLo) {
            continue;
        }
        if (is_smc_priority_section_name(sec.name)) {
            if (!reset_done) {
                if (smc_arm_range(sec.vaddr, sec.size)) {
                    reset_done = true;
                }
            } else if (g_tracked_count < SMC_MAX_TRACKED_PAGES) {
                (void)add_tracked_range_pages(sec.vaddr, sec.size, /*reset_existing=*/false);
            }
        }
    }
    if (reset_done) {
        return true;
    }

    // Priority 2: Writable + Alloc sections (.data, .bss, RWX sections) up to SMC_MAX_TRACKED_PAGES
    for (int i = 0; i < g_target.section_count; ++i) {
        const re_section_t &sec = g_target.sections[i];
        if ((sec.sh_flags & (kElfShfAlloc | kElfShfWrite)) != (kElfShfAlloc | kElfShfWrite) ||
            sec.size == 0ULL) {
            continue;
        }
        if (sec.vaddr < NEXUS_SANDBOX_BASE || sec.vaddr >= kWinApiSyntheticLo ||
            sec.vaddr >= kStackGuardLo) {
            continue;
        }
        if (!reset_done) {
            if (smc_arm_range(sec.vaddr, sec.size)) {
                reset_done = true;
            }
        } else if (g_tracked_count < SMC_MAX_TRACKED_PAGES) {
            (void)add_tracked_range_pages(sec.vaddr, sec.size, /*reset_existing=*/false);
        }
    }
    if (reset_done) {
        return true;
    }

    // Priority 3: Fallback to [base_vaddr, min(end_vaddr, base_vaddr + 32*4096))
    uint64_t base_va = g_target.base_vaddr;
    uint64_t end_va  = g_target.end_vaddr;
    if (base_va < NEXUS_SANDBOX_BASE) {
        base_va = NEXUS_SANDBOX_BASE;
    }
    if (end_va <= base_va || end_va > kWinApiSyntheticLo) {
        end_va = base_va + ((uint64_t)SMC_MAX_TRACKED_PAGES * kPageSize);
    }
    const uint64_t max_span = (uint64_t)SMC_MAX_TRACKED_PAGES * kPageSize;
    uint64_t       span     = end_va - base_va;
    if (span > max_span) {
        span = max_span;
    }
    return smc_arm_range(base_va, span);
}

void smc_disarm(void) {
    const bool was_active      = g_state.smc_enabled || (g_tracked_count > 0U);
    g_state.smc_enabled        = false;
    g_state.watch_start        = 0ULL;
    g_state.watch_end          = 0ULL;
    g_tracked_count            = 0U;
    g_armed_target_entry       = 0ULL;
    g_armed_target_filepath[0] = '\0';
    kmemset(g_tracked_pages, 0, sizeof(g_tracked_pages));

    if (was_active) {
        paging_sync_sandbox_perms();
    }
}

bool smc_is_enabled(void) {
    return g_state.smc_enabled;
}

bool smc_dump_wave(uint32_t wave_id, const char *out_path) {
    if (wave_id == 0U || wave_id > g_state.wave_count || wave_id > SMC_MAX_WAVES) {
        return false;
    }
    if (!out_path || out_path[0] == '\0') {
        return false;
    }

    const smc_wave_record_t &w = g_state.waves[wave_id - 1U];
    if (!w.valid || w.raw_bytes == nullptr) {
        return false;
    }

    const char *norm = out_path;
    while (*norm == '/') {
        ++norm;
    }
    if (norm[0] == '.' && norm[1] == '/') {
        norm += 2;
        while (*norm == '/') {
            ++norm;
        }
    }
    if (*norm == '\0') {
        return false;
    }

    const bool tar_ok = tarfs_write_file(norm, w.raw_bytes, SMC_WAVE_SNAP_CAP);
    if (kstrncmp(norm, "disk/", 5) == 0 && ata_disk_is_present()) {
        const bool disk_ok = nxfs_write_file(norm, w.raw_bytes, SMC_WAVE_SNAP_CAP);
        return tar_ok && disk_ok;
    }
    return tar_ok;
}

int vclock_smc_handle_trap(int event_type, nexus_regs_t *regs, uint64_t fault_addr) {
    if (regs == nullptr) {
        return NEXUS_TRAP_PASS;
    }

    // Re-tighten any temporary single-page self-writer RWX fallback once RIP leaves that page
    if (event_type == NEXUS_EVENT_SINGLE_STEP) {
        if (g_state.smc_enabled) {
            const uint64_t rip_page = regs->rip & kPageMask;
            for (uint32_t i = 0U; i < g_tracked_count; ++i) {
                SmcTrackedPage &p = g_tracked_pages[i];
                if (p.active && p.same_page_rw_exec && p.page_base != rip_page) {
                    p.same_page_rw_exec = false;
                    p.armed_writable    = true;
                    p.armed_executable  = false;
                    (void)paging_set_sandbox_page_perms(p.page_base, true, false);
                }
            }
        }
        return NEXUS_TRAP_PASS;
    }

    if (event_type != NEXUS_EVENT_FAULT) {
        return NEXUS_TRAP_PASS;
    }

    // =========================================================================
    // 1. Vector 13 (#GP): Ring-0 Deterministic Virtual Clock (RDTSC / RDTSCP)
    // =========================================================================
    if (regs->int_no == 13ULL && g_state.vclock_enabled) {
        const uint64_t rip = regs->rip;
        if (rip >= NEXUS_SANDBOX_BASE && (rip + 2ULL) <= NEXUS_SANDBOX_EXT_LIMIT) {
            const uint64_t avail = NEXUS_SANDBOX_EXT_LIMIT - rip;
            const uint8_t *pc    = reinterpret_cast<const uint8_t *>(static_cast<uintptr_t>(rip));

            uint64_t pfx_len = 0ULL;
            while (pfx_len < 2ULL && pfx_len < avail) {
                const uint8_t b = pc[pfx_len];
                if (b == 0x66U || b == 0xF2U || b == 0xF3U || (b >= 0x40U && b <= 0x4FU)) {
                    ++pfx_len;
                } else {
                    break;
                }
            }

            // RDTSC: 0F 31
            if ((pfx_len + 2ULL) <= avail &&
                pc[pfx_len] == 0x0FU && pc[pfx_len + 1ULL] == 0x31U) {
                const uint64_t t = g_state.virtual_tsc;
                g_state.virtual_tsc += g_state.step_cycles;
                regs->rax = (uint64_t)((uint32_t)(t & 0xFFFFFFFFULL));
                regs->rdx = (uint64_t)((uint32_t)(t >> 32));
                g_state.last_rdtsc_rip = rip;
                g_state.rdtsc_trap_count++;
                regs->rip = rip + pfx_len + 2ULL;
                vclock_sync_hw_cr4_for_target_entry();
                return NEXUS_TRAP_HANDLED_CONTINUE;
            }

            // RDTSCP: 0F 01 F9
            if ((pfx_len + 3ULL) <= avail &&
                pc[pfx_len] == 0x0FU && pc[pfx_len + 1ULL] == 0x01U && pc[pfx_len + 2ULL] == 0xF9U) {
                const uint64_t t = g_state.virtual_tsc;
                g_state.virtual_tsc += g_state.step_cycles;
                regs->rax = (uint64_t)((uint32_t)(t & 0xFFFFFFFFULL));
                regs->rdx = (uint64_t)((uint32_t)(t >> 32));
                regs->rcx = (uint64_t)g_state.aux_core_id;
                g_state.last_rdtsc_rip = rip;
                g_state.rdtsc_trap_count++;
                regs->rip = rip + pfx_len + 3ULL;
                vclock_sync_hw_cr4_for_target_entry();
                return NEXUS_TRAP_HANDLED_CONTINUE;
            }
        }
        return NEXUS_TRAP_PASS;
    }

    // =========================================================================
    // 2. Vector 14 (#PF): Page-Table W<->X Ping-Pong Multi-Wave SMC Unpacker
    // =========================================================================
    if (regs->int_no == 14ULL && g_state.smc_enabled) {
        if (g_target.loaded && g_armed_target_filepath[0] != '\0' && !is_same_armed_target()) {
            g_state.smc_enabled = false;
            g_tracked_count     = 0U;
            return NEXUS_TRAP_PASS;
        }

        const uint64_t cr2_page = fault_addr & kPageMask;
        SmcTrackedPage *page    = find_tracked_page(cr2_page);
        if (page == nullptr) {
            return NEXUS_TRAP_PASS;
        }

        const bool is_write  = (regs->err_code & 0x02ULL) != 0ULL;
        const bool is_ifetch = !is_write &&
                               (((regs->err_code & 0x10ULL) != 0ULL) || (regs->rip == fault_addr));

        // Case A: WRITE -> EXEC Wave Transition (first instruction fetch of unpacked wave!)
        if (is_ifetch) {
            if (!paging_set_sandbox_page_perms(cr2_page, /*writable=*/false, /*executable=*/true)) {
                return NEXUS_TRAP_PASS;
            }
            page->armed_writable    = false;
            page->armed_executable  = true;
            page->same_page_rw_exec = false;
            page->exec_transitions++;
            g_state.wx_exec_transitions++;

            const uint32_t cur_crc =
                kcrc32(reinterpret_cast<const void *>(static_cast<uintptr_t>(cr2_page)),
                       SMC_WAVE_SNAP_CAP);
            const bool crc_changed = (page->exec_transitions == 1U) || (cur_crc != page->last_crc32);
            bool same_as_prev_wave = false;
            if (page->exec_transitions > 1U && !crc_changed && g_state.wave_count > 0U) {
                const smc_wave_record_t &prev = g_state.waves[g_state.wave_count - 1U];
                if (prev.valid && prev.page_base == cr2_page &&
                    prev.entry_rip == fault_addr && prev.crc32 == cur_crc) {
                    same_as_prev_wave = true;
                }
            }

            if (g_state.wave_count < SMC_MAX_WAVES &&
                !same_as_prev_wave &&
                (page->dirty_since_last_exec || page->exec_transitions == 1U || crc_changed)) {
                capture_smc_wave_snapshot(page, fault_addr, cur_crc);
            }

            page->last_crc32            = cur_crc;
            page->dirty_since_last_exec = false;
            return NEXUS_TRAP_HANDLED_CONTINUE;
        }

        // Case B: EXEC -> WRITE Self-Modification Transition
        if (is_write) {
            const bool same_page = ((regs->rip & kPageMask) == cr2_page);
            const bool allow_x   = same_page;
            if (!paging_set_sandbox_page_perms(cr2_page, /*writable=*/true, /*executable=*/allow_x)) {
                return NEXUS_TRAP_PASS;
            }
            page->armed_writable        = true;
            page->armed_executable      = allow_x;
            page->same_page_rw_exec     = same_page;
            page->last_writer_rip       = regs->rip;
            page->dirty_since_last_exec = true;
            page->write_transitions++;
            g_state.wx_write_transitions++;
            return NEXUS_TRAP_HANDLED_CONTINUE;
        }
    }

    return NEXUS_TRAP_PASS;
}

const vclock_smc_state_t *vclock_smc_get_state(void) {
    return &g_state;
}

int vclock_cli_dispatch(int argc, char **argv) {
    int sub_idx = 1;
    if (argc >= 1 && argv != nullptr && argv[0] != nullptr &&
        kstrcasecmp(argv[0], "vclock") != 0) {
        sub_idx = 0;
    }

    if (argc <= sub_idx || argv == nullptr || argv[sub_idx] == nullptr ||
        kstrcasecmp(argv[sub_idx], "status") == 0) {
        print_vclock_status_banner();
        return 0;
    }

    const char *sub = argv[sub_idx];

    if (kstrcasecmp(sub, "on") == 0 || kstrcasecmp(sub, "enable") == 0) {
        vclock_set_enabled(true);
        print_vclock_status_banner();
        ui_notify("VCLOCK: CR4.TSD Deterministic Virtual Clock ON");
        return 0;
    }

    if (kstrcasecmp(sub, "off") == 0 || kstrcasecmp(sub, "disable") == 0) {
        vclock_set_enabled(false);
        print_vclock_status_banner();
        ui_notify("VCLOCK: CR4.TSD Virtual Clock OFF");
        return 0;
    }

    if (kstrcasecmp(sub, "reset") == 0) {
        g_state.virtual_tsc      = kDefaultVirtualTsc;
        g_state.step_cycles      = kDefaultStepCycles;
        g_state.aux_core_id      = 0U;
        g_state.rdtsc_trap_count = 0U;
        g_state.last_rdtsc_rip   = 0ULL;
        print_vclock_status_banner();
        ui_notify("VCLOCK: Virtual TSC reset to 0x100000000 (+16/trap)");
        return 0;
    }

    if (kstrcasecmp(sub, "step") == 0) {
        if (argc <= (sub_idx + 1) || argv[sub_idx + 1] == nullptr) {
            kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                          "Usage: vclock step <cycles>\n");
            return -1;
        }
        uint64_t new_step = 0ULL;
        if (!parse_u64_token(argv[sub_idx + 1], &new_step, false)) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[VCLOCK] Invalid cycle delta '%s'.\n", argv[sub_idx + 1]);
            return -1;
        }
        vclock_configure(g_state.virtual_tsc, new_step);
        print_vclock_status_banner();
        return 0;
    }

    if (kstrcasecmp(sub, "base") == 0) {
        if (argc <= (sub_idx + 1) || argv[sub_idx + 1] == nullptr) {
            kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                          "Usage: vclock base <hex_tsc>\n");
            return -1;
        }
        uint64_t new_base = 0ULL;
        if (!parse_u64_token(argv[sub_idx + 1], &new_base, true) &&
            !parse_u64_token(argv[sub_idx + 1], &new_base, false)) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[VCLOCK] Invalid virtual TSC value '%s'.\n", argv[sub_idx + 1]);
            return -1;
        }
        vclock_configure(new_base, g_state.step_cycles);
        print_vclock_status_banner();
        return 0;
    }

    if (kstrcasecmp(sub, "aux") == 0) {
        if (argc <= (sub_idx + 1) || argv[sub_idx + 1] == nullptr) {
            kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                          "Usage: vclock aux <core_id>\n");
            return -1;
        }
        uint64_t aux_id = 0ULL;
        if (!parse_u64_token(argv[sub_idx + 1], &aux_id, false)) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[VCLOCK] Invalid AUX core ID '%s'.\n", argv[sub_idx + 1]);
            return -1;
        }
        g_state.aux_core_id = (uint32_t)aux_id;
        print_vclock_status_banner();
        return 0;
    }

    kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                  "Usage:\n"
                  "  vclock on | vclock off | vclock status | vclock reset\n"
                  "  vclock step <cycles>   (deterministic delta per RDTSC/RDTSCP trap)\n"
                  "  vclock base <hex_tsc>  (set 64-bit virtual TSC base)\n");
    return 0;
}

int smc_cli_dispatch(int argc, char **argv) {
    int sub_idx = 1;
    if (argc >= 1 && argv != nullptr && argv[0] != nullptr &&
        kstrcasecmp(argv[0], "smc") != 0) {
        sub_idx = 0;
    }

    if (argc <= sub_idx || argv == nullptr || argv[sub_idx] == nullptr ||
        kstrcasecmp(argv[sub_idx], "status") == 0 ||
        kstrcasecmp(argv[sub_idx], "waves") == 0 ||
        kstrcasecmp(argv[sub_idx], "list") == 0) {
        print_smc_status_and_waves();
        return 0;
    }

    const char *sub = argv[sub_idx];

    if (kstrcasecmp(sub, "off") == 0 || kstrcasecmp(sub, "disarm") == 0 ||
        kstrcasecmp(sub, "disable") == 0) {
        smc_disarm();
        kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                      "[SMC] Disarmed W^X ping-pong unpacker and restored default Ring-3 PTE permissions.\n");
        ui_notify("SMC: Disarmed W^X Unpacker");
        return 0;
    }

    if (kstrcasecmp(sub, "arm") == 0) {
        if (!g_target.loaded) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[SMC] No target binary loaded. Run `open <path>` first.\n");
            return -1;
        }

        bool ok = false;
        if (argc <= (sub_idx + 1) || argv[sub_idx + 1] == nullptr) {
            ok = smc_arm_auto_target();
        } else {
            uint64_t start_va = 0ULL;
            uint64_t def_len  = kPageSize;
            if (!resolve_va_or_sym_or_sec(argv[sub_idx + 1], &start_va, &def_len)) {
                kprintf_color(COLOR_NEON_RED, kAnsiRed,
                              "[SMC] Unable to resolve symbol, section, or VA '%s'.\n",
                              argv[sub_idx + 1]);
                return -1;
            }
            uint64_t range_len = def_len;
            if (argc > (sub_idx + 2) && argv[sub_idx + 2] != nullptr) {
                if (!parse_u64_token(argv[sub_idx + 2], &range_len, false) &&
                    !parse_u64_token(argv[sub_idx + 2], &range_len, true)) {
                    kprintf_color(COLOR_NEON_RED, kAnsiRed,
                                  "[SMC] Invalid byte length '%s'.\n", argv[sub_idx + 2]);
                    return -1;
                }
            }
            ok = smc_arm_range(start_va, range_len);
        }

        if (!ok) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[SMC] Failed to arm W^X SMC watch range within sandbox arena [0x%llx .. 0x%llx).\n",
                          (unsigned long long)NEXUS_SANDBOX_BASE,
                          (unsigned long long)NEXUS_SANDBOX_EXT_LIMIT);
            return -1;
        }

        print_smc_status_and_waves();
        ui_notify("SMC: Armed W^X Ping-Pong Multi-Wave Unpacker");
        return 0;
    }

    if (kstrcasecmp(sub, "run") == 0) {
        if (!g_target.loaded) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[SMC] No target binary loaded. Run `open <path>` first.\n");
            return -1;
        }

        g_cli_arg_buf[0] = '\0';
        if (argc > (sub_idx + 1) && argv[sub_idx + 1] != nullptr) {
            size_t pos = 0U;
            for (int a = sub_idx + 1; a < argc && argv[a] != nullptr; ++a) {
                if (a > (sub_idx + 1) && pos + 1U < sizeof(g_cli_arg_buf)) {
                    g_cli_arg_buf[pos++] = ' ';
                }
                const char *s = argv[a];
                while (*s != '\0' && pos + 1U < sizeof(g_cli_arg_buf)) {
                    g_cli_arg_buf[pos++] = *s++;
                }
            }
            g_cli_arg_buf[pos] = '\0';
        }

        const bool     keep_custom_range = g_state.smc_enabled && is_same_armed_target() &&
                                           (g_state.watch_end > g_state.watch_start);
        const uint64_t saved_watch_lo    = g_state.watch_start;
        const uint64_t saved_watch_len   = keep_custom_range ? (g_state.watch_end - g_state.watch_start) : 0ULL;

        if (keep_custom_range) {
            restore_tracked_pages_clean_image();
        }

        if (!sandbox_reset_target(g_cli_arg_buf)) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[SMC] sandbox_reset_target failed.\n");
            return -1;
        }

        // Enable deterministic Virtual Clock unless explicitly disabled via `vclock off`
        if (!g_state.vclock_enabled && !g_vclock_explicitly_disabled) {
            g_state.vclock_enabled = true;
        }

        const bool armed_ok = keep_custom_range
                                  ? smc_arm_range(saved_watch_lo, saved_watch_len)
                                  : smc_arm_auto_target();
        if (!armed_ok) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[SMC] Unable to arm target pages for SMC unpacking.\n");
            return -1;
        }

        restore_tracked_pages_clean_image();
        for (uint32_t i = 0U; i < g_tracked_count; ++i) {
            if (g_tracked_pages[i].active) {
                (void)paging_set_sandbox_page_perms(g_tracked_pages[i].page_base,
                                                    g_tracked_pages[i].initial_writable,
                                                    g_tracked_pages[i].initial_executable);
            }
        }

        const uint32_t pre_rdtsc = g_state.rdtsc_trap_count;
        vclock_sync_hw_cr4_for_target_entry();
        (void)sandbox_continue(500000U);
        vclock_sync_hw_cr4_for_kernel_exit();
        const uint32_t run_rdtsc = g_state.rdtsc_trap_count - pre_rdtsc;

        if (g_state.wave_count > 0U) {
            restore_captured_waves_to_live_mem();
            ui_set_cursor(g_state.waves[g_state.wave_count - 1U].entry_rip);
        }

        kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                      "=== [ SMC // Dynamic Multi-Wave Unpack Execution Summary ] ===\n");
        kprintf_color(COLOR_FG_PRIMARY, kAnsiPrimary,
                      "  [SMC] Sandbox Exit     : state=%d exit_code=%d steps=%llu RAX=0x%llx | RDTSC traps=%u\n",
                      (int)g_sandbox.state,
                      g_sandbox.exit_code,
                      (unsigned long long)g_sandbox.total_steps_executed,
                      (unsigned long long)g_sandbox.regs.rax,
                      (unsigned)run_rdtsc);
        print_smc_status_and_waves();

        if (g_sandbox.stdout_len > 0U) {
            kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                          "  [SMC] Target Stdout    : %s%s",
                          g_sandbox.stdout_buf,
                          (g_sandbox.stdout_buf[g_sandbox.stdout_len - 1U] == '\n') ? "" : "\n");
        }
        return 0;
    }

    if (kstrcasecmp(sub, "dump") == 0) {
        if (argc <= (sub_idx + 2) || argv[sub_idx + 1] == nullptr || argv[sub_idx + 2] == nullptr) {
            kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                          "Usage: smc dump <wave_id> <disk/smc_wave.bin>\n");
            return -1;
        }
        uint64_t wid = 0ULL;
        if (!parse_u64_token(argv[sub_idx + 1], &wid, false) || wid == 0ULL || wid > g_state.wave_count) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[SMC] Invalid wave_id '%s' (captured waves: %u).\n",
                          argv[sub_idx + 1],
                          (unsigned)g_state.wave_count);
            return -1;
        }
        const char *out_path = argv[sub_idx + 2];
        if (!smc_dump_wave((uint32_t)wid, out_path)) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[SMC] Failed to dump Wave #%u to '%s'.\n",
                          (unsigned)wid,
                          out_path);
            return -1;
        }
        const smc_wave_record_t &w = g_state.waves[(uint32_t)wid - 1U];
        const bool is_disk         = (kstrncmp(out_path, "disk/", 5) == 0 ||
                                      kstrncmp(out_path, "/disk/", 6) == 0) &&
                                     ata_disk_is_present();
        kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                      "[SMC] Dumped Wave #%u (%s @ 0x%08llx, %u bytes, CRC32=0x%08x) -> '%s' [%s]\n",
                      (unsigned)w.wave_id,
                      w.symbol_name,
                      (unsigned long long)w.entry_rip,
                      (unsigned)SMC_WAVE_SNAP_CAP,
                      (unsigned)w.crc32,
                      out_path,
                      is_disk ? "TarFS + Persistent ATA NXFS" : "In-Memory TarFS");
        return 0;
    }

    if (kstrcasecmp(sub, "restore") == 0) {
        if (argc <= (sub_idx + 1) || argv[sub_idx + 1] == nullptr) {
            kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                          "Usage: smc restore <wave_id>\n");
            return -1;
        }
        uint64_t wid = 0ULL;
        if (!parse_u64_token(argv[sub_idx + 1], &wid, false) || wid == 0ULL || wid > g_state.wave_count) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[SMC] Invalid wave_id '%s' (captured waves: %u).\n",
                          argv[sub_idx + 1],
                          (unsigned)g_state.wave_count);
            return -1;
        }
        const smc_wave_record_t &w = g_state.waves[(uint32_t)wid - 1U];
        if (!w.valid || w.raw_bytes == nullptr ||
            w.page_base < NEXUS_SANDBOX_BASE ||
            (w.page_base + SMC_WAVE_SNAP_CAP) > NEXUS_SANDBOX_EXT_LIMIT) {
            return -1;
        }
        kmemcpy(reinterpret_cast<void *>(static_cast<uintptr_t>(w.page_base)),
                w.raw_bytes,
                SMC_WAVE_SNAP_CAP);
        sort_target_functions_with_wave_priority(w.symbol_name);
        scale_decomp_cache_invalidate();
        ui_set_cursor(w.entry_rip);
        kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                      "[SMC] Restored Wave #%u (%s) snapshot into live page 0x%08llx (ready for `pdc %s` / `angr solve %s`).\n",
                      (unsigned)w.wave_id,
                      w.symbol_name,
                      (unsigned long long)w.page_base,
                      w.symbol_name,
                      w.symbol_name);
        return 0;
    }

    kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                  "Usage:\n"
                  "  smc arm [start_va_or_sym] [len]   (auto-arm .smc*/.data W^X guards if omitted)\n"
                  "  smc run [stdin_arg]               (unpack all SMC waves with deterministic VCLOCK)\n"
                  "  smc waves | smc status            (list captured SMC waves, CRC32, entropy & disasm)\n"
                  "  smc dump <wave_id> <disk/out.bin> (export 4-KiB wave snapshot to TarFS / ATA NXFS)\n"
                  "  smc restore <wave_id>             (restore specific wave snapshot into live RAM)\n"
                  "  smc off | smc disarm              (disarm W^X SMC guards)\n");
    return 0;
}

EXTERN_C_END
