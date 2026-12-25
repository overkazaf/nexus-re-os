#include "coverage.h"
#include "cross_arch.h"
#include "klibc.h"
#include "memory.h"
#include "re_core.h"
#include "sandbox.h"
#include "ui_shell.h"

// ============================================================================
// NEXUS-RE OS v5.0 TITAN // Lighthouse / drcov Basic-Block & Instruction
// Execution Coverage Engine + Differential Input Profiler (`cov diff`)
// Zero FPU/SSE instructions (-mno-sse -mno-mmx -ffreestanding -mcmodel=kernel)
// ============================================================================

#define ANSI_DIM     "\x1b[90m"
#define ANSI_RED     "\x1b[91m"
#define ANSI_GREEN   "\x1b[92m"
#define ANSI_AMBER   "\x1b[93m"
#define ANSI_MAGENTA "\x1b[95m"
#define ANSI_CYAN    "\x1b[96m"
#define ANSI_WHITE   "\x1b[97m"

namespace {

constexpr size_t   kCovBitmapBytes  = (size_t)(COV_WINDOW_SIZE / 8ULL); // 8192 B (8 KiB)
constexpr uint32_t kDefaultMaxSteps = 100000U;
constexpr int      kMaxHotInsns     = 8;
constexpr int      kMaxFrontiers    = 32;
constexpr int      kMaxDiffEntries  = 48;

struct cov_profile_t {
    bool     used;
    char     name[28];
    char     input_arg[48];
    int      exit_code;
    uint32_t unique_insns;
    uint64_t total_hits;
    uint8_t *hit_bitmap; // 8 KiB bitset (65536 / 8 = 8192 B) allocated via kzalloc(8192) on demand
};

struct hot_insn_t {
    uint64_t addr;
    uint16_t hits;
};

struct frontier_branch_t {
    uint64_t branch_addr;
    uint64_t unexplored_addr;
    uint16_t branch_hits;
    bool     was_taken;
    char     sym_tag[48];
    char     mnemonic[16];
    char     operands[48];
};

struct diff_block_entry_t {
    uint64_t leader_addr;
    uint32_t insn_count;
    char     sym_tag[56];
    char     disasm[64];
};

// Live 1-byte precision saturating hit-count table in .bss: 65,536 * 2 = 128 KiB
uint16_t g_live_hits[COV_WINDOW_SIZE];

// Up to 4 named coverage snapshots
cov_profile_t g_profiles[COV_MAX_PROFILES];
int           g_profile_evict_cursor = 0;

// Static .bss scratch buffers to keep Ring-0 stack frames tiny (< 256 bytes)
re_basic_block_t   g_cov_cfg_blocks[RE_MAX_CFG_BLOCKS];
hot_insn_t         g_hot_insns[kMaxHotInsns];
frontier_branch_t  g_frontiers[kMaxFrontiers];
diff_block_entry_t g_only_b_entries[kMaxDiffEntries];
diff_block_entry_t g_only_a_entries[kMaxDiffEntries];
uint8_t            g_live_tmp_bitmap[kCovBitmapBytes];
uint8_t            g_diff_visited_bitmap[kCovBitmapBytes];
cov_profile_t      g_live_synth_profile;

inline void copy_str_safe(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) {
        return;
    }
    size_t i = 0;
    if (src) {
        while (i + 1 < cap && src[i] != '\0' && src[i] != '\n' && src[i] != '\r') {
            dst[i] = src[i];
            ++i;
        }
    }
    dst[i] = '\0';
}

inline void bitmap_set(uint8_t *bm, uint32_t offset) {
    if (bm && offset < (uint32_t)COV_WINDOW_SIZE) {
        bm[offset >> 3] |= (uint8_t)(1U << (offset & 7U));
    }
}

inline bool bitmap_test(const uint8_t *bm, uint32_t offset) {
    if (!bm || offset >= (uint32_t)COV_WINDOW_SIZE) {
        return false;
    }
    return (bm[offset >> 3] & (uint8_t)(1U << (offset & 7U))) != 0;
}

inline bool bitmap_has_vaddr(const uint8_t *bm, uint64_t vaddr) {
    if (!bm || vaddr < COV_WINDOW_BASE || vaddr >= (COV_WINDOW_BASE + COV_WINDOW_SIZE)) {
        return false;
    }
    return bitmap_test(bm, (uint32_t)(vaddr - COV_WINDOW_BASE));
}

inline void mark_vaddr_visited(uint64_t vaddr) {
    if (vaddr >= COV_WINDOW_BASE && vaddr < (COV_WINDOW_BASE + COV_WINDOW_SIZE)) {
        bitmap_set(g_diff_visited_bitmap, (uint32_t)(vaddr - COV_WINDOW_BASE));
    }
}

uint64_t cov_total_live_hits(void) {
    uint64_t total = 0;
    for (uint32_t i = 0; i < (uint32_t)COV_WINDOW_SIZE; ++i) {
        total += (uint64_t)g_live_hits[i];
    }
    return total;
}

void format_sym_tag(uint64_t vaddr, char *out_buf, size_t cap) {
    if (!out_buf || cap == 0) {
        return;
    }
    if (g_target.loaded) {
        char     sname[48];
        uint64_t delta = 0;
        if (re_symbol_at(vaddr, sname, sizeof(sname), &delta) && sname[0] != '\0' && delta == 0) {
            ksnprintf(out_buf, cap, "<%s>", sname);
            return;
        }
        for (int i = 0; i < g_target.function_count; ++i) {
            const re_function_t &fn = g_target.functions[i];
            if (vaddr >= fn.start_addr && vaddr < fn.end_addr) {
                if (vaddr == fn.start_addr) {
                    ksnprintf(out_buf, cap, "<%s>", fn.name);
                } else {
                    ksnprintf(out_buf, cap, "<%s+0x%llx>",
                              fn.name, (unsigned long long)(vaddr - fn.start_addr));
                }
                return;
            }
        }
        if (re_symbol_at(vaddr, sname, sizeof(sname), &delta) && sname[0] != '\0' && delta < 0x4000ULL) {
            ksnprintf(out_buf, cap, "<%s+0x%llx>", sname, (unsigned long long)delta);
            return;
        }
    }
    ksnprintf(out_buf, cap, "<sub_%llx>", (unsigned long long)vaddr);
}

void format_disasm_text(uint64_t vaddr, char *out_buf, size_t cap) {
    if (!out_buf || cap == 0) {
        return;
    }
    nexus_insn_t insn;
    if (re_disasm_one(vaddr, &insn) > 0) {
        if (insn.operands[0] != '\0') {
            ksnprintf(out_buf, cap, "%s %s", insn.mnemonic, insn.operands);
        } else {
            copy_str_safe(out_buf, cap, insn.mnemonic);
        }
    } else {
        copy_str_safe(out_buf, cap, "db ??");
    }
}

void consider_hot_insn(uint64_t addr, uint16_t hits, int *hot_count) {
    if (hits < 2U || !hot_count) {
        return;
    }
    // Check if already tracked
    for (int i = 0; i < *hot_count; ++i) {
        if (g_hot_insns[i].addr == addr) {
            return;
        }
    }

    int insert_pos = *hot_count;
    if (*hot_count < kMaxHotInsns) {
        (*hot_count)++;
    } else {
        if (hits <= g_hot_insns[kMaxHotInsns - 1].hits) {
            return;
        }
        insert_pos = kMaxHotInsns - 1;
    }

    while (insert_pos > 0 &&
           (hits > g_hot_insns[insert_pos - 1].hits ||
            (hits == g_hot_insns[insert_pos - 1].hits && addr < g_hot_insns[insert_pos - 1].addr))) {
        g_hot_insns[insert_pos] = g_hot_insns[insert_pos - 1];
        --insert_pos;
    }
    g_hot_insns[insert_pos].addr = addr;
    g_hot_insns[insert_pos].hits = hits;
}

const cov_profile_t *resolve_profile_or_live(const char *name) {
    if (!name || name[0] == '\0') {
        return nullptr;
    }
    for (int i = 0; i < COV_MAX_PROFILES; ++i) {
        if (g_profiles[i].used && kstrcmp(g_profiles[i].name, name) == 0) {
            return &g_profiles[i];
        }
    }
    for (int i = 0; i < COV_MAX_PROFILES; ++i) {
        if (g_profiles[i].used && kstrcasecmp(g_profiles[i].name, name) == 0) {
            return &g_profiles[i];
        }
    }
    if (kstrcasecmp(name, "live") == 0) {
        kmemset(g_live_tmp_bitmap, 0, sizeof(g_live_tmp_bitmap));
        uint32_t uniq  = 0;
        uint64_t total = 0;
        for (uint32_t i = 0; i < (uint32_t)COV_WINDOW_SIZE; ++i) {
            if (g_live_hits[i] > 0) {
                bitmap_set(g_live_tmp_bitmap, i);
                ++uniq;
                total += (uint64_t)g_live_hits[i];
            }
        }
        if (uniq > 0) {
            kmemset(&g_live_synth_profile, 0, sizeof(g_live_synth_profile));
            g_live_synth_profile.used         = true;
            copy_str_safe(g_live_synth_profile.name, sizeof(g_live_synth_profile.name), "live");
            copy_str_safe(g_live_synth_profile.input_arg,
                          sizeof(g_live_synth_profile.input_arg),
                          g_sandbox.arg_input);
            g_live_synth_profile.exit_code    = g_sandbox.exit_code;
            g_live_synth_profile.unique_insns = uniq;
            g_live_synth_profile.total_hits   = total;
            g_live_synth_profile.hit_bitmap   = g_live_tmp_bitmap;
            return &g_live_synth_profile;
        }
    }
    return nullptr;
}

const char *sandbox_state_label(sandbox_state_t st) {
    switch (st) {
        case SANDBOX_EXITED:      return "EXITED";
        case SANDBOX_PAUSED_BP:   return "PAUSED_BP";
        case SANDBOX_PAUSED_STEP: return "STEP_LIMIT";
        case SANDBOX_FAULTED:     return "FAULTED";
        case SANDBOX_RUNNING:     return "RUNNING";
        default:                  return "IDLE";
    }
}

void push_diff_entry(diff_block_entry_t *arr,
                     int *count,
                     int max_cap,
                     uint64_t leader_addr,
                     uint32_t insn_count) {
    if (!arr || !count || *count >= max_cap) {
        return;
    }
    // Deduplicate by leader_addr
    for (int i = 0; i < *count; ++i) {
        if (arr[i].leader_addr == leader_addr) {
            return;
        }
    }
    diff_block_entry_t &ent = arr[(*count)++];
    ent.leader_addr         = leader_addr;
    ent.insn_count          = insn_count;
    format_sym_tag(leader_addr, ent.sym_tag, sizeof(ent.sym_tag));
    format_disasm_text(leader_addr, ent.disasm, sizeof(ent.disasm));
}

} // namespace

EXTERN_C_BEGIN

void cov_init(void) {
    kmemset(g_live_hits, 0, sizeof(g_live_hits));
    g_profile_evict_cursor = 0;
    for (int i = 0; i < COV_MAX_PROFILES; ++i) {
        uint8_t *existing_bm = g_profiles[i].hit_bitmap;
        if (existing_bm != nullptr) {
            kmemset(existing_bm, 0, kCovBitmapBytes);
        }
        kmemset(&g_profiles[i], 0, sizeof(cov_profile_t));
        g_profiles[i].hit_bitmap = existing_bm;
    }
}

void cov_reset_live(void) {
    kmemset(g_live_hits, 0, sizeof(g_live_hits));
}

void cov_record_pc(uint64_t rip) {
    if (rip >= COV_WINDOW_BASE && rip < (COV_WINDOW_BASE + COV_WINDOW_SIZE)) {
        const uint32_t idx = (uint32_t)(rip - COV_WINDOW_BASE);
        const uint16_t cur = g_live_hits[idx];
        if (cur < 0xFFFFU) {
            g_live_hits[idx] = (uint16_t)(cur + 1U);
        }
    }
}

uint16_t cov_get_hit_count(uint64_t vaddr) {
    if (vaddr >= COV_WINDOW_BASE && vaddr < (COV_WINDOW_BASE + COV_WINDOW_SIZE)) {
        return g_live_hits[(uint32_t)(vaddr - COV_WINDOW_BASE)];
    }
    return 0U;
}

uint32_t cov_unique_insns_hit(void) {
    uint32_t uniq = 0;
    for (uint32_t i = 0; i < (uint32_t)COV_WINDOW_SIZE; ++i) {
        if (g_live_hits[i] > 0U) {
            ++uniq;
        }
    }
    return uniq;
}

bool cov_save_profile(const char *name, const char *input_label) {
    if (!name || name[0] == '\0') {
        kprintf_color(COLOR_NEON_RED, ANSI_RED,
                      "[COV] Invalid empty profile name.\n");
        return false;
    }

    int slot_idx = -1;
    for (int i = 0; i < COV_MAX_PROFILES; ++i) {
        if (g_profiles[i].used && kstrcmp(g_profiles[i].name, name) == 0) {
            slot_idx = i;
            break;
        }
    }
    if (slot_idx < 0) {
        for (int i = 0; i < COV_MAX_PROFILES; ++i) {
            if (!g_profiles[i].used) {
                slot_idx = i;
                break;
            }
        }
    }
    if (slot_idx < 0) {
        slot_idx = g_profile_evict_cursor % COV_MAX_PROFILES;
        g_profile_evict_cursor = (g_profile_evict_cursor + 1) % COV_MAX_PROFILES;
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                      "[COV] Profile table full (%d/%d); recycling slot #%d ('%s' -> '%s')\n",
                      COV_MAX_PROFILES, COV_MAX_PROFILES, slot_idx,
                      g_profiles[slot_idx].name, name);
    }

    cov_profile_t &prof = g_profiles[slot_idx];
    if (prof.hit_bitmap == nullptr) {
        prof.hit_bitmap = (uint8_t *)kzalloc(kCovBitmapBytes);
        if (prof.hit_bitmap == nullptr) {
            kprintf_color(COLOR_NEON_RED, ANSI_RED,
                          "[COV] Out of kernel heap allocating 8 KiB coverage bitmap!\n");
            return false;
        }
    } else {
        kmemset(prof.hit_bitmap, 0, kCovBitmapBytes);
    }

    prof.used = true;
    copy_str_safe(prof.name, sizeof(prof.name), name);
    if (input_label != nullptr) {
        copy_str_safe(prof.input_arg, sizeof(prof.input_arg), input_label);
    } else {
        copy_str_safe(prof.input_arg, sizeof(prof.input_arg), g_sandbox.arg_input);
    }
    prof.exit_code = g_sandbox.exit_code;

    uint32_t uniq  = 0;
    uint64_t total = 0;
    for (uint32_t i = 0; i < (uint32_t)COV_WINDOW_SIZE; ++i) {
        const uint16_t h = g_live_hits[i];
        if (h > 0U) {
            bitmap_set(prof.hit_bitmap, i);
            ++uniq;
            total += (uint64_t)h;
        }
    }
    prof.unique_insns = uniq;
    prof.total_hits   = total;

    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "[COV] Saved profile #%d '%s' | input='%s' | exit=%d | unique=%u insns | hits=%llu\n",
                  slot_idx,
                  prof.name,
                  prof.input_arg[0] ? prof.input_arg : "<empty>",
                  prof.exit_code,
                  prof.unique_insns,
                  (unsigned long long)prof.total_hits);
    return true;
}

bool cov_run_and_record(const char *profile_name, const char *input_arg, uint32_t max_steps) {
    if (!g_target.loaded) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED,
                      "[COV] No target binary loaded. Use 'open samples/<name>' first.\n");
        return false;
    }
    if (!cross_arch_is_native_x86_64()) {
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                      "[COV] Target architecture is %s (non-x86_64); hardware RFLAGS.TF Lighthouse profiler requires x86_64 ELF64/PE32+.\n",
                      cross_arch_name(g_target.elf_machine, g_target.is_pe64));
        return false;
    }

    const char    *arg_str = (input_arg != nullptr) ? input_arg : "";
    const uint32_t budget  = (max_steps > 0U) ? max_steps : kDefaultMaxSteps;

    cov_reset_live();
    if (!sandbox_reset_target(arg_str)) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED,
                      "[COV] Failed to reset Ring-3 sandbox target state.\n");
        return false;
    }

    const uint64_t entry_rip = g_sandbox.regs.rip;
    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "[COV] Lighthouse Trace '%s' | input='%s' | entry=0x%08llx | budget=%u insns\n",
                  g_target.filepath,
                  arg_str[0] ? arg_str : "<empty>",
                  (unsigned long long)entry_rip,
                  budget);

    const bool ok = sandbox_continue(budget);

    // Ensure initial entry RIP is recorded even if target stopped/faulted on instruction 0
    if (entry_rip != 0ULL && cov_get_hit_count(entry_rip) == 0U) {
        cov_record_pc(entry_rip);
    }

    // Light up the 1280x800 Graphical HUD Lighthouse execution hit-count gutter immediately!
    g_ui.show_cov_gutter = true;
    g_ui.dirty           = true;

    const uint32_t uniq_insns = cov_unique_insns_hit();
    const uint64_t total_hits = cov_total_live_hits();

    kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                  "[COV] Run complete (%s, exit=%d) | %u unique insns covered | %llu dynamic insn hits | HUD Gutter: ON\n",
                  sandbox_state_label(g_sandbox.state),
                  g_sandbox.exit_code,
                  uniq_insns,
                  (unsigned long long)total_hits);

    if (profile_name != nullptr && profile_name[0] != '\0') {
        cov_save_profile(profile_name, arg_str);
    }

    char toast[96];
    if (profile_name != nullptr && profile_name[0] != '\0') {
        ksnprintf(toast, sizeof(toast),
                  "LIGHTHOUSE [%s]: %u unique insns / %llu hits",
                  profile_name, uniq_insns, (unsigned long long)total_hits);
    } else {
        ksnprintf(toast, sizeof(toast),
                  "LIGHTHOUSE: %u unique insns / %llu hits (Gutter ON)",
                  uniq_insns, (unsigned long long)total_hits);
    }
    ui_notify(toast);

    return ok;
}

void cov_print_summary(void) {
    const uint32_t live_unique = cov_unique_insns_hit();
    const uint64_t live_total  = cov_total_live_hits();

    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "\n=== [LIGHTHOUSE / DRCOV EXECUTION COVERAGE & FRONTIER PROFILER] ===\n");

    if (!g_target.loaded) {
        kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                      "  [!] No target binary loaded (live window hits: %u unique / %llu total).\n",
                      live_unique, (unsigned long long)live_total);
        return;
    }

    kprintf_color(COLOR_FG_PRIMARY, ANSI_WHITE,
                  "  Target: %s | Live Window: %u unique insns | %llu dynamic hits | HUD Gutter: %s\n",
                  g_target.filepath,
                  live_unique,
                  (unsigned long long)live_total,
                  g_ui.show_cov_gutter ? "ON" : "OFF");

    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "\n  --- Per-Function Coverage Breakdown (%d discovered functions) ---\n",
                  g_target.function_count);

    int      hot_count         = 0;
    int      frontier_count    = 0;
    uint32_t funcs_hit         = 0;
    uint32_t all_static_insns  = 0;
    uint32_t all_covered_insns = 0;

    for (int f = 0; f < g_target.function_count; ++f) {
        const re_function_t &fn = g_target.functions[f];
        uint32_t fn_total = 0;
        uint32_t fn_hit   = 0;
        uint64_t fn_dyn   = 0;

        uint64_t pc = fn.start_addr;
        while (pc < fn.end_addr && fn_total < 4096U) {
            nexus_insn_t insn;
            const int len = re_disasm_one(pc, &insn);
            if (len <= 0 || pc + (uint64_t)len > fn.end_addr) {
                break;
            }
            ++fn_total;
            const uint16_t h = cov_get_hit_count(pc);
            if (h > 0U) {
                ++fn_hit;
                fn_dyn += (uint64_t)h;
                consider_hot_insn(pc, h, &hot_count);
            }
            pc += (uint64_t)len;
        }

        if (fn_total == 0U) {
            continue;
        }

        all_static_insns  += fn_total;
        all_covered_insns += fn_hit;
        if (fn_hit > 0U) {
            ++funcs_hit;
        }

        const uint32_t pct = (fn_hit * 100U) / fn_total;
        uint32_t filled    = (fn_hit * 16U) / fn_total;
        if (fn_hit > 0U && filled == 0U) {
            filled = 1U;
        }
        if (filled > 16U) {
            filled = 16U;
        }

        char bar[17];
        for (uint32_t b = 0; b < 16U; ++b) {
            bar[b] = (b < filled) ? '#' : '.';
        }
        bar[16] = '\0';

        uint32_t    row_fg   = COLOR_FG_DIM;
        const char *row_ansi = ANSI_DIM;
        if (pct == 100U) {
            row_fg   = COLOR_NEON_GREEN;
            row_ansi = ANSI_GREEN;
        } else if (pct >= 50U) {
            row_fg   = COLOR_NEON_CYAN;
            row_ansi = ANSI_CYAN;
        } else if (fn_hit > 0U) {
            row_fg   = COLOR_NEON_AMBER;
            row_ansi = ANSI_AMBER;
        }

        kprintf_color(row_fg, row_ansi,
                      "  0x%08llx %-22.22s [%s] %3u%% (%3u/%3u insns | %llu hits)\n",
                      (unsigned long long)fn.start_addr,
                      fn.name,
                      bar,
                      pct,
                      fn_hit,
                      fn_total,
                      (unsigned long long)fn_dyn);

        // Build CFG basic blocks to discover Frontier Branches inside this function
        const int num_blks = re_build_function_cfg(fn.start_addr, g_cov_cfg_blocks, RE_MAX_CFG_BLOCKS);
        for (int b = 0; b < num_blks; ++b) {
            const re_basic_block_t &blk = g_cov_cfg_blocks[b];
            if (blk.end_addr <= blk.start_addr) {
                continue;
            }

            nexus_insn_t last_insn;
            bool         have_last = false;
            uint64_t     bpc       = blk.start_addr;
            uint32_t     guard     = 0;
            while (bpc < blk.end_addr && guard < 1024U) {
                nexus_insn_t cur;
                const int len = re_disasm_one(bpc, &cur);
                if (len <= 0 || bpc + (uint64_t)len > blk.end_addr) {
                    break;
                }
                last_insn = cur;
                have_last = true;
                bpc += (uint64_t)len;
                ++guard;
            }

            if (!have_last || !last_insn.is_cond_branch) {
                continue;
            }

            const uint16_t br_hits = cov_get_hit_count(last_insn.addr);
            if (br_hits == 0U) {
                continue;
            }

            const uint64_t out_true  = (blk.out_true != 0ULL)
                                           ? blk.out_true
                                           : (last_insn.has_target ? last_insn.target_addr : 0ULL);
            const uint64_t out_false = (blk.out_false != 0ULL)
                                           ? blk.out_false
                                           : (last_insn.addr + (uint64_t)last_insn.len);

            if (out_true == 0ULL || out_false == 0ULL || out_true == out_false) {
                continue;
            }

            const uint16_t true_hits  = cov_get_hit_count(out_true);
            const uint16_t false_hits = cov_get_hit_count(out_false);

            const bool only_taken     = (true_hits > 0U && false_hits == 0U);
            const bool only_not_taken = (true_hits == 0U && false_hits > 0U);

            if ((only_taken || only_not_taken) && frontier_count < kMaxFrontiers) {
                frontier_branch_t &fr = g_frontiers[frontier_count++];
                fr.branch_addr        = last_insn.addr;
                fr.unexplored_addr    = only_taken ? out_false : out_true;
                fr.branch_hits        = br_hits;
                fr.was_taken          = only_taken;
                format_sym_tag(last_insn.addr, fr.sym_tag, sizeof(fr.sym_tag));
                copy_str_safe(fr.mnemonic, sizeof(fr.mnemonic), last_insn.mnemonic);
                copy_str_safe(fr.operands, sizeof(fr.operands), last_insn.operands);
            }
        }
    }

    const uint32_t total_pct = (all_static_insns > 0U)
                                   ? ((all_covered_insns * 100U) / all_static_insns)
                                   : 0U;
    kprintf_color(COLOR_FG_PRIMARY, ANSI_WHITE,
                  "  Aggregate Static Coverage: %u/%u functions entered | %u/%u insns (%u%%)\n",
                  funcs_hit,
                  (uint32_t)g_target.function_count,
                  all_covered_insns,
                  all_static_insns,
                  total_pct);

    // Hottest Loop Instructions
    kprintf_color(COLOR_NEON_MAGENTA, ANSI_MAGENTA,
                  "\n  --- Hottest Loop Instructions (Top %d) ---\n",
                  hot_count);
    if (hot_count == 0) {
        kprintf_color(COLOR_FG_DIM, ANSI_DIM,
                      "  (none — no multi-iteration loop instructions recorded in live buffer)\n");
    } else {
        for (int i = 0; i < hot_count; ++i) {
            char sym_tag[48];
            char disasm_txt[64];
            format_sym_tag(g_hot_insns[i].addr, sym_tag, sizeof(sym_tag));
            format_disasm_text(g_hot_insns[i].addr, disasm_txt, sizeof(disasm_txt));
            kprintf_color(COLOR_NEON_YELLOW, ANSI_AMBER,
                          "  [%5ux] 0x%08llx %-24s %s\n",
                          (unsigned)g_hot_insns[i].hits,
                          (unsigned long long)g_hot_insns[i].addr,
                          sym_tag,
                          disasm_txt);
        }
    }

    // Frontier Branches (Conditional Branch Gates Blocking Unexplored Code Paths!)
    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "\n  --- Coverage Frontier Branches (%d branch gate%s) ---\n",
                  frontier_count,
                  (frontier_count == 1) ? "" : "s");
    if (frontier_count == 0) {
        kprintf_color(COLOR_FG_DIM, ANSI_DIM,
                      "  (none — run 'cov run [profile] [input]' to map branch frontiers)\n");
    } else {
        for (int i = 0; i < frontier_count; ++i) {
            const frontier_branch_t &fr = g_frontiers[i];
            char target_tag[48];
            format_sym_tag(fr.unexplored_addr, target_tag, sizeof(target_tag));
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                          "  0x%08llx %s %s [%s] (%ux %s) | UNEXPLORED FRONTIER -> 0x%08llx %s\n",
                          (unsigned long long)fr.branch_addr,
                          fr.mnemonic,
                          fr.operands,
                          fr.was_taken ? "TAKEN" : "NOT-TAKEN",
                          (unsigned)fr.branch_hits,
                          fr.sym_tag,
                          (unsigned long long)fr.unexplored_addr,
                          target_tag);
        }
    }

    // Saved Coverage Profiles
    int saved_cnt = 0;
    for (int i = 0; i < COV_MAX_PROFILES; ++i) {
        if (g_profiles[i].used) {
            ++saved_cnt;
        }
    }
    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "\n  --- Saved Coverage Profiles (%d/%d slots) ---\n",
                  saved_cnt, COV_MAX_PROFILES);
    if (saved_cnt == 0) {
        kprintf_color(COLOR_FG_DIM, ANSI_DIM,
                      "  (none saved — use 'cov run <name> <input>' or 'cov save <name>')\n");
    } else {
        for (int i = 0; i < COV_MAX_PROFILES; ++i) {
            if (!g_profiles[i].used) {
                continue;
            }
            const cov_profile_t &p = g_profiles[i];
            kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                          "  [#%d] %-14s | input='%-20s' | exit=%d | unique=%4u insns | hits=%llu\n",
                          i,
                          p.name,
                          p.input_arg[0] ? p.input_arg : "<empty>",
                          p.exit_code,
                          p.unique_insns,
                          (unsigned long long)p.total_hits);
        }
    }
}

bool cov_diff_profiles(const char *prof_a, const char *prof_b) {
    if (!prof_a || !prof_a[0] || !prof_b || !prof_b[0]) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED,
                      "[COV] Usage: cov diff <profile_a> <profile_b>\n");
        return false;
    }

    const cov_profile_t *pa = resolve_profile_or_live(prof_a);
    // Copy synthetic live profile if prof_a used "live" before resolving prof_b
    cov_profile_t pa_copy;
    uint8_t      *pa_bm = nullptr;
    if (pa == &g_live_synth_profile) {
        pa_copy = *pa;
        pa      = &pa_copy;
    }
    if (pa != nullptr) {
        pa_bm = pa->hit_bitmap;
    }

    const cov_profile_t *pb = resolve_profile_or_live(prof_b);

    if (pa == nullptr || pb == nullptr || pa_bm == nullptr || pb->hit_bitmap == nullptr) {
        kprintf_color(COLOR_NEON_RED, ANSI_RED,
                      "[COV] Profile '%s' not found. Saved profiles:",
                      (pa == nullptr) ? prof_a : prof_b);
        bool any = false;
        for (int i = 0; i < COV_MAX_PROFILES; ++i) {
            if (g_profiles[i].used) {
                kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN, " '%s'", g_profiles[i].name);
                any = true;
            }
        }
        if (!any) {
            kprintf_color(COLOR_FG_DIM, ANSI_DIM, " (none)");
        }
        kprintf("\n");
        return false;
    }

    const uint8_t *bm_a = pa_bm;
    const uint8_t *bm_b = pb->hit_bitmap;

    // 1) Exact bitmap set-difference telemetry across the entire 64 KiB code window
    uint32_t insns_shared = 0;
    uint32_t insns_only_b = 0;
    uint32_t insns_only_a = 0;
    for (uint32_t off = 0; off < (uint32_t)COV_WINDOW_SIZE; ++off) {
        const bool in_a = bitmap_test(bm_a, off);
        const bool in_b = bitmap_test(bm_b, off);
        if (in_a && in_b) {
            ++insns_shared;
        } else if (!in_a && in_b) {
            ++insns_only_b;
        } else if (in_a && !in_b) {
            ++insns_only_a;
        }
    }

    kmemset(g_diff_visited_bitmap, 0, sizeof(g_diff_visited_bitmap));
    int only_b_cnt = 0;
    int only_a_cnt = 0;

    // 2) Walk all discovered functions & CFG basic blocks to extract basic-block / divergence leaders
    if (g_target.loaded) {
        for (int f = 0; f < g_target.function_count; ++f) {
            const re_function_t &fn = g_target.functions[f];
            const int num_blks = re_build_function_cfg(fn.start_addr, g_cov_cfg_blocks, RE_MAX_CFG_BLOCKS);

            if (num_blks > 0) {
                for (int b = 0; b < num_blks; ++b) {
                    const re_basic_block_t &blk = g_cov_cfg_blocks[b];
                    uint64_t pc        = blk.start_addr;
                    int      run_state = 0; // 0 = none/shared, 1 = ONLY_B, 2 = ONLY_A
                    uint64_t run_start = 0;
                    uint32_t run_insns = 0;
                    uint32_t guard     = 0;

                    while (pc < blk.end_addr && guard < 1024U) {
                        nexus_insn_t insn;
                        const int len = re_disasm_one(pc, &insn);
                        if (len <= 0 || pc + (uint64_t)len > blk.end_addr) {
                            break;
                        }
                        mark_vaddr_visited(pc);

                        const bool in_a = bitmap_has_vaddr(bm_a, pc);
                        const bool in_b = bitmap_has_vaddr(bm_b, pc);
                        int cur_state = 0;
                        if (in_b && !in_a) {
                            cur_state = 1;
                        } else if (in_a && !in_b) {
                            cur_state = 2;
                        }

                        if (cur_state != run_state) {
                            if (run_state == 1) {
                                push_diff_entry(g_only_b_entries, &only_b_cnt, kMaxDiffEntries, run_start, run_insns);
                            } else if (run_state == 2) {
                                push_diff_entry(g_only_a_entries, &only_a_cnt, kMaxDiffEntries, run_start, run_insns);
                            }
                            run_state = cur_state;
                            run_start = pc;
                            run_insns = (cur_state != 0) ? 1U : 0U;
                        } else if (cur_state != 0) {
                            ++run_insns;
                        }

                        pc += (uint64_t)len;
                        ++guard;
                    }

                    if (run_state == 1) {
                        push_diff_entry(g_only_b_entries, &only_b_cnt, kMaxDiffEntries, run_start, run_insns);
                    } else if (run_state == 2) {
                        push_diff_entry(g_only_a_entries, &only_a_cnt, kMaxDiffEntries, run_start, run_insns);
                    }
                }
            }
        }
    }

    // 3) Sweep any exclusive instructions outside discovered functions (e.g. unreferenced stubs)
    uint32_t off = 0;
    while (off < (uint32_t)COV_WINDOW_SIZE) {
        if (bitmap_test(g_diff_visited_bitmap, off)) {
            ++off;
            continue;
        }
        const bool in_a = bitmap_test(bm_a, off);
        const bool in_b = bitmap_test(bm_b, off);
        if (in_a == in_b) {
            ++off;
            continue;
        }

        const bool     target_only_b = (in_b && !in_a);
        const uint64_t leader_vaddr  = COV_WINDOW_BASE + (uint64_t)off;
        uint64_t       scan_pc       = leader_vaddr;
        uint32_t       span_insns    = 0;

        while (scan_pc < (COV_WINDOW_BASE + COV_WINDOW_SIZE)) {
            const uint32_t cur_off = (uint32_t)(scan_pc - COV_WINDOW_BASE);
            if (bitmap_test(g_diff_visited_bitmap, cur_off)) {
                break;
            }
            const bool ca = bitmap_test(bm_a, cur_off);
            const bool cb = bitmap_test(bm_b, cur_off);
            if (target_only_b ? !(cb && !ca) : !(ca && !cb)) {
                break;
            }
            bitmap_set(g_diff_visited_bitmap, cur_off);
            ++span_insns;

            nexus_insn_t insn;
            const int len = re_disasm_one(scan_pc, &insn);
            if (len <= 0) {
                scan_pc += 1ULL;
                break;
            }
            scan_pc += (uint64_t)len;
        }

        if (span_insns > 0U) {
            if (target_only_b) {
                push_diff_entry(g_only_b_entries, &only_b_cnt, kMaxDiffEntries, leader_vaddr, span_insns);
            } else {
                push_diff_entry(g_only_a_entries, &only_a_cnt, kMaxDiffEntries, leader_vaddr, span_insns);
            }
        }
        off = (uint32_t)(scan_pc - COV_WINDOW_BASE);
    }

    // 4) Render Differential Coverage Report & Auto-Bookmark Newly Unlocked Blocks
    kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                  "\n=== [DIFFERENTIAL COVERAGE PROFILER: '%s' (A) vs '%s' (B)] ===\n",
                  pa->name, pb->name);
    kprintf_color(COLOR_FG_PRIMARY, ANSI_WHITE,
                  "  Profile A: '%s' (input='%s', exit=%d, %u unique insns, %llu hits)\n"
                  "  Profile B: '%s' (input='%s', exit=%d, %u unique insns, %llu hits)\n"
                  "  Set Delta: %u shared | +%u NEWLY UNLOCKED in B | -%u ONLY in A\n",
                  pa->name, pa->input_arg[0] ? pa->input_arg : "<empty>", pa->exit_code,
                  pa->unique_insns, (unsigned long long)pa->total_hits,
                  pb->name, pb->input_arg[0] ? pb->input_arg : "<empty>", pb->exit_code,
                  pb->unique_insns, (unsigned long long)pb->total_hits,
                  insns_shared, insns_only_b, insns_only_a);

    int bookmarked_cnt = 0;
    kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                  "\n  [+] NEWLY UNLOCKED IN '%s' (EXCLUSIVE TO B: %d block%s / %u insns):\n",
                  pb->name, only_b_cnt, (only_b_cnt == 1) ? "" : "s", insns_only_b);
    if (only_b_cnt == 0) {
        kprintf_color(COLOR_FG_DIM, ANSI_DIM,
                      "  (no basic blocks exclusive to '%s')\n", pb->name);
    } else {
        for (int i = 0; i < only_b_cnt; ++i) {
            const diff_block_entry_t &ent = g_only_b_entries[i];
            kprintf_color(COLOR_NEON_GREEN, ANSI_GREEN,
                          "  + [ONLY B] 0x%08llx %s: %s  [%u insn%s]\n",
                          (unsigned long long)ent.leader_addr,
                          ent.sym_tag,
                          ent.disasm,
                          ent.insn_count,
                          (ent.insn_count == 1U) ? "" : "s");
            if (g_target.loaded) {
                re_add_bookmark(ent.leader_addr, "COV_UNLOCKED");
                ++bookmarked_cnt;
            }
        }
    }

    kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                  "\n  [-] EXCLUSIVE TO '%s' (ONLY IN A: %d block%s / %u insns):\n",
                  pa->name, only_a_cnt, (only_a_cnt == 1) ? "" : "s", insns_only_a);
    if (only_a_cnt == 0) {
        kprintf_color(COLOR_FG_DIM, ANSI_DIM,
                      "  (no basic blocks exclusive to '%s')\n", pa->name);
    } else {
        for (int i = 0; i < only_a_cnt; ++i) {
            const diff_block_entry_t &ent = g_only_a_entries[i];
            kprintf_color(COLOR_NEON_AMBER, ANSI_AMBER,
                          "  - [ONLY A] 0x%08llx %s: %s  [%u insn%s]\n",
                          (unsigned long long)ent.leader_addr,
                          ent.sym_tag,
                          ent.disasm,
                          ent.insn_count,
                          (ent.insn_count == 1U) ? "" : "s");
        }
    }

    if (bookmarked_cnt > 0) {
        g_ui.dirty = true;
        kprintf_color(COLOR_NEON_CYAN, ANSI_CYAN,
                      "\n  [*] Auto-bookmarked %d newly unlocked block leader(s) as 'COV_UNLOCKED'.\n",
                      bookmarked_cnt);
        char toast[96];
        ksnprintf(toast, sizeof(toast),
                  "COV DIFF [%s vs %s]: +%d unlocked blocks bookmarked",
                  pa->name, pb->name, bookmarked_cnt);
        ui_notify(toast);
    }

    return true;
}

EXTERN_C_END
