#include "frida_dsl.h"
#include "arch_x86_64.h"
#include "ata_disk.h"
#include "cross_arch.h"
#include "klibc.h"
#include "memory.h"
#include "re_core.h"
#include "sandbox.h"
#include "scale_index.h"
#include "tarfs.h"
#include "ui_shell.h"

// ============================================================================
// NEXUS-RE OS v9.0 HYPERION // Frida-Compatible Zero-Footprint Hook DSL Engine
// ============================================================================
// Freestanding Ring-0 C++20 implementation:
//   - Zero FPU/SSE/MMX, zero exceptions/RTTI, zero 128-bit division
//   - All parser & formatting scratch buffers reside in static .bss (< 384B frames)
//   - Compiles GumJS `Interceptor.attach(target, { onEnter, onLeave })` directly
//     to hardware DR0-DR3 (HW_BP_EXEC) + RFLAGS.TF multiplex fallback
//   - Guarantees 0 bytes of .text modification (0xCC / 0xE9 = 0; CRC32 100% intact)
// ============================================================================

namespace {

const char *const kAnsiCyan    = "\x1b[96m";
const char *const kAnsiGreen   = "\x1b[92m";
const char *const kAnsiAmber   = "\x1b[93m";
const char *const kAnsiMagenta = "\x1b[95m";
const char *const kAnsiRed     = "\x1b[91m";
const char *const kAnsiPrimary = "\x1b[37m";
const char *const kAnsiDim     = "\x1b[90m";

// Special sentinel tags encoded in frida_action_t::arg_or_reg_idx for FRIDA_ACT_LOG_MSG
constexpr uint8_t kLogTagRetval  = 0xFEU; // Append retval (RAX) hex at runtime
constexpr uint8_t kLogTagNone    = 0xFFU; // Pure string message
constexpr uint8_t kLogTagRegMask = 0x80U; // 0x80 | reg_id: append GPR hex at runtime

enum FridaRegId : uint8_t {
    FREG_RAX    = 0,
    FREG_RBX    = 1,
    FREG_RCX    = 2,
    FREG_RDX    = 3,
    FREG_RSI    = 4,
    FREG_RDI    = 5,
    FREG_RBP    = 6,
    FREG_RSP    = 7,
    FREG_R8     = 8,
    FREG_R9     = 9,
    FREG_R10    = 10,
    FREG_R11    = 11,
    FREG_R12    = 12,
    FREG_R13    = 13,
    FREG_R14    = 14,
    FREG_R15    = 15,
    FREG_RIP    = 16,
    FREG_RFLAGS = 17,
    FREG_COUNT  = 18
};

const char *const kRegNamesUpper[FREG_COUNT] = {
    "RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP", "RSP",
    "R8",  "R9",  "R10", "R11", "R12", "R13", "R14", "R15",
    "RIP", "RFLAGS"
};

const char *const kRegNamesLower[FREG_COUNT] = {
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15",
    "rip", "rflags"
};

constexpr size_t kCleanScriptCap = 8192U;
constexpr size_t kExportBufCap   = 65536U;

struct FridaWorkspace {
    char          clean_js[kCleanScriptCap];
    char          cli_script[1024];
    char          target_expr[192];
    char          base_expr[192];
    char          sym_buf[64];
    char          stmt_buf[256];
    char          rhs_buf[160];
    char          lit_buf[96];
    char          preview_buf[36];
    char          detail_buf[96];
    char          norm_path[112];
    char          disk_path[120];
    char          line_buf[384];
    char          esc_msg[128];
    char          esc_sym[128];
    char          hex_row[64];
    char          asc_row[20];
    uint8_t        crc_buf[32];
    uint8_t        dump_buf[128];
    char           seg_tmp[256];
    char           imm_inner[128];
    char           imm_sub[96];
    char           dummy_sym[48];
    char           base_name[64];
    frida_action_t draft_act;
    frida_hook_t   draft_hook;
    frida_event_t  draft_ev;
};

// Static .bss state (zero stack pressure!)
frida_hook_t      g_hooks[FRIDA_MAX_HOOKS];
uint64_t          g_last_enter_step[FRIDA_MAX_HOOKS];
uint64_t          g_last_enter_rsp[FRIDA_MAX_HOOKS];
uint64_t          g_last_leave_step[FRIDA_MAX_HOOKS];
uint64_t          g_last_leave_rsp[FRIDA_MAX_HOOKS];

frida_event_t     g_events[FRIDA_MAX_LOG_EVENTS];
uint32_t          g_event_ring_head = 0U;
uint32_t          g_event_ring_len  = 0U;

frida_dsl_stats_t g_stats;
uint32_t          g_next_hook_id    = 1U;
bool              g_dr_owned[4]     = {false, false, false, false};
bool              g_initialized     = false;

// .so direct-invocation exit stub page info (located in sandbox stack top, NEVER in .text)
constexpr uint64_t kSoRetStubAddr = NEXUS_SANDBOX_STACK_TOP - 64ULL;

FridaWorkspace    g_ws;

// ============================================================================
// Low-Level Freestanding String & Identifier Helpers
// ============================================================================

void copy_cstr_safe(char *dst, size_t cap, const char *src) {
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

void copy_slice_trimmed(char *dst, size_t cap, const char *src, size_t len) {
    if (!dst || cap == 0U) return;
    if (!src || len == 0U) {
        dst[0] = '\0';
        return;
    }
    size_t b = 0U;
    size_t e = len;
    while (b < e && kisspace(src[b])) ++b;
    while (e > b && kisspace(src[e - 1U])) --e;
    size_t out_i = 0U;
    while (b < e && out_i + 1U < cap) {
        dst[out_i++] = src[b++];
    }
    dst[out_i] = '\0';
}

bool is_ident_char(char c) {
    return (c >= 'a' && c <= 'z') ||
           (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') ||
           c == '_' || c == '$';
}

const char *skip_ws(const char *p) {
    if (!p) return "";
    while (*p != '\0' && kisspace(*p)) ++p;
    return p;
}

bool starts_with(const char *s, const char *prefix) {
    if (!s || !prefix) return false;
    size_t i = 0U;
    while (prefix[i] != '\0') {
        if (s[i] != prefix[i]) return false;
        ++i;
    }
    return true;
}

bool starts_with_kw(const char *s, const char *kw, const char **out_after) {
    if (!starts_with(s, kw)) return false;
    const size_t n = kstrlen(kw);
    if (is_ident_char(s[n])) return false;
    if (out_after) *out_after = skip_ws(s + n);
    return true;
}

void append_buf(char *buf, size_t cap, size_t *io_len, const char *src) {
    if (!buf || !io_len || !src || *io_len + 1U >= cap) return;
    size_t pos = *io_len;
    size_t i   = 0U;
    while (src[i] != '\0' && pos + 1U < cap) {
        buf[pos++] = src[i++];
    }
    buf[pos] = '\0';
    *io_len  = pos;
}

void escape_cpp_string(const char *in, char *out, size_t cap) {
    if (!out || cap == 0U) return;
    size_t w = 0U;
    if (in) {
        for (size_t i = 0U; in[i] != '\0' && w + 2U < cap; ++i) {
            const char c = in[i];
            if (c == '\\' || c == '"') {
                if (w + 3U >= cap) break;
                out[w++] = '\\';
                out[w++] = c;
            } else if (c == '\n') {
                if (w + 3U >= cap) break;
                out[w++] = '\\';
                out[w++] = 'n';
            } else if (c == '\r') {
                if (w + 3U >= cap) break;
                out[w++] = '\\';
                out[w++] = 'r';
            } else if (c == '\t') {
                if (w + 3U >= cap) break;
                out[w++] = '\\';
                out[w++] = 't';
            } else if (kisprint(c)) {
                out[w++] = c;
            }
        }
    }
    out[w] = '\0';
}

// ============================================================================
// Register & Calling-Convention Argument Accessors (SysV AMD64 vs MS Win64)
// ============================================================================

bool parse_reg_name(const char *name, uint8_t *out_reg) {
    if (!name || !out_reg) return false;
    for (uint8_t i = 0U; i < FREG_COUNT; ++i) {
        if (kstrcasecmp(name, kRegNamesLower[i]) == 0) {
            *out_reg = i;
            return true;
        }
    }
    if (kstrcasecmp(name, "pc") == 0)  { *out_reg = FREG_RIP; return true; }
    if (kstrcasecmp(name, "sp") == 0)  { *out_reg = FREG_RSP; return true; }
    if (kstrcasecmp(name, "fp") == 0)  { *out_reg = FREG_RBP; return true; }
    if (kstrcasecmp(name, "eax") == 0) { *out_reg = FREG_RAX; return true; }
    if (kstrcasecmp(name, "ebx") == 0) { *out_reg = FREG_RBX; return true; }
    if (kstrcasecmp(name, "ecx") == 0) { *out_reg = FREG_RCX; return true; }
    if (kstrcasecmp(name, "edx") == 0) { *out_reg = FREG_RDX; return true; }
    if (kstrcasecmp(name, "esi") == 0) { *out_reg = FREG_RSI; return true; }
    if (kstrcasecmp(name, "edi") == 0) { *out_reg = FREG_RDI; return true; }
    if (kstrcasecmp(name, "ebp") == 0) { *out_reg = FREG_RBP; return true; }
    if (kstrcasecmp(name, "esp") == 0) { *out_reg = FREG_RSP; return true; }
    return false;
}

uint64_t get_reg_by_id(const nexus_regs_t *regs, uint8_t id) {
    if (!regs) return 0ULL;
    switch (id) {
        case FREG_RAX:    return regs->rax;
        case FREG_RBX:    return regs->rbx;
        case FREG_RCX:    return regs->rcx;
        case FREG_RDX:    return regs->rdx;
        case FREG_RSI:    return regs->rsi;
        case FREG_RDI:    return regs->rdi;
        case FREG_RBP:    return regs->rbp;
        case FREG_RSP:    return regs->rsp;
        case FREG_R8:     return regs->r8;
        case FREG_R9:     return regs->r9;
        case FREG_R10:    return regs->r10;
        case FREG_R11:    return regs->r11;
        case FREG_R12:    return regs->r12;
        case FREG_R13:    return regs->r13;
        case FREG_R14:    return regs->r14;
        case FREG_R15:    return regs->r15;
        case FREG_RIP:    return regs->rip;
        case FREG_RFLAGS: return regs->rflags;
        default:          return 0ULL;
    }
}

void set_reg_by_id(nexus_regs_t *regs, uint8_t id, uint64_t val) {
    if (!regs) return;
    switch (id) {
        case FREG_RAX:    regs->rax    = val; break;
        case FREG_RBX:    regs->rbx    = val; break;
        case FREG_RCX:    regs->rcx    = val; break;
        case FREG_RDX:    regs->rdx    = val; break;
        case FREG_RSI:    regs->rsi    = val; break;
        case FREG_RDI:    regs->rdi    = val; break;
        case FREG_RBP:    regs->rbp    = val; break;
        case FREG_RSP:    regs->rsp    = val; break;
        case FREG_R8:     regs->r8     = val; break;
        case FREG_R9:     regs->r9     = val; break;
        case FREG_R10:    regs->r10    = val; break;
        case FREG_R11:    regs->r11    = val; break;
        case FREG_R12:    regs->r12    = val; break;
        case FREG_R13:    regs->r13    = val; break;
        case FREG_R14:    regs->r14    = val; break;
        case FREG_R15:    regs->r15    = val; break;
        case FREG_RIP:    regs->rip    = val; break;
        case FREG_RFLAGS: regs->rflags = val; break;
        default:          break;
    }
}

const char *arg_abi_location_name(uint8_t idx) {
    if (g_target.loaded && g_target.is_pe64) {
        switch (idx) {
            case 0: return "RCX";
            case 1: return "RDX";
            case 2: return "R8";
            case 3: return "R9";
            default: return "STK";
        }
    }
    switch (idx) {
        case 0: return "RDI";
        case 1: return "RSI";
        case 2: return "RDX";
        case 3: return "RCX";
        case 4: return "R8";
        case 5: return "R9";
        default: return "STK";
    }
}

uint64_t get_arg_val(const nexus_regs_t *regs, uint8_t idx) {
    if (!regs) return 0ULL;
    if (g_target.loaded && g_target.is_pe64) {
        switch (idx) {
            case 0: return regs->rcx;
            case 1: return regs->rdx;
            case 2: return regs->r8;
            case 3: return regs->r9;
            default: {
                // MS x64: [RSP] = ret_addr, [RSP+8..0x20] = 32B shadow space, [RSP+0x28] = args[4]
                const uint64_t slot_va = regs->rsp + 0x28ULL + (uint64_t)(idx - 4U) * 8ULL;
                uint64_t v = 0ULL;
                (void)re_read_vmem(slot_va, &v, sizeof(v));
                return v;
            }
        }
    }
    switch (idx) {
        case 0: return regs->rdi;
        case 1: return regs->rsi;
        case 2: return regs->rdx;
        case 3: return regs->rcx;
        case 4: return regs->r8;
        case 5: return regs->r9;
        default: {
            // SysV AMD64: [RSP] = ret_addr, [RSP+8] = args[6]
            const uint64_t slot_va = regs->rsp + 8ULL + (uint64_t)(idx - 6U) * 8ULL;
            uint64_t v = 0ULL;
            (void)re_read_vmem(slot_va, &v, sizeof(v));
            return v;
        }
    }
}

void set_arg_val(nexus_regs_t *regs, uint8_t idx, uint64_t val) {
    if (!regs) return;
    if (g_target.loaded && g_target.is_pe64) {
        switch (idx) {
            case 0: regs->rcx = val; return;
            case 1: regs->rdx = val; return;
            case 2: regs->r8  = val; return;
            case 3: regs->r9  = val; return;
            default: {
                const uint64_t slot_va = regs->rsp + 0x28ULL + (uint64_t)(idx - 4U) * 8ULL;
                if (slot_va >= NEXUS_SANDBOX_BASE && (slot_va + 8ULL) <= NEXUS_SANDBOX_EXT_LIMIT) {
                    *(uint64_t *)(uintptr_t)slot_va = val;
                }
                return;
            }
        }
    }
    switch (idx) {
        case 0: regs->rdi = val; return;
        case 1: regs->rsi = val; return;
        case 2: regs->rdx = val; return;
        case 3: regs->rcx = val; return;
        case 4: regs->r8  = val; return;
        case 5: regs->r9  = val; return;
        default: {
            const uint64_t slot_va = regs->rsp + 8ULL + (uint64_t)(idx - 6U) * 8ULL;
            if (slot_va >= NEXUS_SANDBOX_BASE && (slot_va + 8ULL) <= NEXUS_SANDBOX_EXT_LIMIT) {
                *(uint64_t *)(uintptr_t)slot_va = val;
            }
            return;
        }
    }
}

// ============================================================================
// Zero-Footprint .text CRC32 Verification & DR0-DR3 Hardware Slot Allocator
// ============================================================================

bool compute_prologue_crc32(uint64_t vaddr, uint32_t *out_crc) {
    if (!out_crc) return false;
    *out_crc = 0U;
    if (!g_target.loaded || vaddr == 0ULL) return false;

    if (re_read_vmem(vaddr, g_ws.crc_buf, 32U)) {
        *out_crc = kcrc32(g_ws.crc_buf, 32U);
        return true;
    }

    size_t got = 0U;
    while (got < 32U) {
        if (!re_read_vmem(vaddr + got, &g_ws.crc_buf[got], 1U)) {
            break;
        }
        ++got;
    }
    if (got == 0U) return false;
    *out_crc = kcrc32(g_ws.crc_buf, got);
    return true;
}

bool compute_full_text_crc32(uint32_t *out_crc, uint64_t *out_vaddr, uint64_t *out_size) {
    if (!g_target.loaded) return false;
    const re_section_t *text_sec = nullptr;
    for (int i = 0; i < g_target.section_count; ++i) {
        if (kstrcmp(g_target.sections[i].name, ".text") == 0 && g_target.sections[i].size > 0ULL) {
            text_sec = &g_target.sections[i];
            break;
        }
    }
    if (!text_sec) {
        for (int i = 0; i < g_target.section_count; ++i) {
            if ((g_target.sections[i].sh_flags & 0x4ULL) != 0ULL && g_target.sections[i].size > 0ULL) {
                text_sec = &g_target.sections[i];
                break;
            }
        }
    }
    if (!text_sec) return false;

    const uint64_t va = text_sec->vaddr;
    const uint64_t sz = text_sec->size;
    if (va >= NEXUS_SANDBOX_BASE && (va + sz) <= NEXUS_SANDBOX_EXT_LIMIT && sz <= 0x04000000ULL) {
        if (out_crc)   *out_crc   = kcrc32((const void *)(uintptr_t)va, (size_t)sz);
        if (out_vaddr) *out_vaddr = va;
        if (out_size)  *out_size  = sz;
        return true;
    }
    return false;
}

void refresh_stats_integrity() {
    uint32_t count  = 0U;
    bool     intact = true;
    for (int i = 0; i < FRIDA_MAX_HOOKS; ++i) {
        if (!g_hooks[i].active) continue;
        ++count;
        uint32_t cur_crc = 0U;
        if (compute_prologue_crc32(g_hooks[i].entry_vaddr, &cur_crc)) {
            g_hooks[i].last_verified_crc32 = cur_crc;
            g_hooks[i].crc_intact          = (cur_crc == g_hooks[i].baseline_crc32);
        }
        if (!g_hooks[i].crc_intact) {
            intact = false;
        }
    }
    g_stats.active_hooks   = count;
    g_stats.all_crc_intact = intact;
}

void release_owned_dr_slots() {
    for (int s = 0; s < 4; ++s) {
        if (g_dr_owned[s]) {
            hw_debug_clear_slot(s);
            g_dr_owned[s] = false;
        }
    }
    for (int i = 0; i < FRIDA_MAX_HOOKS; ++i) {
        if (g_hooks[i].active) {
            g_hooks[i].hw_dr_slot  = -1;
            g_hooks[i].ret_dr_slot = -1;
        }
    }
}

// Re-allocate DR0..DR3 across active Frida hooks while keeping at least 1 spare
// DR slot (e.g. DR3) free for dynamic `active_ret_vaddr` return-address traps
// whenever any active hook has `leave_action_count > 0`.
void rebalance_hw_dr_slots() {
    release_owned_dr_slots();

    bool any_has_leave = false;
    uint32_t active_cnt = 0U;
    for (int i = 0; i < FRIDA_MAX_HOOKS; ++i) {
        if (!g_hooks[i].active) continue;
        ++active_cnt;
        if (g_hooks[i].leave_action_count > 0U) {
            any_has_leave = true;
        }
    }
    g_stats.active_hooks = active_cnt;
    if (active_cnt == 0U) {
        g_stats.all_crc_intact = true;
        return;
    }

    int free_slots[4] = {-1, -1, -1, -1};
    int free_cnt      = 0;
    for (int s = 0; s < 4; ++s) {
        if (!hw_debug_is_enabled(s)) {
            free_slots[free_cnt++] = s;
        }
    }

    // Reserve 1 spare DR slot (prefer highest slot, e.g. DR3) for onLeave return trap
    int entry_budget = free_cnt;
    if (any_has_leave && entry_budget > 1) {
        entry_budget -= 1;
    } else if (any_has_leave && entry_budget == 1 && active_cnt > 1U) {
        entry_budget = 0;
    }

    int used_entries = 0;
    for (int i = 0; i < FRIDA_MAX_HOOKS; ++i) {
        frida_hook_t &hk = g_hooks[i];
        if (!hk.active) continue;
        if (used_entries < entry_budget && hk.entry_vaddr != 0ULL) {
            const int slot = free_slots[used_entries++];
            if (hw_debug_set_slot(slot, hk.entry_vaddr, HW_BP_EXEC, HW_BP_LEN_1)) {
                g_dr_owned[slot] = true;
                hk.hw_dr_slot    = (int8_t)slot;
            } else {
                hk.hw_dr_slot = -1;
            }
        } else {
            hk.hw_dr_slot = -1; // Overflow -> caught cleanly via RFLAGS.TF multiplex
        }
    }

    // Re-arm any currently active return-address traps into remaining spare DR slots
    for (int i = 0; i < FRIDA_MAX_HOOKS; ++i) {
        frida_hook_t &hk = g_hooks[i];
        if (!hk.active || !hk.awaiting_leave || hk.active_ret_vaddr == 0ULL) continue;

        // Share DR slot if another awaiting hook already armed the exact same ret_va
        int shared = -1;
        for (int j = 0; j < i; ++j) {
            if (g_hooks[j].active && g_hooks[j].awaiting_leave &&
                g_hooks[j].active_ret_vaddr == hk.active_ret_vaddr &&
                g_hooks[j].ret_dr_slot >= 0) {
                shared = g_hooks[j].ret_dr_slot;
                break;
            }
        }
        if (shared >= 0) {
            hk.ret_dr_slot = (int8_t)shared;
            continue;
        }

        // Pick highest free DR slot (e.g. DR3)
        int chosen = -1;
        for (int s = 3; s >= 0; --s) {
            if (!hw_debug_is_enabled(s)) {
                chosen = s;
                break;
            }
        }
        if (chosen >= 0 && hw_debug_set_slot(chosen, hk.active_ret_vaddr, HW_BP_EXEC, HW_BP_LEN_1)) {
            g_dr_owned[chosen] = true;
            hk.ret_dr_slot     = (int8_t)chosen;
        } else {
            hk.ret_dr_slot = -1;
        }
    }
}

void arm_return_trap_for_hook(int hook_idx, uint64_t ret_va) {
    frida_hook_t &hk = g_hooks[hook_idx];

    // If hook already had a dedicated ret_dr_slot not shared with any other hook, free it first
    if (hk.ret_dr_slot >= 0) {
        const int old_s = hk.ret_dr_slot;
        bool still_used = false;
        for (int j = 0; j < FRIDA_MAX_HOOKS; ++j) {
            if (j == hook_idx || !g_hooks[j].active) continue;
            if (g_hooks[j].hw_dr_slot == old_s ||
                (g_hooks[j].awaiting_leave && g_hooks[j].ret_dr_slot == old_s)) {
                still_used = true;
                break;
            }
        }
        if (!still_used && g_dr_owned[old_s]) {
            hw_debug_clear_slot(old_s);
            g_dr_owned[old_s] = false;
        }
        hk.ret_dr_slot = -1;
    }

    hk.active_ret_vaddr = ret_va;
    hk.awaiting_leave   = true;

    // Share if another active hook already armed DR on this exact return address
    for (int j = 0; j < FRIDA_MAX_HOOKS; ++j) {
        if (j == hook_idx || !g_hooks[j].active) continue;
        if (g_hooks[j].hw_dr_slot >= 0 && g_hooks[j].entry_vaddr == ret_va) {
            hk.ret_dr_slot = g_hooks[j].hw_dr_slot;
            return;
        }
        if (g_hooks[j].awaiting_leave && g_hooks[j].ret_dr_slot >= 0 &&
            g_hooks[j].active_ret_vaddr == ret_va) {
            hk.ret_dr_slot = g_hooks[j].ret_dr_slot;
            return;
        }
    }

    // Allocate spare DR slot (prefer DR3 -> DR0)
    for (int s = 3; s >= 0; --s) {
        if (!hw_debug_is_enabled(s)) {
            if (hw_debug_set_slot(s, ret_va, HW_BP_EXEC, HW_BP_LEN_1)) {
                g_dr_owned[s]  = true;
                hk.ret_dr_slot = (int8_t)s;
                return;
            }
        }
    }

    hk.ret_dr_slot = -1; // Caught via TF single-step multiplex
}

void disarm_return_trap_for_hook(int hook_idx) {
    frida_hook_t &hk = g_hooks[hook_idx];
    const int old_s  = hk.ret_dr_slot;

    hk.ret_dr_slot      = -1;
    hk.awaiting_leave   = false;
    hk.active_ret_vaddr = 0ULL;

    if (old_s < 0 || old_s > 3) return;

    for (int j = 0; j < FRIDA_MAX_HOOKS; ++j) {
        if (!g_hooks[j].active) continue;
        if (g_hooks[j].hw_dr_slot == old_s) return;
        if (g_hooks[j].awaiting_leave && g_hooks[j].ret_dr_slot == old_s) return;
    }

    if (g_dr_owned[old_s]) {
        hw_debug_clear_slot(old_s);
        g_dr_owned[old_s] = false;
    }

    // Promote any queued awaiting_leave hook that lacked a DR slot into `old_s`
    for (int j = 0; j < FRIDA_MAX_HOOKS; ++j) {
        if (g_hooks[j].active && g_hooks[j].awaiting_leave &&
            g_hooks[j].ret_dr_slot < 0 && g_hooks[j].active_ret_vaddr != 0ULL) {
            if (hw_debug_set_slot(old_s, g_hooks[j].active_ret_vaddr, HW_BP_EXEC, HW_BP_LEN_1)) {
                g_dr_owned[old_s]      = true;
                g_hooks[j].ret_dr_slot = (int8_t)old_s;
                break;
            }
        }
    }
}

// ============================================================================
// Symbol, Immediate & GumJS Target Resolution
// ============================================================================

bool parse_raw_u64(const char *s, uint64_t *out_val) {
    if (!s || !out_val) return false;
    s = skip_ws(s);
    if (*s == '\0') return false;

    bool neg = false;
    if (*s == '+' || *s == '-') {
        neg = (*s == '-');
        s   = skip_ws(s + 1);
    }
    if (*s == '\0') return false;

    if (kstrcasecmp(s, "true") == 0)  { *out_val = 1ULL; return true; }
    if (kstrcasecmp(s, "false") == 0) { *out_val = 0ULL; return true; }
    if (kstrcasecmp(s, "null") == 0)  { *out_val = 0ULL; return true; }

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
    // Allow trailing 'n' (JS BigInt) or 'ULL'
    while (*endp == 'u' || *endp == 'U' || *endp == 'l' || *endp == 'L' || *endp == 'n') {
        ++endp;
    }
    endp = skip_ws(endp);
    if (*endp != '\0') return false;

    *out_val = neg ? (0ULL - val) : val;
    return true;
}

bool lookup_symbol_flexible(const char *sym, uint64_t *out_vaddr) {
    if (!sym || sym[0] == '\0' || !out_vaddr || !g_target.loaded) return false;

    if (re_find_symbol(sym, out_vaddr) && *out_vaddr != 0ULL) {
        return true;
    }
    if (scale_index_is_ready() && scale_find_symbol_o1(sym, out_vaddr, nullptr) && *out_vaddr != 0ULL) {
        return true;
    }
    for (int i = 0; i < g_target.function_count; ++i) {
        if (kstrcmp(g_target.functions[i].name, sym) == 0 && g_target.functions[i].start_addr != 0ULL) {
            *out_vaddr = g_target.functions[i].start_addr;
            return true;
        }
    }
    // Case-insensitive & leading-underscore fallback for PE32+ / stripped-prefix exports
    for (int i = 0; i < g_target.symbol_count; ++i) {
        const char *cand = g_target.symbols[i].name;
        if (g_target.symbols[i].vaddr == 0ULL) continue;
        if (kstrcasecmp(cand, sym) == 0 ||
            (cand[0] == '_' && kstrcmp(cand + 1, sym) == 0)) {
            *out_vaddr = g_target.symbols[i].vaddr;
            return true;
        }
    }
    if (g_target.is_pe64) {
        for (int i = 0; i < g_target.import_count && i < 64; ++i) {
            if (kstrcasecmp(g_target.imports[i].func_name, sym) == 0 &&
                g_target.imports[i].thunk_vaddr != 0ULL) {
                *out_vaddr = g_target.imports[i].thunk_vaddr;
                return true;
            }
        }
    }
    return false;
}

// Extracts the last quoted string literal inside [p .. p+len), unescaping basic escapes
bool extract_last_quoted_str(const char *p, size_t len, char *out, size_t out_cap) {
    if (!p || !out || out_cap == 0U) return false;
    out[0] = '\0';
    bool found = false;

    size_t i = 0U;
    while (i < len) {
        const char c = p[i];
        if (c == '"' || c == '\'' || c == '`') {
            const char q = c;
            ++i;
            size_t w = 0U;
            while (i < len && p[i] != q) {
                if (q == '`' && p[i] == '$' && i + 1U < len && p[i + 1U] == '{') {
                    break;
                }
                char ch = p[i++];
                if (ch == '\\' && i < len) {
                    const char esc = p[i++];
                    if (esc == 'n') ch = '\n';
                    else if (esc == 't') ch = '\t';
                    else if (esc == 'r') ch = '\r';
                    else ch = esc;
                }
                if (w + 1U < out_cap) {
                    out[w++] = ch;
                }
            }
            out[w] = '\0';
            found  = true;
            while (i < len && p[i] != q) ++i;
            if (i < len && p[i] == q) ++i;
            continue;
        }
        ++i;
    }
    return found;
}

bool extract_first_quoted_str(const char *p, size_t len, char *out, size_t out_cap) {
    if (!p || !out || out_cap == 0U) return false;
    out[0] = '\0';

    size_t i = 0U;
    while (i < len) {
        const char c = p[i];
        if (c == '"' || c == '\'' || c == '`') {
            const char q = c;
            ++i;
            size_t w = 0U;
            while (i < len && p[i] != q) {
                if (q == '`' && p[i] == '$' && i + 1U < len && p[i + 1U] == '{') {
                    break;
                }
                char ch = p[i++];
                if (ch == '\\' && i < len) {
                    const char esc = p[i++];
                    if (esc == 'n') ch = '\n';
                    else if (esc == 't') ch = '\t';
                    else if (esc == 'r') ch = '\r';
                    else ch = esc;
                }
                if (w + 1U < out_cap) {
                    out[w++] = ch;
                }
            }
            out[w] = '\0';
            return true;
        }
        ++i;
    }
    return false;
}

bool resolve_target_expr(const char *raw_expr,
                         uint64_t *out_vaddr,
                         char *out_sym,
                         size_t sym_cap);

bool parse_frida_imm64(const char *expr, uint64_t *out_val) {
    if (!expr || !out_val) return false;
    const char *s = skip_ws(expr);
    size_t len    = kstrlen(s);
    while (len > 0U && (kisspace(s[len - 1U]) || s[len - 1U] == ';')) {
        --len;
    }
    if (len == 0U) return false;

    copy_slice_trimmed(g_ws.imm_inner, sizeof(g_ws.imm_inner), s, len);

    // Unwrap ptr(...), new NativePointer(...), NativePointer(...), uint64(...), int64(...)
    const char *prefixes[] = {
        "new NativePointer", "NativePointer", "ptr", "uint64", "int64"
    };
    for (size_t k = 0U; k < sizeof(prefixes) / sizeof(prefixes[0]); ++k) {
        const char *after = nullptr;
        if (starts_with_kw(g_ws.imm_inner, prefixes[k], &after) && *after == '(') {
            const char *rparen = kstrrchr(after, ')');
            if (rparen && rparen > after + 1) {
                copy_slice_trimmed(g_ws.imm_sub, sizeof(g_ws.imm_sub),
                                   after + 1, (size_t)(rparen - (after + 1)));
                copy_cstr_safe(g_ws.imm_inner, sizeof(g_ws.imm_inner), g_ws.imm_sub);
                break;
            }
        }
    }

    // Strip surrounding quotes if `"0x1337c0de"`
    const size_t ilen = kstrlen(g_ws.imm_inner);
    if (ilen >= 2U &&
        ((g_ws.imm_inner[0] == '"' && g_ws.imm_inner[ilen - 1U] == '"') ||
         (g_ws.imm_inner[0] == '\'' && g_ws.imm_inner[ilen - 1U] == '\''))) {
        g_ws.imm_inner[ilen - 1U] = '\0';
        for (size_t i = 0U; i < ilen - 1U; ++i) {
            g_ws.imm_inner[i] = g_ws.imm_inner[i + 1U];
        }
    }

    if (parse_raw_u64(g_ws.imm_inner, out_val)) {
        return true;
    }

    // Also allow symbol expressions (e.g. Module.findExportByName(null, "grant_access"))
    if (g_target.loaded &&
        resolve_target_expr(g_ws.imm_inner, out_val, g_ws.dummy_sym, sizeof(g_ws.dummy_sym))) {
        return true;
    }
    return false;
}

bool resolve_sym_or_addr_token(const char *tok,
                               uint64_t *out_vaddr,
                               char *out_sym,
                               size_t sym_cap) {
    if (!tok || tok[0] == '\0' || !out_vaddr) return false;

    uint64_t raw_addr = 0ULL;
    if (parse_raw_u64(tok, &raw_addr) && raw_addr != 0ULL) {
        if (g_target.loaded && raw_addr < 0x01000000ULL &&
            g_target.load_bias >= NEXUS_SANDBOX_BASE) {
            raw_addr += g_target.load_bias;
        }
        *out_vaddr = raw_addr;
        uint64_t delta = 0ULL;
        if (g_target.loaded && re_symbol_at(raw_addr, g_ws.sym_buf, sizeof(g_ws.sym_buf), &delta)) {
            if (delta == 0ULL) {
                copy_cstr_safe(out_sym, sym_cap, g_ws.sym_buf);
            } else {
                ksnprintf(out_sym, sym_cap, "%s+0x%llx", g_ws.sym_buf, (unsigned long long)delta);
            }
        } else {
            ksnprintf(out_sym, sym_cap, "0x%llx", (unsigned long long)raw_addr);
        }
        return true;
    }

    // Check sym+offset syntax (e.g. check_auth_pin+0x10)
    const char *plus = kstrchr(tok, '+');
    if (plus && plus > tok) {
        copy_slice_trimmed(g_ws.base_name, sizeof(g_ws.base_name), tok, (size_t)(plus - tok));
        uint64_t off_val = 0ULL;
        uint64_t base_va = 0ULL;
        if (parse_raw_u64(plus + 1, &off_val) && lookup_symbol_flexible(g_ws.base_name, &base_va)) {
            *out_vaddr = base_va + off_val;
            ksnprintf(out_sym, sym_cap, "%s+0x%llx", g_ws.base_name, (unsigned long long)off_val);
            return true;
        }
    }

    uint64_t sym_va = 0ULL;
    if (lookup_symbol_flexible(tok, &sym_va)) {
        *out_vaddr = sym_va;
        copy_cstr_safe(out_sym, sym_cap, tok);
        return true;
    }
    return false;
}

bool resolve_target_expr(const char *raw_expr,
                         uint64_t *out_vaddr,
                         char *out_sym,
                         size_t sym_cap) {
    if (!raw_expr || !out_vaddr || !out_sym || sym_cap == 0U) return false;
    copy_slice_trimmed(g_ws.base_expr, sizeof(g_ws.base_expr), raw_expr, kstrlen(raw_expr));
    if (g_ws.base_expr[0] == '\0') return false;

    // Handle optional `.add(0x...)` suffix chained onto any GumJS NativePointer expression
    uint64_t add_offset = 0ULL;
    char *add_pos = const_cast<char *>(kstrstr(g_ws.base_expr, ".add("));
    if (add_pos) {
        const char *rp = kstrrchr(add_pos + 5, ')');
        if (rp && skip_ws(rp + 1)[0] == '\0') {
            char off_str[48];
            copy_slice_trimmed(off_str, sizeof(off_str), add_pos + 5, (size_t)(rp - (add_pos + 5)));
            uint64_t parsed_off = 0ULL;
            if (parse_raw_u64(off_str, &parsed_off)) {
                add_offset = parsed_off;
                *add_pos   = '\0';
            }
        }
    }

    // Strip `.address` suffix from `DebugSymbol.fromName("sym").address`
    const size_t blen = kstrlen(g_ws.base_expr);
    if (blen > 8U && kstrcmp(g_ws.base_expr + blen - 8U, ".address") == 0) {
        g_ws.base_expr[blen - 8U] = '\0';
    }

    const char *e = skip_ws(g_ws.base_expr);

    // 1. Module.findExportByName(mod, "sym") / Module.getExportByName(mod, "sym") / Module.findSymbolByName(...)
    if (starts_with(e, "Module.findExportByName") ||
        starts_with(e, "Module.getExportByName") ||
        starts_with(e, "Module.findSymbolByName") ||
        starts_with(e, "DebugSymbol.fromName") ||
        starts_with(e, "DebugSymbol.getFunctionByName")) {
        const char *lp = kstrchr(e, '(');
        const char *rp = kstrrchr(e, ')');
        if (lp && rp && rp > lp + 1) {
            if (extract_last_quoted_str(lp + 1, (size_t)(rp - (lp + 1)),
                                        g_ws.lit_buf, sizeof(g_ws.lit_buf))) {
                uint64_t va = 0ULL;
                if (resolve_sym_or_addr_token(g_ws.lit_buf, &va, out_sym, sym_cap)) {
                    *out_vaddr = va + add_offset;
                    if (add_offset != 0ULL) {
                        ksnprintf(out_sym, sym_cap, "%s+0x%llx",
                                  g_ws.lit_buf, (unsigned long long)add_offset);
                    }
                    return true;
                }
            }
        }
        return false;
    }

    // 2. Module.findBaseAddress("...") / Module.getBaseAddress("...")
    if (starts_with(e, "Module.findBaseAddress") ||
        starts_with(e, "Module.getBaseAddress")) {
        if (g_target.loaded && g_target.base_vaddr != 0ULL) {
            *out_vaddr = g_target.base_vaddr + add_offset;
            ksnprintf(out_sym, sym_cap, "base+0x%llx", (unsigned long long)add_offset);
            return true;
        }
        return false;
    }

    // 3. ptr("0x...") / NativePointer("0x...") / new NativePointer("0x...")
    if (starts_with(e, "ptr") || starts_with(e, "NativePointer") || starts_with(e, "new NativePointer")) {
        const char *lp = kstrchr(e, '(');
        const char *rp = kstrrchr(e, ')');
        if (lp && rp && rp > lp + 1) {
            char inner[96];
            copy_slice_trimmed(inner, sizeof(inner), lp + 1, (size_t)(rp - (lp + 1)));
            const size_t il = kstrlen(inner);
            if (il >= 2U && ((inner[0] == '"' && inner[il - 1U] == '"') ||
                             (inner[0] == '\'' && inner[il - 1U] == '\''))) {
                inner[il - 1U] = '\0';
                uint64_t va = 0ULL;
                if (resolve_sym_or_addr_token(inner + 1, &va, out_sym, sym_cap)) {
                    *out_vaddr = va + add_offset;
                    return true;
                }
            } else {
                uint64_t va = 0ULL;
                if (resolve_sym_or_addr_token(inner, &va, out_sym, sym_cap)) {
                    *out_vaddr = va + add_offset;
                    return true;
                }
            }
        }
    }

    // 4. Quoted symbol or hex string: "check_auth_pin" or '0x4001100'
    const size_t elen = kstrlen(e);
    if (elen >= 2U &&
        ((e[0] == '"' && e[elen - 1U] == '"') ||
         (e[0] == '\'' && e[elen - 1U] == '\''))) {
        char unq[96];
        copy_slice_trimmed(unq, sizeof(unq), e + 1, elen - 2U);
        uint64_t va = 0ULL;
        if (resolve_sym_or_addr_token(unq, &va, out_sym, sym_cap)) {
            *out_vaddr = va + add_offset;
            return true;
        }
        return false;
    }

    // 5. Bare 0x4001100 or bare symbol identifier
    uint64_t va = 0ULL;
    if (resolve_sym_or_addr_token(e, &va, out_sym, sym_cap)) {
        *out_vaddr = va + add_offset;
        return true;
    }
    return false;
}

// ============================================================================
// GumJS Comment Stripper, Balanced Delimiter Scanner & Action Compiler
// ============================================================================

size_t strip_js_comments(const char *src, char *dst, size_t cap) {
    if (!dst || cap == 0U) return 0U;
    if (!src) {
        dst[0] = '\0';
        return 0U;
    }
    size_t w = 0U;
    size_t i = 0U;
    while (src[i] != '\0' && w + 1U < cap) {
        const char c = src[i];
        if (c == '"' || c == '\'' || c == '`') {
            const char q = c;
            dst[w++] = src[i++];
            while (src[i] != '\0' && w + 1U < cap) {
                const char sc = src[i++];
                dst[w++] = sc;
                if (sc == '\\' && src[i] != '\0' && w + 1U < cap) {
                    dst[w++] = src[i++];
                    continue;
                }
                if (sc == q) break;
            }
            continue;
        }
        if (c == '/' && src[i + 1U] == '/') {
            i += 2U;
            while (src[i] != '\0' && src[i] != '\n') ++i;
            continue;
        }
        if (c == '/' && src[i + 1U] == '*') {
            i += 2U;
            while (src[i] != '\0' && !(src[i] == '*' && src[i + 1U] == '/')) ++i;
            if (src[i] == '*') i += 2U;
            if (w + 1U < cap) dst[w++] = ' ';
            continue;
        }
        dst[w++] = src[i++];
    }
    dst[w] = '\0';
    return w;
}

// Find matching closing delimiter (`)` for `(`, `}` for `{`), respecting string quotes
const char *find_matching_delim(const char *open_ptr, char open_ch, char close_ch) {
    if (!open_ptr || *open_ptr != open_ch) return nullptr;
    int depth = 0;
    const char *p = open_ptr;
    while (*p != '\0') {
        const char c = *p;
        if (c == '"' || c == '\'' || c == '`') {
            const char q = c;
            ++p;
            while (*p != '\0') {
                if (*p == '\\' && p[1] != '\0') {
                    p += 2;
                    continue;
                }
                if (*p == q) {
                    ++p;
                    break;
                }
                ++p;
            }
            continue;
        }
        if (c == open_ch) {
            ++depth;
        } else if (c == close_ch) {
            --depth;
            if (depth == 0) return p;
        }
        ++p;
    }
    return nullptr;
}

// Find `args[<idx>]` in text (even inside template `${args[0]}` or outside quotes)
bool find_args_index_ref(const char *s, size_t len, uint8_t *out_idx, const char **out_after_bracket) {
    if (!s || !out_idx) return false;
    size_t i = 0U;
    while (i + 6U <= len) {
        const char c = s[i];
        if (c == '"' || c == '\'') {
            const char q = c;
            ++i;
            while (i < len && s[i] != q) {
                if (s[i] == '\\' && i + 1U < len) i += 2U;
                else ++i;
            }
            if (i < len) ++i;
            continue;
        }
        if ((i == 0U || !is_ident_char(s[i - 1U])) &&
            s[i] == 'a' && s[i + 1U] == 'r' && s[i + 2U] == 'g' && s[i + 3U] == 's' &&
            !is_ident_char(s[i + 4U])) {
            size_t j = i + 4U;
            while (j < len && kisspace(s[j])) ++j;
            if (j < len && s[j] == '[') {
                ++j;
                while (j < len && kisspace(s[j])) ++j;
                if (j < len && kisdigit(s[j])) {
                    uint32_t idx = 0U;
                    while (j < len && kisdigit(s[j])) {
                        idx = idx * 10U + (uint32_t)(s[j] - '0');
                        ++j;
                    }
                    while (j < len && kisspace(s[j])) ++j;
                    if (j < len && s[j] == ']' && idx < 16U) {
                        *out_idx = (uint8_t)idx;
                        if (out_after_bracket) *out_after_bracket = s + j + 1U;
                        return true;
                    }
                }
            }
        }
        ++i;
    }
    return false;
}

bool contains_ident_outside_quotes(const char *s, size_t len, const char *ident) {
    if (!s || !ident || ident[0] == '\0') return false;
    const size_t ilen = kstrlen(ident);
    size_t i = 0U;
    while (i + ilen <= len) {
        const char c = s[i];
        if (c == '"' || c == '\'') {
            const char q = c;
            ++i;
            while (i < len && s[i] != q) {
                if (s[i] == '\\' && i + 1U < len) i += 2U;
                else ++i;
            }
            if (i < len) ++i;
            continue;
        }
        if ((i == 0U || !is_ident_char(s[i - 1U])) &&
            kstrncmp(s + i, ident, ilen) == 0 &&
            (i + ilen == len || !is_ident_char(s[i + ilen]))) {
            return true;
        }
        ++i;
    }
    return false;
}

bool find_context_reg_ref(const char *s, size_t len, uint8_t *out_reg_id) {
    if (!s || !out_reg_id) return false;
    for (size_t i = 0U; i + 9U <= len; ++i) {
        if (kstrncmp(s + i, "context.", 8U) == 0) {
            const char *rstart = s + i + 8U;
            char rname[16];
            size_t w = 0U;
            while ((size_t)(rstart - s) + w < len &&
                   is_ident_char(rstart[w]) && w + 1U < sizeof(rname)) {
                rname[w] = rstart[w];
                ++w;
            }
            rname[w] = '\0';
            if (parse_reg_name(rname, out_reg_id)) {
                return true;
            }
        }
    }
    return false;
}

bool parse_hexdump_call(const char *stmt, frida_action_t *out_act) {
    const char *hd = kstrstr(stmt, "hexdump");
    if (!hd) return false;
    if (hd > stmt && is_ident_char(hd[-1])) return false;
    const char *p = skip_ws(hd + 7);
    if (*p != '(') return false;
    const char *rp = find_matching_delim(p, '(', ')');
    if (!rp) return false;

    const size_t inner_len = (size_t)(rp - (p + 1));
    uint8_t arg_idx = 0U;
    const char *after_arg = nullptr;
    if (!find_args_index_ref(p + 1, inner_len, &arg_idx, &after_arg)) {
        return false;
    }

    uint16_t dump_len = 32U;
    const char *comma = kstrchr(after_arg, ',');
    if (comma && comma < rp) {
        const char *len_p = skip_ws(comma + 1);
        // Support both `hexdump(args[0], 64)` and `hexdump(args[0], { length: 64 })`
        const char *len_kw = kstrstr(len_p, "length");
        if (len_kw && len_kw < rp) {
            const char *colon = kstrchr(len_kw, ':');
            if (colon && colon < rp) {
                len_p = skip_ws(colon + 1);
            }
        }
        char num_tok[32];
        size_t w = 0U;
        while (len_p + w < rp &&
               (kisxdigit(len_p[w]) || len_p[w] == 'x' || len_p[w] == 'X') &&
               w + 1U < sizeof(num_tok)) {
            num_tok[w] = len_p[w];
            ++w;
        }
        num_tok[w] = '\0';
        uint64_t parsed_len = 0ULL;
        if (parse_raw_u64(num_tok, &parsed_len) && parsed_len > 0ULL) {
            if (parsed_len > 128ULL) parsed_len = 128ULL;
            dump_len = (uint16_t)parsed_len;
        }
    }

    kmemset(out_act, 0, sizeof(*out_act));
    out_act->kind           = FRIDA_ACT_HEXDUMP_ARG;
    out_act->arg_or_reg_idx = arg_idx;
    out_act->dump_len       = dump_len;
    return true;
}

bool compile_single_statement(const char *raw_stmt, bool is_leave, frida_action_t *out_act) {
    if (!raw_stmt || !out_act) return false;
    const char *s = skip_ws(raw_stmt);
    size_t len    = kstrlen(s);
    while (len > 0U && (kisspace(s[len - 1U]) || s[len - 1U] == ';')) {
        --len;
    }
    if (len == 0U) return false;

    copy_slice_trimmed(g_ws.stmt_buf, sizeof(g_ws.stmt_buf), s, len);
    const char *st     = g_ws.stmt_buf;
    const size_t stlen = kstrlen(st);
    kmemset(out_act, 0, sizeof(*out_act));

    // 1. `hexdump(args[N], ...)` or `console.log(hexdump(args[N], ...))`
    if (kstrstr(st, "hexdump") != nullptr && parse_hexdump_call(st, out_act)) {
        return true;
    }

    // 2. `console.log(...)` or `send(...)`
    const char *after_kw = nullptr;
    if (starts_with(st, "console.log") || starts_with_kw(st, "send", &after_kw)) {
        const char *lp = kstrchr(st, '(');
        const char *rp = lp ? find_matching_delim(lp, '(', ')') : nullptr;
        if (!lp || !rp) return false;

        const char *inner     = lp + 1;
        const size_t in_len   = (size_t)(rp - inner);
        out_act->kind         = FRIDA_ACT_LOG_MSG;
        out_act->arg_or_reg_idx = kLogTagNone;

        (void)extract_first_quoted_str(inner, in_len, out_act->msg, sizeof(out_act->msg));

        uint8_t arg_idx = 0U;
        uint8_t reg_id  = 0U;
        if (find_args_index_ref(inner, in_len, &arg_idx, nullptr)) {
            out_act->arg_or_reg_idx = arg_idx;
        } else if (contains_ident_outside_quotes(inner, in_len, "retval")) {
            out_act->arg_or_reg_idx = kLogTagRetval;
        } else if (find_context_reg_ref(inner, in_len, &reg_id)) {
            out_act->arg_or_reg_idx = (uint8_t)(kLogTagRegMask | reg_id);
        }
        return true;
    }

    // 3. `bypass(0x...)`
    if (starts_with_kw(st, "bypass", &after_kw)) {
        uint64_t val = 0ULL;
        if (*after_kw == '(') {
            const char *rp = find_matching_delim(after_kw, '(', ')');
            if (!rp) return false;
            copy_slice_trimmed(g_ws.rhs_buf, sizeof(g_ws.rhs_buf),
                               after_kw + 1, (size_t)(rp - (after_kw + 1)));
            if (g_ws.rhs_buf[0] != '\0' && !parse_frida_imm64(g_ws.rhs_buf, &val)) {
                return false;
            }
        } else if (*after_kw != '\0') {
            if (!parse_frida_imm64(after_kw, &val)) return false;
        }
        out_act->kind    = FRIDA_ACT_BYPASS_RET;
        out_act->imm_val = val;
        return true;
    }

    // 4. `log args[N]` / `log retval` / `log "..."`
    if (starts_with_kw(st, "log", &after_kw)) {
        uint8_t arg_idx = 0U;
        if (find_args_index_ref(after_kw, kstrlen(after_kw), &arg_idx, nullptr)) {
            out_act->kind           = FRIDA_ACT_LOG_ARG;
            out_act->arg_or_reg_idx = arg_idx;
            return true;
        }
        if (contains_ident_outside_quotes(after_kw, kstrlen(after_kw), "retval")) {
            out_act->kind = FRIDA_ACT_LOG_RETVAL;
            return true;
        }
        if (extract_first_quoted_str(after_kw, kstrlen(after_kw), out_act->msg, sizeof(out_act->msg))) {
            out_act->kind           = FRIDA_ACT_LOG_MSG;
            out_act->arg_or_reg_idx = kLogTagNone;
            return true;
        }
        return false;
    }

    // 5. `retval.replace(...)` or `retval = ...`
    if (starts_with(st, "retval")) {
        const char *p = skip_ws(st + 6);
        if (starts_with(p, ".replace")) {
            p = skip_ws(p + 8);
            if (*p != '(') return false;
            const char *rp = find_matching_delim(p, '(', ')');
            if (!rp) return false;
            copy_slice_trimmed(g_ws.rhs_buf, sizeof(g_ws.rhs_buf), p + 1, (size_t)(rp - (p + 1)));
            uint64_t val = 0ULL;
            if (!parse_frida_imm64(g_ws.rhs_buf, &val)) return false;
            out_act->kind    = FRIDA_ACT_SET_RETVAL;
            out_act->imm_val = val;
            return true;
        }
        if (*p == '=' && p[1] != '=') {
            uint64_t val = 0ULL;
            if (!parse_frida_imm64(p + 1, &val)) return false;
            out_act->kind    = FRIDA_ACT_SET_RETVAL;
            out_act->imm_val = val;
            return true;
        }
    }

    // 6. `args[N] = ...`
    if (starts_with(st, "args")) {
        uint8_t arg_idx = 0U;
        const char *after_br = nullptr;
        if (find_args_index_ref(st, stlen, &arg_idx, &after_br)) {
            const char *eq = skip_ws(after_br);
            if (*eq == '=' && eq[1] != '=') {
                uint64_t val = 0ULL;
                if (!parse_frida_imm64(eq + 1, &val)) return false;
                out_act->kind           = FRIDA_ACT_SET_ARG;
                out_act->arg_or_reg_idx = arg_idx;
                out_act->imm_val        = val;
                return true;
            }
        }
    }

    // 7. `this.context.<reg> = ...` or `context.<reg> = ...` or `<reg> = ...`
    const char *reg_lhs = st;
    if (starts_with(reg_lhs, "this.context.")) {
        reg_lhs += 13;
    } else if (starts_with(reg_lhs, "context.")) {
        reg_lhs += 8;
    }
    {
        char rname[16];
        size_t w = 0U;
        while (is_ident_char(reg_lhs[w]) && w + 1U < sizeof(rname)) {
            rname[w] = reg_lhs[w];
            ++w;
        }
        rname[w] = '\0';
        uint8_t reg_id = 0U;
        if (w > 0U && parse_reg_name(rname, &reg_id)) {
            const char *eq = skip_ws(reg_lhs + w);
            if (*eq == '=' && eq[1] != '=') {
                uint64_t val = 0ULL;
                if (!parse_frida_imm64(eq + 1, &val)) return false;
                out_act->kind           = FRIDA_ACT_SET_REG;
                out_act->arg_or_reg_idx = reg_id;
                out_act->imm_val        = val;
                return true;
            }
        }
    }

    // 8. `return <imm>` inside onLeave
    if (is_leave && starts_with_kw(st, "return", &after_kw) && *after_kw != '\0') {
        uint64_t val = 0ULL;
        if (parse_frida_imm64(after_kw, &val)) {
            out_act->kind    = FRIDA_ACT_SET_RETVAL;
            out_act->imm_val = val;
            return true;
        }
    }

    return false;
}

bool compile_action_block(const char *block_start,
                          size_t block_len,
                          bool is_leave,
                          frida_action_t *out_actions,
                          uint8_t *out_count) {
    if (!out_actions || !out_count) return false;
    *out_count = 0U;
    if (!block_start || block_len == 0U) return true;

    size_t seg_start  = 0U;
    int    paren_dep  = 0;
    int    brace_dep  = 0;
    size_t i          = 0U;

    while (i <= block_len) {
        bool split_here = (i == block_len);
        if (!split_here) {
            const char c = block_start[i];
            if (c == '"' || c == '\'' || c == '`') {
                const char q = c;
                ++i;
                while (i < block_len) {
                    if (block_start[i] == '\\' && i + 1U < block_len) {
                        i += 2U;
                        continue;
                    }
                    if (block_start[i] == q) {
                        ++i;
                        break;
                    }
                    ++i;
                }
                continue;
            }
            if (c == '(') ++paren_dep;
            else if (c == ')' && paren_dep > 0) --paren_dep;
            else if (c == '{') ++brace_dep;
            else if (c == '}' && brace_dep > 0) --brace_dep;
            else if ((c == ';' || c == '\n') && paren_dep == 0 && brace_dep == 0) {
                split_here = true;
            }
        }

        if (split_here) {
            const size_t seg_len = i - seg_start;
            copy_slice_trimmed(g_ws.seg_tmp, sizeof(g_ws.seg_tmp), block_start + seg_start, seg_len);
            if (g_ws.seg_tmp[0] != '\0') {
                if (*out_count >= FRIDA_MAX_ACTIONS) {
                    kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                                  "[FRIDA-R0] Action cap (%u) reached; truncating extra statements.\n",
                                  (unsigned)FRIDA_MAX_ACTIONS);
                    return true;
                }
                if (!compile_single_statement(g_ws.seg_tmp, is_leave, &g_ws.draft_act)) {
                    kprintf_color(COLOR_NEON_RED, kAnsiRed,
                                  "[FRIDA-R0] Unsupported GumJS statement in %s: '%s'\n",
                                  is_leave ? "onLeave" : "onEnter", g_ws.seg_tmp);
                    return false;
                }
                out_actions[*out_count] = g_ws.draft_act;
                *out_count              = (uint8_t)(*out_count + 1U);
            }
            seg_start = i + 1U;
        }
        ++i;
    }
    return true;
}

// Locate `onEnter` or `onLeave` callback body `{ ... }` inside Interceptor config object
bool find_callback_body(const char *obj_start,
                        const char *obj_end,
                        const char *cb_name,
                        const char **out_body_start,
                        size_t *out_body_len) {
    if (!obj_start || !obj_end || obj_end <= obj_start) return false;
    const size_t cb_len = kstrlen(cb_name);

    int brace_dep = 0;
    const char *p = obj_start;
    while (p + cb_len <= obj_end) {
        const char c = *p;
        if (c == '"' || c == '\'' || c == '`') {
            const char q = c;
            ++p;
            while (p < obj_end) {
                if (*p == '\\' && p + 1 < obj_end) { p += 2; continue; }
                if (*p == q) { ++p; break; }
                ++p;
            }
            continue;
        }
        if (c == '{') {
            ++brace_dep;
            ++p;
            continue;
        }
        if (c == '}') {
            if (brace_dep > 0) --brace_dep;
            ++p;
            continue;
        }
        if (brace_dep == 0 &&
            (p == obj_start || !is_ident_char(p[-1])) &&
            kstrncmp(p, cb_name, cb_len) == 0 &&
            !is_ident_char(p[cb_len])) {
            const char *cur = skip_ws(p + cb_len);
            // Support:
            //   onEnter(args) { ... }
            //   onEnter: function(args) { ... }
            //   onEnter: (args) => { ... }
            if (*cur == ':') {
                cur = skip_ws(cur + 1);
                const char *after_fn = nullptr;
                if (starts_with_kw(cur, "function", &after_fn)) {
                    cur = after_fn;
                }
            }
            if (*cur == '(') {
                const char *rp = find_matching_delim(cur, '(', ')');
                if (!rp || rp >= obj_end) return false;
                cur = skip_ws(rp + 1);
            } else if (is_ident_char(*cur)) {
                while (cur < obj_end && is_ident_char(*cur)) ++cur;
                cur = skip_ws(cur);
            }
            if (cur + 1 < obj_end && cur[0] == '=' && cur[1] == '>') {
                cur = skip_ws(cur + 2);
            }
            if (cur < obj_end && *cur == '{') {
                const char *close_b = find_matching_delim(cur, '{', '}');
                if (!close_b || close_b > obj_end) return false;
                *out_body_start = cur + 1;
                *out_body_len   = (size_t)(close_b - (cur + 1));
                return true;
            }
            return false;
        }
        ++p;
    }
    return false;
}

bool install_compiled_hook(const frida_hook_t &draft) {
    // Check if an active hook already targets `draft.entry_vaddr` -> replace in-place
    int slot_idx = -1;
    for (int i = 0; i < FRIDA_MAX_HOOKS; ++i) {
        if (g_hooks[i].active && g_hooks[i].entry_vaddr == draft.entry_vaddr) {
            slot_idx = i;
            break;
        }
    }
    if (slot_idx < 0) {
        for (int i = 0; i < FRIDA_MAX_HOOKS; ++i) {
            if (!g_hooks[i].active) {
                slot_idx = i;
                break;
            }
        }
    }
    if (slot_idx < 0) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[FRIDA-R0] Maximum active hooks (%u) reached; run `frida clear` first.\n",
                      (unsigned)FRIDA_MAX_HOOKS);
        return false;
    }

    const uint32_t assigned_id = g_hooks[slot_idx].active
                                     ? g_hooks[slot_idx].id
                                     : g_next_hook_id++;

    g_hooks[slot_idx]             = draft;
    g_hooks[slot_idx].active      = true;
    g_hooks[slot_idx].id          = assigned_id;
    g_hooks[slot_idx].hw_dr_slot  = -1;
    g_hooks[slot_idx].ret_dr_slot = -1;

    uint32_t base_crc = 0U;
    if (compute_prologue_crc32(draft.entry_vaddr, &base_crc)) {
        g_hooks[slot_idx].baseline_crc32      = base_crc;
        g_hooks[slot_idx].last_verified_crc32 = base_crc;
        g_hooks[slot_idx].crc_intact          = true;
    } else {
        g_hooks[slot_idx].baseline_crc32      = 0U;
        g_hooks[slot_idx].last_verified_crc32 = 0U;
        g_hooks[slot_idx].crc_intact          = true;
    }

    g_last_enter_step[slot_idx] = ~0ULL;
    g_last_enter_rsp[slot_idx]  = 0ULL;
    g_last_leave_step[slot_idx] = ~0ULL;
    g_last_leave_rsp[slot_idx]  = 0ULL;

    rebalance_hw_dr_slots();
    refresh_stats_integrity();

    const frida_hook_t &hk = g_hooks[slot_idx];
    if (hk.hw_dr_slot >= 0) {
        kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                      "[FRIDA-R0] Attached Hook #%u -> %s @ 0x%08llx [HW DR%d EXEC | onEnter=%u onLeave=%u | .text CRC32=0x%08x ZERO-PATCH]\n",
                      (unsigned)hk.id,
                      hk.target_sym,
                      (unsigned long long)hk.entry_vaddr,
                      (int)hk.hw_dr_slot,
                      (unsigned)hk.enter_action_count,
                      (unsigned)hk.leave_action_count,
                      (unsigned)hk.baseline_crc32);
    } else {
        kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                      "[FRIDA-R0] Attached Hook #%u -> %s @ 0x%08llx [RFLAGS.TF MUX | onEnter=%u onLeave=%u | .text CRC32=0x%08x ZERO-PATCH]\n",
                      (unsigned)hk.id,
                      hk.target_sym,
                      (unsigned long long)hk.entry_vaddr,
                      (unsigned)hk.enter_action_count,
                      (unsigned)hk.leave_action_count,
                      (unsigned)hk.baseline_crc32);
    }
    return true;
}

// ============================================================================
// Runtime Trap Logging, ASCII Pointer Inspection & Event Ring Buffer
// ============================================================================

void push_frida_event(uint32_t hook_id,
                      bool is_leave,
                      uint64_t rip,
                      uint64_t arg0_or_ret,
                      uint32_t crc32,
                      const char *detail) {
    frida_event_t &ev = g_ws.draft_ev;
    kmemset(&ev, 0, sizeof(ev));
    ev.hook_id     = hook_id;
    ev.is_leave    = is_leave;
    ev.rip         = rip;
    ev.arg0_or_ret = arg0_or_ret;
    ev.text_crc32  = crc32;
    copy_cstr_safe(ev.detail, sizeof(ev.detail), detail);

    uint32_t write_idx = 0U;
    if (g_event_ring_len < FRIDA_MAX_LOG_EVENTS) {
        write_idx = (g_event_ring_head + g_event_ring_len) % FRIDA_MAX_LOG_EVENTS;
        ++g_event_ring_len;
    } else {
        write_idx         = g_event_ring_head;
        g_event_ring_head = (g_event_ring_head + 1U) % FRIDA_MAX_LOG_EVENTS;
    }
    g_events[write_idx] = ev;
    g_stats.event_count++;
}

void format_ptr_ascii_preview(uint64_t ptr_va, char *out, size_t cap) {
    if (!out || cap == 0U) return;
    out[0] = '\0';
    if (!g_target.loaded || ptr_va < NEXUS_SANDBOX_BASE || ptr_va >= NEXUS_SANDBOX_EXT_LIMIT) {
        return;
    }
    uint8_t probe[24];
    size_t got = 0U;
    while (got < sizeof(probe)) {
        if (!re_read_vmem(ptr_va + got, &probe[got], 1U)) break;
        if (probe[got] == 0U) break;
        if (!kisprint((char)probe[got])) return;
        ++got;
    }
    if (got >= 2U) {
        char str_part[25];
        for (size_t i = 0U; i < got; ++i) {
            str_part[i] = (char)probe[i];
        }
        str_part[got] = '\0';
        ksnprintf(out, cap, " (\"%s\")", str_part);
    }
}

void execute_hexdump_arg(const frida_hook_t &hk,
                         const nexus_regs_t *regs,
                         uint8_t arg_idx,
                         uint16_t dump_len) {
    const uint64_t base_va = get_arg_val(regs, arg_idx);
    uint16_t eff_len = (dump_len == 0U) ? 32U : dump_len;
    if (eff_len > 128U) eff_len = 128U;

    kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                  "  [FRIDA-R0 hexdump #%u %s] args[%u] (%s) @ 0x%08llx (%u bytes):\n",
                  (unsigned)hk.id,
                  hk.target_sym,
                  (unsigned)arg_idx,
                  arg_abi_location_name(arg_idx),
                  (unsigned long long)base_va,
                  (unsigned)eff_len);

    size_t got = 0U;
    while (got < eff_len) {
        if (!re_read_vmem(base_va + got, &g_ws.dump_buf[got], 1U)) break;
        ++got;
    }
    if (got == 0U) {
        kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                      "    <unmapped pointer 0x%llx>\n",
                      (unsigned long long)base_va);
        return;
    }

    for (size_t row = 0U; row < got; row += 16U) {
        size_t hpos = 0U;
        size_t apos = 0U;
        for (size_t col = 0U; col < 16U; ++col) {
            if (row + col < got) {
                const uint8_t b = g_ws.dump_buf[row + col];
                const int n = ksnprintf(g_ws.hex_row + hpos, sizeof(g_ws.hex_row) - hpos, "%02x ", (unsigned)b);
                if (n > 0) hpos += (size_t)n;
                g_ws.asc_row[apos++] = kisprint((char)b) ? (char)b : '.';
            } else {
                const int n = ksnprintf(g_ws.hex_row + hpos, sizeof(g_ws.hex_row) - hpos, "   ");
                if (n > 0) hpos += (size_t)n;
                g_ws.asc_row[apos++] = ' ';
            }
        }
        g_ws.hex_row[hpos] = '\0';
        g_ws.asc_row[apos] = '\0';
        kprintf_color(COLOR_FG_DIM, kAnsiDim,
                      "    0x%08llx: %-48s |%s|\n",
                      (unsigned long long)(base_va + row),
                      g_ws.hex_row,
                      g_ws.asc_row);
    }
}

// ============================================================================
// File Path Normalization & C++20 `.rpl` Source Code Synthesizer
// ============================================================================

void normalize_vfs_path(const char *in_path, char *out, size_t cap) {
    if (!out || cap == 0U) return;
    out[0] = '\0';
    if (!in_path) return;
    const char *p = skip_ws(in_path);
    while (p[0] == '.' && p[1] == '/') p += 2;
    while (p[0] == '/') ++p;
    copy_cstr_safe(out, cap, p);
    size_t n = kstrlen(out);
    while (n > 0U && kisspace(out[n - 1U])) {
        out[--n] = '\0';
    }
}

void derive_plugin_ident(const char *path, char *out, size_t cap) {
    if (!out || cap == 0U) return;
    const char *base = path ? kstrrchr(path, '/') : nullptr;
    base = base ? (base + 1) : (path ? path : "frida_hooks");
    size_t w = 0U;
    for (size_t i = 0U; base[i] != '\0' && base[i] != '.' && w + 1U < cap && w < 28U; ++i) {
        const char c = base[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '_') {
            out[w++] = ktolower(c);
        } else {
            out[w++] = '_';
        }
    }
    if (w == 0U) {
        copy_cstr_safe(out, cap, "frida_hooks");
    } else {
        out[w] = '\0';
    }
}

} // namespace

// ============================================================================
// Public C ABI Implementation (`include/frida_dsl.h`)
// ============================================================================

EXTERN_C_BEGIN

void frida_dsl_init(void) {
    release_owned_dr_slots();
    kmemset(g_hooks, 0, sizeof(g_hooks));
    kmemset(g_events, 0, sizeof(g_events));
    kmemset(&g_stats, 0, sizeof(g_stats));
    for (int i = 0; i < FRIDA_MAX_HOOKS; ++i) {
        g_hooks[i].hw_dr_slot  = -1;
        g_hooks[i].ret_dr_slot = -1;
        g_last_enter_step[i]   = ~0ULL;
        g_last_leave_step[i]   = ~0ULL;
    }
    g_event_ring_head      = 0U;
    g_event_ring_len       = 0U;
    g_next_hook_id         = 1U;
    g_stats.all_crc_intact = true;
    g_initialized          = true;
}

void frida_dsl_clear_all(void) {
    release_owned_dr_slots();
    kmemset(g_hooks, 0, sizeof(g_hooks));
    kmemset(g_events, 0, sizeof(g_events));
    kmemset(&g_stats, 0, sizeof(g_stats));
    for (int i = 0; i < FRIDA_MAX_HOOKS; ++i) {
        g_hooks[i].hw_dr_slot  = -1;
        g_hooks[i].ret_dr_slot = -1;
        g_last_enter_step[i]   = ~0ULL;
        g_last_leave_step[i]   = ~0ULL;
    }
    g_event_ring_head      = 0U;
    g_event_ring_len       = 0U;
    g_next_hook_id         = 1U;
    g_stats.all_crc_intact = true;
}

bool frida_dsl_eval_script(const char *js_source) {
    if (!g_initialized) {
        frida_dsl_init();
    }
    if (!js_source) return false;

    const size_t clean_len = strip_js_comments(js_source, g_ws.clean_js, sizeof(g_ws.clean_js));
    if (clean_len == 0U) return false;

    const char *cur       = g_ws.clean_js;
    const char *end       = g_ws.clean_js + clean_len;
    uint32_t    installed = 0U;

    while (cur < end) {
        cur = skip_ws(cur);
        if (*cur == '\0') break;
        if (*cur == ';') {
            ++cur;
            continue;
        }

        const char *attach_pos = kstrstr(cur, "Interceptor");
        if (!attach_pos) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[FRIDA-R0] Syntax error: expected `Interceptor.attach(target, { ... })` near '%s'\n",
                          cur);
            return false;
        }
        // Verify only whitespace/semicolons precede `Interceptor`
        for (const char *chk = cur; chk < attach_pos; ++chk) {
            if (!kisspace(*chk) && *chk != ';') {
                kprintf_color(COLOR_NEON_RED, kAnsiRed,
                              "[FRIDA-R0] Unexpected token before Interceptor.attach.\n");
                return false;
            }
        }

        const char *p = skip_ws(attach_pos + 11);
        if (*p != '.') {
            kprintf_color(COLOR_NEON_RED, kAnsiRed, "[FRIDA-R0] Expected `.attach` after `Interceptor`.\n");
            return false;
        }
        p = skip_ws(p + 1);
        if (starts_with(p, "attach")) {
            p = skip_ws(p + 6);
        } else if (starts_with(p, "replace")) {
            p = skip_ws(p + 7);
        } else {
            kprintf_color(COLOR_NEON_RED, kAnsiRed, "[FRIDA-R0] Expected `Interceptor.attach(...)`.\n");
            return false;
        }

        if (*p != '(') {
            kprintf_color(COLOR_NEON_RED, kAnsiRed, "[FRIDA-R0] Expected `(` after `Interceptor.attach`.\n");
            return false;
        }
        const char *call_close = find_matching_delim(p, '(', ')');
        if (!call_close) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed, "[FRIDA-R0] Unterminated `Interceptor.attach(`.\n");
            return false;
        }

        // Split top-level comma between <target_expr> and <callbacks_obj>
        const char *top_comma = nullptr;
        int paren_d = 0;
        int brace_d = 0;
        for (const char *scan = p + 1; scan < call_close; ++scan) {
            const char c = *scan;
            if (c == '"' || c == '\'' || c == '`') {
                const char q = c;
                ++scan;
                while (scan < call_close) {
                    if (*scan == '\\' && scan + 1 < call_close) { scan += 2; continue; }
                    if (*scan == q) break;
                    ++scan;
                }
                continue;
            }
            if (c == '(') ++paren_d;
            else if (c == ')' && paren_d > 0) --paren_d;
            else if (c == '{') ++brace_d;
            else if (c == '}' && brace_d > 0) --brace_d;
            else if (c == ',' && paren_d == 0 && brace_d == 0) {
                top_comma = scan;
                break;
            }
        }

        if (!top_comma) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[FRIDA-R0] Expected `,` separating target and callback object in `Interceptor.attach`.\n");
            return false;
        }

        copy_slice_trimmed(g_ws.target_expr, sizeof(g_ws.target_expr),
                           p + 1, (size_t)(top_comma - (p + 1)));

        frida_hook_t &draft = g_ws.draft_hook;
        kmemset(&draft, 0, sizeof(draft));
        draft.hw_dr_slot  = -1;
        draft.ret_dr_slot = -1;

        if (!resolve_target_expr(g_ws.target_expr,
                                 &draft.entry_vaddr,
                                 draft.target_sym,
                                 sizeof(draft.target_sym))) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[FRIDA-R0] Failed to resolve target '%s'%s.\n",
                          g_ws.target_expr,
                          g_target.loaded ? "" : " (no target binary loaded)");
            return false;
        }

        const char *cb_part = skip_ws(top_comma + 1);
        if (*cb_part != '{') {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[FRIDA-R0] Expected `{ onEnter(...) {}, onLeave(...) {} }` object.\n");
            return false;
        }
        const char *cb_close = find_matching_delim(cb_part, '{', '}');
        if (!cb_close || cb_close > call_close) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[FRIDA-R0] Unterminated callback `{ ... }` object in Interceptor.attach.\n");
            return false;
        }

        const char *enter_body = nullptr;
        size_t      enter_len  = 0U;
        if (find_callback_body(cb_part + 1, cb_close, "onEnter", &enter_body, &enter_len)) {
            if (!compile_action_block(enter_body, enter_len, false,
                                      draft.enter_actions, &draft.enter_action_count)) {
                return false;
            }
        }

        const char *leave_body = nullptr;
        size_t      leave_len  = 0U;
        if (find_callback_body(cb_part + 1, cb_close, "onLeave", &leave_body, &leave_len)) {
            if (!compile_action_block(leave_body, leave_len, true,
                                      draft.leave_actions, &draft.leave_action_count)) {
                return false;
            }
        }

        if (!install_compiled_hook(draft)) {
            return false;
        }
        ++installed;

        cur = skip_ws(call_close + 1);
        while (*cur == ';') {
            cur = skip_ws(cur + 1);
        }
    }

    return installed > 0U;
}

bool frida_dsl_load_file(const char *tarfs_or_disk_path) {
    if (!g_initialized) {
        frida_dsl_init();
    }
    if (!tarfs_or_disk_path || tarfs_or_disk_path[0] == '\0') {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[FRIDA-R0] Usage: frida load <path.js>\n");
        return false;
    }

    normalize_vfs_path(tarfs_or_disk_path, g_ws.norm_path, sizeof(g_ws.norm_path));
    if (g_ws.norm_path[0] == '\0') return false;

    const tarfs_entry_t *ent = tarfs_find(g_ws.norm_path);
    if (!ent && kstrncmp(g_ws.norm_path, "disk/", 5U) != 0) {
        ksnprintf(g_ws.disk_path, sizeof(g_ws.disk_path), "disk/%s", g_ws.norm_path);
        ent = tarfs_find(g_ws.disk_path);
    }

    if (ent && ent->data && ent->size > 0U) {
        char *script_buf = static_cast<char *>(kmalloc(ent->size + 1U));
        if (!script_buf) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[FRIDA-R0] Out of kernel heap loading '%s' (%llu B).\n",
                          g_ws.norm_path, (unsigned long long)ent->size);
            return false;
        }
        kmemcpy(script_buf, ent->data, ent->size);
        script_buf[ent->size] = '\0';
        const bool ok = frida_dsl_eval_script(script_buf);
        kfree(script_buf);
        return ok;
    }

    if (ata_disk_is_present()) {
        const char *nxfs_key = (kstrncmp(g_ws.norm_path, "disk/", 5U) == 0)
                                   ? (g_ws.norm_path + 5U)
                                   : g_ws.norm_path;
        uint8_t *raw_buf = nullptr;
        size_t   raw_sz  = 0U;
        if (nxfs_key[0] != '\0' && nxfs_read_file(nxfs_key, &raw_buf, &raw_sz) && raw_buf && raw_sz > 0U) {
            char *script_buf = static_cast<char *>(kmalloc(raw_sz + 1U));
            if (!script_buf) {
                kfree(raw_buf);
                return false;
            }
            kmemcpy(script_buf, raw_buf, raw_sz);
            script_buf[raw_sz] = '\0';
            kfree(raw_buf);
            const bool ok = frida_dsl_eval_script(script_buf);
            kfree(script_buf);
            return ok;
        }
    }

    kprintf_color(COLOR_NEON_RED, kAnsiRed,
                  "[FRIDA-R0] GumJS script '%s' not found in TarFS or ATA NXFS.\n",
                  g_ws.norm_path);
    return false;
}

bool frida_dsl_export_rpl_cpp(const char *out_path) {
    if (!out_path || out_path[0] == '\0') {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[FRIDA-R0] Usage: frida export <disk/frida_hooks.cpp>\n");
        return false;
    }
    refresh_stats_integrity();
    if (g_stats.active_hooks == 0U) {
        kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                      "[FRIDA-R0] No active Frida hooks to export. Attach or eval a script first.\n");
        return false;
    }

    normalize_vfs_path(out_path, g_ws.norm_path, sizeof(g_ws.norm_path));
    if (g_ws.norm_path[0] == '\0') return false;

    bool used_enterprise = true;
    char *buf = static_cast<char *>(enterprise_alloc(kExportBufCap));
    if (!buf) {
        used_enterprise = false;
        buf = static_cast<char *>(kmalloc(kExportBufCap));
    }
    if (!buf) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[FRIDA-R0] Out of memory synthesizing C++20 .rpl plugin.\n");
        return false;
    }

    buf[0]     = '\0';
    size_t len = 0U;

    char plug_name[32];
    derive_plugin_ident(g_ws.norm_path, plug_name, sizeof(plug_name));

    append_buf(buf, kExportBufCap, &len,
        "// ============================================================================\n"
        "// NEXUS-RE OS v9.0 HYPERION // Auto-Synthesized Zero-Footprint Frida .rpl Hook\n"
        "// Generated by `frida export` -> Compiles with `targets/tools/hotload_plugin.py`\n"
        "// Hardware DR0-DR3 EXEC traps + RFLAGS.TF multiplex (0 .text bytes modified!)\n"
        "// ============================================================================\n\n"
        "#include <nexus_plugin.h>\n\n"
        "namespace {\n\n"
        "constexpr uint32_t COL_CYAN    = 0xFF00F0FFU;\n"
        "constexpr uint32_t COL_GREEN   = 0xFF00FF9CU;\n"
        "constexpr uint32_t COL_AMBER   = 0xFFFFB000U;\n"
        "constexpr uint32_t COL_MAGENTA = 0xFFFF2A85U;\n"
        "constexpr uint32_t COL_DIM     = 0xFF637B96U;\n"
        "constexpr uint64_t FLAG_RF     = (1ULL << 16);\n\n"
        "enum ActKind : uint8_t {\n"
        "    ACT_NONE = 0, ACT_LOG_MSG = 1, ACT_LOG_ARG = 2, ACT_SET_ARG = 3,\n"
        "    ACT_LOG_RET = 4, ACT_SET_RET = 5, ACT_SET_REG = 6, ACT_HEXDUMP = 7, ACT_BYPASS = 8\n"
        "};\n\n"
        "struct HookAction {\n"
        "    uint8_t     kind;\n"
        "    uint8_t     idx;\n"
        "    uint16_t    dump_len;\n"
        "    uint64_t    imm;\n"
        "    const char *msg;\n"
        "};\n\n"
        "struct HookSpec {\n"
        "    uint32_t    id;\n"
        "    const char *sym;\n"
        "    uint64_t    fallback_va;\n"
        "    uint64_t    entry_va;\n"
        "    uint64_t    ret_va;\n"
        "    int8_t      dr_slot;\n"
        "    int8_t      ret_slot;\n"
        "    bool        awaiting_leave;\n"
        "    uint32_t    base_crc32;\n"
        "    uint32_t    enter_hits;\n"
        "    uint32_t    leave_hits;\n"
        "    uint8_t     enter_cnt;\n"
        "    HookAction  enter_acts[8];\n"
        "    uint8_t     leave_cnt;\n"
        "    HookAction  leave_acts[8];\n"
        "};\n\n"
        "const nexus_api_t *g_api = nullptr;\n\n");

    ksnprintf(g_ws.line_buf, sizeof(g_ws.line_buf),
              "constexpr size_t kHookCount = %uU;\nHookSpec g_hooks[kHookCount] = {\n",
              (unsigned)g_stats.active_hooks);
    append_buf(buf, kExportBufCap, &len, g_ws.line_buf);

    for (int i = 0; i < FRIDA_MAX_HOOKS; ++i) {
        const frida_hook_t &hk = g_hooks[i];
        if (!hk.active) continue;

        escape_cpp_string(hk.target_sym, g_ws.esc_sym, sizeof(g_ws.esc_sym));
        ksnprintf(g_ws.line_buf, sizeof(g_ws.line_buf),
                  "    { %uU, \"%s\", 0x%016llxULL, 0ULL, 0ULL, -1, -1, false, 0U, 0U, 0U, %uU, {\n",
                  (unsigned)hk.id,
                  g_ws.esc_sym,
                  (unsigned long long)hk.entry_vaddr,
                  (unsigned)hk.enter_action_count);
        append_buf(buf, kExportBufCap, &len, g_ws.line_buf);

        for (uint8_t a = 0U; a < 8U; ++a) {
            const frida_action_t &act = hk.enter_actions[a];
            escape_cpp_string((a < hk.enter_action_count) ? act.msg : "",
                              g_ws.esc_msg, sizeof(g_ws.esc_msg));
            ksnprintf(g_ws.line_buf, sizeof(g_ws.line_buf),
                      "        { %uU, %uU, %uU, 0x%016llxULL, \"%s\" }%s\n",
                      (unsigned)((a < hk.enter_action_count) ? act.kind : FRIDA_ACT_NONE),
                      (unsigned)act.arg_or_reg_idx,
                      (unsigned)act.dump_len,
                      (unsigned long long)act.imm_val,
                      g_ws.esc_msg,
                      (a + 1U < 8U) ? "," : "");
            append_buf(buf, kExportBufCap, &len, g_ws.line_buf);
        }

        ksnprintf(g_ws.line_buf, sizeof(g_ws.line_buf),
                  "    }, %uU, {\n", (unsigned)hk.leave_action_count);
        append_buf(buf, kExportBufCap, &len, g_ws.line_buf);

        for (uint8_t a = 0U; a < 8U; ++a) {
            const frida_action_t &act = hk.leave_actions[a];
            escape_cpp_string((a < hk.leave_action_count) ? act.msg : "",
                              g_ws.esc_msg, sizeof(g_ws.esc_msg));
            ksnprintf(g_ws.line_buf, sizeof(g_ws.line_buf),
                      "        { %uU, %uU, %uU, 0x%016llxULL, \"%s\" }%s\n",
                      (unsigned)((a < hk.leave_action_count) ? act.kind : FRIDA_ACT_NONE),
                      (unsigned)act.arg_or_reg_idx,
                      (unsigned)act.dump_len,
                      (unsigned long long)act.imm_val,
                      g_ws.esc_msg,
                      (a + 1U < 8U) ? "," : "");
            append_buf(buf, kExportBufCap, &len, g_ws.line_buf);
        }
        append_buf(buf, kExportBufCap, &len, "    } },\n");
    }

    append_buf(buf, kExportBufCap, &len,
        "};\n\n"
        "uint32_t calc_crc32_32b(uint64_t va) {\n"
        "    uint8_t b[32];\n"
        "    if (!g_api || !g_api->read_mem(va, b, 32)) return 0U;\n"
        "    uint32_t crc = 0xFFFFFFFFU;\n"
        "    for (size_t i = 0; i < 32; ++i) {\n"
        "        crc ^= b[i];\n"
        "        for (int bit = 0; bit < 8; ++bit) {\n"
        "            crc = (crc >> 1) ^ (0xEDB88320U & (0U - (crc & 1U)));\n"
        "        }\n"
        "    }\n"
        "    return ~crc;\n"
        "}\n\n"
        "bool is_win64_target() {\n"
        "    if (!g_api || !g_api->has_target()) return false;\n"
        "    const char *n = g_api->target_name();\n"
        "    if (!n) return false;\n"
        "    size_t l = 0;\n"
        "    while (n[l]) ++l;\n"
        "    if (l < 4) return false;\n"
        "    const char *e = n + l - 4;\n"
        "    const auto lo = [](char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; };\n"
        "    return (e[0] == '.' && lo(e[1]) == 'e' && lo(e[2]) == 'x' && lo(e[3]) == 'e') ||\n"
        "           (e[0] == '.' && lo(e[1]) == 'd' && lo(e[2]) == 'l' && lo(e[3]) == 'l');\n"
        "}\n\n"
        "uint64_t read_arg(const nexus_regs_t *r, uint8_t idx) {\n"
        "    if (is_win64_target()) {\n"
        "        switch (idx) {\n"
        "            case 0: return r->rcx;\n"
        "            case 1: return r->rdx;\n"
        "            case 2: return r->r8;\n"
        "            case 3: return r->r9;\n"
        "            default: break;\n"
        "        }\n"
        "        uint64_t v = 0;\n"
        "        g_api->read_mem(r->rsp + 0x28ULL + (uint64_t)(idx - 4U) * 8ULL, &v, 8);\n"
        "        return v;\n"
        "    }\n"
        "    switch (idx) {\n"
        "        case 0: return r->rdi;\n"
        "        case 1: return r->rsi;\n"
        "        case 2: return r->rdx;\n"
        "        case 3: return r->rcx;\n"
        "        case 4: return r->r8;\n"
        "        case 5: return r->r9;\n"
        "        default: break;\n"
        "    }\n"
        "    uint64_t v = 0;\n"
        "    g_api->read_mem(r->rsp + 8ULL + (uint64_t)(idx - 6U) * 8ULL, &v, 8);\n"
        "    return v;\n"
        "}\n\n"
        "void write_arg(nexus_regs_t *r, uint8_t idx, uint64_t v) {\n"
        "    if (is_win64_target()) {\n"
        "        switch (idx) {\n"
        "            case 0: r->rcx = v; return;\n"
        "            case 1: r->rdx = v; return;\n"
        "            case 2: r->r8  = v; return;\n"
        "            case 3: r->r9  = v; return;\n"
        "            default: return;\n"
        "        }\n"
        "    }\n"
        "    switch (idx) {\n"
        "        case 0: r->rdi = v; return;\n"
        "        case 1: r->rsi = v; return;\n"
        "        case 2: r->rdx = v; return;\n"
        "        case 3: r->rcx = v; return;\n"
        "        case 4: r->r8  = v; return;\n"
        "        case 5: r->r9  = v; return;\n"
        "        default: return;\n"
        "    }\n"
        "}\n\n"
        "void write_gpr(nexus_regs_t *r, uint8_t id, uint64_t v) {\n"
        "    switch (id) {\n"
        "        case 0: r->rax = v; break; case 1: r->rbx = v; break;\n"
        "        case 2: r->rcx = v; break; case 3: r->rdx = v; break;\n"
        "        case 4: r->rsi = v; break; case 5: r->rdi = v; break;\n"
        "        case 6: r->rbp = v; break; case 7: r->rsp = v; break;\n"
        "        case 8: r->r8  = v; break; case 9: r->r9  = v; break;\n"
        "        case 10: r->r10 = v; break; case 11: r->r11 = v; break;\n"
        "        case 12: r->r12 = v; break; case 13: r->r13 = v; break;\n"
        "        case 14: r->r14 = v; break; case 15: r->r15 = v; break;\n"
        "        case 16: r->rip = v; break; case 17: r->rflags = v; break;\n"
        "        default: break;\n"
        "    }\n"
        "}\n\n"
        "void arm_all_hooks() {\n"
        "    if (!g_api || !g_api->has_target()) return;\n"
        "    bool need_ret = false;\n"
        "    for (size_t i = 0; i < kHookCount; ++i) {\n"
        "        if (g_hooks[i].leave_cnt > 0) need_ret = true;\n"
        "    }\n"
        "    const int max_dr = need_ret ? 3 : 4;\n"
        "    int next_dr = 0;\n"
        "    for (size_t i = 0; i < kHookCount; ++i) {\n"
        "        HookSpec &h = g_hooks[i];\n"
        "        uint64_t va = 0;\n"
        "        if (!g_api->find_symbol(h.sym, &va) || va == 0) va = h.fallback_va;\n"
        "        h.entry_va       = va;\n"
        "        h.awaiting_leave = false;\n"
        "        h.ret_slot       = -1;\n"
        "        h.base_crc32     = calc_crc32_32b(va);\n"
        "        if (va != 0 && next_dr < max_dr && g_api->set_hw_bp(next_dr, va, 0, 0)) {\n"
        "            h.dr_slot = (int8_t)next_dr++;\n"
        "        } else {\n"
        "            h.dr_slot = -1;\n"
        "        }\n"
        "    }\n"
        "}\n\n"
        "void run_action(const HookSpec &h, const HookAction &a, nexus_regs_t *regs, bool is_leave, bool *bypassed) {\n"
        "    const uint32_t crc = calc_crc32_32b(h.entry_va);\n"
        "    const char *tag = (crc == h.base_crc32) ? \"INTACT\" : \"MODIFIED\";\n"
        "    const char *ph  = is_leave ? \"onLeave\" : \"onEnter\";\n"
        "    switch (a.kind) {\n"
        "        case ACT_LOG_MSG:\n"
        "            if (a.idx == 0xFEU) {\n"
        "                g_api->printf_color(COL_CYAN, \"\\x1b[96m\", \"[FRIDA-RPL %s %s] %s0x%llx | CRC32=0x%08x [%s]\\n\",\n"
        "                    ph, h.sym, a.msg, (unsigned long long)regs->rax, (unsigned)crc, tag);\n"
        "            } else if (a.idx < 16U) {\n"
        "                g_api->printf_color(COL_CYAN, \"\\x1b[96m\", \"[FRIDA-RPL %s %s] %s0x%llx | CRC32=0x%08x [%s]\\n\",\n"
        "                    ph, h.sym, a.msg, (unsigned long long)read_arg(regs, a.idx), (unsigned)crc, tag);\n"
        "            } else {\n"
        "                g_api->printf_color(COL_CYAN, \"\\x1b[96m\", \"[FRIDA-RPL %s %s] %s | CRC32=0x%08x [%s]\\n\",\n"
        "                    ph, h.sym, a.msg, (unsigned)crc, tag);\n"
        "            }\n"
        "            break;\n"
        "        case ACT_LOG_ARG:\n"
        "            g_api->printf_color(COL_CYAN, \"\\x1b[96m\", \"[FRIDA-RPL %s %s] args[%u] = 0x%llx | CRC32=0x%08x [%s]\\n\",\n"
        "                ph, h.sym, (unsigned)a.idx, (unsigned long long)read_arg(regs, a.idx), (unsigned)crc, tag);\n"
        "            break;\n"
        "        case ACT_SET_ARG:\n"
        "            write_arg(regs, a.idx, a.imm);\n"
        "            g_api->printf_color(COL_MAGENTA, \"\\x1b[95m\", \"[FRIDA-RPL %s %s] args[%u] <- 0x%llx | CRC32=0x%08x [%s]\\n\",\n"
        "                ph, h.sym, (unsigned)a.idx, (unsigned long long)a.imm, (unsigned)crc, tag);\n"
        "            break;\n"
        "        case ACT_LOG_RET:\n"
        "            g_api->printf_color(COL_GREEN, \"\\x1b[92m\", \"[FRIDA-RPL %s %s] retval = 0x%llx | CRC32=0x%08x [%s]\\n\",\n"
        "                ph, h.sym, (unsigned long long)regs->rax, (unsigned)crc, tag);\n"
        "            break;\n"
        "        case ACT_SET_RET:\n"
        "            regs->rax = a.imm;\n"
        "            g_api->printf_color(COL_GREEN, \"\\x1b[92m\", \"[FRIDA-RPL %s %s] retval.replace(0x%llx) | CRC32=0x%08x [%s]\\n\",\n"
        "                ph, h.sym, (unsigned long long)a.imm, (unsigned)crc, tag);\n"
        "            break;\n"
        "        case ACT_SET_REG:\n"
        "            write_gpr(regs, a.idx, a.imm);\n"
        "            break;\n"
        "        case ACT_HEXDUMP: {\n"
        "            uint8_t db[32];\n"
        "            const uint64_t pva = read_arg(regs, a.idx);\n"
        "            const size_t n = (a.dump_len > 0 && a.dump_len <= 32) ? a.dump_len : 16;\n"
        "            if (g_api->read_mem(pva, db, n)) {\n"
        "                g_api->printf_color(COL_DIM, \"\\x1b[90m\", \"[FRIDA-RPL hexdump] args[%u] @ 0x%08llx: %02x %02x %02x %02x %02x %02x %02x %02x\\n\",\n"
        "                    (unsigned)a.idx, (unsigned long long)pva, db[0], db[1], db[2], db[3], db[4], db[5], db[6], db[7]);\n"
        "            }\n"
        "            break;\n"
        "        }\n"
        "        case ACT_BYPASS: {\n"
        "            uint64_t rva = 0;\n"
        "            if (g_api->read_mem(regs->rsp, &rva, 8) && rva != 0) {\n"
        "                regs->rsp += 8ULL;\n"
        "                regs->rax  = a.imm;\n"
        "                regs->rip  = rva;\n"
        "                if (bypassed) *bypassed = true;\n"
        "            }\n"
        "            break;\n"
        "        }\n"
        "        default: break;\n"
        "    }\n"
        "}\n\n"
        "extern \"C\" int on_trap_hook(int event_type, nexus_regs_t *regs, uint64_t fault_or_dr6) {\n"
        "    (void)fault_or_dr6;\n"
        "    if (!g_api || !regs) return NEXUS_TRAP_PASS;\n"
        "    if (event_type != NEXUS_EVENT_HW_BREAKPOINT && event_type != NEXUS_EVENT_SINGLE_STEP) {\n"
        "        return NEXUS_TRAP_PASS;\n"
        "    }\n"
        "    for (size_t i = 0; i < kHookCount; ++i) {\n"
        "        HookSpec &h = g_hooks[i];\n"
        "        if (h.awaiting_leave && regs->rip == h.ret_va) {\n"
        "            h.leave_hits++;\n"
        "            for (uint8_t a = 0; a < h.leave_cnt; ++a) {\n"
        "                run_action(h, h.leave_acts[a], regs, true, nullptr);\n"
        "            }\n"
        "            if (h.ret_slot >= 0) g_api->clear_hw_bp(h.ret_slot);\n"
        "            h.ret_slot       = -1;\n"
        "            h.awaiting_leave = false;\n"
        "            regs->rflags    |= FLAG_RF;\n"
        "            return NEXUS_TRAP_HANDLED_CONTINUE;\n"
        "        }\n"
        "    }\n"
        "    for (size_t i = 0; i < kHookCount; ++i) {\n"
        "        HookSpec &h = g_hooks[i];\n"
        "        if (h.entry_va != 0 && regs->rip == h.entry_va) {\n"
        "            h.enter_hits++;\n"
        "            bool bypassed = false;\n"
        "            for (uint8_t a = 0; a < h.enter_cnt; ++a) {\n"
        "                run_action(h, h.enter_acts[a], regs, false, &bypassed);\n"
        "            }\n"
        "            if (h.leave_cnt > 0 && !bypassed) {\n"
        "                uint64_t rva = 0;\n"
        "                if (g_api->read_mem(regs->rsp, &rva, 8) && rva >= 0x04000000ULL && rva < 0x0C000000ULL) {\n"
        "                    h.ret_va         = rva;\n"
        "                    h.awaiting_leave = true;\n"
        "                    if (g_api->set_hw_bp(3, rva, 0, 0)) h.ret_slot = 3;\n"
        "                }\n"
        "            }\n"
        "            regs->rflags |= FLAG_RF;\n"
        "            return NEXUS_TRAP_HANDLED_CONTINUE;\n"
        "        }\n"
        "    }\n"
        "    return NEXUS_TRAP_PASS;\n"
        "}\n\n"
        "extern \"C\" void on_analyze_pass(uint64_t base_vaddr, size_t image_size) {\n"
        "    (void)base_vaddr;\n"
        "    (void)image_size;\n"
        "    arm_all_hooks();\n"
        "}\n\n"
        "extern \"C\" int cmd_frida_rpl(int argc, char **argv) {\n"
        "    (void)argc;\n"
        "    (void)argv;\n"
        "    arm_all_hooks();\n"
        "    for (size_t i = 0; i < kHookCount; ++i) {\n"
        "        const HookSpec &h = g_hooks[i];\n"
        "        const uint32_t cur = calc_crc32_32b(h.entry_va);\n"
        "        g_api->printf_color(COL_GREEN, \"\\x1b[92m\",\n"
        "            \"  [RPL Hook #%u] %s @ 0x%08llx [DR=%d | enter=%u leave=%u | CRC32=0x%08x %s]\\n\",\n"
        "            (unsigned)h.id, h.sym, (unsigned long long)h.entry_va, (int)h.dr_slot,\n"
        "            (unsigned)h.enter_hits, (unsigned)h.leave_hits, (unsigned)cur,\n"
        "            (cur == h.base_crc32) ? \"INTACT\" : \"DIFF\");\n"
        "    }\n"
        "    return 0;\n"
        "}\n\n"
        "extern \"C\" int plugin_on_load(int plugin_id, const nexus_api_t *api) {\n"
        "    if (!api || api->abi_version != NEXUS_PLUGIN_ABI_VERSION) return -1;\n"
        "    g_api = api;\n");

    ksnprintf(g_ws.line_buf, sizeof(g_ws.line_buf),
              "    g_api->register_trap_hook(plugin_id, \"%s_trap\", &on_trap_hook);\n"
              "    g_api->register_analyzer(plugin_id, \"%s_bind\", &on_analyze_pass);\n"
              "    g_api->register_cmd(plugin_id, \"%s\", \"%s\", \"Zero-footprint Frida DR0-DR3 hook status\", &cmd_frida_rpl);\n",
              plug_name, plug_name, plug_name, plug_name);
    append_buf(buf, kExportBufCap, &len, g_ws.line_buf);

    append_buf(buf, kExportBufCap, &len,
        "    arm_all_hooks();\n"
        "    return 0;\n"
        "}\n\n"
        "extern \"C\" void plugin_on_unload(int plugin_id) {\n"
        "    (void)plugin_id;\n"
        "    if (g_api) {\n"
        "        for (size_t i = 0; i < kHookCount; ++i) {\n"
        "            if (g_hooks[i].dr_slot >= 0)  g_api->clear_hw_bp(g_hooks[i].dr_slot);\n"
        "            if (g_hooks[i].ret_slot >= 0) g_api->clear_hw_bp(g_hooks[i].ret_slot);\n"
        "        }\n"
        "    }\n"
        "    g_api = nullptr;\n"
        "}\n\n"
        "} // namespace\n\n");

    ksnprintf(g_ws.line_buf, sizeof(g_ws.line_buf),
              "NEXUS_DECLARE_PLUGIN(\n"
              "    \"%s\",\n"
              "    \"9.0.0\",\n"
              "    \"NEXUS Ring-0 Frida DSL Compiler\",\n"
              "    \"Zero-Footprint Hardware DR0-DR3 Frida Interceptor Plugin\",\n"
              "    &plugin_on_load,\n"
              "    &plugin_on_unload\n"
              ");\n",
              plug_name);
    append_buf(buf, kExportBufCap, &len, g_ws.line_buf);

    const bool tar_ok = tarfs_write_file(g_ws.norm_path, buf, len);
    bool       ata_ok = false;

    if (kstrncmp(g_ws.norm_path, "disk/", 5U) == 0 && g_ws.norm_path[5] != '\0') {
        if (ata_disk_is_present()) {
            ata_ok = nxfs_write_file(g_ws.norm_path + 5U, buf, len);
        }
    } else if (kstrchr(g_ws.norm_path, '/') == nullptr) {
        ksnprintf(g_ws.disk_path, sizeof(g_ws.disk_path), "disk/%s", g_ws.norm_path);
        (void)tarfs_write_file(g_ws.disk_path, buf, len);
        if (ata_disk_is_present()) {
            ata_ok = nxfs_write_file(g_ws.norm_path, buf, len);
        }
    }

    const uint32_t src_crc = kcrc32(buf, len);
    if (used_enterprise) {
        enterprise_free(buf);
    } else {
        kfree(buf);
    }

    if (!tar_ok && !ata_ok) {
        kprintf_color(COLOR_NEON_RED, kAnsiRed,
                      "[FRIDA-R0] Failed writing C++20 .rpl source to '%s'.\n", g_ws.norm_path);
        return false;
    }

    kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                  "[FRIDA-R0] Exported %u zero-footprint Frida hook(s) -> %s (%llu B, CRC32=0x%08x, ATA=%s)\n",
                  (unsigned)g_stats.active_hooks,
                  g_ws.norm_path,
                  (unsigned long long)len,
                  (unsigned)src_crc,
                  ata_ok ? "PERSISTED" : "RAM-TARFS");
    return true;
}

int frida_dsl_handle_trap(int event_type, nexus_regs_t *regs, uint64_t fault_or_dr6) {
    (void)fault_or_dr6;
    if (!regs || g_stats.active_hooks == 0U) {
        return NEXUS_TRAP_PASS;
    }
    if (event_type != NEXUS_EVENT_HW_BREAKPOINT &&
        event_type != NEXUS_EVENT_SINGLE_STEP) {
        return NEXUS_TRAP_PASS;
    }

    bool handled = false;

    // ------------------------------------------------------------------------
    // 1. Check active return-address traps (`onLeave`)
    // ------------------------------------------------------------------------
    for (int i = 0; i < FRIDA_MAX_HOOKS; ++i) {
        frida_hook_t &hk = g_hooks[i];
        if (!hk.active || !hk.awaiting_leave || regs->rip != hk.active_ret_vaddr) {
            continue;
        }
        if (g_last_leave_step[i] == g_sandbox.total_steps_executed &&
            g_last_leave_rsp[i] == regs->rsp) {
            handled = true;
            continue;
        }
        g_last_leave_step[i] = g_sandbox.total_steps_executed;
        g_last_leave_rsp[i]  = regs->rsp;

        uint32_t cur_crc = 0U;
        if (compute_prologue_crc32(hk.entry_vaddr, &cur_crc)) {
            hk.last_verified_crc32 = cur_crc;
            hk.crc_intact          = (cur_crc == hk.baseline_crc32);
        }
        if (!hk.crc_intact) {
            g_stats.all_crc_intact = false;
        }

        hk.leave_hits++;
        g_stats.total_leave_hits++;

        const char *crc_tag = hk.crc_intact ? "INTACT" : "MODIFIED";
        bool printed_leave  = false;
        g_ws.detail_buf[0]  = '\0';

        for (uint8_t a = 0U; a < hk.leave_action_count; ++a) {
            const frida_action_t &act = hk.leave_actions[a];
            switch (act.kind) {
                case FRIDA_ACT_LOG_MSG: {
                    if (act.arg_or_reg_idx == kLogTagRetval) {
                        ksnprintf(g_ws.detail_buf, sizeof(g_ws.detail_buf),
                                  "%s0x%llx", act.msg, (unsigned long long)regs->rax);
                    } else if (act.arg_or_reg_idx < 16U) {
                        ksnprintf(g_ws.detail_buf, sizeof(g_ws.detail_buf),
                                  "%s0x%llx", act.msg, (unsigned long long)get_arg_val(regs, act.arg_or_reg_idx));
                    } else if ((act.arg_or_reg_idx & kLogTagRegMask) != 0U) {
                        const uint8_t rid = (uint8_t)(act.arg_or_reg_idx & 0x7FU);
                        ksnprintf(g_ws.detail_buf, sizeof(g_ws.detail_buf),
                                  "%s0x%llx", act.msg, (unsigned long long)get_reg_by_id(regs, rid));
                    } else {
                        copy_cstr_safe(g_ws.detail_buf, sizeof(g_ws.detail_buf), act.msg);
                    }
                    kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                                  "[FRIDA-R0 onLeave #%u %s] %s | .text CRC32=0x%08x [%s]\n",
                                  (unsigned)hk.id, hk.target_sym, g_ws.detail_buf,
                                  (unsigned)hk.last_verified_crc32, crc_tag);
                    printed_leave = true;
                    break;
                }
                case FRIDA_ACT_LOG_RETVAL: {
                    ksnprintf(g_ws.detail_buf, sizeof(g_ws.detail_buf),
                              "retval=0x%llx", (unsigned long long)regs->rax);
                    kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                                  "[FRIDA-R0 onLeave #%u %s] retval (RAX) = 0x%llx | .text CRC32=0x%08x [%s]\n",
                                  (unsigned)hk.id, hk.target_sym,
                                  (unsigned long long)regs->rax,
                                  (unsigned)hk.last_verified_crc32, crc_tag);
                    printed_leave = true;
                    break;
                }
                case FRIDA_ACT_SET_RETVAL: {
                    const uint64_t old_ret = regs->rax;
                    regs->rax              = act.imm_val;
                    g_stats.total_ret_overrides++;
                    ksnprintf(g_ws.detail_buf, sizeof(g_ws.detail_buf),
                              "retval.replace(0x%llx -> 0x%llx)",
                              (unsigned long long)old_ret,
                              (unsigned long long)act.imm_val);
                    kprintf_color(COLOR_NEON_MAGENTA, kAnsiMagenta,
                                  "[FRIDA-R0 onLeave #%u %s] retval.replace: 0x%llx -> 0x%llx | .text CRC32=0x%08x [%s]\n",
                                  (unsigned)hk.id, hk.target_sym,
                                  (unsigned long long)old_ret,
                                  (unsigned long long)act.imm_val,
                                  (unsigned)hk.last_verified_crc32, crc_tag);
                    printed_leave = true;
                    break;
                }
                case FRIDA_ACT_SET_REG: {
                    const uint8_t rid = act.arg_or_reg_idx;
                    set_reg_by_id(regs, rid, act.imm_val);
                    ksnprintf(g_ws.detail_buf, sizeof(g_ws.detail_buf),
                              "%s=0x%llx",
                              (rid < FREG_COUNT) ? kRegNamesUpper[rid] : "REG",
                              (unsigned long long)act.imm_val);
                    break;
                }
                case FRIDA_ACT_LOG_ARG: {
                    const uint64_t av = get_arg_val(regs, act.arg_or_reg_idx);
                    ksnprintf(g_ws.detail_buf, sizeof(g_ws.detail_buf),
                              "args[%u]=0x%llx", (unsigned)act.arg_or_reg_idx, (unsigned long long)av);
                    kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                                  "[FRIDA-R0 onLeave #%u %s] args[%u] = 0x%llx | .text CRC32=0x%08x [%s]\n",
                                  (unsigned)hk.id, hk.target_sym, (unsigned)act.arg_or_reg_idx,
                                  (unsigned long long)av, (unsigned)hk.last_verified_crc32, crc_tag);
                    printed_leave = true;
                    break;
                }
                case FRIDA_ACT_HEXDUMP_ARG:
                    execute_hexdump_arg(hk, regs, act.arg_or_reg_idx, act.dump_len);
                    printed_leave = true;
                    break;
                default:
                    break;
            }
        }

        if (g_ws.detail_buf[0] == '\0') {
            ksnprintf(g_ws.detail_buf, sizeof(g_ws.detail_buf),
                      "ret=0x%llx", (unsigned long long)regs->rax);
        }
        if (!printed_leave) {
            kprintf_color(COLOR_NEON_GREEN, kAnsiGreen,
                          "[FRIDA-R0 onLeave #%u %s] %s | .text CRC32=0x%08x [%s]\n",
                          (unsigned)hk.id, hk.target_sym, g_ws.detail_buf,
                          (unsigned)hk.last_verified_crc32, crc_tag);
        }

        push_frida_event(hk.id, true, regs->rip, regs->rax,
                         hk.last_verified_crc32, g_ws.detail_buf);
        disarm_return_trap_for_hook(i);
        regs->rflags |= RFLAGS_RF;
        handled = true;
    }

    // ------------------------------------------------------------------------
    // 2. Check function entry traps (`onEnter`)
    // ------------------------------------------------------------------------
    for (int i = 0; i < FRIDA_MAX_HOOKS; ++i) {
        frida_hook_t &hk = g_hooks[i];
        if (!hk.active || regs->rip != hk.entry_vaddr) {
            continue;
        }
        if (g_last_enter_step[i] == g_sandbox.total_steps_executed &&
            g_last_enter_rsp[i] == regs->rsp) {
            regs->rflags |= RFLAGS_RF;
            return NEXUS_TRAP_HANDLED_CONTINUE;
        }
        g_last_enter_step[i] = g_sandbox.total_steps_executed;
        g_last_enter_rsp[i]  = regs->rsp;

        uint32_t cur_crc = 0U;
        if (compute_prologue_crc32(hk.entry_vaddr, &cur_crc)) {
            hk.last_verified_crc32 = cur_crc;
            hk.crc_intact          = (cur_crc == hk.baseline_crc32);
        }
        if (!hk.crc_intact) {
            g_stats.all_crc_intact = false;
        }

        hk.enter_hits++;
        g_stats.total_enter_hits++;

        const char *crc_tag = hk.crc_intact ? "INTACT" : "MODIFIED";
        bool bypassed       = false;
        bool printed_enter  = false;
        g_ws.detail_buf[0]  = '\0';

        for (uint8_t a = 0U; a < hk.enter_action_count; ++a) {
            const frida_action_t &act = hk.enter_actions[a];
            switch (act.kind) {
                case FRIDA_ACT_LOG_MSG: {
                    if (act.arg_or_reg_idx < 16U) {
                        const uint64_t av = get_arg_val(regs, act.arg_or_reg_idx);
                        format_ptr_ascii_preview(av, g_ws.preview_buf, sizeof(g_ws.preview_buf));
                        ksnprintf(g_ws.detail_buf, sizeof(g_ws.detail_buf),
                                  "%s0x%llx%s", act.msg, (unsigned long long)av, g_ws.preview_buf);
                    } else if (act.arg_or_reg_idx == kLogTagRetval) {
                        ksnprintf(g_ws.detail_buf, sizeof(g_ws.detail_buf),
                                  "%s0x%llx", act.msg, (unsigned long long)regs->rax);
                    } else if ((act.arg_or_reg_idx & kLogTagRegMask) != 0U) {
                        const uint8_t rid = (uint8_t)(act.arg_or_reg_idx & 0x7FU);
                        ksnprintf(g_ws.detail_buf, sizeof(g_ws.detail_buf),
                                  "%s0x%llx", act.msg, (unsigned long long)get_reg_by_id(regs, rid));
                    } else {
                        copy_cstr_safe(g_ws.detail_buf, sizeof(g_ws.detail_buf), act.msg);
                    }
                    kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                                  "[FRIDA-R0 onEnter #%u %s] %s | .text CRC32=0x%08x [%s]\n",
                                  (unsigned)hk.id, hk.target_sym, g_ws.detail_buf,
                                  (unsigned)hk.last_verified_crc32, crc_tag);
                    printed_enter = true;
                    break;
                }
                case FRIDA_ACT_LOG_ARG: {
                    const uint64_t av = get_arg_val(regs, act.arg_or_reg_idx);
                    format_ptr_ascii_preview(av, g_ws.preview_buf, sizeof(g_ws.preview_buf));
                    ksnprintf(g_ws.detail_buf, sizeof(g_ws.detail_buf),
                              "args[%u]=0x%llx%s",
                              (unsigned)act.arg_or_reg_idx,
                              (unsigned long long)av,
                              g_ws.preview_buf);
                    kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                                  "[FRIDA-R0 onEnter #%u %s] args[%u] (%s) = 0x%llx%s | .text CRC32=0x%08x [%s]\n",
                                  (unsigned)hk.id, hk.target_sym,
                                  (unsigned)act.arg_or_reg_idx,
                                  arg_abi_location_name(act.arg_or_reg_idx),
                                  (unsigned long long)av,
                                  g_ws.preview_buf,
                                  (unsigned)hk.last_verified_crc32, crc_tag);
                    printed_enter = true;
                    break;
                }
                case FRIDA_ACT_SET_ARG: {
                    const uint64_t old_v = get_arg_val(regs, act.arg_or_reg_idx);
                    set_arg_val(regs, act.arg_or_reg_idx, act.imm_val);
                    g_stats.total_arg_overrides++;
                    ksnprintf(g_ws.detail_buf, sizeof(g_ws.detail_buf),
                              "args[%u]: 0x%llx->0x%llx",
                              (unsigned)act.arg_or_reg_idx,
                              (unsigned long long)old_v,
                              (unsigned long long)act.imm_val);
                    kprintf_color(COLOR_NEON_MAGENTA, kAnsiMagenta,
                                  "[FRIDA-R0 onEnter #%u %s] args[%u] (%s): 0x%llx -> 0x%llx | .text CRC32=0x%08x [%s]\n",
                                  (unsigned)hk.id, hk.target_sym,
                                  (unsigned)act.arg_or_reg_idx,
                                  arg_abi_location_name(act.arg_or_reg_idx),
                                  (unsigned long long)old_v,
                                  (unsigned long long)act.imm_val,
                                  (unsigned)hk.last_verified_crc32, crc_tag);
                    printed_enter = true;
                    break;
                }
                case FRIDA_ACT_SET_REG: {
                    const uint8_t rid = act.arg_or_reg_idx;
                    set_reg_by_id(regs, rid, act.imm_val);
                    ksnprintf(g_ws.detail_buf, sizeof(g_ws.detail_buf),
                              "%s=0x%llx",
                              (rid < FREG_COUNT) ? kRegNamesUpper[rid] : "REG",
                              (unsigned long long)act.imm_val);
                    kprintf_color(COLOR_NEON_MAGENTA, kAnsiMagenta,
                                  "[FRIDA-R0 onEnter #%u %s] context.%s <- 0x%llx | .text CRC32=0x%08x [%s]\n",
                                  (unsigned)hk.id, hk.target_sym,
                                  (rid < FREG_COUNT) ? kRegNamesLower[rid] : "reg",
                                  (unsigned long long)act.imm_val,
                                  (unsigned)hk.last_verified_crc32, crc_tag);
                    printed_enter = true;
                    break;
                }
                case FRIDA_ACT_HEXDUMP_ARG: {
                    execute_hexdump_arg(hk, regs, act.arg_or_reg_idx, act.dump_len);
                    ksnprintf(g_ws.detail_buf, sizeof(g_ws.detail_buf),
                              "hexdump(args[%u], %u)",
                              (unsigned)act.arg_or_reg_idx, (unsigned)act.dump_len);
                    printed_enter = true;
                    break;
                }
                case FRIDA_ACT_SET_RETVAL: {
                    regs->rax = act.imm_val;
                    g_stats.total_ret_overrides++;
                    ksnprintf(g_ws.detail_buf, sizeof(g_ws.detail_buf),
                              "rax=0x%llx", (unsigned long long)act.imm_val);
                    break;
                }
                case FRIDA_ACT_LOG_RETVAL: {
                    ksnprintf(g_ws.detail_buf, sizeof(g_ws.detail_buf),
                              "rax=0x%llx", (unsigned long long)regs->rax);
                    break;
                }
                case FRIDA_ACT_BYPASS_RET: {
                    uint64_t ret_addr = 0ULL;
                    if (re_read_vmem(regs->rsp, &ret_addr, sizeof(ret_addr)) && ret_addr != 0ULL) {
                        regs->rsp += 8ULL;
                        regs->rax  = act.imm_val;
                        regs->rip  = ret_addr;
                        g_stats.total_ret_overrides++;
                        bypassed = true;
                        ksnprintf(g_ws.detail_buf, sizeof(g_ws.detail_buf),
                                  "bypass(0x%llx) -> 0x%08llx",
                                  (unsigned long long)act.imm_val,
                                  (unsigned long long)ret_addr);
                        kprintf_color(COLOR_NEON_MAGENTA, kAnsiMagenta,
                                      "[FRIDA-R0 onEnter #%u %s] BYPASS -> ret=0x%08llx RAX=0x%llx | .text CRC32=0x%08x [%s]\n",
                                      (unsigned)hk.id, hk.target_sym,
                                      (unsigned long long)ret_addr,
                                      (unsigned long long)act.imm_val,
                                      (unsigned)hk.last_verified_crc32, crc_tag);
                        printed_enter = true;
                    }
                    break;
                }
                default:
                    break;
            }
            if (bypassed) break;
        }

        const uint64_t arg0_cur = get_arg_val(regs, 0U);
        if (g_ws.detail_buf[0] == '\0') {
            ksnprintf(g_ws.detail_buf, sizeof(g_ws.detail_buf),
                      "arg0=0x%llx", (unsigned long long)arg0_cur);
        }
        if (!printed_enter) {
            kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                          "[FRIDA-R0 onEnter #%u %s] %s | .text CRC32=0x%08x [%s]\n",
                          (unsigned)hk.id, hk.target_sym, g_ws.detail_buf,
                          (unsigned)hk.last_verified_crc32, crc_tag);
        }

        push_frida_event(hk.id, false, hk.entry_vaddr, arg0_cur,
                         hk.last_verified_crc32, g_ws.detail_buf);

        if (hk.leave_action_count > 0U && !bypassed) {
            uint64_t ret_va = 0ULL;
            if (re_read_vmem(regs->rsp, &ret_va, sizeof(ret_va)) &&
                ret_va >= NEXUS_SANDBOX_BASE && ret_va < NEXUS_SANDBOX_EXT_LIMIT) {
                arm_return_trap_for_hook(i, ret_va);
            }
        }

        regs->rflags |= RFLAGS_RF;
        return NEXUS_TRAP_HANDLED_CONTINUE;
    }

    return handled ? NEXUS_TRAP_HANDLED_CONTINUE : NEXUS_TRAP_PASS;
}

bool frida_dsl_needs_tf_multiplex(void) {
    for (int i = 0; i < FRIDA_MAX_HOOKS; ++i) {
        if (!g_hooks[i].active) continue;
        if (g_hooks[i].hw_dr_slot < 0) return true;
        if (g_hooks[i].awaiting_leave && g_hooks[i].ret_dr_slot < 0) return true;
    }
    return false;
}

const frida_dsl_stats_t *frida_dsl_get_stats(void) {
    if (!g_initialized) {
        frida_dsl_init();
    }
    refresh_stats_integrity();
    return &g_stats;
}

int frida_dsl_cli_dispatch(int argc, char **argv) {
    if (!g_initialized) {
        frida_dsl_init();
    }

    if (argc < 2 || kstrcasecmp(argv[1], "status") == 0) {
        refresh_stats_integrity();
        uint32_t text_crc  = 0U;
        uint64_t text_va   = 0ULL;
        uint64_t text_sz   = 0ULL;
        const bool has_txt = compute_full_text_crc32(&text_crc, &text_va, &text_sz);

        kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                      "=== [ FRIDA-R0 // Zero-Footprint Hardware DR0-DR3 Hook DSL Engine ] ===\n");
        kprintf_color(COLOR_FG_PRIMARY, kAnsiPrimary,
                      "  Target ABI         : %s\n"
                      "  Active Hooks       : %u / %u (TF-Multiplex=%s)\n"
                      "  Hook Hits          : onEnter=%u | onLeave=%u | arg_overrides=%u | ret_overrides=%u\n"
                      "  Logged Events      : %u (%u retained in ring)\n",
                      !g_target.loaded ? "<no target loaded>"
                                       : (g_target.is_pe64 ? "Win64 PE32+ (RCX, RDX, R8, R9)"
                                                           : "ELF64 SysV AMD64 (RDI, RSI, RDX, RCX, R8, R9)"),
                      (unsigned)g_stats.active_hooks,
                      (unsigned)FRIDA_MAX_HOOKS,
                      frida_dsl_needs_tf_multiplex() ? "ACTIVE" : "OFF (100% HW DR0-DR3)",
                      (unsigned)g_stats.total_enter_hits,
                      (unsigned)g_stats.total_leave_hits,
                      (unsigned)g_stats.total_arg_overrides,
                      (unsigned)g_stats.total_ret_overrides,
                      (unsigned)g_stats.event_count,
                      (unsigned)g_event_ring_len);

        kprintf_color(COLOR_FG_DIM, kAnsiDim,
                      "  Hardware DR0-DR3   : DR0=0x%llx(%s) DR1=0x%llx(%s) DR2=0x%llx(%s) DR3=0x%llx(%s)\n",
                      (unsigned long long)hw_debug_get_addr(0), hw_debug_is_enabled(0) ? "ON" : "off",
                      (unsigned long long)hw_debug_get_addr(1), hw_debug_is_enabled(1) ? "ON" : "off",
                      (unsigned long long)hw_debug_get_addr(2), hw_debug_is_enabled(2) ? "ON" : "off",
                      (unsigned long long)hw_debug_get_addr(3), hw_debug_is_enabled(3) ? "ON" : "off");

        if (has_txt) {
            kprintf_color(g_stats.all_crc_intact ? COLOR_NEON_GREEN : COLOR_NEON_RED,
                          g_stats.all_crc_intact ? kAnsiGreen : kAnsiRed,
                          "  .text Zero-Patch   : %s | .text [0x%08llx, %llu B] CRC32=0x%08x (0xCC=0, JMP=0)\n",
                          g_stats.all_crc_intact ? "100.00% BIT-IDENTICAL" : "MODIFIED",
                          (unsigned long long)text_va,
                          (unsigned long long)text_sz,
                          (unsigned)text_crc);
        } else {
            kprintf_color(g_stats.all_crc_intact ? COLOR_NEON_GREEN : COLOR_NEON_AMBER,
                          g_stats.all_crc_intact ? kAnsiGreen : kAnsiAmber,
                          "  Prologue CRC32     : %s\n",
                          g_stats.all_crc_intact ? "ALL HOOKS INTACT (0 BYTES PATCHED)" : "MODIFIED");
        }
        return 0;
    }

    if (kstrcasecmp(argv[1], "list") == 0 || kstrcasecmp(argv[1], "ls") == 0) {
        refresh_stats_integrity();
        kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                      "=== [ FRIDA-R0 // Active Zero-Footprint Interceptor Hooks (%u) ] ===\n",
                      (unsigned)g_stats.active_hooks);
        if (g_stats.active_hooks == 0U) {
            kprintf_color(COLOR_FG_DIM, kAnsiDim, "  (no active hooks; use `frida attach` or `frida eval`)\n");
            return 0;
        }
        for (int i = 0; i < FRIDA_MAX_HOOKS; ++i) {
            const frida_hook_t &hk = g_hooks[i];
            if (!hk.active) continue;
            char slot_desc[16];
            if (hk.hw_dr_slot >= 0) {
                ksnprintf(slot_desc, sizeof(slot_desc), "DR%d", (int)hk.hw_dr_slot);
            } else {
                copy_cstr_safe(slot_desc, sizeof(slot_desc), "TF-MUX");
            }
            kprintf_color(hk.crc_intact ? COLOR_NEON_GREEN : COLOR_NEON_RED,
                          hk.crc_intact ? kAnsiGreen : kAnsiRed,
                          "  #%u  %-24s @ 0x%08llx [%-6s] enter=%u(%u acts) leave=%u(%u acts) CRC32=0x%08x/0x%08x [%s]\n",
                          (unsigned)hk.id,
                          hk.target_sym,
                          (unsigned long long)hk.entry_vaddr,
                          slot_desc,
                          (unsigned)hk.enter_hits, (unsigned)hk.enter_action_count,
                          (unsigned)hk.leave_hits, (unsigned)hk.leave_action_count,
                          (unsigned)hk.last_verified_crc32,
                          (unsigned)hk.baseline_crc32,
                          hk.crc_intact ? "INTACT" : "DIFF");
        }
        return 0;
    }

    if (kstrcasecmp(argv[1], "log") == 0 || kstrcasecmp(argv[1], "events") == 0) {
        kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                      "=== [ FRIDA-R0 // Hook Telemetry Ring Buffer (%u shown, %u total) ] ===\n",
                      (unsigned)g_event_ring_len, (unsigned)g_stats.event_count);
        if (g_event_ring_len == 0U) {
            kprintf_color(COLOR_FG_DIM, kAnsiDim, "  (no hook events recorded yet; run `frida run`)\n");
            return 0;
        }
        for (uint32_t i = 0U; i < g_event_ring_len; ++i) {
            const uint32_t idx        = (g_event_ring_head + i) % FRIDA_MAX_LOG_EVENTS;
            const frida_event_t &ev   = g_events[idx];
            kprintf_color(ev.is_leave ? COLOR_NEON_GREEN : COLOR_NEON_CYAN,
                          ev.is_leave ? kAnsiGreen : kAnsiCyan,
                          "  [%02u] Hook#%u %-7s RIP=0x%08llx val=0x%llx CRC32=0x%08x | %s\n",
                          (unsigned)i,
                          (unsigned)ev.hook_id,
                          ev.is_leave ? "onLeave" : "onEnter",
                          (unsigned long long)ev.rip,
                          (unsigned long long)ev.arg0_or_ret,
                          (unsigned)ev.text_crc32,
                          ev.detail);
        }
        return 0;
    }

    if (kstrcasecmp(argv[1], "clear") == 0 || kstrcasecmp(argv[1], "reset") == 0 ||
        kstrcasecmp(argv[1], "detach") == 0) {
        frida_dsl_clear_all();
        kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                      "[FRIDA-R0] Cleared all Frida hooks and released owned DR0-DR3 hardware slots.\n");
        ui_notify("Frida-R0: Cleared all hardware hooks");
        return 0;
    }

    if (kstrcasecmp(argv[1], "attach") == 0) {
        if (argc < 3) {
            kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                          "Usage: frida attach <sym|0xVA> [--enter \"<stmt;stmt>\"] [--leave \"<stmt;stmt>\"]\n");
            return -1;
        }

        frida_hook_t &draft = g_ws.draft_hook;
        kmemset(&draft, 0, sizeof(draft));
        draft.hw_dr_slot  = -1;
        draft.ret_dr_slot = -1;

        if (!resolve_target_expr(argv[2], &draft.entry_vaddr,
                                 draft.target_sym, sizeof(draft.target_sym))) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[FRIDA-R0] Cannot resolve target '%s'%s.\n",
                          argv[2], g_target.loaded ? "" : " (no target binary loaded)");
            return -1;
        }

        const char *enter_src = nullptr;
        const char *leave_src = nullptr;
        for (int i = 3; i < argc; ++i) {
            if ((kstrcasecmp(argv[i], "--enter") == 0 ||
                 kstrcasecmp(argv[i], "--on-enter") == 0 ||
                 kstrcmp(argv[i], "-e") == 0) && i + 1 < argc) {
                enter_src = argv[++i];
            } else if (starts_with(argv[i], "--enter=")) {
                enter_src = argv[i] + 8;
            } else if ((kstrcasecmp(argv[i], "--leave") == 0 ||
                        kstrcasecmp(argv[i], "--on-leave") == 0 ||
                        kstrcmp(argv[i], "-l") == 0) && i + 1 < argc) {
                leave_src = argv[++i];
            } else if (starts_with(argv[i], "--leave=")) {
                leave_src = argv[i] + 8;
            } else {
                kprintf_color(COLOR_NEON_RED, kAnsiRed,
                              "[FRIDA-R0] Unknown option '%s' in `frida attach`.\n", argv[i]);
                return -1;
            }
        }

        if (enter_src && !compile_action_block(enter_src, kstrlen(enter_src), false,
                                               draft.enter_actions, &draft.enter_action_count)) {
            return -1;
        }
        if (leave_src && !compile_action_block(leave_src, kstrlen(leave_src), true,
                                               draft.leave_actions, &draft.leave_action_count)) {
            return -1;
        }

        // Default telemetry action when neither --enter nor --leave is provided
        if (!enter_src && !leave_src) {
            draft.enter_actions[0].kind           = FRIDA_ACT_LOG_ARG;
            draft.enter_actions[0].arg_or_reg_idx = 0U;
            draft.enter_action_count              = 1U;
        }

        if (!install_compiled_hook(draft)) {
            return -1;
        }
        ui_notify("Frida-R0: Armed zero-patch DR hook");
        return 0;
    }

    if (kstrcasecmp(argv[1], "eval") == 0) {
        if (argc < 3) {
            kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                          "Usage: frida eval \"Interceptor.attach(target, { onEnter(args) {...}, onLeave(retval) {...} })\"\n");
            return -1;
        }
        if (argc == 3) {
            return frida_dsl_eval_script(argv[2]) ? 0 : -1;
        }
        g_ws.cli_script[0] = '\0';
        size_t slen        = 0U;
        for (int i = 2; i < argc; ++i) {
            if (i > 2) append_buf(g_ws.cli_script, sizeof(g_ws.cli_script), &slen, " ");
            append_buf(g_ws.cli_script, sizeof(g_ws.cli_script), &slen, argv[i]);
        }
        return frida_dsl_eval_script(g_ws.cli_script) ? 0 : -1;
    }

    if (kstrcasecmp(argv[1], "load") == 0) {
        if (argc < 3) {
            kprintf_color(COLOR_NEON_AMBER, kAnsiAmber, "Usage: frida load <path.js>\n");
            return -1;
        }
        return frida_dsl_load_file(argv[2]) ? 0 : -1;
    }

    if (kstrcasecmp(argv[1], "export") == 0) {
        if (argc < 3) {
            kprintf_color(COLOR_NEON_AMBER, kAnsiAmber, "Usage: frida export <disk/frida_hooks.cpp>\n");
            return -1;
        }
        return frida_dsl_export_rpl_cpp(argv[2]) ? 0 : -1;
    }

    if (kstrcasecmp(argv[1], "run") == 0) {
        if (!g_target.loaded) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed,
                          "[FRIDA-R0] No target binary loaded. Run `open <sample>` first.\n");
            return -1;
        }
        if (!cross_arch_is_native_x86_64()) {
            kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                          "[FRIDA-R0] Target architecture (%s) is non-x86_64; hardware DR0-DR3 requires x86_64 ELF64/PE32+.\n",
                          cross_arch_name(g_target.elf_machine, g_target.is_pe64));
            return -1;
        }

        const char *run_arg = (argc >= 3) ? argv[2] : "";
        uint32_t pre_text_crc  = 0U;
        uint64_t text_va       = 0ULL;
        uint64_t text_sz       = 0ULL;
        const bool has_txt_crc = compute_full_text_crc32(&pre_text_crc, &text_va, &text_sz);

        // Clear transient per-run leave traps & anti-double-fire counters
        for (int i = 0; i < FRIDA_MAX_HOOKS; ++i) {
            g_hooks[i].awaiting_leave   = false;
            g_hooks[i].active_ret_vaddr = 0ULL;
            g_hooks[i].ret_dr_slot      = -1;
            g_last_enter_step[i]        = ~0ULL;
            g_last_leave_step[i]        = ~0ULL;
        }

        if (!sandbox_reset_target(run_arg)) {
            kprintf_color(COLOR_NEON_RED, kAnsiRed, "[FRIDA-R0] sandbox_reset_target failed.\n");
            return -1;
        }

        // If target is a shared library (.so) whose entry_vaddr points to `\x7fELF` header (no _start),
        // synthesize a direct function-call stack frame to the first active Frida hook without touching .text!
        uint8_t hdr4[4] = {0, 0, 0, 0};
        const bool entry_is_elf_hdr =
            (!g_target.is_pe64 &&
             re_read_vmem(g_sandbox.regs.rip, hdr4, 4U) &&
             hdr4[0] == 0x7FU && hdr4[1] == 'E' && hdr4[2] == 'L' && hdr4[3] == 'F');
        if ((g_sandbox.regs.rip == 0ULL || entry_is_elf_hdr) && g_stats.active_hooks > 0U) {
            for (int i = 0; i < FRIDA_MAX_HOOKS; ++i) {
                if (g_hooks[i].active && g_hooks[i].entry_vaddr != 0ULL) {
                    // Place 7-byte SYS_exit(rax) trampoline at top of stack arena (outside .text!)
                    uint8_t *stub = (uint8_t *)(uintptr_t)kSoRetStubAddr;
                    stub[0] = 0x48U; stub[1] = 0x89U; stub[2] = 0xC7U; // mov rdi, rax
                    stub[3] = 0xB8U; stub[4] = 0x3CU; stub[5] = 0x00U;
                    stub[6] = 0x00U; stub[7] = 0x00U;                  // mov eax, 60
                    stub[8] = 0xCDU; stub[9] = 0x80U;                  // int 0x80

                    const uint64_t call_sp = ((NEXUS_SANDBOX_STACK_TOP - 512ULL) & ~0xFULL) - 8ULL;
                    *(uint64_t *)(uintptr_t)call_sp = kSoRetStubAddr;
                    g_sandbox.regs.rsp = call_sp;
                    g_sandbox.regs.rip = g_hooks[i].entry_vaddr;
                    uint64_t parsed_arg = 0ULL;
                    if (run_arg[0] != '\0' && parse_raw_u64(run_arg, &parsed_arg)) {
                        g_sandbox.regs.rdi = parsed_arg;
                    }
                    break;
                }
            }
        }

        // Re-arm all active Frida DR0-DR3 hooks prior to launch
        rebalance_hw_dr_slots();
        refresh_stats_integrity();

        const bool tf_mux = frida_dsl_needs_tf_multiplex();
        kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                      "[FRIDA-R0] Launching target '%s' (arg='%s') with %u hardware hook(s) [%s]...\n",
                      g_target.filepath,
                      run_arg,
                      (unsigned)g_stats.active_hooks,
                      tf_mux ? "DR0-DR3 + RFLAGS.TF Multiplex" : "Hardware DR0-DR3 Zero-Footprint");

        const uint32_t step_budget = tf_mux ? 500000U : 500000U;
        (void)sandbox_continue(step_budget);

        // Re-arm permanent entry DR slots (clears any transient leave slot) & re-verify .text CRC32
        for (int i = 0; i < FRIDA_MAX_HOOKS; ++i) {
            g_hooks[i].awaiting_leave   = false;
            g_hooks[i].active_ret_vaddr = 0ULL;
            g_hooks[i].ret_dr_slot      = -1;
        }
        rebalance_hw_dr_slots();
        refresh_stats_integrity();

        uint32_t post_text_crc = 0U;
        const bool post_ok     = compute_full_text_crc32(&post_text_crc, nullptr, nullptr);
        const bool text_match  = (!has_txt_crc || !post_ok || (pre_text_crc == post_text_crc));

        kprintf_color(COLOR_NEON_CYAN, kAnsiCyan,
                      "=== [ FRIDA-R0 // Execution & Zero-Footprint Integrity Summary ] ===\n");
        kprintf_color(COLOR_FG_PRIMARY, kAnsiPrimary,
                      "  Sandbox Exit       : state=%d exit_code=%d steps=%llu RAX=0x%llx\n"
                      "  Interceptor Hits   : onEnter=%u | onLeave=%u | arg_overrides=%u | ret_overrides=%u\n",
                      (int)g_sandbox.state,
                      g_sandbox.exit_code,
                      (unsigned long long)g_sandbox.total_steps_executed,
                      (unsigned long long)g_sandbox.regs.rax,
                      (unsigned)g_stats.total_enter_hits,
                      (unsigned)g_stats.total_leave_hits,
                      (unsigned)g_stats.total_arg_overrides,
                      (unsigned)g_stats.total_ret_overrides);

        if (has_txt_crc && post_ok) {
            kprintf_color((g_stats.all_crc_intact && text_match) ? COLOR_NEON_GREEN : COLOR_NEON_RED,
                          (g_stats.all_crc_intact && text_match) ? kAnsiGreen : kAnsiRed,
                          "  .text CRC32 Proof  : pre=0x%08x == post=0x%08x [%s — 0 bytes modified!]\n",
                          (unsigned)pre_text_crc,
                          (unsigned)post_text_crc,
                          (g_stats.all_crc_intact && text_match) ? "100.00% BIT-IDENTICAL" : "MISMATCH");
        } else {
            kprintf_color(g_stats.all_crc_intact ? COLOR_NEON_GREEN : COLOR_NEON_RED,
                          g_stats.all_crc_intact ? kAnsiGreen : kAnsiRed,
                          "  Prologue CRC32     : %s\n",
                          g_stats.all_crc_intact ? "100.00% BIT-IDENTICAL (0 bytes modified!)" : "MISMATCH");
        }
        return 0;
    }

    kprintf_color(COLOR_NEON_AMBER, kAnsiAmber,
                  "Usage:\n"
                  "  frida attach <sym|0xVA> [--enter \"<stmt;...>\"] [--leave \"<stmt;...>\"]\n"
                  "  frida eval \"<Interceptor.attach(...)>\"\n"
                  "  frida load <path.js>\n"
                  "  frida run [stdin_or_arg]\n"
                  "  frida list | frida status | frida log | frida clear\n"
                  "  frida export <disk/frida_hooks.cpp>\n");
    return 0;
}

EXTERN_C_END
